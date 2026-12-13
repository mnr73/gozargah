//! Transparent relay: TPROXY'd TCP and UDP -> identify process -> decide -> Direct / Proxy / Block.
//! Hard rules (from the brief): a failed proxy connection is NEVER retried direct; UDP that the upstream
//! cannot carry is dropped; every outcome is recorded in the connection table with its decision trace.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;

use crate::app::App;
use crate::conntable::{ConnRecord, NewConn};
use crate::engine::{ConnFacts, Decision};
use crate::events::Event;
use crate::model::{Action, Proto, ProxyKind, UdpMode};
use crate::net::{
    connect_marked, now_ms, original_dst, recv_orig_dst, spoof_udp_socket, tproxy_tcp_listener,
    tproxy_udp_listener, udp_marked,
};
use crate::procmon::ProcInfo;
use crate::upstream::{
    connect_via, is_proxy_fault, udp_associate, udp_decode, udp_encode, Target, CONNECT_TIMEOUT,
};

const UDP_IDLE: Duration = Duration::from_secs(30);
const UDP_QUEUE: usize = 64;

/// Concurrent captured TCP flows. Each one holds two sockets (client + upstream), so 8192 flows need ~16k descriptors,
/// well below the limit the daemon asks for at start (see `raise_fd_limit`). Beyond this a new flow is dropped and
/// counted, instead of letting `accept` fail with EMFILE until the whole daemon is useless.
pub const MAX_FLOWS: usize = 8192;

/// Bind both listeners (so a bind error is reported to the caller) and start serving.
pub fn spawn_listeners(app: Arc<App>, port: u16) -> std::io::Result<Vec<JoinHandle<()>>> {
    let tcp = tproxy_tcp_listener(port)?;
    let udp = tproxy_udp_listener(port)?;
    let a1 = app.clone();
    let flows = Arc::new(Semaphore::new(MAX_FLOWS));
    let t = tokio::spawn(async move {
        let mut dropped = 0u64;
        loop {
            match tcp.accept().await {
                Ok((s, peer)) => {
                    let Ok(permit) = flows.clone().try_acquire_owned() else {
                        // over the limit: close at once (the client sees a reset) and say so, once per 1000
                        dropped += 1;
                        a1.note_relay_trouble(&format!("{MAX_FLOWS} flows are open"));
                        if dropped == 1 || dropped.is_multiple_of(1000) {
                            tracing::warn!(
                                "{MAX_FLOWS} flows are open: dropped {dropped} new connection(s)"
                            );
                        }
                        continue;
                    };
                    let app = a1.clone();
                    tokio::spawn(async move {
                        handle_tcp(app, s, peer).await;
                        drop(permit);
                    });
                }
                Err(e) => {
                    a1.note_relay_trouble(&format!("accept failed: {e}"));
                    tracing::warn!("tcp accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });
    let u = tokio::spawn(udp_loop(app, udp));
    Ok(vec![t, u])
}

fn v4(a: SocketAddr) -> Option<SocketAddrV4> {
    match a {
        SocketAddr::V4(v) => Some(v),
        _ => None,
    }
}

fn target_for(app: &App, dst: SocketAddr, now: u64) -> Target {
    match app.domains.lookup(dst.ip(), now) {
        Some(d) => Target::Domain(d, dst.port()),
        None => Target::Addr(dst),
    }
}

fn facts(proc: &ProcInfo, proto: Proto, dst: SocketAddr, domain: Option<String>) -> ConnFacts {
    ConnFacts {
        exe: proc.exe.clone(),
        cmdline: proc.cmdline.clone(),
        proto,
        dst_ip: dst.ip(),
        dst_port: dst.port(),
        dst_domain: domain,
    }
}

fn open_record(
    app: &App,
    proc: &ProcInfo,
    src: SocketAddr,
    dst: SocketAddr,
    proto: Proto,
    domain: Option<String>,
    d: Decision,
) -> ConnRecord {
    let rec = app.conns.open(NewConn {
        pid: proc.pid,
        uid: proc.uid,
        exe: proc.exe.clone(),
        src: src.to_string(),
        dst_ip: dst.ip(),
        dst_domain: domain,
        dst_port: dst.port(),
        proto,
        decision: d,
        now_ms: now_ms(),
    });
    app.bus.emit(Event::ConnectionOpened {
        conn: Box::new(rec.clone()),
    });
    rec
}

async fn identify(app: &Arc<App>, proto: Proto, src: SocketAddrV4, dst: SocketAddrV4) -> ProcInfo {
    let a = app.clone();
    tokio::task::spawn_blocking(move || a.procmon.identify(proto, src, dst))
        .await
        .unwrap_or_default()
}

// ---------------------------------------------------------------- TCP

/// Ports where the client speaks first with TLS or HTTP. Other protocols (SSH, SMTP, ...) wait for the server, so
/// peeking there would only add a delay.
const SNIFF_PORTS: [u16; 4] = [80, 443, 8080, 8443];
const SNIFF_WAIT: Duration = Duration::from_millis(400);

async fn sniff_domain(client: &TcpStream) -> Option<String> {
    use crate::sniff::{sniff, Sniff};
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + SNIFF_WAIT;
    let mut last = 0usize;
    loop {
        let n = match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        };
        match sniff(&buf[..n]) {
            Sniff::Domain(d) => return Some(d),
            Sniff::None => return None,
            Sniff::NeedMore if n == buf.len() => return None,
            Sniff::NeedMore => {
                if n == last {
                    // peek returns immediately with the same bytes: wait for more to arrive
                    if tokio::time::timeout_at(
                        deadline,
                        tokio::time::sleep(Duration::from_millis(10)),
                    )
                    .await
                    .is_err()
                    {
                        return None;
                    }
                }
                last = n;
            }
        }
    }
}

async fn handle_tcp(app: Arc<App>, client: TcpStream, peer: SocketAddr) {
    let Ok(local) = client.local_addr() else {
        return;
    };
    // TPROXY keeps the destination the client chose as the local address. A nat REDIRECT (container capture in
    // redirect mode) changes it to our own address: the real one is then in the conntrack entry.
    let dst = match original_dst(&client) {
        Some(o) if o != local => o,
        _ => local,
    };
    let (Some(src4), Some(dst4)) = (v4(peer), v4(dst)) else {
        return;
    };
    let proc = identify(&app, Proto::Tcp, src4, dst4).await;
    let now = now_ms();
    let mut domain = app.domains.lookup(dst.ip(), now);
    let mut sniffed = false;
    if domain.is_none() && SNIFF_PORTS.contains(&dst.port()) {
        // DNS did not teach us this address (the app has its own DoH, a hard-coded IP, ...): read the name from the
        // first bytes of the connection without consuming them. Used for RULE MATCHING only; the proxy still gets the
        // address the application chose.
        // This runs even when no rule names a domain: the Traffic Monitor shows the name, and a rule built from a
        // blocked connection can only be a DOMAIN rule if the name was recorded when the connection was blocked.
        // (Reading it only "when a domain rule exists" made it impossible to ever create the first one.)
        domain = sniff_domain(&client).await;
        sniffed = domain.is_some();
    }
    let decision = app.decide(&facts(&proc, Proto::Tcp, dst, domain.clone()));
    let action = decision.action.clone();
    let rec = open_record(&app, &proc, peer, dst, Proto::Tcp, domain, decision.clone());
    if sniffed {
        tracing::debug!(conn = rec.id, "domain learned by sniffing");
    }
    tracing::debug!(conn = rec.id, exe = ?proc.exe, %dst, ?action, "tcp");

    let upstream = match &action {
        Action::Block => {
            if decision
                .trace
                .iter()
                .any(|t| matches!(t, crate::engine::TraceStep::ProxyDown { .. }))
            {
                if let Some(Action::Proxy { proxy_id }) = rule_proxy(&app, &decision) {
                    app.bus.emit(Event::ProxyDown {
                        proxy_id,
                        conn_id: rec.id,
                    });
                }
            }
            finish(&app, rec.id, Some("blocked".into()));
            return; // dropping `client` resets the connection
        }
        Action::Direct => connect_marked(dst, CONNECT_TIMEOUT).await,
        // the engine resolves profile links before the relay sees an action; if one ever gets here it is a bug, and
        // the safe reading is "closed", never "direct"
        Action::Profile { .. } => {
            finish(&app, rec.id, Some("unresolved profile link".into()));
            return;
        }
        Action::Proxy { proxy_id } => {
            let cfg = app.cfg();
            let Some(p) = cfg.proxy(proxy_id) else {
                finish(
                    &app,
                    rec.id,
                    Some(format!("proxy {proxy_id} no longer exists")),
                );
                return;
            };
            let target = if sniffed {
                Target::Addr(dst)
            } else {
                target_for(&app, dst, now)
            };
            match connect_via(p, &target).await {
                Ok(s) => {
                    app.report_proxy_success(proxy_id);
                    Ok(s)
                }
                Err(e) => {
                    if is_proxy_fault(&e) {
                        app.report_proxy_failure(proxy_id, &e.to_string());
                    }
                    Err(e)
                }
            }
        }
    };
    let upstream = match upstream {
        Ok(s) => s,
        Err(e) => {
            // fail-closed: the error is recorded, the client connection is dropped, nothing goes direct
            tracing::info!(conn = rec.id, "upstream failed: {e}");
            finish(&app, rec.id, Some(e.to_string()));
            return;
        }
    };
    let (up, down) = pump(client, upstream, &app, rec.id).await;
    tracing::trace!(conn = rec.id, up, down, "closed");
    finish(&app, rec.id, None);
}

fn rule_proxy(app: &App, d: &Decision) -> Option<Action> {
    let id = d.rule_id.as_deref()?;
    let cfg = app.cfg();
    cfg.profiles
        .iter()
        .flat_map(|p| p.rules.iter())
        .find(|r| r.id == id)
        .map(|r| r.action.clone())
}

fn finish(app: &App, id: u64, err: Option<String>) {
    let now = now_ms();
    if let Some(e) = err {
        app.conns.fail(id, e, now);
    }
    let (up, down) = app.conns.close(id, now).unwrap_or((0, 0));
    app.bus.emit(Event::ConnectionClosed {
        id,
        bytes_up: up,
        bytes_down: down,
    });
}

/// Copy both ways, counting bytes as they flow. Half-close is propagated; returns when both directions finished.
async fn pump(client: TcpStream, upstream: TcpStream, app: &Arc<App>, id: u64) -> (u64, u64) {
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let a1 = app.clone();
    let a2 = app.clone();
    let up = tokio::spawn(async move {
        let n = copy_counted(&mut cr, &mut uw, |n| a1.conns.add_bytes(id, n, 0)).await;
        let _ = uw.shutdown().await;
        n
    });
    let down = tokio::spawn(async move {
        let n = copy_counted(&mut ur, &mut cw, |n| a2.conns.add_bytes(id, 0, n)).await;
        let _ = cw.shutdown().await;
        n
    });
    (up.await.unwrap_or(0), down.await.unwrap_or(0))
}

async fn copy_counted<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    r: &mut R,
    w: &mut W,
    count: impl Fn(u64),
) -> u64 {
    let mut buf = vec![0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => return total,
            Ok(n) => n,
        };
        if w.write_all(&buf[..n]).await.is_err() {
            return total;
        }
        total += n as u64;
        count(n as u64);
    }
}

// ---------------------------------------------------------------- UDP

type FlowKey = (SocketAddrV4, SocketAddrV4);

async fn udp_loop(app: Arc<App>, sock: UdpSocket) {
    use std::os::fd::AsRawFd;
    let sock = Arc::new(sock);
    let flows: Arc<std::sync::Mutex<HashMap<FlowKey, mpsc::Sender<Vec<u8>>>>> = Default::default();
    let mut buf = vec![0u8; 65535];
    loop {
        if sock.readable().await.is_err() {
            return;
        }
        let r = sock.try_io(tokio::io::Interest::READABLE, || {
            recv_orig_dst(sock.as_raw_fd(), &mut buf)
        });
        let (n, src, dst) = match r {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                tracing::warn!("udp recv: {e}");
                continue;
            }
        };
        let data = buf[..n].to_vec();
        let key = (src, dst);
        let existing = flows.lock().unwrap().get(&key).cloned();
        if let Some(tx) = existing {
            let _ = tx.try_send(data); // full queue = dropped datagram, which UDP allows
            continue;
        }
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        flows.lock().unwrap().insert(key, tx);
        let (app, flows) = (app.clone(), flows.clone());
        tokio::spawn(async move {
            udp_flow(app, src, dst, data, rx).await;
            flows.lock().unwrap().remove(&key);
        });
    }
}

async fn udp_flow(
    app: Arc<App>,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    first: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let proc = identify(&app, Proto::Udp, src, dst).await;
    let now = now_ms();
    let (src_a, dst_a) = (SocketAddr::V4(src), SocketAddr::V4(dst));
    let domain = app.domains.lookup(IpAddr::V4(*dst.ip()), now);
    let decision = app.decide(&facts(&proc, Proto::Udp, dst_a, domain.clone()));
    let action = decision.action.clone();
    let rec = open_record(
        &app,
        &proc,
        src_a,
        dst_a,
        Proto::Udp,
        domain.clone(),
        decision,
    );

    // mode: how datagrams leave
    enum Out {
        Direct(UdpSocket),
        Proxy {
            sock: UdpSocket,
            relay: SocketAddr,
            _ctl: TcpStream,
            target: Target,
        },
    }
    let out = match &action {
        Action::Block => {
            finish(&app, rec.id, Some("blocked".into()));
            return;
        }
        Action::Profile { .. } => {
            finish(&app, rec.id, Some("unresolved profile link".into()));
            return;
        }
        Action::Direct => match udp_marked(false).await {
            Ok(s) => Out::Direct(s),
            Err(e) => {
                finish(&app, rec.id, Some(e.to_string()));
                return;
            }
        },
        Action::Proxy { proxy_id } => {
            let cfg = app.cfg();
            let Some(p) = cfg.proxy(proxy_id).cloned() else {
                finish(
                    &app,
                    rec.id,
                    Some(format!("proxy {proxy_id} no longer exists")),
                );
                return;
            };
            if p.udp == UdpMode::Off || p.kind != ProxyKind::Socks5 {
                finish(
                    &app,
                    rec.id,
                    Some("dropped: this proxy does not carry UDP".into()),
                );
                return;
            }
            match udp_associate(&p).await {
                Ok((ctl, relay)) => match udp_marked(false).await {
                    Ok(sock) => Out::Proxy {
                        sock,
                        relay,
                        _ctl: ctl,
                        target: target_for(&app, dst_a, now),
                    },
                    Err(e) => {
                        finish(&app, rec.id, Some(e.to_string()));
                        return;
                    }
                },
                Err(e) => {
                    if is_proxy_fault(&e) && e.kind() != std::io::ErrorKind::Unsupported {
                        app.report_proxy_failure(proxy_id, &e.to_string());
                    }
                    // fail-closed: no UDP support / proxy down => drop, never direct
                    finish(&app, rec.id, Some(format!("dropped: {e}")));
                    return;
                }
            }
        }
    };

    // replies are sent from the ORIGINAL destination address so the application accepts them
    let reply = match spoof_udp_socket(dst) {
        Ok(s) => s,
        Err(e) => {
            finish(
                &app,
                rec.id,
                Some(format!("cannot spoof reply source: {e}")),
            );
            return;
        }
    };
    let sock = match &out {
        Out::Direct(s) => s,
        Out::Proxy { sock, .. } => sock,
    };
    let send = |d: &[u8]| -> Vec<u8> {
        match &out {
            Out::Direct(_) => d.to_vec(),
            Out::Proxy { target, .. } => udp_encode(target, d),
        }
    };
    let dest = match &out {
        Out::Direct(_) => dst_a,
        Out::Proxy { relay, .. } => *relay,
    };
    let _ = sock.send_to(&send(&first), dest).await;
    app.conns.add_bytes(rec.id, first.len() as u64, 0);
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            r = tokio::time::timeout(UDP_IDLE, rx.recv()) => match r {
                Ok(Some(d)) => {
                    app.conns.add_bytes(rec.id, d.len() as u64, 0);
                    let _ = sock.send_to(&send(&d), dest).await;
                }
                _ => break, // idle timeout or channel closed
            },
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { break };
                let payload: &[u8] = match &out {
                    Out::Direct(_) => { if from != dst_a { continue } &buf[..n] }
                    Out::Proxy { relay, .. } => { if from.ip() != relay.ip() { continue } match udp_decode(&buf[..n]) { Some(p) => p, None => continue } }
                };
                app.conns.add_bytes(rec.id, 0, payload.len() as u64);
                let _ = reply.send_to(payload, src_a).await;
            }
        }
    }
    finish(&app, rec.id, None);
}

//! The local DNS listener (127.0.0.1:<dns.port>, UDP + TCP). nft redirects every outgoing port-53 packet here, so the
//! destination the app really asked is recovered from conntrack for the plain-fallback option and the query log:
//! for a REDIRECTed connection the original destination is the `SO_ORIGINAL_DST` of the accepted socket (TCP) or
//! is simply unknown for UDP (we then use the system resolver address the app most likely used: not guessed, left None).

use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use crate::app::App;
use crate::dnswire as w;
use crate::model::Proto;
use crate::net::now_ms;
use crate::resolver::Ctx;

/// First non-loopback `nameserver` of a resolv.conf text. This is the plain-fallback target for UDP queries, where the
/// address the application asked is not recoverable after the REDIRECT. (A loopback stub such as systemd-resolved's
/// 127.0.0.53 is skipped on purpose: it would only send the query back into our own redirect.)
pub fn system_resolver(resolv_conf: &str) -> Option<SocketAddr> {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|r| {
            r.split_whitespace()
                .next()?
                .split('%')
                .next()?
                .parse::<IpAddr>()
                .ok()
        })
        .find(|ip| !ip.is_loopback() && !ip.is_unspecified() && ip.is_ipv4())
        .map(|ip| SocketAddr::new(ip, 53))
}

/// The resolver to ask for lookups that are deliberately not encrypted. `/etc/resolv.conf` first; when it only names a
/// loopback stub (systemd-resolved), the stub's own upstream list.
pub fn current_system_resolver() -> Option<SocketAddr> {
    ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .find_map(|t| system_resolver(&t))
}

const MAX_UDP: usize = 1232; // answers above this are truncated so the client retries over TCP (no IP fragmentation)

pub fn spawn(app: Arc<App>, port: u16) -> std::io::Result<Vec<JoinHandle<()>>> {
    // bound to loopback only: the resolver must never be reachable from the network
    let (udp, tcp) = crate::net::dns_sockets(port)?;
    let (udp, tcp) = (UdpSocket::from_std(udp)?, TcpListener::from_std(tcp)?);
    let a1 = app.clone();
    let u = tokio::spawn(async move {
        let udp = Arc::new(udp);
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            let (q, a, s) = (buf[..n].to_vec(), a1.clone(), udp.clone());
            tokio::spawn(async move {
                let sys = current_system_resolver();
                let mut r = answer(&a, &q, from, Proto::Udp, sys).await;
                if r.len() > MAX_UDP {
                    r = w::truncate_reply(&r);
                }
                let _ = s.send_to(&r, from).await;
            });
        }
    });
    let t = tokio::spawn(async move {
        loop {
            let Ok((s, from)) = tcp.accept().await else {
                continue;
            };
            let a = app.clone();
            tokio::spawn(async move { serve_tcp(a, s, from).await });
        }
    });
    Ok(vec![u, t])
}

async fn serve_tcp(app: Arc<App>, mut s: TcpStream, from: SocketAddr) {
    let orig = original_dst(&s);
    // a few queries per connection, idle limit: DNS-over-TCP clients reuse the connection briefly
    for _ in 0..16 {
        let mut len = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let n = u16::from_be_bytes(len) as usize;
        if n < 12 {
            return;
        }
        let mut q = vec![0u8; n];
        if tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut q))
            .await
            .is_err()
        {
            return;
        }
        let r = answer(&app, &q, from, Proto::Tcp, orig).await;
        let mut out = (r.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&r);
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// The address the application originally connected to, from the REDIRECT conntrack entry.
fn original_dst(s: &TcpStream) -> Option<SocketAddr> {
    // SAFETY: sockaddr_in is plain data; getsockopt writes at most `len` bytes into it.
    unsafe {
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        const SO_ORIGINAL_DST: libc::c_int = 80;
        if libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut sa as *mut _ as *mut _,
            &mut len,
        ) != 0
        {
            return None;
        }
        Some(SocketAddr::V4(SocketAddrV4::new(
            sa.sin_addr.s_addr.to_ne_bytes().into(),
            u16::from_be(sa.sin_port),
        )))
    }
}

async fn answer(
    app: &Arc<App>,
    q: &[u8],
    from: SocketAddr,
    proto: Proto,
    asked: Option<SocketAddr>,
) -> Vec<u8> {
    let cfg = app.cfg();
    let down = app.health.down_set();
    // who asked? (best effort; the log shows "unknown" when the socket is already gone)
    let proc = match from {
        SocketAddr::V4(src) if proto == Proto::Udp || proto == Proto::Tcp => {
            let a = app.clone();
            let local = SocketAddrV4::new(*src.ip(), src.port());
            // a TCP client's socket is connected to the address it DIALLED, not to our listener: look it up by the
            // original destination (known from the REDIRECT entry). UDP is found by its local address instead.
            let dst = match (proto, asked) {
                (Proto::Tcp, Some(SocketAddr::V4(orig))) => orig,
                _ => SocketAddrV4::new([127, 0, 0, 1].into(), cfg.settings.dns.port),
            };
            tokio::task::spawn_blocking(move || a.procmon.identify(proto, local, dst))
                .await
                .unwrap_or_default()
        }
        _ => Default::default(),
    };
    // which lookups are encrypted is a setting: the bypass list and the scope are consulted per lookup
    let path = match w::parse_query(q) {
        Some(parsed) => crate::engine::dns_path(
            &cfg,
            now_ms() / 1000,
            proc.exe.as_deref(),
            proc.cmdline.as_deref(),
            &parsed.name,
        ),
        None => crate::engine::DnsPath::Encrypt,
    };
    let ctx = Ctx {
        dns: &cfg.settings.dns,
        proxies: &cfg.proxies,
        down: &down,
        now_ms: now_ms(),
        exe: proc.exe,
        pid: proc.pid,
        asked,
        path,
    };
    let a2 = app.clone();
    app.resolver
        .handle(q, &ctx, &move |ip: IpAddr, name: &str, ttl_s: u32| {
            a2.domains
                .insert(ip, name, u64::from(ttl_s) * 1000, now_ms())
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_resolver_skips_loopback_stub_comments_and_v6() {
        assert_eq!(
            system_resolver("nameserver 192.168.1.1\nnameserver 8.8.8.8"),
            Some("192.168.1.1:53".parse().unwrap())
        );
        assert_eq!(
            system_resolver(
                "# comment\nnameserver 127.0.0.53\noptions edns0\nnameserver 10.1.1.1  # x"
            ),
            Some("10.1.1.1:53".parse().unwrap())
        );
        assert_eq!(system_resolver("nameserver 127.0.0.53"), None);
        assert_eq!(
            system_resolver("nameserver ::1\nnameserver fe80::1%eth0"),
            None
        );
        assert_eq!(system_resolver("search lan\n"), None);
        assert_eq!(system_resolver(""), None);
    }
}

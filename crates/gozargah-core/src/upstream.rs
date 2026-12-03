//! Upstream proxy clients: SOCKS5 (CONNECT, UDP ASSOCIATE, user/pass) and HTTP CONNECT (Basic auth).
//! All sockets are bypass-marked (`net::connect_marked`). Nothing here ever falls back to a direct connection.
//! `https` (TLS to the proxy itself) is declared in the model but not implemented yet: it needs a TLS crate,
//! so `connect_via` returns a clear error for it instead of silently downgrading to plain HTTP.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::model::{Proxy, ProxyKind};
use crate::net::connect_marked;

/// True when the failure says the PROXY is unhealthy (cannot reach it, handshake broke, auth refused),
/// false when the proxy worked and the TARGET said no (refused, unreachable, ruleset). Only proxy faults
/// feed the health state, so one dead website never marks a good proxy as Down.
pub fn is_proxy_fault(e: &io::Error) -> bool {
    let m = e.to_string();
    !(m.starts_with("SOCKS5: ") && e.kind() != io::ErrorKind::Unsupported
        || m.starts_with("proxy refused CONNECT"))
}

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Addr(SocketAddr),
    /// Sent as a name so the proxy resolves it (no local DNS query = no DNS leak).
    Domain(String, u16),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Addr(a) => write!(f, "{a}"),
            Target::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

async fn proxy_addr(p: &Proxy) -> io::Result<SocketAddr> {
    if let Ok(ip) = p.host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, p.port));
    }
    // A hostname needs the system resolver; phase 2 replaces this with the internal marked DoH resolver.
    tokio::net::lookup_host((p.host.as_str(), p.port))
        .await?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| other(format!("cannot resolve proxy host {}", p.host)))
}

async fn within<T>(
    d: Duration,
    what: &str,
    f: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(d, f)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{what} timed out")))?
}

/// Open a tunnel to `target` through `proxy` and return the connected stream.
pub async fn connect_via(proxy: &Proxy, target: &Target) -> io::Result<TcpStream> {
    if proxy.kind == ProxyKind::Https {
        return Err(other(
            "https proxies are not supported yet (needs TLS); use socks5 or http",
        ));
    }
    let mut s = connect_marked(proxy_addr(proxy).await?, CONNECT_TIMEOUT).await?;
    s.set_nodelay(true).ok();
    within(HANDSHAKE_TIMEOUT, "proxy handshake", async {
        match proxy.kind {
            ProxyKind::Socks5 => {
                socks5_greet(&mut s, proxy).await?;
                socks5_request(&mut s, 1, target).await?;
            }
            ProxyKind::Http => http_connect(&mut s, proxy, target).await?,
            ProxyKind::Https => unreachable!(),
        }
        Ok(())
    })
    .await?;
    Ok(s)
}

// ------------------------------------------------------------------ SOCKS5

async fn socks5_greet(s: &mut TcpStream, p: &Proxy) -> io::Result<()> {
    if p.auth.is_some() {
        s.write_all(&[5, 2, 0, 2]).await?;
    } else {
        s.write_all(&[5, 1, 0]).await?;
    }
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Err(other("not a SOCKS5 server"));
    }
    match (r[1], &p.auth) {
        (0, _) => Ok(()),
        (2, Some(a)) => {
            let mut m = vec![1, a.user.len() as u8];
            m.extend_from_slice(a.user.as_bytes());
            m.push(a.pass.len() as u8);
            m.extend_from_slice(a.pass.as_bytes());
            s.write_all(&m).await?;
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).await?;
            if ar[1] == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "proxy rejected user/pass",
                ))
            }
        }
        (0xff, _) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proxy accepts none of our auth methods",
        )),
        (m, _) => Err(other(format!("proxy chose unsupported auth method {m}"))),
    }
}

/// cmd: 1 = CONNECT, 3 = UDP ASSOCIATE. Returns the bound address from the reply.
async fn socks5_request(s: &mut TcpStream, cmd: u8, t: &Target) -> io::Result<SocketAddr> {
    let mut req = vec![5, cmd, 0];
    match t {
        Target::Addr(SocketAddr::V4(a)) => {
            req.push(1);
            req.extend_from_slice(&a.ip().octets());
            req.extend_from_slice(&a.port().to_be_bytes());
        }
        Target::Addr(SocketAddr::V6(a)) => {
            req.push(4);
            req.extend_from_slice(&a.ip().octets());
            req.extend_from_slice(&a.port().to_be_bytes());
        }
        Target::Domain(d, port) => {
            if d.len() > 255 {
                return Err(other("domain too long for SOCKS5"));
            }
            req.push(3);
            req.push(d.len() as u8);
            req.extend_from_slice(d.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    s.write_all(&req).await?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Err(other("bad SOCKS5 reply"));
    }
    let bound = match h[3] {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            SocketAddr::from(([b[0], b[1], b[2], b[3]], u16::from_be_bytes([b[4], b[5]])))
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            SocketAddr::new(IpAddr::from(ip), u16::from_be_bytes([b[16], b[17]]))
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b).await?;
            SocketAddr::from((
                [0, 0, 0, 0],
                u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]]),
            ))
        }
        a => return Err(other(format!("bad SOCKS5 address type {a}"))),
    };
    match h[1] {
        0 => Ok(bound),
        1 => Err(other("SOCKS5: general failure")),
        2 => Err(other("SOCKS5: connection not allowed by ruleset")),
        3 => Err(other("SOCKS5: network unreachable")),
        4 => Err(other("SOCKS5: host unreachable")),
        5 => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "SOCKS5: connection refused by target",
        )),
        6 => Err(other("SOCKS5: TTL expired")),
        7 => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SOCKS5: command not supported",
        )),
        8 => Err(other("SOCKS5: address type not supported")),
        c => Err(other(format!("SOCKS5: reply code {c}"))),
    }
}

/// Start a UDP association. Keep the returned control stream alive for as long as datagrams flow.
/// A refusal (code 7) is reported as `ErrorKind::Unsupported` so callers can mark the proxy "no UDP".
pub async fn udp_associate(proxy: &Proxy) -> io::Result<(TcpStream, SocketAddr)> {
    if proxy.kind != ProxyKind::Socks5 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only SOCKS5 proxies carry UDP",
        ));
    }
    let mut s = connect_marked(proxy_addr(proxy).await?, CONNECT_TIMEOUT).await?;
    let mut relay = within(HANDSHAKE_TIMEOUT, "UDP ASSOCIATE", async {
        socks5_greet(&mut s, proxy).await?;
        socks5_request(
            &mut s,
            3,
            &Target::Addr(SocketAddr::from(([0, 0, 0, 0], 0))),
        )
        .await
    })
    .await?;
    if relay.ip().is_unspecified() {
        relay.set_ip(proxy_addr(proxy).await?.ip()); // proxy said "0.0.0.0": use the address we dialled
    }
    Ok((s, relay))
}

/// SOCKS5 UDP request header + payload.
pub fn udp_encode(dst: &Target, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0, 0, 0];
    match dst {
        Target::Addr(SocketAddr::V4(a)) => {
            p.push(1);
            p.extend_from_slice(&a.ip().octets());
            p.extend_from_slice(&a.port().to_be_bytes());
        }
        Target::Addr(SocketAddr::V6(a)) => {
            p.push(4);
            p.extend_from_slice(&a.ip().octets());
            p.extend_from_slice(&a.port().to_be_bytes());
        }
        Target::Domain(d, port) => {
            p.push(3);
            p.push(d.len().min(255) as u8);
            p.extend_from_slice(&d.as_bytes()[..d.len().min(255)]);
            p.extend_from_slice(&port.to_be_bytes());
        }
    }
    p.extend_from_slice(payload);
    p
}

/// Returns the payload of a SOCKS5 UDP datagram. Fragmented datagrams (FRAG != 0) are refused.
pub fn udp_decode(d: &[u8]) -> Option<&[u8]> {
    if d.len() < 4 || d[2] != 0 {
        return None;
    }
    let off = match d[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => 4 + 1 + *d.get(4)? as usize + 2,
        _ => return None,
    };
    d.get(off..)
}

// ------------------------------------------------------------------ HTTP CONNECT

pub fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

async fn http_connect(s: &mut TcpStream, p: &Proxy, t: &Target) -> io::Result<()> {
    let host = match t {
        Target::Addr(SocketAddr::V6(a)) => format!("[{}]:{}", a.ip(), a.port()),
        other => other.to_string(),
    };
    let mut req = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(a) = &p.auth {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64(format!("{}:{}", a.user, a.pass).as_bytes())
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    // read byte-by-byte up to the blank line so no tunnelled data is swallowed
    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 {
            return Err(other("proxy response header too large"));
        }
        if s.read(&mut b).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed during CONNECT",
            ));
        }
        head.push(b[0]);
    }
    let line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| other(format!("bad proxy reply: {line}")))?;
    match code {
        200..=299 => Ok(()),
        407 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proxy requires (other) authentication (407)",
        )),
        c => Err(other(format!("proxy refused CONNECT: {c}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Auth, UdpMode};
    use tokio::net::TcpListener;

    fn proxy(kind: ProxyKind, port: u16, auth: Option<Auth>) -> Proxy {
        Proxy {
            id: "p".into(),
            name: "p".into(),
            kind,
            host: "127.0.0.1".into(),
            port,
            auth,
            udp: UdpMode::Auto,
            color: None,
        }
    }

    /// Minimal SOCKS5 server: records the request and replies with `code`; then echoes.
    async fn fake_socks(
        want_auth: Option<(&'static str, &'static str)>,
        code: u8,
    ) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let mut m = vec![0u8; g[1] as usize];
            s.read_exact(&mut m).await.unwrap();
            if let Some((u, pw)) = want_auth {
                s.write_all(&[5, 2]).await.unwrap();
                let mut h = [0u8; 2];
                s.read_exact(&mut h).await.unwrap();
                let mut user = vec![0u8; h[1] as usize];
                s.read_exact(&mut user).await.unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).await.unwrap();
                let mut pass = vec![0u8; pl[0] as usize];
                s.read_exact(&mut pass).await.unwrap();
                let ok = user == u.as_bytes() && pass == pw.as_bytes();
                s.write_all(&[1, if ok { 0 } else { 1 }]).await.unwrap();
                if !ok {
                    return;
                }
            } else {
                s.write_all(&[5, 0]).await.unwrap();
            }
            let mut h = [0u8; 4];
            s.read_exact(&mut h).await.unwrap();
            let desc = match h[3] {
                1 => {
                    let mut b = [0u8; 6];
                    s.read_exact(&mut b).await.unwrap();
                    format!(
                        "{}.{}.{}.{}:{}",
                        b[0],
                        b[1],
                        b[2],
                        b[3],
                        u16::from_be_bytes([b[4], b[5]])
                    )
                }
                3 => {
                    let mut l = [0u8; 1];
                    s.read_exact(&mut l).await.unwrap();
                    let mut b = vec![0u8; l[0] as usize + 2];
                    s.read_exact(&mut b).await.unwrap();
                    format!(
                        "{}:{}",
                        String::from_utf8_lossy(&b[..b.len() - 2]),
                        u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]])
                    )
                }
                _ => "?".into(),
            };
            let _ = tx.send(format!("cmd={} {desc}", h[1]));
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            if code == 0 {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    s.write_all(&buf[..n]).await.unwrap();
                }
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn socks5_connect_by_ip_and_by_domain_and_tunnel_works() {
        let (port, rx) = fake_socks(None, 0).await;
        let mut s = connect_via(
            &proxy(ProxyKind::Socks5, port, None),
            &Target::Domain("example.com".into(), 443),
        )
        .await
        .unwrap();
        assert_eq!(rx.await.unwrap(), "cmd=1 example.com:443");
        s.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");

        let (port, rx) = fake_socks(None, 0).await;
        connect_via(
            &proxy(ProxyKind::Socks5, port, None),
            &Target::Addr("203.0.113.5:80".parse().unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(rx.await.unwrap(), "cmd=1 203.0.113.5:80");
    }

    #[tokio::test]
    async fn socks5_user_pass_ok_and_wrong() {
        let a = Auth {
            user: "bob".into(),
            pass: "pw".into(),
        };
        let (port, _rx) = fake_socks(Some(("bob", "pw")), 0).await;
        connect_via(
            &proxy(ProxyKind::Socks5, port, Some(a.clone())),
            &Target::Domain("a.test".into(), 80),
        )
        .await
        .unwrap();
        let (port, _rx) = fake_socks(Some(("bob", "pw")), 0).await;
        let bad = Auth {
            user: "bob".into(),
            pass: "nope".into(),
        };
        let e = connect_via(
            &proxy(ProxyKind::Socks5, port, Some(bad)),
            &Target::Domain("a.test".into(), 80),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn socks5_error_codes_are_surfaced_not_swallowed() {
        let (port, _rx) = fake_socks(None, 5).await;
        let e = connect_via(
            &proxy(ProxyKind::Socks5, port, None),
            &Target::Domain("a.test".into(), 80),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        // nothing listening
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = l.local_addr().unwrap().port();
        drop(l);
        assert!(connect_via(
            &proxy(ProxyKind::Socks5, dead, None),
            &Target::Domain("a.test".into(), 80)
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn http_connect_with_basic_auth_and_407() {
        for (status, ok) in [
            ("200 Connection established", true),
            ("407 Proxy Authentication Required", false),
            ("502 Bad Gateway", false),
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut got = Vec::new();
                let mut b = [0u8; 1];
                while !got.ends_with(b"\r\n\r\n") {
                    s.read_exact(&mut b).await.unwrap();
                    got.push(b[0]);
                }
                let _ = tx.send(String::from_utf8(got).unwrap());
                s.write_all(format!("HTTP/1.1 {status}\r\n\r\nTUNNELED").as_bytes())
                    .await
                    .unwrap();
            });
            let a = Some(Auth {
                user: "u".into(),
                pass: "p".into(),
            });
            let r = connect_via(
                &proxy(ProxyKind::Http, port, a),
                &Target::Domain("a.test".into(), 443),
            )
            .await;
            let req = rx.await.unwrap();
            assert!(req.starts_with("CONNECT a.test:443 HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("Proxy-Authorization: Basic dTpw\r\n"), "{req}");
            match r {
                Ok(mut s) => {
                    assert!(ok);
                    let mut b = [0u8; 8];
                    s.read_exact(&mut b).await.unwrap(); // tunnelled bytes right after the header are not eaten
                    assert_eq!(&b, b"TUNNELED");
                }
                Err(_) => assert!(!ok),
            }
        }
    }

    #[tokio::test]
    async fn https_proxy_is_an_explicit_error_not_a_silent_downgrade() {
        let e = connect_via(
            &proxy(ProxyKind::Https, 1, None),
            &Target::Domain("a".into(), 1),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("not supported"));
    }

    #[test]
    fn proxy_fault_vs_target_fault() {
        assert!(is_proxy_fault(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(is_proxy_fault(&io::Error::new(
            io::ErrorKind::TimedOut,
            "proxy handshake timed out"
        )));
        assert!(is_proxy_fault(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proxy rejected user/pass"
        )));
        assert!(!is_proxy_fault(&io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "SOCKS5: connection refused by target"
        )));
        assert!(!is_proxy_fault(&io::Error::other(
            "SOCKS5: host unreachable"
        )));
        assert!(!is_proxy_fault(&io::Error::other(
            "proxy refused CONNECT: 502"
        )));
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn udp_header_round_trip() {
        let d = udp_encode(&Target::Addr("1.2.3.4:53".parse().unwrap()), b"hi");
        assert_eq!(udp_decode(&d), Some(&b"hi"[..]));
        let d = udp_encode(&Target::Domain("a.test".into(), 9), b"yo");
        assert_eq!(udp_decode(&d), Some(&b"yo"[..]));
        let mut frag = udp_encode(&Target::Addr("1.2.3.4:53".parse().unwrap()), b"hi");
        frag[2] = 1;
        assert_eq!(udp_decode(&frag), None);
        assert_eq!(udp_decode(&[0, 0]), None);
    }
}

//! Upstream health: periodic probe (TCP + proxy handshake + a tiny HTTP GET to learn latency and exit IP),
//! UDP-support detection, and fast failure reporting from the relay (an upstream that refuses a real
//! connection is marked Down immediately instead of waiting for the next probe).
//! `down_set()` feeds the rule engine: a rule whose proxy is Down blocks (fail-closed), never goes direct.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::events::ProxyState;
use crate::model::{Proxy, ProxyKind, UdpMode};
use crate::upstream::{connect_via, udp_associate, Target};

/// Consecutive failures before a proxy counts as Down. One failure is only Degraded.
pub const DOWN_AFTER: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHealth {
    pub state: ProxyState,
    pub latency_ms: Option<u64>,
    pub exit_ip: Option<String>,
    /// `None` = not probed / not applicable.
    pub udp: Option<bool>,
    pub last_ok_ms: Option<u64>,
    pub last_error: Option<String>,
    pub fails: u32,
}

impl Default for ProxyHealth {
    fn default() -> Self {
        Self {
            state: ProxyState::Unknown,
            latency_ms: None,
            exit_ip: None,
            udp: None,
            last_ok_ms: None,
            last_error: None,
            fails: 0,
        }
    }
}

#[derive(Default)]
pub struct Health {
    map: Mutex<HashMap<String, ProxyHealth>>,
}

impl Health {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, id: &str) -> ProxyHealth {
        self.map
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn all(&self) -> HashMap<String, ProxyHealth> {
        self.map.lock().unwrap().clone()
    }

    pub fn down_set(&self) -> HashSet<String> {
        self.map
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, h)| h.state == ProxyState::Down)
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn forget_missing(&self, keep: &HashSet<String>) {
        self.map.lock().unwrap().retain(|k, _| keep.contains(k));
    }

    /// Returns the new state if it changed.
    pub fn record_success(
        &self,
        id: &str,
        latency_ms: u64,
        exit_ip: Option<String>,
        udp: Option<bool>,
        now_ms: u64,
    ) -> Option<ProxyState> {
        let mut g = self.map.lock().unwrap();
        let h = g.entry(id.to_string()).or_default();
        let before = h.state;
        h.state = ProxyState::Up;
        h.fails = 0;
        h.latency_ms = Some(latency_ms);
        h.last_ok_ms = Some(now_ms);
        h.last_error = None;
        if exit_ip.is_some() {
            h.exit_ip = exit_ip;
        }
        if udp.is_some() {
            h.udp = udp;
        }
        (before != h.state).then_some(h.state)
    }

    /// Returns the new state if it changed.
    pub fn record_failure(&self, id: &str, err: &str) -> Option<ProxyState> {
        let mut g = self.map.lock().unwrap();
        let h = g.entry(id.to_string()).or_default();
        let before = h.state;
        h.fails += 1;
        h.last_error = Some(err.to_string());
        h.state = if h.fails >= DOWN_AFTER {
            ProxyState::Down
        } else {
            ProxyState::Degraded
        };
        (before != h.state).then_some(h.state)
    }
}

/// Parse the exit IP out of a tiny HTTP reply body (`ifconfig.me/ip`, `api.ipify.org`, ...): last non-empty line that looks like an IP.
pub fn parse_exit_ip(reply: &str) -> Option<String> {
    let body = reply.split("\r\n\r\n").nth(1).unwrap_or(reply);
    body.lines()
        .map(str::trim)
        .rev()
        .find(|l| !l.is_empty())
        .and_then(|l| l.parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_string())
}

#[derive(Debug)]
pub struct ProbeResult {
    pub latency_ms: u64,
    pub exit_ip: Option<String>,
    pub udp: Option<bool>,
}

/// One probe. `target` is `host:port/path`. The proxy handshake succeeding counts as reachable even if the
/// probe target itself fails: that case returns an error mentioning the target so the UI can tell the two apart.
pub async fn probe(proxy: &Proxy, target: &str) -> Result<ProbeResult, String> {
    let (hostport, path) = target
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((target, "/".into()));
    let (host, port) = hostport
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h.to_string(), p)))
        .unwrap_or((hostport.to_string(), 80));
    let started = Instant::now();
    let mut s = connect_via(proxy, &Target::Domain(host.clone(), port))
        .await
        .map_err(|e| format!("proxy: {e}"))?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: gozargah-probe\r\nAccept: text/plain\r\nConnection: close\r\n\r\n");
    let body = async {
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        s.take(4096).read_to_end(&mut buf).await?;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf).to_string())
    };
    let text = tokio::time::timeout(Duration::from_secs(8), body)
        .await
        .map_err(|_| format!("probe target {target} timed out (proxy itself is reachable)"))?
        .map_err(|e| format!("probe target {target}: {e} (proxy itself is reachable)"))?;
    let udp = match (proxy.kind, proxy.udp) {
        (ProxyKind::Socks5, UdpMode::Off) => Some(false),
        (ProxyKind::Socks5, _) => Some(udp_associate(proxy).await.is_ok()),
        _ => Some(false),
    };
    Ok(ProbeResult {
        latency_ms,
        exit_ip: parse_exit_ip(&text),
        udp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_failures_make_down_and_success_recovers() {
        let h = Health::new();
        assert_eq!(h.get("p").state, ProxyState::Unknown);
        assert_eq!(h.record_failure("p", "refused"), Some(ProxyState::Degraded));
        assert!(h.down_set().is_empty());
        assert_eq!(h.record_failure("p", "refused"), Some(ProxyState::Down));
        assert_eq!(h.record_failure("p", "refused"), None);
        assert!(h.down_set().contains("p"));
        assert_eq!(
            h.record_success("p", 12, Some("203.0.113.5".into()), Some(true), 5),
            Some(ProxyState::Up)
        );
        let g = h.get("p");
        assert_eq!(
            (g.fails, g.exit_ip.as_deref(), g.udp, g.last_error),
            (0, Some("203.0.113.5"), Some(true), None)
        );
        assert!(h.down_set().is_empty());
    }

    #[test]
    fn exit_ip_parsing() {
        assert_eq!(
            parse_exit_ip("HTTP/1.0 200 OK\r\nX: y\r\n\r\n203.0.113.7\n").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            parse_exit_ip("HTTP/1.0 200 OK\r\n\r\n2001:db8::1").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            parse_exit_ip("HTTP/1.0 403 Forbidden\r\n\r\n<html>nope</html>"),
            None
        );
        assert_eq!(parse_exit_ip(""), None);
    }

    #[test]
    fn forget_missing_drops_removed_proxies() {
        let h = Health::new();
        h.record_failure("a", "x");
        h.record_failure("b", "x");
        h.forget_missing(&["a".to_string()].into_iter().collect());
        assert!(h.all().contains_key("a") && !h.all().contains_key("b"));
    }

    #[tokio::test]
    async fn probe_against_a_fake_socks_server_reports_latency_exit_ip_and_udp_unsupported() {
        use tokio::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut g = [0u8; 2];
                    s.read_exact(&mut g).await.unwrap();
                    let mut m = vec![0u8; g[1] as usize];
                    s.read_exact(&mut m).await.unwrap();
                    s.write_all(&[5, 0]).await.unwrap();
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await.unwrap();
                    if h[1] == 3 {
                        let mut rest = [0u8; 6];
                        s.read_exact(&mut rest).await.unwrap();
                        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap(); // UDP not supported
                        return;
                    }
                    let mut l = [0u8; 1];
                    s.read_exact(&mut l).await.unwrap();
                    let mut name = vec![0u8; l[0] as usize + 2];
                    s.read_exact(&mut name).await.unwrap();
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    let mut req = [0u8; 256];
                    let _ = s.read(&mut req).await;
                    s.write_all(b"HTTP/1.0 200 OK\r\n\r\n198.51.100.20\n")
                        .await
                        .unwrap();
                });
            }
        });
        let p = Proxy {
            id: "p".into(),
            name: "p".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        };
        let r = probe(&p, "probe.test:80/ip").await.unwrap();
        assert_eq!(r.exit_ip.as_deref(), Some("198.51.100.20"));
        assert_eq!(r.udp, Some(false));
        // dead port => error mentioning the proxy
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut p2 = p.clone();
        p2.port = dead;
        assert!(probe(&p2, "probe.test:80/ip")
            .await
            .unwrap_err()
            .starts_with("proxy:"));
    }
}

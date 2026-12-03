//! IP -> domain map filled by the DNS resolver (phase 2) and SNI sniffing; read by the relay for domain rules
//! and to send the domain (not the IP) to the upstream proxy, so the proxy resolves it (no DNS leak).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

const MAX: usize = 50_000;

#[derive(Default)]
pub struct DomainMap {
    inner: Mutex<HashMap<IpAddr, (String, u64)>>,
}

impl DomainMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// `ttl_ms` is clamped to 30 s .. 1 h so a TTL of 0 does not defeat domain rules for the connection that follows.
    pub fn insert(&self, ip: IpAddr, domain: &str, ttl_ms: u64, now_ms: u64) {
        let mut g = self.inner.lock().unwrap();
        if g.len() >= MAX {
            g.retain(|_, (_, exp)| *exp > now_ms);
            if g.len() >= MAX {
                g.clear();
            }
        }
        let ttl = ttl_ms.clamp(30_000, 3_600_000);
        g.insert(
            ip,
            (
                domain.trim_end_matches('.').to_ascii_lowercase(),
                now_ms + ttl,
            ),
        );
    }

    pub fn lookup(&self, ip: IpAddr, now_ms: u64) -> Option<String> {
        let g = self.inner.lock().unwrap();
        g.get(&ip)
            .filter(|(_, exp)| *exp > now_ms)
            .map(|(d, _)| d.clone())
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_lookup_expiry_and_normalization() {
        let m = DomainMap::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        m.insert(ip, "WWW.Example.com.", 60_000, 1_000);
        assert_eq!(m.lookup(ip, 2_000).as_deref(), Some("www.example.com"));
        assert_eq!(m.lookup(ip, 61_001), None);
        assert_eq!(m.lookup("9.9.9.9".parse().unwrap(), 0), None);
    }

    #[test]
    fn ttl_is_clamped() {
        let m = DomainMap::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        m.insert(ip, "a.test", 0, 0);
        assert!(m.lookup(ip, 29_999).is_some());
        m.insert(ip, "a.test", u64::MAX / 4, 0);
        assert!(m.lookup(ip, 3_599_999).is_some());
        assert!(m.lookup(ip, 3_600_001).is_none());
    }
}

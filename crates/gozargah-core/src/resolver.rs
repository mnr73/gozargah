//! Internal DNS resolver: apps ask it (port 53 is redirected here), it answers over DoH.
//!   * cache with TTL aging (never serves an expired record), negative answers cached briefly
//!   * fills the IP -> domain map so domain rules and "send the name to the proxy" work
//!   * query log (ring buffer) with process, name, type, answer, latency, `encrypted` flag
//!   * DoH failure => SERVFAIL (default). Optional plain fallback is explicit, counted, and answers only
//!     if the user turned it on; it goes to the resolver the app asked, via a bypass-marked socket.
//!   * `canary` names (leak test) are answered locally and never leave the machine.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::dnswire as w;
use crate::doh::{self, DohClient, DohServer, Route};
use crate::model::{DnsRoute, DnsSettings, Proxy};

pub const CANARY_SUFFIX: &str = ".canary.gozargah.test";
const NEG_TTL: u32 = 30;
const MAX_TTL: u32 = 6 * 3600;
const MIN_TTL: u32 = 5;
const LOG_CAP: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    /// Position in the log, assigned when the entry is stored; lets a subscriber ask for "everything after N".
    #[serde(default)]
    pub seq: u64,
    pub at_ms: u64,
    pub name: String,
    pub qtype: u16,
    pub rcode: u8,
    pub answers: Vec<String>,
    pub latency_ms: u64,
    pub source: Source,
    pub exe: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Fetched over DoH just now.
    Doh,
    Cache,
    /// Answered by us without any network (canary, malformed, refused types).
    Local,
    /// DoH failed and the user allowed plain fallback: THIS ANSWER WAS NOT ENCRYPTED.
    PlainFallback,
    /// DoH failed, no fallback: SERVFAIL returned.
    Failed,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsStats {
    pub total: u64,
    pub doh: u64,
    pub cache: u64,
    pub plain_fallbacks: u64,
    pub failures: u64,
    /// Share of answered queries that never travelled unencrypted, 0..=100 (cache hits count as encrypted).
    pub encrypted_pct: u8,
    pub last_error: Option<String>,
    pub upstream: Option<String>,
}

struct CacheEntry {
    reply: Vec<u8>,
    stored: Instant,
    ttl: u32,
}

pub struct Resolver {
    client: DohClient,
    cache: Mutex<HashMap<(String, u16), CacheEntry>>,
    order: Mutex<VecDeque<(String, u16)>>,
    log: Mutex<VecDeque<LogEntry>>,
    log_seq: std::sync::atomic::AtomicU64,
    stats: Mutex<DnsStats>,
    next_canary: AtomicU64,
    canary_seen: Mutex<HashMap<String, u64>>,
}

pub struct Ctx<'a> {
    pub dns: &'a DnsSettings,
    pub proxies: &'a [Proxy],
    pub down: &'a std::collections::HashSet<String>,
    pub now_ms: u64,
    pub exe: Option<String>,
    pub pid: Option<u32>,
    /// Resolver the app asked, for the (opt-in) plain fallback.
    pub asked: Option<SocketAddr>,
}

/// Pick where DoH requests go, or say why there is no safe route.
pub fn pick_route(
    dns: &DnsSettings,
    proxies: &[Proxy],
    down: &std::collections::HashSet<String>,
) -> Result<Route, String> {
    match &dns.route {
        DnsRoute::Direct => Ok(Route::Direct),
        DnsRoute::Proxy { proxy_id } => match proxies.iter().find(|p| &p.id == proxy_id) {
            None => Err(format!("DNS route proxy {proxy_id} does not exist")),
            Some(_) if down.contains(proxy_id) => {
                Err(format!("DNS route proxy {proxy_id} is down"))
            }
            Some(p) => Ok(Route::Proxy(p.clone())),
        },
        DnsRoute::Auto => {
            if proxies.is_empty() {
                return Ok(Route::Direct);
            }
            proxies
                .iter()
                .find(|p| !down.contains(&p.id))
                .map(|p| Route::Proxy(p.clone()))
                .ok_or_else(|| {
                    "every proxy is down, so DoH has no route (it will not go direct)".to_string()
                })
        }
    }
}

impl Resolver {
    pub fn new() -> Self {
        Self {
            client: DohClient::new(),
            cache: Default::default(),
            order: Default::default(),
            log: Default::default(),
            log_seq: Default::default(),
            stats: Default::default(),
            next_canary: AtomicU64::new(1),
            canary_seen: Default::default(),
        }
    }

    pub fn stats(&self) -> DnsStats {
        let mut s = self.stats.lock().unwrap().clone();
        // computed on read: a fresh resolver has answered nothing unencrypted, so it reports 100, not the struct default 0
        let answered = s.doh + s.cache + s.plain_fallbacks;
        s.encrypted_pct = ((s.doh + s.cache) * 100)
            .checked_div(answered)
            .map_or(100, |p| p as u8);
        s
    }

    /// Entries newer than `seq`, oldest first (at most the log capacity).
    pub fn log_since(&self, seq: u64) -> Vec<LogEntry> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.seq > seq)
            .cloned()
            .collect()
    }

    pub fn log(&self, limit: usize) -> Vec<LogEntry> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    /// Drop pooled DoH connections only (they sit on the old network path); cached ANSWERS stay: they came from
    /// DoH, not from the local network, and are bounded by their TTL.
    pub fn drop_connections(&self) {
        self.client.drop_idle();
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
        self.order.lock().unwrap().clear();
        self.client.drop_idle();
    }

    /// A fresh unique name under the canary zone. The leak test resolves it through the normal path.
    pub fn new_canary(&self) -> String {
        let n = self.next_canary.fetch_add(1, Ordering::Relaxed);
        format!("t{}-{}{CANARY_SUFFIX}", n, std::process::id())
    }

    /// Number of times the canary name was asked of the resolver (proves the query reached us, not the network).
    pub fn canary_hits(&self, name: &str) -> u64 {
        self.canary_seen
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or(0)
    }

    fn record(&self, e: LogEntry, source: Source, err: Option<String>, upstream: Option<String>) {
        {
            let mut s = self.stats.lock().unwrap();
            s.total += 1;
            match source {
                Source::Doh => s.doh += 1,
                Source::Cache => s.cache += 1,
                Source::PlainFallback => s.plain_fallbacks += 1,
                Source::Failed => s.failures += 1,
                Source::Local => {}
            }
            if err.is_some() {
                s.last_error = err;
            }
            if upstream.is_some() {
                s.upstream = upstream;
            }
        }
        let mut e = e;
        e.seq = self
            .log_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        let mut l = self.log.lock().unwrap();
        if l.len() >= LOG_CAP {
            l.pop_front();
        }
        l.push_back(e);
    }

    fn cache_get(&self, key: &(String, u16), id_from: &[u8]) -> Option<Vec<u8>> {
        let mut c = self.cache.lock().unwrap();
        let e = c.get(key)?;
        let age = e.stored.elapsed().as_secs() as u32;
        if age >= e.ttl {
            c.remove(key);
            return None;
        }
        let mut r = e.reply.clone();
        w::age_ttls(&mut r, age)?;
        r[..2].copy_from_slice(&id_from[..2]);
        Some(r)
    }

    fn cache_put(&self, key: (String, u16), reply: &[u8], cap: usize) {
        let rc = w::rcode(reply).unwrap_or(w::RCODE_SERVFAIL);
        let ttl = match rc {
            w::RCODE_NOERROR => w::min_ttl(reply).unwrap_or(NEG_TTL), // NODATA has an authority SOA with a TTL
            w::RCODE_NXDOMAIN => w::min_ttl(reply).unwrap_or(NEG_TTL).min(300),
            _ => return, // never cache SERVFAIL/REFUSED
        };
        let ttl = ttl.clamp(MIN_TTL, MAX_TTL);
        let mut c = self.cache.lock().unwrap();
        let mut o = self.order.lock().unwrap();
        if !c.contains_key(&key) {
            o.push_back(key.clone());
        }
        c.insert(
            key,
            CacheEntry {
                reply: reply.to_vec(),
                stored: Instant::now(),
                ttl,
            },
        );
        while c.len() > cap {
            match o.pop_front() {
                Some(k) => {
                    c.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Answer one query (wire format). Never panics on garbage; never returns an empty vec.
    pub async fn handle(
        &self,
        query: &[u8],
        ctx: &Ctx<'_>,
        learn: &(dyn Fn(IpAddr, &str, u32) + Sync),
    ) -> Vec<u8> {
        let started = Instant::now();
        let Some(q) = w::parse_query(query) else {
            return w::empty_reply(query, w::RCODE_FORMERR);
        };
        let entry = |rcode: u8, answers: Vec<String>, source| LogEntry {
            seq: 0,
            at_ms: ctx.now_ms,
            name: q.name.clone(),
            qtype: q.qtype,
            rcode,
            answers,
            latency_ms: started.elapsed().as_millis() as u64,
            source,
            exe: ctx.exe.clone(),
            pid: ctx.pid,
        };

        // canary zone: local, instant, counted
        if q.name.ends_with(CANARY_SUFFIX) {
            *self
                .canary_seen
                .lock()
                .unwrap()
                .entry(q.name.clone())
                .or_default() += 1;
            let r = if q.qtype == w::TYPE_A {
                w::a_reply(query, Ipv4Addr::new(127, 0, 0, 1), 0)
            } else {
                w::empty_reply(query, w::RCODE_NOERROR)
            };
            self.record(
                entry(w::RCODE_NOERROR, vec![], Source::Local),
                Source::Local,
                None,
                None,
            );
            return r;
        }
        if q.qclass != w::CLASS_IN {
            let r = w::empty_reply(query, w::RCODE_REFUSED);
            self.record(
                entry(w::RCODE_REFUSED, vec![], Source::Local),
                Source::Local,
                None,
                None,
            );
            return r;
        }

        let key = (q.name.clone(), q.qtype);
        if let Some(r) = self.cache_get(&key, query) {
            self.learn(&r, learn);
            self.record(
                entry(w::rcode(&r).unwrap_or(0), summarize(&r), Source::Cache),
                Source::Cache,
                None,
                None,
            );
            return r;
        }

        let server = match doh::server_for(ctx.dns) {
            Ok(s) => s,
            Err(e) => return self.fail(query, &q, ctx, started, e, None),
        };
        let upstream = server.label();
        let route = match pick_route(ctx.dns, ctx.proxies, ctx.down) {
            Ok(r) => r,
            Err(e) => {
                return self
                    .fail_or_fallback(query, &q, ctx, started, e, Some(upstream))
                    .await
            }
        };
        match self
            .client
            .query(&server, &route, ctx.dns.ca_file.as_deref(), query)
            .await
        {
            Ok(r) if w::parse_query(&r).is_some() && w::is_response(&r) => {
                self.cache_put(key, &r, ctx.dns.cache_size);
                self.learn(&r, learn);
                self.record(
                    entry(w::rcode(&r).unwrap_or(0), summarize(&r), Source::Doh),
                    Source::Doh,
                    None,
                    Some(upstream),
                );
                r
            }
            Ok(_) => {
                self.fail_or_fallback(
                    query,
                    &q,
                    ctx,
                    started,
                    "DoH server returned a malformed DNS message".into(),
                    Some(upstream),
                )
                .await
            }
            Err(e) => {
                self.fail_or_fallback(query, &q, ctx, started, e.to_string(), Some(upstream))
                    .await
            }
        }
    }

    fn learn(&self, reply: &[u8], learn: &(dyn Fn(IpAddr, &str, u32) + Sync)) {
        let Some(rs) = w::answers(reply) else { return };
        // the QUESTION name is what rules are written against; CNAME targets are learned too (they resolve to the same IPs)
        let qname = w::parse_query(reply).map(|q| q.name).unwrap_or_default();
        for r in rs {
            if let Some(ip) = r.ip {
                learn(ip, &qname, r.ttl);
                if r.name != qname {
                    learn(ip, &r.name, r.ttl);
                }
            }
        }
    }

    fn fail(
        &self,
        query: &[u8],
        q: &w::Query,
        ctx: &Ctx<'_>,
        started: Instant,
        err: String,
        upstream: Option<String>,
    ) -> Vec<u8> {
        tracing::warn!("dns {}: {err}", q.name);
        let e = LogEntry {
            seq: 0,
            at_ms: ctx.now_ms,
            name: q.name.clone(),
            qtype: q.qtype,
            rcode: w::RCODE_SERVFAIL,
            answers: vec![],
            latency_ms: started.elapsed().as_millis() as u64,
            source: Source::Failed,
            exe: ctx.exe.clone(),
            pid: ctx.pid,
        };
        self.record(e, Source::Failed, Some(err), upstream);
        w::empty_reply(query, w::RCODE_SERVFAIL)
    }

    async fn fail_or_fallback(
        &self,
        query: &[u8],
        q: &w::Query,
        ctx: &Ctx<'_>,
        started: Instant,
        err: String,
        upstream: Option<String>,
    ) -> Vec<u8> {
        if ctx.dns.fallback_plain {
            if let Some(asked) = ctx.asked {
                if let Ok(r) = plain_query(asked, query).await {
                    tracing::warn!("dns {}: DoH failed ({err}); answered in CLEAR TEXT by {asked} (fallback_plain is on)", q.name);
                    let e = LogEntry {
                        seq: 0,
                        at_ms: ctx.now_ms,
                        name: q.name.clone(),
                        qtype: q.qtype,
                        rcode: w::rcode(&r).unwrap_or(0),
                        answers: summarize(&r),
                        latency_ms: started.elapsed().as_millis() as u64,
                        source: Source::PlainFallback,
                        exe: ctx.exe.clone(),
                        pid: ctx.pid,
                    };
                    self.record(e, Source::PlainFallback, Some(err), upstream);
                    return r;
                }
            }
        }
        self.fail(query, q, ctx, started, err, upstream)
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

fn summarize(r: &[u8]) -> Vec<String> {
    w::answers(r)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| a.ip.map(|i| i.to_string()).or(a.cname))
        .take(6)
        .collect()
}

/// One plain UDP query through a bypass-marked socket (only used by the opt-in fallback).
async fn plain_query(to: SocketAddr, q: &[u8]) -> std::io::Result<Vec<u8>> {
    let s = crate::net::udp_marked(to.is_ipv6()).await?;
    s.send_to(q, to).await?;
    let mut buf = vec![0u8; 4096];
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), s.recv_from(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "plain DNS timed out"))??;
    if from != to {
        return Err(std::io::Error::other("reply from an unexpected address"));
    }
    buf.truncate(n);
    Ok(buf)
}

pub fn server_label(d: &DnsSettings) -> Option<String> {
    doh::server_for(d).ok().map(|s: DohServer| s.label())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn dns() -> DnsSettings {
        DnsSettings::default()
    }

    #[test]
    fn route_selection_never_falls_to_direct_when_proxies_exist() {
        use crate::model::{ProxyKind, UdpMode};
        let p = |id: &str| Proxy {
            id: id.into(),
            name: id.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        };
        let none: HashSet<String> = HashSet::new();
        assert!(
            matches!(pick_route(&dns(), &[], &none), Ok(Route::Direct)),
            "no proxies configured: direct is fine"
        );
        let ps = [p("a"), p("b")];
        assert!(matches!(pick_route(&dns(), &ps, &none), Ok(Route::Proxy(x)) if x.id == "a"));
        let down_a: HashSet<String> = ["a".to_string()].into();
        assert!(matches!(pick_route(&dns(), &ps, &down_a), Ok(Route::Proxy(x)) if x.id == "b"));
        let all_down: HashSet<String> = ["a".to_string(), "b".to_string()].into();
        assert!(pick_route(&dns(), &ps, &all_down)
            .unwrap_err()
            .contains("will not go direct"));
        let mut d = dns();
        d.route = DnsRoute::Direct;
        assert!(
            matches!(pick_route(&d, &ps, &all_down), Ok(Route::Direct)),
            "explicit direct is honoured"
        );
        d.route = DnsRoute::Proxy {
            proxy_id: "b".into(),
        };
        assert!(matches!(pick_route(&d, &ps, &none), Ok(Route::Proxy(x)) if x.id == "b"));
        assert!(pick_route(&d, &ps, &["b".to_string()].into())
            .unwrap_err()
            .contains("is down"));
        d.route = DnsRoute::Proxy {
            proxy_id: "zz".into(),
        };
        assert!(pick_route(&d, &ps, &none).is_err());
    }

    fn ctx<'a>(d: &'a DnsSettings, down: &'a HashSet<String>) -> Ctx<'a> {
        Ctx {
            dns: d,
            proxies: &[],
            down,
            now_ms: 1,
            exe: None,
            pid: None,
            asked: None,
        }
    }

    #[tokio::test]
    async fn canary_is_answered_locally_and_counted() {
        let r = Resolver::new();
        let (d, down) = (dns(), HashSet::new());
        let name = r.new_canary();
        assert!(name.ends_with(CANARY_SUFFIX));
        let q = w::build_query(5, &name, w::TYPE_A);
        let learned = Mutex::new(0);
        let ans = r
            .handle(&q, &ctx(&d, &down), &|_, _, _| {
                *learned.lock().unwrap() += 1
            })
            .await;
        assert_eq!(
            w::answers(&ans).unwrap()[0].ip,
            Some("127.0.0.1".parse().unwrap())
        );
        assert_eq!(r.canary_hits(&name), 1);
        assert_eq!(
            *learned.lock().unwrap(),
            0,
            "canary answers are not learned as real names"
        );
        let aaaa = r
            .handle(
                &w::build_query(6, &name, w::TYPE_AAAA),
                &ctx(&d, &down),
                &|_, _, _| {},
            )
            .await;
        assert_eq!(w::rcode(&aaaa), Some(0));
        assert!(w::answers(&aaaa).unwrap().is_empty());
        assert_eq!(r.canary_hits(&name), 2);
        assert_eq!(r.log(10)[0].source, Source::Local);
        assert_ne!(r.new_canary(), name);
    }

    #[tokio::test]
    async fn garbage_gets_formerr_and_nothing_panics() {
        let r = Resolver::new();
        let (d, down) = (dns(), HashSet::new());
        for g in [&[][..], &[1, 2, 3], &[0u8; 12], &[0xff; 40]] {
            let a = r.handle(g, &ctx(&d, &down), &|_, _, _| {}).await;
            assert!(a.len() >= 12);
            assert_eq!(w::rcode(&a), Some(w::RCODE_FORMERR));
        }
    }

    #[tokio::test]
    async fn doh_failure_is_servfail_by_default_and_counted_as_failure() {
        let r = Resolver::new();
        let mut d = dns();
        d.provider = "custom".into();
        d.custom_url = Some("https://doh.invalid:1/dns-query".into()); // no bootstrap: direct has nowhere to go
        d.route = DnsRoute::Direct;
        let down = HashSet::new();
        let q = w::build_query(9, "example.com", w::TYPE_A);
        let a = r.handle(&q, &ctx(&d, &down), &|_, _, _| {}).await;
        assert_eq!(w::rcode(&a), Some(w::RCODE_SERVFAIL));
        assert_eq!(w::parse_query(&a).unwrap().id, 9);
        let s = r.stats();
        assert_eq!((s.failures, s.plain_fallbacks, s.doh), (1, 0, 0));
        assert!(s.last_error.unwrap().contains("bootstrap"));
        assert_eq!(r.log(1)[0].source, Source::Failed);
    }

    #[tokio::test]
    async fn plain_fallback_only_when_enabled_and_is_labelled_unencrypted() {
        // a tiny plain DNS server standing in for "the resolver the app asked"
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 512];
            loop {
                let Ok((n, from)) = srv.recv_from(&mut b).await else {
                    return;
                };
                let _ = srv
                    .send_to(
                        &w::a_reply(&b[..n], "198.51.100.9".parse().unwrap(), 60),
                        from,
                    )
                    .await;
            }
        });
        let mut d = dns();
        d.provider = "custom".into();
        d.custom_url = Some("https://doh.invalid:1/dns-query".into());
        d.route = DnsRoute::Direct;
        let down = HashSet::new();
        let q = w::build_query(3, "app.test", w::TYPE_A);
        let mut c = ctx(&d, &down);
        c.asked = Some(addr);
        // off: SERVFAIL even though a plain resolver is available
        let r = Resolver::new();
        assert_eq!(
            w::rcode(&r.handle(&q, &c, &|_, _, _| {}).await),
            Some(w::RCODE_SERVFAIL)
        );
        // on: answered, but flagged
        d.fallback_plain = true;
        let mut c = ctx(&d, &down);
        c.asked = Some(addr);
        let r = Resolver::new();
        let a = r.handle(&q, &c, &|_, _, _| {}).await;
        assert_eq!(
            w::answers(&a).unwrap()[0].ip,
            Some("198.51.100.9".parse().unwrap())
        );
        let s = r.stats();
        assert_eq!((s.plain_fallbacks, s.failures, s.encrypted_pct), (1, 0, 0));
        assert_eq!(r.log(1)[0].source, Source::PlainFallback);
    }

    #[test]
    fn cache_ages_expires_and_skips_errors() {
        let r = Resolver::new();
        let mut reply = w::build_query(1, "a.test", w::TYPE_A);
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        reply.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 100, 0, 4, 1, 2, 3, 4]);
        let key = ("a.test".to_string(), w::TYPE_A);
        r.cache_put(key.clone(), &reply, 16);
        let hit = r.cache_get(&key, &[0xAB, 0xCD]).unwrap();
        assert_eq!(&hit[..2], &[0xAB, 0xCD], "caller's id is restored");
        assert!(w::min_ttl(&hit).unwrap() <= 100);
        // expiry
        r.cache.lock().unwrap().get_mut(&key).unwrap().stored =
            Instant::now() - Duration::from_secs(101);
        assert!(r.cache_get(&key, &[0, 0]).is_none());
        assert!(r.cache.lock().unwrap().is_empty());
        // SERVFAIL is not cached
        let mut sf = reply.clone();
        sf[3] = 0x82;
        r.cache_put(("b.test".into(), 1), &sf, 16);
        assert!(r.cache.lock().unwrap().is_empty());
        // capacity evicts oldest
        for i in 0..5 {
            let mut x = reply.clone();
            x[12] = 1;
            r.cache_put((format!("n{i}.test"), 1), &x, 3);
        }
        assert_eq!(r.cache.lock().unwrap().len(), 3);
        assert!(r
            .cache
            .lock()
            .unwrap()
            .contains_key(&("n4.test".to_string(), 1)));
        assert!(!r
            .cache
            .lock()
            .unwrap()
            .contains_key(&("n0.test".to_string(), 1)));
    }

    #[test]
    fn encrypted_percentage() {
        let r = Resolver::new();
        let e = |s| LogEntry {
            seq: 0,
            at_ms: 0,
            name: "x".into(),
            qtype: 1,
            rcode: 0,
            answers: vec![],
            latency_ms: 0,
            source: s,
            exe: None,
            pid: None,
        };
        assert_eq!(r.stats().encrypted_pct, 100);
        for _ in 0..3 {
            r.record(e(Source::Doh), Source::Doh, None, None);
        }
        r.record(e(Source::PlainFallback), Source::PlainFallback, None, None);
        assert_eq!(r.stats().encrypted_pct, 75);
        r.record(e(Source::Failed), Source::Failed, Some("x".into()), None);
        assert_eq!(r.stats().encrypted_pct, 75, "failures are not answers");
        assert_eq!(r.log(2).len(), 2);
    }
}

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
use crate::engine::DnsPath;
use crate::model::{DnsRoute, DnsSettings, Proxy};

pub const CANARY_SUFFIX: &str = ".canary.gozargah.test";
const NEG_TTL: u32 = 30;
/// TTL of an answer built from a user record: short, so an edit reaches programs quickly.
const RECORD_TTL: u32 = 60;
const MAX_TTL: u32 = 6 * 3600;
const MIN_TTL: u32 = 5;
const LOG_CAP: usize = 2000;
/// A failed lookup is remembered this long, so a name that cannot be resolved right now is asked of the network once,
/// not once per request. (Seen on a real machine: 196 000 identical failing lookups in 16 minutes.)
const FAIL_TTL: Duration = Duration::from_secs(10);
/// Lookups travelling over DoH at the same time; the rest wait for a free slot.
const MAX_INFLIGHT: usize = 64;
const SLOT_WAIT: Duration = Duration::from_secs(2);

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
    /// Deliberately NOT encrypted: the asker is on the bypass list, or the DNS scope is "proxied only" and no rule
    /// sends this name through a proxy. Answered by the system resolver.
    Direct,
    /// Answered from a record the user wrote (`address=` in dnsmasq): no network at all.
    Record,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsStats {
    pub total: u64,
    pub doh: u64,
    pub cache: u64,
    pub plain_fallbacks: u64,
    pub failures: u64,
    /// Answered by the system resolver on purpose (bypass list, or scope "proxied only").
    #[serde(default)]
    pub direct: u64,
    /// Share of answered queries that never travelled unencrypted, 0..=100 (cache hits count as encrypted; the
    /// deliberate `direct` answers count as NOT encrypted).
    pub encrypted_pct: u8,
    pub last_error: Option<String>,
    pub upstream: Option<String>,
}

/// After this many DoH failures in a row the server is treated as unreachable for [`BREAKER_OPEN`].
const BREAKER_AFTER: u32 = 3;
const BREAKER_OPEN: Duration = Duration::from_secs(30);

/// "Is DoH working at all right now?" One failed lookup used to say nothing about the next: with the plain
/// fallback on, every lookup of every name waited out the full 6 s DoH timeout before the fallback answered (for
/// 8 names that is 48 s of a program's resolver waiting, and a proxy core that cannot resolve its own server's name
/// cannot bring the proxy up, which DoH itself needs). Only used while a fallback step exists: without one a failed
/// lookup stays a failure, and DoH is still tried every time.
#[derive(Default)]
struct Breaker {
    fails: u32,
    open_until: Option<Instant>,
}

impl Breaker {
    fn is_open(&self, now: Instant) -> bool {
        self.open_until.is_some_and(|t| now < t)
    }

    fn failure(&mut self, now: Instant) {
        self.fails += 1;
        if self.fails >= BREAKER_AFTER {
            self.open_until = Some(now + BREAKER_OPEN);
        }
    }

    fn success(&mut self) {
        *self = Self::default();
    }
}

/// Held while one name is being resolved; identical lookups queue behind it.
type Gate = std::sync::Arc<tokio::sync::Mutex<()>>;

struct CacheEntry {
    reply: Vec<u8>,
    stored: Instant,
    ttl: u32,
    /// Came from a plain (unencrypted) server: a hit must not be counted as encrypted.
    plain: bool,
}

pub struct Resolver {
    client: DohClient,
    cache: Mutex<HashMap<(String, u16), CacheEntry>>,
    order: Mutex<VecDeque<(String, u16)>>,
    log: Mutex<VecDeque<LogEntry>>,
    log_seq: std::sync::atomic::AtomicU64,
    stats: Mutex<DnsStats>,
    /// Recent failures by (name, type): the reply is SERVFAIL until the entry is older than `FAIL_TTL`.
    fails: Mutex<HashMap<(String, u16), (Instant, String)>>,
    /// One lock per name being resolved: a burst of identical lookups waits for the first one's result.
    inflight: Mutex<HashMap<(String, u16), Gate>>,
    slots: tokio::sync::Semaphore,
    breaker: Mutex<Breaker>,
    /// DoH exchanges actually attempted (not answered from the cache or the failure memory).
    sent: AtomicU64,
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
    /// Resolver the app asked, for the (opt-in) plain fallback and for `DnsPath::Direct`.
    pub asked: Option<SocketAddr>,
    /// How this lookup is answered; `Encrypt` unless the caller decided otherwise (see `engine::dns_path`).
    pub path: DnsPath,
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
            fails: Default::default(),
            inflight: Default::default(),
            slots: tokio::sync::Semaphore::new(MAX_INFLIGHT),
            breaker: Default::default(),
            sent: AtomicU64::new(0),
            next_canary: AtomicU64::new(1),
            canary_seen: Default::default(),
        }
    }

    pub fn stats(&self) -> DnsStats {
        let mut s = self.stats.lock().unwrap().clone();
        // computed on read: a fresh resolver has answered nothing unencrypted, so it reports 100, not the struct default 0
        let answered = s.doh + s.cache + s.plain_fallbacks + s.direct;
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
        // the path changed: a failure seen on the old one says nothing about the new one
        self.fails.lock().unwrap().clear();
        self.breaker.lock().unwrap().success();
    }

    /// Called when a setting changed: nothing remembered about the old settings applies any more. That includes the
    /// breaker: it says "this DoH server is down", and the server may just have been replaced by one that works.
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
        self.order.lock().unwrap().clear();
        self.fails.lock().unwrap().clear();
        self.breaker.lock().unwrap().success();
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
                Source::Direct => s.direct += 1,
                Source::Local | Source::Record => {}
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
        self.cache_lookup(key, id_from).map(|(r, _)| r)
    }

    /// The cached reply and whether it came from a plain server.
    fn cache_lookup(&self, key: &(String, u16), id_from: &[u8]) -> Option<(Vec<u8>, bool)> {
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
        Some((r, e.plain))
    }

    fn cache_put(&self, key: (String, u16), reply: &[u8], cap: usize) {
        self.cache_store(key, reply, cap, false);
    }

    fn cache_store(&self, key: (String, u16), reply: &[u8], cap: usize, plain: bool) {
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
                plain,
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

        // a record of the user's own: answered here, whatever the internet says
        if let Some(rec) = ctx.dns.record_for(&q.name) {
            let r = if rec.ips.is_empty() {
                w::empty_reply(query, w::RCODE_NXDOMAIN)
            } else {
                w::ip_reply(query, q.qtype, &rec.ips, RECORD_TTL)
            };
            self.learn(&r, learn);
            self.record(
                entry(w::rcode(&r).unwrap_or(0), summarize(&r), Source::Record),
                Source::Record,
                None,
                None,
            );
            return r;
        }

        let key = (q.name.clone(), q.qtype);
        if let Some((r, plain)) = self.cache_lookup(&key, query) {
            let src = if plain { Source::Direct } else { Source::Cache };
            self.learn(&r, learn);
            self.record(
                entry(w::rcode(&r).unwrap_or(0), summarize(&r), src),
                src,
                None,
                None,
            );
            return r;
        }

        // not encrypted on purpose: the system resolver answers (never cached here; the system resolver caches)
        if let Some(rule) = ctx.dns.server_rule_for(&q.name) {
            let servers = parse_servers(&rule.servers);
            if servers.is_empty() {
                return self.fail(
                    query,
                    &q,
                    ctx,
                    started,
                    format!("the server rule for {} has no usable server", rule.domain),
                    None,
                );
            }
            return self
                .answer_direct(
                    query,
                    &q,
                    ctx,
                    started,
                    &format!("server rule {}", rule.domain),
                    &servers,
                    Some(key),
                    learn,
                )
                .await;
        }
        if let DnsPath::Direct(why) = ctx.path {
            // answers are kept only when the user chose the servers: the system resolver caches for itself
            let servers = parse_servers(&ctx.dns.upstreams);
            let keep = (!servers.is_empty()).then_some(key);
            return self
                .answer_direct(
                    query,
                    &q,
                    ctx,
                    started,
                    &format!("{why:?}"),
                    &servers,
                    keep,
                    learn,
                )
                .await;
        }

        // a name that failed a moment ago fails again without touching the network
        if let Some(err) = self.recent_failure(&key) {
            return self.fail_quiet(query, &q, ctx, started, err);
        }
        // identical lookups in flight at once wait for the first; whatever it learns (an answer or a failure) is
        // then found in the caches below
        let gate = {
            let mut g = self.inflight.lock().unwrap();
            g.entry(key.clone()).or_default().clone()
        };
        let _turn = gate.lock().await;
        let r = self
            .resolve_once(query, &q, ctx, started, key.clone(), learn)
            .await;
        drop(_turn);
        let mut g = self.inflight.lock().unwrap();
        if g.get(&key)
            .is_some_and(|a| std::sync::Arc::strong_count(a) <= 2)
        {
            g.remove(&key);
        }
        r
    }

    fn recent_failure(&self, key: &(String, u16)) -> Option<String> {
        let mut f = self.fails.lock().unwrap();
        match f.get(key) {
            Some((at, err)) if at.elapsed() < FAIL_TTL => Some(err.clone()),
            Some(_) => {
                f.remove(key);
                None
            }
            None => None,
        }
    }

    fn remember_failure(&self, key: (String, u16), err: String) {
        let mut f = self.fails.lock().unwrap();
        if f.len() > 10_000 {
            f.retain(|_, (at, _)| at.elapsed() < FAIL_TTL);
        }
        f.insert(key, (Instant::now(), err));
    }

    /// The DoH exchange itself. Runs once per name at a time (see `handle`).
    async fn resolve_once(
        &self,
        query: &[u8],
        q: &w::Query,
        ctx: &Ctx<'_>,
        started: Instant,
        key: (String, u16),
        learn: &(dyn Fn(IpAddr, &str, u32) + Sync),
    ) -> Vec<u8> {
        // the answer may have arrived while this task waited for its turn
        if let Some(r) = self.cache_get(&key, query) {
            self.learn(&r, learn);
            self.record(
                LogEntry {
                    seq: 0,
                    at_ms: ctx.now_ms,
                    name: q.name.clone(),
                    qtype: q.qtype,
                    rcode: w::rcode(&r).unwrap_or(0),
                    answers: summarize(&r),
                    latency_ms: started.elapsed().as_millis() as u64,
                    source: Source::Cache,
                    exe: ctx.exe.clone(),
                    pid: ctx.pid,
                },
                Source::Cache,
                None,
                None,
            );
            return r;
        }
        if let Some(err) = self.recent_failure(&key) {
            return self.fail_quiet(query, q, ctx, started, err);
        }
        let _slot = match tokio::time::timeout(SLOT_WAIT, self.slots.acquire()).await {
            Ok(Ok(p)) => p,
            _ => {
                return self.fail(
                    query,
                    q,
                    ctx,
                    started,
                    format!("the resolver is busy ({MAX_INFLIGHT} lookups in flight)"),
                    None,
                )
            }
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
        let q = q.clone();
        let q = &q;
        let server = match doh::server_for(ctx.dns) {
            Ok(s) => s,
            Err(e) => return self.fail(query, q, ctx, started, e, None),
        };
        let upstream = server.label();
        if !Self::fallback_steps(ctx).is_empty()
            && self.breaker.lock().unwrap().is_open(Instant::now())
        {
            // DoH has just failed several times in a row: do not make this lookup wait for a fourth timeout
            return self
                .fail_or_fallback(
                    query,
                    q,
                    ctx,
                    started,
                    "DoH is unreachable (several failures in a row); not retried for a moment"
                        .into(),
                    Some(upstream),
                    Some(key),
                )
                .await;
        }
        self.sent.fetch_add(1, Ordering::Relaxed);
        let route = match pick_route(ctx.dns, ctx.proxies, ctx.down) {
            Ok(r) => r,
            Err(e) => {
                return self
                    .fail_or_fallback(query, q, ctx, started, e, Some(upstream), Some(key))
                    .await;
            }
        };
        match self
            .client
            .query(&server, &route, ctx.dns.ca_file.as_deref(), query)
            .await
        {
            Ok(r) if w::parse_query(&r).is_some() && w::is_response(&r) => {
                self.breaker.lock().unwrap().success();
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
                    q,
                    ctx,
                    started,
                    "DoH server returned a malformed DNS message".into(),
                    Some(upstream),
                    Some(key),
                )
                .await
            }
            Err(e) => {
                self.breaker.lock().unwrap().failure(Instant::now());
                self.fail_or_fallback(
                    query,
                    q,
                    ctx,
                    started,
                    e.to_string(),
                    Some(upstream),
                    Some(key),
                )
                .await
            }
        }
    }

    /// Answer without DoH. `servers` are the plain servers the user chose (all of them are tried, the first one
    /// first); with none, the resolver the program asked answers. Never silent: logged as `direct` and counted.
    /// `keep` is the cache key to store a good answer under (plain answers are marked so they never count as
    /// encrypted).
    #[allow(clippy::too_many_arguments)]
    async fn answer_direct(
        &self,
        query: &[u8],
        q: &w::Query,
        ctx: &Ctx<'_>,
        started: Instant,
        why: &str,
        servers: &[SocketAddr],
        keep: Option<(String, u16)>,
        learn: &(dyn Fn(IpAddr, &str, u32) + Sync),
    ) -> Vec<u8> {
        let to: Vec<SocketAddr> = if servers.is_empty() {
            ctx.asked.into_iter().collect()
        } else {
            servers.to_vec()
        };
        if to.is_empty() {
            // nowhere to send it (a loopback stub such as systemd-resolved's 127.0.0.53 was the only resolver): fail
            // loudly rather than falling back to DoH, which the user's own setting said not to use here
            return self.fail(
                query,
                q,
                ctx,
                started,
                format!("{why}: no DNS server to ask (the system has only a loopback stub; add a DNS server in Gozargah)"),
                None,
            );
        }
        match plain_race(&to, query).await {
            Ok((r, from)) => {
                if let Some(k) = keep {
                    self.cache_store(k, &r, ctx.dns.cache_size, true);
                }
                self.learn(&r, learn);
                self.record(
                    LogEntry {
                        seq: 0,
                        at_ms: ctx.now_ms,
                        name: q.name.clone(),
                        qtype: q.qtype,
                        rcode: w::rcode(&r).unwrap_or(0),
                        answers: summarize(&r),
                        latency_ms: started.elapsed().as_millis() as u64,
                        source: Source::Direct,
                        exe: ctx.exe.clone(),
                        pid: ctx.pid,
                    },
                    Source::Direct,
                    None,
                    Some(from.to_string()),
                );
                r
            }
            Err(e) => self.fail(query, q, ctx, started, format!("{why}: {e}"), None),
        }
    }

    /// SERVFAIL for a name that failed moments ago: counted as a failure, but neither logged at warn level nor
    /// asked of the network again.
    fn fail_quiet(
        &self,
        query: &[u8],
        q: &w::Query,
        ctx: &Ctx<'_>,
        started: Instant,
        err: String,
    ) -> Vec<u8> {
        tracing::debug!("dns {}: {err} (recent failure, not asked again)", q.name);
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
        self.record(e, Source::Failed, Some(err), None);
        w::empty_reply(query, w::RCODE_SERVFAIL)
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

    /// Where a lookup may go when DoH failed, in order. Each step is its own opt-in:
    ///   1. `fallback_plain`: the servers the user listed (plain text);
    ///   2. `fallback_system`: the system's own resolver, the last resort.
    ///
    /// `fallback_plain` with no server listed keeps its old meaning (the resolver the program asked), so a config
    /// written before the servers list existed behaves as it did.
    fn fallback_steps(ctx: &Ctx<'_>) -> Vec<(&'static str, Vec<SocketAddr>)> {
        let listed = if ctx.dns.fallback_plain {
            parse_servers(&ctx.dns.upstreams)
        } else {
            vec![]
        };
        let mut steps = vec![];
        if !listed.is_empty() {
            steps.push(("your servers", listed.clone()));
        }
        let system = if ctx.dns.fallback_system {
            ctx.asked.or_else(crate::dnsserver::current_system_resolver)
        } else if ctx.dns.fallback_plain && listed.is_empty() {
            ctx.asked
        } else {
            None
        };
        if let Some(sys) = system.filter(|s| !listed.contains(s)) {
            steps.push(("the system resolver", vec![sys]));
        }
        steps
    }

    #[allow(clippy::too_many_arguments)]
    async fn fail_or_fallback(
        &self,
        query: &[u8],
        q: &w::Query,
        ctx: &Ctx<'_>,
        started: Instant,
        err: String,
        upstream: Option<String>,
        remember: Option<(String, u16)>,
    ) -> Vec<u8> {
        for (who, to) in Self::fallback_steps(ctx) {
            if let Ok((r, asked)) = plain_race(&to, query).await {
                tracing::warn!(
                    "dns {}: DoH failed ({err}); answered in CLEAR TEXT by {who} ({asked})",
                    q.name
                );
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
        if let Some(k) = remember {
            self.remember_failure(k, err.clone());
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

/// Parse the configured server strings; a bad one is skipped (settings are validated when they are saved).
pub fn parse_servers(list: &[String]) -> Vec<SocketAddr> {
    list.iter()
        .filter_map(|v| crate::model::parse_upstream(v))
        .collect()
}

/// One plain query over TCP (2-byte length prefix), for a reply the server had to cut short over UDP.
async fn plain_tcp_query(to: SocketAddr, q: &[u8]) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = crate::net::connect_marked(to, Duration::from_secs(3)).await?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(q);
    s.write_all(&framed).await?;
    let work = async {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    tokio::time::timeout(Duration::from_secs(3), work)
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "plain DNS over TCP timed out")
        })?
}

/// Ask one server: UDP first, TCP when the answer does not fit.
async fn plain_ask(to: SocketAddr, q: &[u8]) -> std::io::Result<Vec<u8>> {
    let r = plain_query(to, q).await?;
    if w::is_response(&r) && w::is_truncated(&r) {
        return plain_tcp_query(to, q).await;
    }
    Ok(r)
}

/// How long the next server waits before it is asked too: the first one gets a head start, a slow or dead one does
/// not hold the lookup back.
const STAGGER: Duration = Duration::from_millis(250);

/// Ask the servers (the first at once, each next one a little later) and take the first usable answer. NOERROR and
/// NXDOMAIN are answers; SERVFAIL/REFUSED from one server only makes the others count.
async fn plain_race(servers: &[SocketAddr], q: &[u8]) -> Result<(Vec<u8>, SocketAddr), String> {
    let mut set = tokio::task::JoinSet::new();
    for (i, &to) in servers.iter().enumerate() {
        let q = q.to_vec();
        set.spawn(async move {
            tokio::time::sleep(STAGGER * i as u32).await;
            (to, plain_ask(to, &q).await)
        });
    }
    let mut weak: Option<(Vec<u8>, SocketAddr)> = None;
    let mut errors: Vec<String> = vec![];
    while let Some(done) = set.join_next().await {
        let Ok((to, res)) = done else { continue };
        match res {
            Ok(r) if w::parse_query(&r).is_some() && w::is_response(&r) => match w::rcode(&r) {
                Some(w::RCODE_NOERROR | w::RCODE_NXDOMAIN) => return Ok((r, to)),
                _ => weak = weak.or(Some((r, to))),
            },
            Ok(_) => errors.push(format!("{to}: malformed reply")),
            Err(e) => errors.push(format!("{to}: {e}")),
        }
    }
    weak.ok_or_else(|| format!("no DNS server answered ({})", errors.join("; ")))
}

pub fn server_label(d: &DnsSettings) -> Option<String> {
    doh::server_for(d).ok().map(|s: DohServer| s.label())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_breaker_opens_after_a_few_failures_and_closes_on_success_or_time() {
        let t0 = Instant::now();
        let mut b = Breaker::default();
        b.failure(t0);
        b.failure(t0);
        assert!(!b.is_open(t0), "two failures are not enough");
        b.failure(t0);
        assert!(b.is_open(t0), "the third opens it");
        assert!(b.is_open(t0 + BREAKER_OPEN - Duration::from_secs(1)));
        assert!(
            !b.is_open(t0 + BREAKER_OPEN),
            "it closes by itself, so DoH is tried again"
        );
        b.success();
        assert!(!b.is_open(t0));
        b.failure(t0);
        assert!(!b.is_open(t0), "a success starts the count over");
    }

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
            path: DnsPath::Encrypt,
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

    /// The real incident: 196 000 identical failing lookups in 16 minutes, each one waiting for a TLS timeout.
    /// A local "DoH server" that hangs up on every connection counts how often the network is really asked.
    #[tokio::test]
    async fn a_burst_of_identical_failing_lookups_reaches_the_network_once() {
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicU64::new(0));
        let h2 = hits.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = srv.accept().await {
                h2.fetch_add(1, Ordering::SeqCst);
                drop(s); // the TLS handshake fails at once
            }
        });
        let r = std::sync::Arc::new(Resolver::new());
        let mut d = dns();
        d.provider = "custom".into();
        d.custom_url = Some(format!("https://doh.test:{port}/dns-query"));
        d.custom_bootstrap = vec!["127.0.0.1".parse().unwrap()];
        d.route = DnsRoute::Direct;
        let d = std::sync::Arc::new(d);
        let mut tasks = vec![];
        for i in 0..200u16 {
            let (r, d) = (r.clone(), d.clone());
            tasks.push(tokio::spawn(async move {
                let down = HashSet::new();
                let q = w::build_query(i, "storm.example", w::TYPE_A);
                let a = r.handle(&q, &ctx(&d, &down), &|_, _, _| {}).await;
                (w::rcode(&a), w::parse_query(&a).unwrap().id)
            }));
        }
        for (i, t) in tasks.into_iter().enumerate() {
            let (rc, id) = t.await.unwrap();
            assert_eq!(rc, Some(w::RCODE_SERVFAIL));
            assert_eq!(
                id, i as u16,
                "every client still gets its own transaction id back"
            );
        }
        assert_eq!(r.stats().failures, 200, "all 200 are counted as failures");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "200 identical lookups must open ONE connection to the DoH server, not 200"
        );
        // a different name is NOT held back by the first one's failure
        let down = HashSet::new();
        let other = r
            .handle(
                &w::build_query(999, "other.example", w::TYPE_A),
                &ctx(&d, &down),
                &|_, _, _| {},
            )
            .await;
        assert_eq!(w::rcode(&other), Some(w::RCODE_SERVFAIL));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "another name is asked once of its own"
        );
    }

    /// The lab case: nothing listens on the DoH port, so every connect is refused at once. Failures that come back
    /// in microseconds leave the least room for the single-flight gate to help, so this is the strictest check.
    #[tokio::test]
    async fn refused_connections_are_not_retried_by_every_waiting_lookup() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        }; // closed again: connecting is refused
        let r = std::sync::Arc::new(Resolver::new());
        let mut d = dns();
        d.provider = "custom".into();
        d.custom_url = Some(format!("https://doh.test:{port}/dns-query"));
        d.custom_bootstrap = vec!["127.0.0.1".parse().unwrap()];
        d.route = DnsRoute::Direct;
        let d = std::sync::Arc::new(d);
        let mut tasks = vec![];
        for i in 0..300u16 {
            let (r, d) = (r.clone(), d.clone());
            tasks.push(tokio::spawn(async move {
                let down = HashSet::new();
                let a = r
                    .handle(
                        &w::build_query(i, "refused.example", w::TYPE_A),
                        &ctx(&d, &down),
                        &|_, _, _| {},
                    )
                    .await;
                w::rcode(&a)
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), Some(w::RCODE_SERVFAIL));
        }
        assert_eq!(
            r.sent.load(Ordering::SeqCst),
            1,
            "300 lookups, one real attempt"
        );
    }

    /// Lookups do not arrive in one instant: the daemon identifies each asker first. Some reach the resolver after
    /// the first failure was already answered and its gate released.
    #[tokio::test]
    async fn lookups_arriving_in_a_stream_still_cost_one_attempt() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let r = std::sync::Arc::new(Resolver::new());
        let mut d = dns();
        d.provider = "custom".into();
        d.custom_url = Some(format!("https://doh.test:{port}/dns-query"));
        d.custom_bootstrap = vec!["127.0.0.1".parse().unwrap()];
        d.route = DnsRoute::Direct;
        let d = std::sync::Arc::new(d);
        let mut tasks = vec![];
        for i in 0..300u16 {
            let (r, d) = (r.clone(), d.clone());
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(300 * u64::from(i))).await;
                let down = HashSet::new();
                let a = r
                    .handle(
                        &w::build_query(i, "stream.example", w::TYPE_A),
                        &ctx(&d, &down),
                        &|_, _, _| {},
                    )
                    .await;
                w::rcode(&a)
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), Some(w::RCODE_SERVFAIL));
        }
        assert_eq!(
            r.sent.load(Ordering::SeqCst),
            1,
            "a stream of 300 lookups over ~90 ms: one real attempt"
        );
    }

    #[tokio::test]
    async fn a_failure_is_forgotten_when_the_network_changes() {
        let r = Resolver::new();
        r.remember_failure(("x.test".into(), 1), "boom".into());
        assert!(r.recent_failure(&("x.test".into(), 1)).is_some());
        r.drop_connections();
        assert!(r.recent_failure(&("x.test".into(), 1)).is_none());
    }

    #[tokio::test]
    async fn a_direct_lookup_without_a_resolver_address_fails_loudly_and_never_uses_doh() {
        let r = Resolver::new();
        let d = dns();
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::Bypass);
        c.asked = None;
        let a = r
            .handle(&w::build_query(3, "x.test", w::TYPE_A), &c, &|_, _, _| {})
            .await;
        assert_eq!(w::rcode(&a), Some(w::RCODE_SERVFAIL));
        let s = r.stats();
        assert_eq!((s.doh, s.direct, s.failures), (0, 0, 1));
        assert!(s.last_error.unwrap().contains("no DNS server to ask"));
    }

    #[tokio::test]
    async fn a_direct_lookup_is_answered_by_the_resolver_it_is_sent_to_and_counted_as_unencrypted()
    {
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
                        &w::a_reply(&b[..n], Ipv4Addr::new(203, 0, 113, 9), 60),
                        from,
                    )
                    .await;
            }
        });
        let r = Resolver::new();
        let d = dns();
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::NotProxied);
        c.asked = Some(addr);
        let a = r
            .handle(
                &w::build_query(4, "plain.test", w::TYPE_A),
                &c,
                &|_, _, _| {},
            )
            .await;
        assert_eq!(
            w::answers(&a).unwrap()[0].ip,
            Some("203.0.113.9".parse().unwrap())
        );
        let s = r.stats();
        assert_eq!((s.doh, s.direct, s.failures), (0, 1, 0));
        assert_eq!(
            s.encrypted_pct, 0,
            "a direct answer is not counted as encrypted"
        );
        assert_eq!(r.log(1)[0].source, Source::Direct);
    }

    // ---------------------------------------------------------------- own records, server rules, plain upstreams

    /// A plain DNS server on loopback that answers every A query with `ip`; `hits` counts what it received.
    async fn plain_server(ip: Ipv4Addr) -> (SocketAddr, std::sync::Arc<AtomicU64>) {
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let hits = std::sync::Arc::new(AtomicU64::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 512];
            while let Ok((n, from)) = srv.recv_from(&mut b).await {
                h.fetch_add(1, Ordering::Relaxed);
                let _ = srv.send_to(&w::a_reply(&b[..n], ip, 300), from).await;
            }
        });
        (addr, hits)
    }

    fn rec(name: &str, ips: &[&str]) -> crate::model::DnsRecord {
        crate::model::DnsRecord {
            name: name.into(),
            ips: ips.iter().map(|i| i.parse().unwrap()).collect(),
            enabled: true,
        }
    }

    async fn ask(r: &Resolver, c: &Ctx<'_>, name: &str, qtype: u16) -> Vec<u8> {
        r.handle(&w::build_query(9, name, qtype), c, &|_, _, _| {})
            .await
    }

    fn first_ip(a: &[u8]) -> Option<IpAddr> {
        w::answers(a).and_then(|v| v.first().and_then(|x| x.ip))
    }

    #[tokio::test]
    async fn a_record_answers_its_name_and_everything_under_it_without_any_network() {
        let r = Resolver::new();
        let mut d = dns();
        d.records = vec![rec(
            "api.kavenegar.com",
            &["46.102.138.125", "46.102.138.126"],
        )];
        let down = HashSet::new();
        let c = ctx(&d, &down); // path Encrypt, nothing configured to reach: any network use would fail
        let a = ask(&r, &c, "api.kavenegar.com", w::TYPE_A).await;
        let ips: Vec<_> = w::answers(&a)
            .unwrap()
            .into_iter()
            .filter_map(|x| x.ip)
            .collect();
        assert_eq!(
            ips,
            vec![
                "46.102.138.125".parse::<IpAddr>().unwrap(),
                "46.102.138.126".parse().unwrap()
            ]
        );
        let sub = ask(&r, &c, "v2.api.kavenegar.com", w::TYPE_A).await;
        assert_eq!(
            first_ip(&sub),
            Some("46.102.138.125".parse().unwrap()),
            "a sub-domain is covered too"
        );
        let other = ask(&r, &c, "notkavenegar.com", w::TYPE_A).await;
        assert_ne!(
            first_ip(&other),
            Some("46.102.138.125".parse().unwrap()),
            "only whole labels match"
        );
        let l = r.log(10);
        assert_eq!(l.iter().filter(|e| e.source == Source::Record).count(), 2);
        assert_eq!(r.stats().doh, 0);
    }

    #[tokio::test]
    async fn a_record_has_no_answer_for_a_family_it_has_no_address_in_and_says_so_cleanly() {
        let r = Resolver::new();
        let mut d = dns();
        d.records = vec![rec("v4only.test", &["192.0.2.7"])];
        let down = HashSet::new();
        let a = ask(&r, &ctx(&d, &down), "v4only.test", w::TYPE_AAAA).await;
        assert_eq!(w::rcode(&a), Some(w::RCODE_NOERROR));
        assert!(
            w::answers(&a).unwrap().is_empty(),
            "NOERROR with nothing in it, not NXDOMAIN and not a leak to DoH"
        );
        d.records = vec![rec("both.test", &["192.0.2.7", "2001:db8::7"])];
        let a6 = ask(&r, &ctx(&d, &down), "both.test", w::TYPE_AAAA).await;
        assert_eq!(first_ip(&a6), Some("2001:db8::7".parse().unwrap()));
    }

    #[tokio::test]
    async fn a_record_without_addresses_blocks_the_name() {
        let r = Resolver::new();
        let mut d = dns();
        d.records = vec![rec("ads.test", &[])];
        let down = HashSet::new();
        let a = ask(&r, &ctx(&d, &down), "x.ads.test", w::TYPE_A).await;
        assert_eq!(w::rcode(&a), Some(w::RCODE_NXDOMAIN));
    }

    #[tokio::test]
    async fn the_most_specific_record_wins_and_a_disabled_one_is_ignored() {
        let r = Resolver::new();
        let mut d = dns();
        let mut off = rec("deep.a.test", &["192.0.2.3"]);
        off.enabled = false;
        d.records = vec![
            rec("a.test", &["192.0.2.1"]),
            rec("b.a.test", &["192.0.2.2"]),
            off,
        ];
        let down = HashSet::new();
        let c = ctx(&d, &down);
        assert_eq!(
            first_ip(&ask(&r, &c, "x.b.a.test", w::TYPE_A).await),
            Some("192.0.2.2".parse().unwrap())
        );
        assert_eq!(
            first_ip(&ask(&r, &c, "deep.a.test", w::TYPE_A).await),
            Some("192.0.2.1".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn plain_upstreams_answer_when_encryption_is_off_and_are_never_counted_as_encrypted() {
        let (srv, hits) = plain_server(Ipv4Addr::new(203, 0, 113, 50)).await;
        let r = Resolver::new();
        let mut d = dns();
        d.encrypt = false;
        d.upstreams = vec![srv.to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::Disabled);
        let a = ask(&r, &c, "site.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.50".parse().unwrap()));
        let again = ask(&r, &c, "site.test", w::TYPE_A).await;
        assert_eq!(first_ip(&again), Some("203.0.113.50".parse().unwrap()));
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "the second lookup is kept by our own cache"
        );
        let s = r.stats();
        assert_eq!(
            (s.doh, s.direct, s.cache, s.failures),
            (0, 2, 0, 0),
            "a cache hit of a plain answer is still plain"
        );
        assert_eq!(s.encrypted_pct, 0);
        assert!(r.log(5).iter().all(|e| e.source == Source::Direct));
        assert_eq!(s.upstream.as_deref(), Some(srv.to_string().as_str()));
    }

    #[tokio::test]
    async fn the_first_upstream_may_be_dead_the_next_one_answers() {
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(); // never answers
        let (good, _) = plain_server(Ipv4Addr::new(203, 0, 113, 51)).await;
        let r = Resolver::new();
        let mut d = dns();
        d.upstreams = vec![dead.local_addr().unwrap().to_string(), good.to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::Disabled);
        let t = Instant::now();
        let a = ask(&r, &c, "slow.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.51".parse().unwrap()));
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "a dead server must not hold the lookup for its full timeout"
        );
    }

    #[tokio::test]
    async fn a_server_rule_sends_one_domain_to_its_own_server_and_the_rest_the_usual_way() {
        let (special, special_hits) = plain_server(Ipv4Addr::new(10, 9, 8, 7)).await;
        let (usual, usual_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 52)).await;
        let r = Resolver::new();
        let mut d = dns();
        d.encrypt = false;
        d.upstreams = vec![usual.to_string()];
        d.server_rules = vec![crate::model::DnsServerRule {
            domain: "corp.test".into(),
            servers: vec![special.to_string()],
            enabled: true,
        }];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::Disabled);
        assert_eq!(
            first_ip(&ask(&r, &c, "git.corp.test", w::TYPE_A).await),
            Some("10.9.8.7".parse().unwrap())
        );
        assert_eq!(
            first_ip(&ask(&r, &c, "example.org", w::TYPE_A).await),
            Some("203.0.113.52".parse().unwrap())
        );
        assert_eq!(
            (
                special_hits.load(Ordering::Relaxed),
                usual_hits.load(Ordering::Relaxed)
            ),
            (1, 1)
        );
    }

    #[tokio::test]
    async fn a_server_rule_applies_even_when_the_rest_of_dns_is_encrypted() {
        let (special, _) = plain_server(Ipv4Addr::new(10, 9, 8, 6)).await;
        let r = Resolver::new();
        let mut d = dns();
        d.server_rules = vec![crate::model::DnsServerRule {
            domain: "corp.test".into(),
            servers: vec![special.to_string()],
            enabled: true,
        }];
        let down = HashSet::new();
        let c = ctx(&d, &down); // path Encrypt
        assert_eq!(
            first_ip(&ask(&r, &c, "a.corp.test", w::TYPE_A).await),
            Some("10.9.8.6".parse().unwrap())
        );
        assert_eq!(
            r.log(1)[0].source,
            Source::Direct,
            "the log says plainly that this one was not encrypted"
        );
    }

    #[tokio::test]
    async fn a_reply_cut_short_over_udp_is_fetched_again_over_tcp() {
        // one port, UDP says "truncated", TCP carries the real answer
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 512];
            while let Ok((n, from)) = udp.recv_from(&mut b).await {
                let _ = udp
                    .send_to(
                        &w::truncate_reply(&w::a_reply(&b[..n], Ipv4Addr::new(1, 1, 1, 1), 5)),
                        from,
                    )
                    .await;
            }
        });
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = tcp.accept().await {
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut q).await.unwrap();
                let a = w::a_reply(&q, Ipv4Addr::new(203, 0, 113, 53), 60);
                s.write_all(&(a.len() as u16).to_be_bytes()).await.unwrap();
                s.write_all(&a).await.unwrap();
            }
        });
        let r = Resolver::new();
        let mut d = dns();
        d.upstreams = vec![addr.to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::Disabled);
        let a = ask(&r, &c, "big.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.53".parse().unwrap()));
    }

    #[tokio::test]
    async fn nothing_to_ask_is_a_visible_failure_not_a_silent_doh_lookup() {
        let r = Resolver::new();
        let mut d = dns();
        d.encrypt = false;
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.path = DnsPath::Direct(crate::engine::DirectWhy::Disabled);
        let a = ask(&r, &c, "x.test", w::TYPE_A).await;
        assert_eq!(w::rcode(&a), Some(w::RCODE_SERVFAIL));
        assert!(r.stats().last_error.unwrap().contains("add a DNS server"));
        assert_eq!(r.stats().doh, 0);
    }

    #[tokio::test]
    async fn the_plain_fallback_uses_the_servers_the_user_listed() {
        let (srv, hits) = plain_server(Ipv4Addr::new(203, 0, 113, 54)).await;
        let r = Resolver::new();
        let mut d = dns();
        d.fallback_plain = true;
        d.provider = "custom".into();
        d.custom_url = Some("https://127.0.0.1:1/dns-query".into()); // refuses at once
        d.upstreams = vec![srv.to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = None; // the program's own resolver is unknown (loopback stub): the listed server is the only way
        let a = ask(&r, &c, "fb.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.54".parse().unwrap()));
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(r.stats().plain_fallbacks, 1);
    }

    // ---------------------------------------------------------------- the fallback chain: DoH, your servers, system

    /// A DoH setup that refuses at once, so every lookup falls through to the next step.
    fn dead_doh() -> DnsSettings {
        let mut d = dns();
        d.provider = "custom".into();
        d.custom_url = Some("https://127.0.0.1:1/dns-query".into());
        d
    }

    #[tokio::test]
    async fn the_chain_goes_doh_then_your_servers_then_the_system_and_stops_at_the_first_answer() {
        let (mine, mine_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 61)).await;
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_plain = true;
        d.fallback_system = true;
        d.upstreams = vec![mine.to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        let a = ask(&r, &c, "chain.test", w::TYPE_A).await;
        assert_eq!(
            first_ip(&a),
            Some("203.0.113.61".parse().unwrap()),
            "your servers answer before the system"
        );
        assert_eq!(
            (
                mine_hits.load(Ordering::Relaxed),
                sys_hits.load(Ordering::Relaxed)
            ),
            (1, 0)
        );
        assert_eq!(r.stats().plain_fallbacks, 1);
    }

    #[tokio::test]
    async fn when_your_servers_do_not_answer_the_system_resolver_is_the_last_resort() {
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(); // never answers
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_plain = true;
        d.fallback_system = true;
        d.upstreams = vec![dead.local_addr().unwrap().to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        let a = ask(&r, &c, "last.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.62".parse().unwrap()));
        assert_eq!(sys_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            r.log(1)[0].source,
            Source::PlainFallback,
            "labelled as not encrypted"
        );
        assert_eq!(r.stats().encrypted_pct, 0);
    }

    #[tokio::test]
    async fn the_system_step_is_its_own_choice_and_stays_closed_when_it_is_off() {
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_plain = true; // your servers: on
        d.fallback_system = false; // system: off
        d.upstreams = vec![dead.local_addr().unwrap().to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        let a = ask(&r, &c, "closed.test", w::TYPE_A).await;
        assert_eq!(
            w::rcode(&a),
            Some(w::RCODE_SERVFAIL),
            "no step is left, so it fails visibly"
        );
        assert_eq!(
            sys_hits.load(Ordering::Relaxed),
            0,
            "the system resolver was never asked"
        );
        assert_eq!(r.stats().plain_fallbacks, 0);
    }

    #[tokio::test]
    async fn the_system_step_alone_works_without_any_server_of_yours() {
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_system = true; // your servers: off
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        let a = ask(&r, &c, "solo.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.62".parse().unwrap()));
        assert_eq!(sys_hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn your_servers_step_does_not_secretly_include_the_system() {
        let (mine, mine_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 61)).await;
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_plain = true;
        d.upstreams = vec![mine.to_string()];
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        ask(&r, &c, "only-mine.test", w::TYPE_A).await;
        assert_eq!(
            (
                mine_hits.load(Ordering::Relaxed),
                sys_hits.load(Ordering::Relaxed)
            ),
            (1, 0)
        );
    }

    #[tokio::test]
    async fn with_no_fallback_a_doh_failure_is_a_failure_and_nothing_is_asked() {
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let d = dead_doh(); // both fallbacks off: the default
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        let a = ask(&r, &c, "strict.test", w::TYPE_A).await;
        assert_eq!(w::rcode(&a), Some(w::RCODE_SERVFAIL));
        assert_eq!(sys_hits.load(Ordering::Relaxed), 0);
        assert!(
            !d.fallback_plain && !d.fallback_system,
            "both are off by default"
        );
    }

    #[tokio::test]
    async fn a_config_from_before_the_servers_list_keeps_its_old_plain_fallback() {
        // fallback_plain on, nothing listed: the resolver the program asked answers, exactly as it used to
        let (sys, sys_hits) = plain_server(Ipv4Addr::new(203, 0, 113, 62)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_plain = true;
        let down = HashSet::new();
        let mut c = ctx(&d, &down);
        c.asked = Some(sys);
        let a = ask(&r, &c, "old.test", w::TYPE_A).await;
        assert_eq!(first_ip(&a), Some("203.0.113.62".parse().unwrap()));
        assert_eq!(sys_hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn changing_a_setting_forgets_that_doh_was_down_so_the_new_server_is_tried_at_once() {
        let (mine, _) = plain_server(Ipv4Addr::new(203, 0, 113, 61)).await;
        let r = Resolver::new();
        let mut d = dead_doh();
        d.fallback_plain = true;
        d.upstreams = vec![mine.to_string()];
        let down = HashSet::new();
        let c = ctx(&d, &down);
        for i in 0..BREAKER_AFTER + 1 {
            ask(&r, &c, &format!("trip{i}.test"), w::TYPE_A).await;
        }
        assert!(
            r.breaker.lock().unwrap().is_open(Instant::now()),
            "the breaker opened after repeated failures"
        );
        r.clear_cache(); // what saving a setting does
        assert!(
            !r.breaker.lock().unwrap().is_open(Instant::now()),
            "a changed setting must not leave DoH marked as down"
        );
    }
}

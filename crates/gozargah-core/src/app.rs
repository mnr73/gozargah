//! Shared daemon state + the operations on it. Everything the control socket (and later the HTTP API) can do
//! goes through here, so rules about validation, persistence and re-applying capture live in ONE place.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use tokio::task::JoinHandle;

use crate::conntable::ConnTable;
use crate::domains::DomainMap;
use crate::engine::{self, ConnFacts, Context, Decision};
use crate::events::{Bus, Event, ProxyState};
use crate::guard::{Features, Guard, Verified};
use crate::health::{self, Health, ProxyHealth};
use crate::ids::new_id;
use crate::leak::{self, TestResult};
use crate::model::{Action, Config, Profile, ProfileKind, Proxy, Rule};
use crate::net::now_ms;
use crate::procmon::ProcMon;
use crate::resolver::{DnsStats, Resolver};
use crate::store::{Store, StoreError};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("system: {0}")]
    System(String),
}

/// Check a list of plain DNS servers and write each in one canonical form (`ip` or `ip:port`, the port 53 dropped).
fn clean_servers(list: Vec<String>, what: &str) -> Result<Vec<String>, AppError> {
    let mut out: Vec<String> = vec![];
    for v in list {
        let sa = crate::model::parse_upstream(&v).ok_or_else(|| {
            AppError::Invalid(format!(
                "{what} {:?} is not an IP address (optionally with :port)",
                v.trim()
            ))
        })?;
        let text = match (sa.port(), sa.ip()) {
            (53, ip) => ip.to_string(),
            _ => sa.to_string(),
        };
        if !out.contains(&text) {
            out.push(text);
        }
    }
    Ok(out)
}

const MAX_DNS_ENTRIES: usize = 5000;

fn clean_records(
    list: Vec<crate::model::DnsRecord>,
) -> Result<Vec<crate::model::DnsRecord>, AppError> {
    if list.len() > MAX_DNS_ENTRIES {
        return Err(AppError::Invalid(format!(
            "at most {MAX_DNS_ENTRIES} DNS records"
        )));
    }
    let mut out: Vec<crate::model::DnsRecord> = vec![];
    for mut r in list {
        r.name = crate::model::clean_dns_name(&r.name).ok_or_else(|| {
            AppError::Invalid(format!("{:?} is not a valid domain name", r.name.trim()))
        })?;
        if r.name
            .ends_with(crate::resolver::CANARY_SUFFIX.trim_start_matches('.'))
        {
            return Err(AppError::Invalid(format!(
                "{} is reserved for the leak test",
                r.name
            )));
        }
        if out.iter().any(|o| o.name == r.name) {
            return Err(AppError::Invalid(format!("{} is listed twice", r.name)));
        }
        out.push(r);
    }
    Ok(out)
}

fn clean_server_rules(
    list: Vec<crate::model::DnsServerRule>,
) -> Result<Vec<crate::model::DnsServerRule>, AppError> {
    if list.len() > MAX_DNS_ENTRIES {
        return Err(AppError::Invalid(format!(
            "at most {MAX_DNS_ENTRIES} DNS server rules"
        )));
    }
    let mut out: Vec<crate::model::DnsServerRule> = vec![];
    for mut r in list {
        r.domain = crate::model::clean_dns_name(&r.domain).ok_or_else(|| {
            AppError::Invalid(format!("{:?} is not a valid domain name", r.domain.trim()))
        })?;
        if r.servers.is_empty() {
            return Err(AppError::Invalid(format!(
                "the rule for {} needs at least one server",
                r.domain
            )));
        }
        r.servers = clean_servers(r.servers, "server")?;
        if out.iter().any(|o| o.domain == r.domain) {
            return Err(AppError::Invalid(format!("{} is listed twice", r.domain)));
        }
        out.push(r);
    }
    Ok(out)
}

fn profile_io_error(e: crate::profile_io::IoError) -> AppError {
    match e {
        crate::profile_io::IoError::Invalid(m) => AppError::Invalid(m),
        crate::profile_io::IoError::NotFound(m) => AppError::NotFound(m),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Serving {
    relay_port: u16,
    dns_port: Option<u16>,
}

/// Partial settings update (every field optional).
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct SettingsPatch {
    pub lan_bypass: Option<bool>,
    pub capture_containers: Option<bool>,
    pub container_mode: Option<crate::model::ContainerMode>,
    pub ipv6: Option<crate::model::Ipv6Mode>,
    pub kill_switch: Option<crate::model::KillSwitch>,
    pub listen_port: Option<u16>,
    pub dns_enabled: Option<bool>,
    pub dns_scope: Option<crate::model::DnsScope>,
    pub dns_provider: Option<String>,
    pub dns_custom_url: Option<String>,
    pub dns_bootstrap: Option<Vec<std::net::IpAddr>>,
    pub dns_route: Option<crate::model::DnsRoute>,
    pub dns_fallback_plain: Option<bool>,
    pub dns_fallback_system: Option<bool>,
    pub dns_block_dot: Option<bool>,
    pub dns_block_known_doh: Option<bool>,
    pub dns_ca_file: Option<String>,
    pub dns_port: Option<u16>,
    pub dns_encrypt: Option<bool>,
    /// Replaces the whole list. Plain servers: `ip` or `ip:port`.
    pub dns_upstreams: Option<Vec<String>>,
    /// Replaces the whole list.
    pub dns_records: Option<Vec<crate::model::DnsRecord>>,
    /// Replaces the whole list.
    pub dns_server_rules: Option<Vec<crate::model::DnsServerRule>>,
}

pub struct App {
    cfg: RwLock<Arc<Config>>,
    store: Store,
    pub bus: Bus,
    pub conns: ConnTable,
    pub health: Health,
    pub domains: DomainMap,
    pub procmon: ProcMon,
    pub guard: Guard,
    security: Mutex<Verified>,
    /// (count, last time in ms) of the relay failing to take a connection: out of descriptors, flow limit reached.
    relay_trouble: Mutex<(u64, u64, String)>,
    listeners: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
    /// What the running listeners serve; lets `reapply` skip restarting them when only the rules changed.
    serving: Mutex<Option<Serving>>,
    pub resolver: Resolver,
    features: Mutex<Features>,
    leaks: Mutex<Vec<TestResult>>,
    /// Serialises enable/disable/apply so two commands cannot interleave nft changes.
    sys: tokio::sync::Mutex<()>,
}

/// How long a refused connection keeps the capture "degraded" in the status.
pub const RELAY_TROUBLE_MS: u64 = 20_000;

fn relay_fault(t: &(u64, u64, String), now: u64) -> Option<String> {
    (t.0 > 0 && now.saturating_sub(t.1) < RELAY_TROUBLE_MS).then(|| {
        format!(
            "the relay is refusing connections ({}): traffic captured by Gozargah is hanging",
            t.2
        )
    })
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active_profile: String,
    pub profile_name: String,
    pub listen_port: u16,
    pub security: Verified,
    /// Protections found in the running ruleset by the last verification (presence of the rule, not intent).
    pub features: Features,
    pub dns: DnsStatus,
    pub kill_switch: crate::model::KillSwitch,
    /// The setting. Whether it is really in the firewall is `features.container_capture`.
    pub capture_containers: bool,
    /// How container traffic is brought to the relay (the setting).
    pub container_mode: crate::model::ContainerMode,
    /// Set when container capture was asked for but cannot work as chosen on this machine, with the reason and what
    /// to do. `None` when everything asked for is possible.
    pub container_problem: Option<String>,
    pub leak_tests: Vec<TestResult>,
    pub ipv6: crate::model::Ipv6Mode,
    pub proxies: Vec<ProxyStatus>,
    pub connections: usize,
    pub version: &'static str,
}

#[derive(Debug, Serialize)]
pub struct DnsImportSkipped {
    pub line: usize,
    pub text: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct DnsImportResult {
    pub upstreams: usize,
    pub records: usize,
    pub server_rules: usize,
    pub skipped: Vec<DnsImportSkipped>,
    pub dry_run: bool,
}

#[derive(Debug, Serialize)]
pub struct DnsStatus {
    /// The SETTING: encrypt DNS while capture is on.
    pub enabled: bool,
    /// What is really happening: the redirect rule was read back from the firewall. False whenever capture is off,
    /// whatever `enabled` says. This is the field to show as "protection is active".
    pub active: bool,
    pub scope: crate::model::DnsScope,
    pub provider: String,
    pub route: crate::model::DnsRoute,
    pub fallback_plain: bool,
    pub fallback_system: bool,
    /// The SETTING: DoH on. Off means Gozargah answers in plain text from `upstreams` (or the resolver asked).
    pub encrypt: bool,
    pub upstreams: Vec<String>,
    /// How many records and server rules are switched on.
    pub records: usize,
    pub server_rules: usize,
    pub stats: DnsStats,
}

#[derive(Debug, Serialize)]
pub struct ProxyStatus {
    pub proxy: Proxy,
    pub health: ProxyHealth,
}

impl App {
    pub fn open(store: Store) -> Result<Arc<Self>, AppError> {
        let cfg = store.load()?.into_config();
        let conns = ConnTable::new(cfg.settings.conn_log_size);
        Ok(Arc::new(Self {
            cfg: RwLock::new(Arc::new(cfg)),
            store,
            bus: Bus::new(),
            conns,
            health: Health::new(),
            domains: DomainMap::new(),
            procmon: ProcMon::new(),
            guard: Guard::new(),
            security: Mutex::new(Verified::Off),
            relay_trouble: Mutex::new((0, 0, String::new())),
            listeners: Default::default(),
            serving: Mutex::new(None),
            resolver: Resolver::new(),
            features: Mutex::new(Features::default()),
            leaks: Mutex::new(Vec::new()),
            sys: Default::default(),
        }))
    }

    pub fn cfg(&self) -> Arc<Config> {
        self.cfg.read().unwrap().clone()
    }

    /// The relay could not take a connection (`what` says why). Seen by `verify_and_heal` for `RELAY_TROUBLE_MS`.
    pub fn note_relay_trouble(&self, what: &str) {
        let mut g = self.relay_trouble.lock().unwrap();
        g.0 += 1;
        g.1 = now_ms();
        g.2 = what.to_string();
    }

    /// `Some(reason)` when the relay refused a connection within the last `RELAY_TROUBLE_MS`.
    pub fn relay_fault(&self, now: u64) -> Option<String> {
        relay_fault(&self.relay_trouble.lock().unwrap(), now)
    }

    pub fn security(&self) -> Verified {
        self.security.lock().unwrap().clone()
    }

    pub fn decide(&self, facts: &ConnFacts) -> Decision {
        let cfg = self.cfg();
        let down = self.health.down_set();
        engine::decide(
            &Context {
                cfg: &cfg,
                now_unix: now_ms() / 1000,
                down: &down,
            },
            facts,
        )
    }

    pub fn status(&self) -> Status {
        let cfg = self.cfg();
        let hs = self.health.all();
        // computed BEFORE the struct below: a guard taken inside a struct literal lives until the end of the whole
        // literal, and `features` is locked again there (the same std Mutex would deadlock)
        let dns_active = cfg.settings.dns.enabled
            && matches!(self.security(), Verified::Ok { .. })
            && self.features.lock().unwrap().dns_redirect;
        Status {
            enabled: cfg.settings.enabled,
            active_profile: cfg.active_profile.clone(),
            profile_name: cfg.active().name.clone(),
            listen_port: cfg.settings.listen_port,
            security: self.security(),
            features: self.features.lock().unwrap().clone(),
            dns: DnsStatus {
                enabled: cfg.settings.dns.enabled,
                active: dns_active,
                scope: cfg.settings.dns.scope,
                provider: cfg.settings.dns.provider.clone(),
                route: cfg.settings.dns.route.clone(),
                fallback_plain: cfg.settings.dns.fallback_plain,
                fallback_system: cfg.settings.dns.fallback_system,
                encrypt: cfg.settings.dns.encrypt,
                upstreams: cfg.settings.dns.upstreams.clone(),
                records: cfg
                    .settings
                    .dns
                    .records
                    .iter()
                    .filter(|r| r.enabled)
                    .count(),
                server_rules: cfg
                    .settings
                    .dns
                    .server_rules
                    .iter()
                    .filter(|r| r.enabled)
                    .count(),
                stats: self.resolver.stats(),
            },
            kill_switch: cfg.settings.kill_switch,
            capture_containers: cfg.settings.capture_containers,
            container_mode: cfg.settings.container_mode,
            container_problem: crate::guard::container_problem(
                &cfg.settings,
                &crate::guard::HostFacts::read(),
            ),
            leak_tests: self.leak_results(),
            ipv6: cfg.settings.ipv6,
            proxies: cfg
                .proxies
                .iter()
                .map(|p| ProxyStatus {
                    proxy: p.clone(),
                    health: hs.get(&p.id).cloned().unwrap_or_default(),
                })
                .collect(),
            connections: self.conns.len(),
            version: env!("CARGO_PKG_VERSION"),
        }
    }

    // ---------------------------------------------------------------- config mutation

    /// Clone, edit, validate, save, swap. The running config is replaced only after the file is on disk.
    pub fn mutate<R>(
        &self,
        f: impl FnOnce(&mut Config) -> Result<R, AppError>,
    ) -> Result<R, AppError> {
        let mut next = (*self.cfg()).clone();
        let r = f(&mut next)?;
        self.store.save(&next)?;
        self.conns.resize(next.settings.conn_log_size);
        let keep: HashSet<String> = next.proxies.iter().map(|p| p.id.clone()).collect();
        self.health.forget_missing(&keep);
        *self.cfg.write().unwrap() = Arc::new(next);
        self.bus.emit(Event::ConfigChanged);
        Ok(r)
    }

    pub fn proxy_add(&self, mut p: Proxy) -> Result<String, AppError> {
        self.mutate(|c| {
            if p.id.is_empty() {
                p.id = new_id("p", now_ms(), |i| c.proxy(i).is_some());
            }
            let id = p.id.clone();
            c.proxies.push(p);
            Ok(id)
        })
    }

    pub fn proxy_rm(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            if c.proxy(id).is_none() {
                return Err(AppError::NotFound(format!("proxy {id}")));
            }
            let used = c.profiles.iter().any(|pr| {
                matches!(&pr.default_action, Action::Proxy { proxy_id } if proxy_id == id)
                    || pr
                        .rules
                        .iter()
                        .any(|r| matches!(&r.action, Action::Proxy { proxy_id } if proxy_id == id))
            });
            if used {
                return Err(AppError::Invalid(format!(
                    "proxy {id} is used by a rule or default action; remove those first"
                )));
            }
            if matches!(&c.settings.dns.route, crate::model::DnsRoute::Proxy { proxy_id } if proxy_id == id) {
                return Err(AppError::Invalid(format!("proxy {id} is the DNS route; change dns.route first")));
            }
            c.proxies.retain(|p| p.id != id);
            Ok(())
        })
    }

    /// Add to the ACTIVE profile unless `profile` is given. Priority defaults to "after every existing rule".
    pub fn rule_add(
        &self,
        profile: Option<&str>,
        mut r: Rule,
        priority: Option<i32>,
    ) -> Result<String, AppError> {
        self.mutate(|c| {
            let pid = profile.unwrap_or(&c.active_profile).to_string();
            let taken: HashSet<String> = c
                .profiles
                .iter()
                .flat_map(|p| p.rules.iter().map(|r| r.id.clone()))
                .collect();
            if r.id.is_empty() {
                r.id = new_id("r", now_ms(), |i| taken.contains(i));
            }
            let p = c
                .profiles
                .iter_mut()
                .find(|p| p.id == pid)
                .ok_or_else(|| AppError::NotFound(format!("profile {pid}")))?;
            r.priority = priority.unwrap_or_else(|| {
                p.rules
                    .iter()
                    .map(|x| x.priority)
                    .max()
                    .map_or(0, |m| m + 1)
            });
            let id = r.id.clone();
            p.rules.push(r);
            Ok(id)
        })
    }

    /// The portable content of one profile (see `profile_io`): names instead of ids, no passwords.
    pub fn profile_export(&self, id: &str) -> Result<crate::profile_io::Bundle, AppError> {
        crate::profile_io::export(&self.cfg(), id, now_ms() / 1000, env!("CARGO_PKG_VERSION"))
            .map_err(profile_io_error)
    }

    /// Bring a profile file in, all or nothing. With `dry_run` the same work is done on a copy and thrown away, so
    /// the preview cannot disagree with the real thing. `into` adds the rules to an existing profile instead of
    /// creating one.
    pub fn profile_import(
        &self,
        bundle: &crate::profile_io::Bundle,
        mapping: &std::collections::BTreeMap<String, crate::profile_io::Mapping>,
        into: Option<&str>,
        dry_run: bool,
    ) -> Result<crate::profile_io::Report, AppError> {
        if dry_run {
            let mut probe = (*self.cfg()).clone();
            let r = crate::profile_io::apply(&mut probe, bundle, mapping, into, now_ms(), true)
                .map_err(profile_io_error)?;
            probe
                .validate()
                .map_err(|e| AppError::Invalid(e.to_string()))?;
            return Ok(r);
        }
        self.mutate(|c| {
            crate::profile_io::apply(c, bundle, mapping, into, now_ms(), false)
                .map_err(profile_io_error)
        })
    }

    /// Add every entry of a pasted list to a profile as its own rule, all or nothing. `group` tags them so they can be
    /// listed, switched off or removed together. Returns how many rules were added. With `dry_run` nothing changes:
    /// the same checks run, so the preview cannot disagree with the real thing.
    pub fn rules_import(
        &self,
        profile: Option<&str>,
        text: &str,
        default: Option<Action>,
        group: Option<String>,
        dry_run: bool,
    ) -> Result<usize, AppError> {
        let entries = crate::rulelist::parse(text, default.as_ref()).map_err(|errs| {
            let shown: Vec<String> = errs.iter().take(8).map(|e| e.to_string()).collect();
            let more = errs.len().saturating_sub(shown.len());
            AppError::Invalid(format!(
                "{} problem(s), nothing was added: {}{}",
                errs.len(),
                shown.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ))
        })?;
        if entries.is_empty() {
            return Err(AppError::Invalid("the list has no entries".into()));
        }
        let n = entries.len();
        let apply = |c: &mut Config| -> Result<(), AppError> {
            let pid = profile.unwrap_or(&c.active_profile).to_string();
            let mut taken: HashSet<String> = c
                .profiles
                .iter()
                .flat_map(|p| p.rules.iter().map(|r| r.id.clone()))
                .collect();
            let p = c
                .profiles
                .iter_mut()
                .find(|p| p.id == pid)
                .ok_or_else(|| AppError::NotFound(format!("profile {pid}")))?;
            if p.kind == ProfileKind::Virtual {
                return Err(AppError::Invalid("a virtual profile has no rules".into()));
            }
            let first = p
                .rules
                .iter()
                .map(|x| x.priority)
                .max()
                .map_or(0, |m| m + 1);
            // one base for the whole paste and a counter, instead of probing for a free id 50 000 times
            let base = new_id("r", now_ms(), |i| taken.contains(i));
            for (k, e) in entries.into_iter().enumerate() {
                let mut id = format!("{base}-{}", k + 1);
                while taken.contains(&id) {
                    id.push('x');
                }
                taken.insert(id.clone());
                p.rules.push(Rule {
                    id,
                    priority: first + k as i32,
                    group: group.clone(),
                    enabled: true,
                    matchers: vec![e.matcher],
                    action: e
                        .action
                        .or_else(|| default.clone())
                        .unwrap_or(Action::Block),
                    expires_at: None,
                    note: None,
                });
            }
            Ok(())
        };
        if dry_run {
            // validate the result exactly as `mutate` would, without keeping it
            let mut probe = (*self.cfg()).clone();
            apply(&mut probe)?;
            probe
                .validate()
                .map_err(|e| AppError::Invalid(e.to_string()))?;
        } else {
            self.mutate(apply)?;
        }
        Ok(n)
    }

    pub fn rule_rm(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(i) = p.rules.iter().position(|r| r.id == id) {
                    p.rules.remove(i);
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    pub fn rule_set_priority(&self, id: &str, priority: i32) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(r) = p.rules.iter_mut().find(|r| r.id == id) {
                    r.priority = priority;
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    pub fn rule_set_enabled(&self, id: &str, enabled: bool) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(r) = p.rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = enabled;
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    /// Replace a proxy in place (same id). Rules and the DNS route keep pointing at it.
    pub fn proxy_update(&self, id: &str, mut p: Proxy) -> Result<(), AppError> {
        self.mutate(|c| {
            let slot = c
                .proxies
                .iter_mut()
                .find(|x| x.id == id)
                .ok_or_else(|| AppError::NotFound(format!("proxy {id}")))?;
            p.id = id.to_string();
            // an update that omits the password keeps the stored one (the API never returns it)
            if let (Some(new), Some(old)) = (p.auth.as_mut(), slot.auth.as_ref()) {
                if new.pass.is_empty() && new.user == old.user {
                    new.pass = old.pass.clone();
                }
            }
            *slot = p;
            Ok(())
        })
    }

    /// Replace a rule's content, keeping its id and profile. Priority is only changed when given.
    pub fn rule_update(
        &self,
        id: &str,
        mut r: Rule,
        priority: Option<i32>,
    ) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(slot) = p.rules.iter_mut().find(|x| x.id == id) {
                    r.id = id.to_string();
                    r.priority = priority.unwrap_or(slot.priority);
                    *slot = r;
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    /// Rename / recolour a profile and change its default action. Rules are managed through the rule calls.
    pub fn profile_update(
        &self,
        id: &str,
        name: Option<String>,
        color: Option<Option<String>>,
        default_action: Option<Action>,
    ) -> Result<(), AppError> {
        self.mutate(|c| {
            let p = c
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| AppError::NotFound(format!("profile {id}")))?;
            if let Some(n) = name {
                p.name = n;
            }
            if let Some(col) = color {
                p.color = col;
            }
            if let Some(a) = default_action {
                p.default_action = a;
            }
            Ok(())
        })
    }

    pub fn profile_add(&self, mut p: Profile) -> Result<String, AppError> {
        self.mutate(|c| {
            if p.id.is_empty() {
                p.id = new_id("f", now_ms(), |i| c.profile(i).is_some());
            }
            let id = p.id.clone();
            c.profiles.push(p);
            Ok(id)
        })
    }

    /// Point a VIRTUAL profile at another destination (proxy, direct or block). Everything that refers to it follows.
    pub fn virtual_set(&self, id: &str, to: Action) -> Result<(), AppError> {
        self.mutate(|c| {
            let p = c
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| AppError::NotFound(format!("profile {id}")))?;
            if p.kind != ProfileKind::Virtual {
                return Err(AppError::Invalid(format!(
                    "{:?} is not a virtual profile",
                    p.name
                )));
            }
            if matches!(to, Action::Profile { .. }) {
                return Err(AppError::Invalid(
                    "a virtual profile points at a proxy, direct or block".into(),
                ));
            }
            p.default_action = to;
            Ok(())
        })
    }

    pub fn profile_use(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            let Some(p) = c.profile(id) else {
                return Err(AppError::NotFound(format!("profile {id}")));
            };
            if p.kind == ProfileKind::Virtual {
                return Err(AppError::Invalid(
                    "a virtual profile is a destination for rules, not something to switch to"
                        .into(),
                ));
            }
            c.active_profile = id.to_string();
            Ok(())
        })
    }

    pub fn profile_rm(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            if c.active_profile == id {
                return Err(AppError::Invalid("cannot remove the active profile".into()));
            }
            // a link to a profile that no longer exists would block that traffic: say so instead of doing it
            let n = c.profile_references(id);
            if n > 0 {
                return Err(AppError::Invalid(format!(
                    "{n} rule(s) or defaults still point at this profile; change them first"
                )));
            }
            let n = c.profiles.len();
            c.profiles.retain(|p| p.id != id);
            if c.profiles.len() == n {
                Err(AppError::NotFound(format!("profile {id}")))
            } else {
                Ok(())
            }
        })
    }

    pub fn set_bypass_exes(&self, v: Vec<String>) -> Result<(), AppError> {
        self.mutate(|c| {
            c.settings.bypass_exes = v;
            Ok(())
        })
    }

    // ---------------------------------------------------------------- settings

    /// Apply a partial settings change, then re-apply the system rules if capture is on.
    /// Bring a dnsmasq file in (see `dnsmasq::parse`). `replace` swaps the three lists for the file's; otherwise the
    /// file's entries are added (a name that is already there takes the file's answer). All or nothing; with
    /// `dry_run` nothing is stored. The result says what came in and which lines were not understood.
    pub async fn dns_import(
        self: &Arc<Self>,
        text: &str,
        replace: bool,
        dry_run: bool,
    ) -> Result<DnsImportResult, AppError> {
        let got = crate::dnsmasq::parse(text);
        let cur = self.cfg().settings.dns.clone();
        let (mut ups, mut recs, mut rules) = if replace {
            (vec![], vec![], vec![])
        } else {
            (
                cur.upstreams.clone(),
                cur.records.clone(),
                cur.server_rules.clone(),
            )
        };
        ups.extend(got.upstreams.iter().cloned());
        for r in &got.records {
            recs.retain(|o| o.name != r.name);
            recs.push(r.clone());
        }
        for r in &got.server_rules {
            rules.retain(|o| o.domain != r.domain);
            rules.push(r.clone());
        }
        let ups = clean_servers(ups, "upstream")?;
        let recs = clean_records(recs)?;
        let rules = clean_server_rules(rules)?;
        let result = DnsImportResult {
            upstreams: got.upstreams.len(),
            records: got.records.len(),
            server_rules: got.server_rules.len(),
            skipped: got
                .skipped
                .iter()
                .map(|(n, l, why)| DnsImportSkipped {
                    line: *n,
                    text: l.clone(),
                    reason: why.clone(),
                })
                .collect(),
            dry_run,
        };
        if !dry_run {
            self.settings_set(SettingsPatch {
                dns_upstreams: Some(ups),
                dns_records: Some(recs),
                dns_server_rules: Some(rules),
                ..Default::default()
            })
            .await?;
        }
        Ok(result)
    }

    /// The upstreams, records and server rules in dnsmasq's own words.
    pub fn dns_export(&self) -> String {
        let d = self.cfg().settings.dns.clone();
        crate::dnsmasq::render(&d.upstreams, &d.records, &d.server_rules)
    }

    pub async fn settings_set(self: &Arc<Self>, p: SettingsPatch) -> Result<(), AppError> {
        self.mutate(|c| {
            let s = &mut c.settings;
            if let Some(v) = p.lan_bypass {
                s.lan_bypass = v;
            }
            if let Some(v) = p.capture_containers {
                s.capture_containers = v;
            }
            if let Some(v) = p.container_mode {
                s.container_mode = v;
            }
            if let Some(v) = p.ipv6 {
                s.ipv6 = v;
            }
            if let Some(v) = p.kill_switch {
                s.kill_switch = v;
            }
            if let Some(v) = p.listen_port {
                s.listen_port = v;
            }
            if let Some(v) = p.dns_enabled {
                s.dns.enabled = v;
            }
            if let Some(v) = p.dns_scope {
                s.dns.scope = v;
            }
            if let Some(v) = p.dns_provider {
                s.dns.provider = v;
            }
            if let Some(v) = p.dns_custom_url {
                s.dns.custom_url = if v.is_empty() { None } else { Some(v) };
            }
            if let Some(v) = p.dns_bootstrap {
                s.dns.custom_bootstrap = v;
            }
            if let Some(v) = p.dns_route {
                s.dns.route = v;
            }
            if let Some(v) = p.dns_fallback_plain {
                s.dns.fallback_plain = v;
            }
            if let Some(v) = p.dns_fallback_system {
                s.dns.fallback_system = v;
            }
            if let Some(v) = p.dns_block_dot {
                s.dns.block_dot = v;
            }
            if let Some(v) = p.dns_block_known_doh {
                s.dns.block_known_doh = v;
            }
            if let Some(v) = p.dns_ca_file {
                s.dns.ca_file = if v.is_empty() { None } else { Some(v) };
            }
            if let Some(v) = p.dns_port {
                s.dns.port = v;
            }
            if let Some(v) = p.dns_encrypt {
                s.dns.encrypt = v;
            }
            if let Some(v) = p.dns_upstreams {
                s.dns.upstreams = clean_servers(v, "upstream")?;
            }
            if let Some(v) = p.dns_records {
                s.dns.records = clean_records(v)?;
            }
            if let Some(v) = p.dns_server_rules {
                s.dns.server_rules = clean_server_rules(v)?;
            }
            Ok(())
        })?;
        self.resolver.clear_cache();
        self.reapply().await
    }

    // ---------------------------------------------------------------- capture lifecycle

    /// What the long-running listeners must look like for the current settings.
    fn want_serving(s: &crate::model::Settings) -> Serving {
        Serving {
            relay_port: s.listen_port,
            dns_port: s.dns.enabled.then_some(s.dns.port),
        }
    }

    /// Start listeners FIRST, then install the rules, so capture never points at nothing.
    pub async fn enable(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        self.enable_locked().await
    }

    async fn refresh_security(&self) {
        let (v, f) = self.guard.verify(now_ms()).await;
        *self.security.lock().unwrap() = v;
        *self.features.lock().unwrap() = f;
    }

    async fn enable_locked(self: &Arc<Self>) -> Result<(), AppError> {
        let s = self.cfg().settings.clone();
        let want = Self::want_serving(&s);
        let running =
            *self.serving.lock().unwrap() == Some(want) && !self.listeners.lock().await.is_empty();
        if running {
            // Only the ruleset changed: listeners keep serving (no gap, no re-bind race).
            if let Err(e) = self.guard.apply(&s).await {
                self.refresh_security().await;
                return Err(AppError::System(format!(
                    "{e}; previous rules left in place"
                )));
            }
        } else {
            self.stop_listeners().await;
            let mut hs =
                crate::relay::spawn_listeners(self.clone(), s.listen_port).map_err(|e| {
                    AppError::System(format!(
                        "cannot start relay on :{} ({e}); capture NOT enabled",
                        s.listen_port
                    ))
                })?;
            if s.dns.enabled {
                match crate::dnsserver::spawn(self.clone(), s.dns.port) {
                    Ok(v) => hs.extend(v),
                    Err(e) => {
                        for h in hs {
                            h.abort();
                            let _ = h.await;
                        }
                        return Err(AppError::System(format!("cannot start the DNS resolver on 127.0.0.1:{} ({e}); capture NOT enabled", s.dns.port)));
                    }
                }
            }
            if let Err(e) = self.guard.apply(&s).await {
                for h in hs {
                    h.abort();
                    let _ = h.await;
                }
                *self.security.lock().unwrap() = Verified::Off;
                *self.features.lock().unwrap() = Features::default();
                return Err(AppError::System(format!("{e}; capture NOT enabled")));
            }
            *self.listeners.lock().await = hs;
            *self.serving.lock().unwrap() = Some(want);
        }
        if !s.enabled {
            self.mutate(|c| {
                c.settings.enabled = true;
                Ok(())
            })?;
        }
        self.refresh_security().await;
        Ok(())
    }

    pub async fn disable(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        self.disable_locked(true).await
    }

    async fn disable_locked(&self, persist: bool) -> Result<(), AppError> {
        // rules first (traffic flows normally again), then stop the listeners
        self.guard
            .remove()
            .await
            .map_err(|e| AppError::System(e.to_string()))?;
        self.stop_listeners().await;
        *self.security.lock().unwrap() = Verified::Off;
        *self.features.lock().unwrap() = Features::default();
        if persist && self.cfg().settings.enabled {
            self.mutate(|c| {
                c.settings.enabled = false;
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Abort AND wait: a task's sockets are only closed once the task is really dropped, and the next bind on the
    /// same port would otherwise fail with "address in use".
    async fn stop_listeners(&self) {
        let hs: Vec<_> = self.listeners.lock().await.drain(..).collect();
        for h in hs {
            h.abort();
            let _ = h.await;
        }
        *self.serving.lock().unwrap() = None;
    }

    /// Startup: bring the system in line with the saved config. Stale rules from a crashed run are replaced
    /// (enabled) or removed (disabled).
    pub async fn startup(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        if self.cfg().settings.enabled {
            self.enable_locked().await
        } else {
            self.disable_locked(false).await
        }
    }

    /// Re-apply after a settings change that affects the ruleset (ports, LAN bypass, IPv6, DNS, kill switch).
    pub async fn reapply(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        if self.cfg().settings.enabled {
            self.enable_locked().await
        } else {
            Ok(())
        }
    }

    /// Periodic verification; on a mismatch try ONE re-apply and verify again. Never reports Ok without reading the system.
    pub async fn verify_and_heal(self: &Arc<Self>) {
        if !self.cfg().settings.enabled {
            return;
        }
        let _g = self.sys.lock().await;
        // `br_netfilter` can be loaded (or removed) while we run, e.g. by starting Docker: that decides whether the
        // container rule may be TPROXY. Re-apply when the plan that fits now is not the one in the firewall.
        if self.guard.plan_is_stale(&self.cfg().settings) {
            tracing::info!("the container capture plan changed with the machine; re-applying");
            let _ = self.guard.apply(&self.cfg().settings).await;
        }
        let (mut v, mut f) = self.guard.verify(now_ms()).await;
        if let Verified::Degraded { reason, .. } = &v {
            tracing::warn!("capture degraded ({reason}); re-applying");
            if self.guard.apply(&self.cfg().settings).await.is_ok() {
                (v, f) = self.guard.verify(now_ms()).await;
            }
        }
        // the firewall can be perfectly in place while the relay behind it cannot take a single connection: then every
        // captured connection hangs, and "verified" would be a lie
        if let (Verified::Ok { at_ms }, Some(why)) = (&v, self.relay_fault(now_ms())) {
            v = Verified::Degraded {
                reason: why,
                at_ms: *at_ms,
            };
        }
        let changed = !matches!(
            (&*self.security.lock().unwrap(), &v),
            (Verified::Ok { .. }, Verified::Ok { .. })
        ) && *self.security.lock().unwrap() != v;
        *self.security.lock().unwrap() = v;
        *self.features.lock().unwrap() = f;
        if changed {
            self.bus.emit(Event::SecurityChanged);
        }
    }

    /// A link/address/route change was seen: re-apply (idempotent), verify, drop pooled DoH connections (they may
    /// now sit on a dead path; the answer cache is kept), run the leak tests, tell subscribers.
    pub async fn network_changed(self: &Arc<Self>) {
        tracing::info!("network change detected");
        self.bus.emit(Event::NetworkChanged);
        if !self.cfg().settings.enabled {
            return;
        }
        self.resolver.drop_connections();
        {
            let _g = self.sys.lock().await;
            if let Err(e) = self.enable_locked().await {
                tracing::warn!("re-applying after a network change failed: {e}");
            }
        }
        self.run_leak_tests().await;
    }

    pub async fn shutdown(self: &Arc<Self>, remove_rules: bool) {
        let _g = self.sys.lock().await;
        if remove_rules {
            let _ = self.disable_locked(false).await;
        } else {
            self.stop_listeners().await; // rules stay: capture without a relay = fail-closed
        }
    }

    // ---------------------------------------------------------------- leak tests

    pub fn leak_results(&self) -> Vec<TestResult> {
        self.leaks.lock().unwrap().clone()
    }

    /// Run all leak tests now and store the results (replacing the previous run).
    pub async fn run_leak_tests(self: &Arc<Self>) -> Vec<TestResult> {
        let now = now_ms();
        let cfg = self.cfg();
        let s = &cfg.settings;
        let enabled = s.enabled && matches!(self.security(), Verified::Ok { .. });
        let feats = match self.guard.listing().await {
            Ok(t) => crate::guard::features_from(&t),
            Err(_) => Features::default(),
        };
        let mut out = Vec::new();
        if !s.enabled {
            let t = TestResult {
                kind: "capture".into(),
                outcome: crate::leak::Outcome::Unknown,
                detail:
                    "capture is disabled: nothing is being protected, so there is nothing to test"
                        .into(),
                at_ms: now,
            };
            *self.leaks.lock().unwrap() = vec![t.clone()];
            return vec![t];
        }
        let g = &self.guard;
        let after = async {
            g.listing()
                .await
                .map(|t| crate::guard::features_from(&t))
                .unwrap_or_default()
        };
        out.push(
            leak::dns_test(&self.resolver, &feats, after, enabled && s.dns.enabled, now).await,
        );
        // IP: first healthy proxy's exit vs the direct address learned by a marked connection
        let h = self.health.all();
        let exit = cfg.proxies.iter().find_map(|p| {
            h.get(&p.id)
                .filter(|x| x.state == ProxyState::Up)
                .and_then(|x| x.exit_ip.clone())
        });
        let direct = if exit.is_some() {
            self.direct_ip().await
        } else {
            None
        };
        out.push(leak::ip_test(exit.as_deref(), direct.as_deref(), now));
        out.push(leak::ipv6_test(s, &feats, now).await);
        let recent = self.conns.recent(2000);
        let udp: Vec<_> = recent
            .iter()
            .filter(|c| c.proto == crate::model::Proto::Udp)
            .collect();
        let bad = udp
            .iter()
            .filter(|c| {
                c.rule_id.is_some()
                    && matches!(c.action, Action::Direct)
                    && self.rule_is_proxy(&cfg, c.rule_id.as_deref())
            })
            .count();
        out.push(leak::udp_test(bad, udp.len(), now));
        out.push(leak::killswitch_test(s, &feats, now));
        for t in &out {
            if t.outcome == crate::leak::Outcome::Fail {
                tracing::warn!("LEAK TEST FAILED [{}]: {}", t.kind, t.detail);
            }
        }
        *self.leaks.lock().unwrap() = out.clone();
        self.bus.emit(Event::LeakTests);
        out
    }

    fn rule_is_proxy(&self, cfg: &Config, id: Option<&str>) -> bool {
        id.is_some_and(|id| {
            cfg.profiles
                .iter()
                .flat_map(|p| p.rules.iter())
                .any(|r| r.id == id && matches!(r.action, Action::Proxy { .. }))
        })
    }

    /// Our public address WITHOUT the proxy: the probe target fetched over a bypass-marked direct connection.
    async fn direct_ip(&self) -> Option<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = self.cfg().settings.probe_target.clone();
        let (hostport, path) = target
            .split_once('/')
            .map(|(h, p)| (h.to_string(), format!("/{p}")))
            .unwrap_or((target.clone(), "/".into()));
        let (host, port) = hostport
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h.to_string(), p)))
            .unwrap_or((hostport, 80));
        // resolve through OUR resolver (DoH), never the system one
        let q = crate::dnswire::build_query(0x7001, &host, crate::dnswire::TYPE_A);
        let cfg = self.cfg();
        let down = self.health.down_set();
        let ctx = crate::resolver::Ctx {
            dns: &cfg.settings.dns,
            proxies: &cfg.proxies,
            down: &down,
            now_ms: now_ms(),
            exe: None,
            pid: None,
            asked: None,
            // the daemon's own lookup (it finds a proxy host): always encrypted, whatever the scope says
            path: crate::engine::DnsPath::Encrypt,
        };
        let reply = self.resolver.handle(&q, &ctx, &|_, _, _| {}).await;
        let ip = crate::dnswire::answers(&reply)?
            .into_iter()
            .find_map(|a| a.ip.filter(|i| i.is_ipv4()))?;
        let mut s =
            crate::net::connect_marked(std::net::SocketAddr::new(ip, port), Duration::from_secs(5))
                .await
                .ok()?;
        let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: gozargah-probe\r\nConnection: close\r\n\r\n");
        tokio::time::timeout(Duration::from_secs(6), async {
            s.write_all(req.as_bytes()).await.ok()?;
            let mut b = Vec::new();
            (&mut s).take(4096).read_to_end(&mut b).await.ok()?;
            crate::health::parse_exit_ip(&String::from_utf8_lossy(&b))
        })
        .await
        .ok()
        .flatten()
    }

    // ---------------------------------------------------------------- health

    pub async fn probe_one(self: &Arc<Self>, id: &str) -> Result<ProxyHealth, AppError> {
        let cfg = self.cfg();
        let p = cfg
            .proxy(id)
            .ok_or_else(|| AppError::NotFound(format!("proxy {id}")))?
            .clone();
        let r = health::probe(&p, &cfg.settings.probe_target).await;
        let change = match r {
            Ok(ok) => {
                self.health
                    .record_success(&p.id, ok.latency_ms, ok.exit_ip, ok.udp, now_ms())
            }
            Err(e) => self.health.record_failure(&p.id, &e),
        };
        if let Some(state) = change {
            self.bus.emit(Event::ProxyStateChanged {
                proxy_id: p.id.clone(),
                state,
            });
        }
        Ok(self.health.get(&p.id))
    }

    /// Called by the relay when a real connection to the proxy fails for a proxy-side reason.
    pub fn report_proxy_failure(&self, id: &str, err: &str) {
        if let Some(state) = self.health.record_failure(id, err) {
            self.bus.emit(Event::ProxyStateChanged {
                proxy_id: id.to_string(),
                state,
            });
        }
    }

    pub fn report_proxy_success(&self, id: &str) {
        if self.health.get(id).state != ProxyState::Up {
            if let Some(state) = self.health.record_success(
                id,
                self.health.get(id).latency_ms.unwrap_or(0),
                None,
                None,
                now_ms(),
            ) {
                self.bus.emit(Event::ProxyStateChanged {
                    proxy_id: id.to_string(),
                    state,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_trouble_degrades_only_while_it_is_recent() {
        let t = (3, 100_000, "out of file descriptors".to_string());
        assert!(
            relay_fault(&(0, 0, String::new()), 100_500).is_none(),
            "never happened"
        );
        let why = relay_fault(&t, 100_500).expect("just happened");
        assert!(why.contains("out of file descriptors") && why.contains("refusing"));
        assert!(relay_fault(&t, 100_000 + RELAY_TROUBLE_MS - 1).is_some());
        assert!(
            relay_fault(&t, 100_000 + RELAY_TROUBLE_MS).is_none(),
            "it heals by itself"
        );
    }
    use crate::model::{Matcher, ProfileKind, ProxyKind, UdpMode};

    fn app(name: &str) -> Arc<App> {
        let d = std::env::temp_dir().join(format!("gozargah-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        App::open(Store::new(d.join("config.json"))).unwrap()
    }
    fn proxy(id: &str) -> Proxy {
        Proxy {
            id: id.into(),
            name: "v2".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        }
    }
    fn rule(action: Action, matchers: Vec<Matcher>) -> Rule {
        Rule {
            id: String::new(),
            priority: 0,
            group: None,
            enabled: true,
            matchers,
            action,
            expires_at: None,
            note: None,
        }
    }

    /// `status()` takes the `features` lock once; taking it a second time while the first guard is alive hangs the
    /// whole daemon (found in the lab: `gzg enable` never returned). Run it on a thread with a deadline.
    #[test]
    fn a_pasted_list_becomes_rules_all_or_nothing() {
        let a = app("import");
        let direct = Some(Action::Direct);
        // a preview changes nothing
        assert_eq!(
            a.rules_import(
                None,
                "a.com\n*.b.com\n10.0.0.0/8\n",
                direct.clone(),
                Some("iran".into()),
                true
            )
            .unwrap(),
            3
        );
        assert!(a.cfg().active().rules.is_empty());
        // the real import adds one rule each, tagged with the group, in order
        assert_eq!(
            a.rules_import(
                None,
                "a.com\n*.b.com\n10.0.0.0/8\n",
                direct.clone(),
                Some("iran".into()),
                false
            )
            .unwrap(),
            3
        );
        let rules = a.cfg().active().rules.clone();
        assert_eq!(rules.len(), 3);
        assert!(rules.iter().all(|r| r.group.as_deref() == Some("iran")
            && r.action == Action::Direct
            && r.enabled));
        let prios: Vec<i32> = rules.iter().map(|r| r.priority).collect();
        assert_eq!(
            prios,
            vec![0, 1, 2],
            "list order is kept: the first line is checked first"
        );
        let ids: HashSet<&String> = rules.iter().map(|r| &r.id).collect();
        assert_eq!(ids.len(), 3, "ids are unique");
        // a second paste goes AFTER the existing rules
        a.rules_import(None, "c.com block\n", None, None, false)
            .unwrap();
        assert_eq!(a.cfg().active().rules.last().unwrap().priority, 3);
        assert_eq!(a.cfg().active().rules.last().unwrap().action, Action::Block);
        // one bad line: NOTHING is added, and the message names the line
        let before = a.cfg().active().rules.len();
        let e = a
            .rules_import(None, "ok.com\nbad name.com\n", direct.clone(), None, false)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("line 2") && e.contains("nothing was added"),
            "{e}"
        );
        assert_eq!(a.cfg().active().rules.len(), before);
        // a destination that does not exist is refused by the same validation as any rule
        let e = a
            .rules_import(None, "x.com proxy:ghost\n", None, None, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown proxy"), "{e}");
        assert_eq!(a.cfg().active().rules.len(), before);
        assert!(
            a.rules_import(None, "x.com proxy:ghost\n", None, None, true)
                .is_err(),
            "the preview refuses it too"
        );
        assert!(a
            .rules_import(None, "# only a comment\n", direct, None, false)
            .is_err());
    }

    #[test]
    fn importing_fifteen_hundred_lines_is_fast() {
        let a = app("import-big");
        let t: String = (0..1500).map(|i| format!("*.site{i}.ir\n")).collect();
        let t0 = std::time::Instant::now();
        assert_eq!(
            a.rules_import(None, &t, Some(Action::Direct), Some("big".into()), false)
                .unwrap(),
            1500
        );
        assert!(t0.elapsed().as_secs() < 5, "took {:?}", t0.elapsed());
        assert_eq!(a.cfg().active().rules.len(), 1500);
    }

    #[test]
    fn repointing_a_virtual_profile_is_one_change_and_refuses_anything_else() {
        let a = app("virtual");
        a.proxy_add(Proxy {
            id: "p1".into(),
            name: "one".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        })
        .unwrap();
        a.proxy_add(Proxy {
            id: "p2".into(),
            name: "two".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 2,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        })
        .unwrap();
        let dest = a
            .profile_add(Profile {
                id: "dest".into(),
                name: "Abroad".into(),
                kind: ProfileKind::Virtual,
                color: None,
                rules: vec![],
                default_action: Action::Proxy {
                    proxy_id: "p1".into(),
                },
            })
            .unwrap();
        for d in ["a.com", "b.com", "c.com"] {
            a.rule_add(
                None,
                Rule {
                    id: String::new(),
                    priority: 0,
                    group: None,
                    enabled: true,
                    matchers: vec![Matcher::DomainSuffix { suffix: d.into() }],
                    action: Action::Profile {
                        profile_id: dest.clone(),
                    },
                    expires_at: None,
                    note: None,
                },
                None,
            )
            .unwrap();
        }
        let normal = a.cfg().active_profile.clone();
        let before = a.cfg();
        a.virtual_set(
            &dest,
            Action::Proxy {
                proxy_id: "p2".into(),
            },
        )
        .unwrap();
        let after = a.cfg();
        assert_eq!(
            after.profile(&dest).unwrap().default_action,
            Action::Proxy {
                proxy_id: "p2".into()
            }
        );
        // the three rules were not touched: they still say "dest"
        assert_eq!(before.profiles[0].rules, after.profiles[0].rules);
        assert_eq!(after.profile_references(&dest), 3);
        // only a virtual profile can be repointed, and only at a final action
        assert!(a
            .virtual_set(&normal, Action::Direct)
            .unwrap_err()
            .to_string()
            .contains("not a virtual"));
        assert!(a
            .virtual_set(
                &dest,
                Action::Profile {
                    profile_id: "default".into()
                }
            )
            .is_err());
        assert!(
            a.virtual_set(
                &dest,
                Action::Proxy {
                    proxy_id: "nope".into()
                }
            )
            .is_err(),
            "validated like any change"
        );
        // it is a destination, not a mode: it cannot become the active profile
        assert!(a
            .profile_use(&dest)
            .unwrap_err()
            .to_string()
            .contains("destination"));
        // the destination cannot be deleted while rules point at it
        let e = a.profile_rm(&dest).unwrap_err().to_string();
        assert!(e.contains("3 rule(s)"), "{e}");
    }

    #[tokio::test]
    async fn dns_servers_and_records_are_checked_and_saved_in_one_form() {
        use crate::model::{DnsRecord, DnsServerRule};
        let a = app("dns-own-settings");
        let rec = |n: &str, ips: &[&str]| DnsRecord {
            name: n.into(),
            ips: ips.iter().map(|i| i.parse().unwrap()).collect(),
            enabled: true,
        };
        a.settings_set(SettingsPatch {
            dns_upstreams: Some(vec![
                "8.8.8.8:53".into(),
                " 1.1.1.1 ".into(),
                "8.8.8.8".into(),
                "9.9.9.9:5353".into(),
            ]),
            dns_records: Some(vec![rec("*.API.Kavenegar.com.", &["46.102.138.125"])]),
            dns_server_rules: Some(vec![DnsServerRule {
                domain: ".corp.test".into(),
                servers: vec!["10.0.0.53".into()],
                enabled: true,
            }]),
            ..Default::default()
        })
        .await
        .unwrap();
        let d = a.cfg().settings.dns.clone();
        assert_eq!(
            d.upstreams,
            vec!["8.8.8.8", "1.1.1.1", "9.9.9.9:5353"],
            "port 53 is implied, duplicates dropped"
        );
        assert_eq!(d.records[0].name, "api.kavenegar.com");
        assert_eq!(d.server_rules[0].domain, "corp.test");
        let st = a.status().dns;
        assert_eq!((st.records, st.server_rules, st.encrypt), (1, 1, true));

        let bad = |p: SettingsPatch| {
            let a = a.clone();
            async move { a.settings_set(p).await.unwrap_err().to_string() }
        };
        let e = bad(SettingsPatch {
            dns_upstreams: Some(vec!["dns.google".into()]),
            ..Default::default()
        })
        .await;
        assert!(e.contains("not an IP address"), "{e}");
        let e = bad(SettingsPatch {
            dns_records: Some(vec![rec("a b", &[])]),
            ..Default::default()
        })
        .await;
        assert!(e.contains("not a valid domain"), "{e}");
        let e = bad(SettingsPatch {
            dns_records: Some(vec![rec("x.test", &[]), rec("X.test", &[])]),
            ..Default::default()
        })
        .await;
        assert!(e.contains("listed twice"), "{e}");
        let e = bad(SettingsPatch {
            dns_records: Some(vec![rec("a.canary.gozargah.test", &["1.1.1.1"])]),
            ..Default::default()
        })
        .await;
        assert!(e.contains("reserved"), "{e}");
        let e = bad(SettingsPatch {
            dns_server_rules: Some(vec![DnsServerRule {
                domain: "x.test".into(),
                servers: vec![],
                enabled: true,
            }]),
            ..Default::default()
        })
        .await;
        assert!(e.contains("at least one server"), "{e}");
        assert_eq!(
            a.cfg().settings.dns.records.len(),
            1,
            "a refused change leaves the saved list as it was"
        );
    }

    #[test]
    fn status_returns_and_reports_dns_as_not_active_until_the_firewall_says_so() {
        let a = app("status-lock");
        let (tx, rx) = std::sync::mpsc::channel();
        let a2 = a.clone();
        std::thread::spawn(move || {
            let _ = tx.send(a2.status());
        });
        let st = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("status() must not block");
        assert!(st.dns.enabled, "the SETTING is on by default");
        assert!(
            !st.dns.active,
            "capture is off: nothing is intercepted, so it is not active"
        );
        // the setting alone never makes it active, even with a stale `features` value
        a.features.lock().unwrap().dns_redirect = true;
        assert!(
            !a.status().dns.active,
            "no verified firewall state: still not active"
        );
        *a.security.lock().unwrap() = Verified::Ok { at_ms: 1 };
        assert!(a.status().dns.active, "verified + redirect present: active");
        a.features.lock().unwrap().dns_redirect = false;
        assert!(
            !a.status().dns.active,
            "verified but the redirect is missing: not active"
        );
    }

    #[test]
    fn mutations_persist_and_invalid_ones_leave_everything_unchanged() {
        let a = app("mut");
        let pid = a.proxy_add(proxy("")).unwrap();
        assert!(pid.starts_with('p'));
        // a rule pointing to a missing proxy is refused and the config is untouched
        let err = a
            .rule_add(
                None,
                rule(
                    Action::Proxy {
                        proxy_id: "ghost".into(),
                    },
                    vec![],
                ),
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("unknown proxy"), "{err}");
        assert!(a.cfg().active().rules.is_empty());
        // good rule, priorities append
        let r1 = a
            .rule_add(
                None,
                rule(
                    Action::Proxy {
                        proxy_id: pid.clone(),
                    },
                    vec![Matcher::AppName {
                        name: "curl".into(),
                    }],
                ),
                None,
            )
            .unwrap();
        let r2 = a.rule_add(None, rule(Action::Block, vec![]), None).unwrap();
        let cfg = a.cfg();
        let rules = &cfg.active().rules;
        assert_eq!((rules[0].priority, rules[1].priority), (0, 1));
        assert_ne!(r1, r2);
        // a proxy in use cannot be removed
        assert!(a
            .proxy_rm(&pid)
            .unwrap_err()
            .to_string()
            .contains("used by"));
        a.rule_rm(&r1).unwrap();
        a.proxy_rm(&pid).unwrap();
        // reopening reads the same file
        let again = App::open(Store::new(a.store.path())).unwrap();
        assert_eq!(again.cfg().active().rules.len(), 1);
        assert!(again.cfg().proxies.is_empty());
    }

    #[test]
    fn profile_rules_and_decide_use_the_active_profile() {
        let a = app("prof");
        let pid = a.proxy_add(proxy("v2")).unwrap();
        a.profile_add(Profile {
            id: "strict".into(),
            kind: ProfileKind::Normal,
            name: "Strict".into(),
            color: None,
            rules: vec![],
            default_action: Action::Block,
        })
        .unwrap();
        let facts = ConnFacts {
            exe: Some("/usr/bin/x".into()),
            cmdline: None,
            proto: crate::model::Proto::Tcp,
            dst_ip: "8.8.8.8".parse().unwrap(),
            dst_port: 443,
            dst_domain: None,
        };
        assert_eq!(a.decide(&facts).action, Action::Direct);
        a.profile_use("strict").unwrap();
        assert_eq!(a.decide(&facts).action, Action::Block);
        assert!(a.profile_rm("strict").is_err()); // active
        a.profile_use("direct").unwrap();
        a.profile_rm("strict").unwrap();
        assert!(a.profile_use("strict").is_err());
        let _ = pid;
    }

    #[test]
    fn down_proxy_blocks_through_app_decide() {
        let a = app("down");
        a.proxy_add(proxy("v2")).unwrap();
        a.rule_add(
            None,
            rule(
                Action::Proxy {
                    proxy_id: "v2".into(),
                },
                vec![],
            ),
            None,
        )
        .unwrap();
        let facts = ConnFacts {
            exe: None,
            cmdline: None,
            proto: crate::model::Proto::Tcp,
            dst_ip: "8.8.8.8".parse().unwrap(),
            dst_port: 443,
            dst_domain: None,
        };
        assert_eq!(
            a.decide(&facts).action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
        a.report_proxy_failure("v2", "refused");
        assert_eq!(
            a.decide(&facts).action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        ); // degraded: still try
        a.report_proxy_failure("v2", "refused");
        assert_eq!(a.decide(&facts).action, Action::Block); // down: fail-closed
        a.report_proxy_success("v2");
        assert_eq!(
            a.decide(&facts).action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
    }

    #[test]
    fn broken_config_file_stops_startup_instead_of_being_replaced() {
        let d = std::env::temp_dir().join(format!("gozargah-app-broken-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("config.json"), "{ nope").unwrap();
        assert!(App::open(Store::new(d.join("config.json"))).is_err());
        assert_eq!(
            std::fs::read_to_string(d.join("config.json")).unwrap(),
            "{ nope"
        );
    }
}

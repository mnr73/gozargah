//! Pure data model: what is stored in `config.json`. Validation lives here, never in the UI.
//! `normalize` keeps old files loading (new fields get defaults); `validate` is the single gate before a config is used.

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub const SCHEMA: u32 = 1;
pub const MAX_NAME: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {msg}")]
pub struct ValidationError {
    pub path: String,
    pub msg: String,
}

fn bad(path: impl Into<String>, msg: impl Into<String>) -> ValidationError {
    ValidationError {
        path: path.into(),
        msg: msg.into(),
    }
}

// ------------------------------------------------------------------ proxies

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Socks5,
    Http,
    /// HTTP CONNECT over TLS to the proxy itself.
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpMode {
    /// Probe with UDP ASSOCIATE; unsupported => UDP for this proxy is dropped (never direct).
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Auth {
    pub user: String,
    pub pass: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proxy {
    pub id: String,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub auth: Option<Auth>,
    #[serde(default)]
    pub udp: UdpMode,
    #[serde(default)]
    pub color: Option<String>,
}

// ------------------------------------------------------------------ rules

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Proxy {
        proxy_id: String,
    },
    Direct,
    Block,
    /// Decide with ANOTHER profile's rules and default (SwitchyOmega's "result: a switch profile"). The chain is
    /// followed until a profile gives a final answer; a loop is a validation error, never a hang.
    Profile {
        profile_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Matcher {
    /// Executable path glob, e.g. `*/firefox*`.
    App {
        exe: String,
    },
    /// Executable file name glob (`firefox`), matched against the basename of the path.
    AppName {
        name: String,
    },
    /// Full command line glob.
    Cmdline {
        glob: String,
    },
    DomainExact {
        domain: String,
    },
    /// `example.com` matches `example.com` and `*.example.com`.
    DomainSuffix {
        suffix: String,
    },
    DomainKeyword {
        keyword: String,
    },
    DomainRegex {
        regex: String,
    },
    Ip {
        ip: IpAddr,
    },
    Cidr {
        cidr: IpNet,
    },
    Port {
        from: u16,
        to: u16,
    },
    Protocol {
        proto: Proto,
    },
    /// The process of a connection could not be identified (short-lived sockets, races).
    UnknownProcess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// ALL matchers must match (AND). An empty list matches everything.
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    pub action: Action,
    /// Unix seconds; the rule is ignored from this moment on.
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub note: Option<String>,
}

fn yes() -> bool {
    true
}

// ------------------------------------------------------------------ profiles + settings

/// What a profile is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    /// Rules + a default action.
    #[default]
    Normal,
    /// A named, switchable DESTINATION: no rules, only `default_action` (a proxy, direct or block). Rules and other
    /// profiles point at it with `Action::Profile`, so changing this one action re-routes everything that points
    /// at it, in one step (e.g. "everything that used proxy A now uses proxy B").
    Virtual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: ProfileKind,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// What happens when no rule matches.
    pub default_action: Action,
}

/// Which lookups are answered over DoH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsScope {
    /// Every lookup is encrypted (except those of programs on the bypass list: see `engine::dns_path`).
    #[default]
    All,
    /// Only lookups for names the rules would send through a proxy. Everything else is resolved by the system
    /// resolver, because that traffic leaves directly anyway. Saves the proxy from carrying DNS it does not need.
    Proxied,
}

/// Where DNS-over-HTTPS requests travel.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DnsRoute {
    /// The first configured proxy that is not down. With NO proxies configured: direct. With proxies configured
    /// but all down: the query FAILS (it never silently goes direct).
    #[default]
    Auto,
    Direct,
    Proxy {
        proxy_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitch {
    /// Stopping the daemon removes every rule (traffic flows normally).
    #[default]
    Off,
    /// Also blocks protocols that cannot be proxied (ICMP, SCTP, ...), and keeps the rules when the daemon is
    /// stopped by a signal, so the machine is cut off instead of leaking. `gzg disable` still removes everything.
    On,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    /// Answer DNS ourselves (all port-53 traffic is intercepted) and resolve it over DoH.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// A preset id (`cloudflare`, `google`, `quad9`, `adguard`) or `custom`.
    #[serde(default = "default_provider")]
    pub provider: String,
    /// Used when `provider` is `custom`: `https://host[:port]/path`.
    #[serde(default)]
    pub custom_url: Option<String>,
    /// Addresses of the custom server, used for direct connections (a proxy resolves the name itself).
    #[serde(default)]
    pub custom_bootstrap: Vec<IpAddr>,
    #[serde(default)]
    pub route: DnsRoute,
    /// Which lookups are encrypted. Defaults to `all`, so an upgrade never weakens an existing setup.
    #[serde(default)]
    pub scope: DnsScope,
    /// When DoH fails, forward the query in clear text to the resolver the app asked. OFF by default: a DoH
    /// failure is a SERVFAIL, never a silent downgrade. Every fallback is counted and shown.
    #[serde(default)]
    pub fallback_plain: bool,
    /// The last step when everything before it failed: ask the system's own resolver (`/etc/resolv.conf`). OFF by
    /// default and separate from `fallback_plain`, so each step down the chain is its own decision. Like the plain
    /// step, every answer it gives is counted and labelled as not encrypted.
    #[serde(default)]
    pub fallback_system: bool,
    /// Drop DNS-over-TLS / QUIC (port 853) so apps cannot reach an unmanaged encrypted resolver.
    #[serde(default = "yes")]
    pub block_dot: bool,
    /// Drop HTTPS to well-known public DoH resolver addresses, so browsers fall back to the system resolver.
    #[serde(default)]
    pub block_known_doh: bool,
    /// Extra CA bundle (PEM) trusted for the DoH server, on top of the system store. For private servers and tests.
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default = "default_cache")]
    pub cache_size: usize,
    /// Local port of the internal resolver (127.0.0.1, UDP and TCP). Port 53 traffic is redirected here.
    #[serde(default = "default_dns_port")]
    pub port: u16,
    /// Encrypt lookups over DoH (the default). Off: Gozargah still answers every lookup itself, but asks the plain
    /// `upstreams` (or, when there are none, the resolver the program asked). Nothing is encrypted then, and the
    /// status and the log say so.
    #[serde(default = "yes")]
    pub encrypt: bool,
    /// Plain DNS servers for lookups that are not encrypted: `ip` or `ip:port` (`[v6]:port`). Tried together, the
    /// first listed one first. They are reached directly, never through a proxy.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Fixed answers for a name and everything under it (dnsmasq `address=/name/ip`). Checked first.
    #[serde(default)]
    pub records: Vec<DnsRecord>,
    /// A different set of plain servers for one domain and everything under it (dnsmasq `server=/domain/ip`).
    #[serde(default)]
    pub server_rules: Vec<DnsServerRule>,
}

/// A name that Gozargah answers by itself, whatever the internet says. The name covers its sub-domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    /// Addresses to give. Empty: the name does not exist (NXDOMAIN), which is how a name is blocked.
    #[serde(default)]
    pub ips: Vec<IpAddr>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

/// Ask these plain servers, not the usual path, for one domain (and its sub-domains).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServerRule {
    pub domain: String,
    /// `ip` or `ip:port`.
    pub servers: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl DnsSettings {
    /// The record that answers `name` (lower-case, no trailing dot): the most specific enabled one wins.
    pub fn record_for(&self, name: &str) -> Option<&DnsRecord> {
        self.records
            .iter()
            .filter(|r| r.enabled && dns_covers(&r.name, name))
            .max_by_key(|r| r.name.len())
    }

    /// The per-domain server rule for `name`: the most specific enabled one wins.
    pub fn server_rule_for(&self, name: &str) -> Option<&DnsServerRule> {
        self.server_rules
            .iter()
            .filter(|r| r.enabled && dns_covers(&r.domain, name))
            .max_by_key(|r| r.domain.len())
    }
}

/// Parse `1.2.3.4`, `1.2.3.4:5353`, `::1` or `[::1]:5353` as a DNS server address (port 53 when absent).
pub fn parse_upstream(v: &str) -> Option<std::net::SocketAddr> {
    let v = v.trim();
    if let Ok(sa) = v.parse::<std::net::SocketAddr>() {
        return (sa.port() != 0).then_some(sa);
    }
    v.parse::<IpAddr>()
        .ok()
        .map(|ip| std::net::SocketAddr::new(ip, 53))
}

/// Lower-case a DNS name pattern and strip what dnsmasq users write around it (`*.`, leading and trailing dots).
/// `None` when it is not a valid name.
pub fn clean_dns_name(v: &str) -> Option<String> {
    let v = v.trim().trim_start_matches("*.").trim_matches('.');
    let v = v.to_ascii_lowercase();
    let ok = !v.is_empty()
        && v.len() <= 253
        && v.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    ok.then_some(v)
}

/// Does `pattern` (already cleaned) cover `name` (lower-case, no trailing dot)? The name itself and anything under it.
pub fn dns_covers(pattern: &str, name: &str) -> bool {
    name == pattern
        || (name.len() > pattern.len()
            && name.ends_with(pattern)
            && name.as_bytes()[name.len() - pattern.len() - 1] == b'.')
}

fn default_dns_port() -> u16 {
    7891
}

fn default_provider() -> String {
    "cloudflare".into()
}
fn default_cache() -> usize {
    4096
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: default_provider(),
            custom_url: None,
            custom_bootstrap: vec![],
            route: DnsRoute::Auto,
            scope: DnsScope::All,
            fallback_plain: false,
            fallback_system: false,
            block_dot: true,
            block_known_doh: false,
            ca_file: None,
            cache_size: default_cache(),
            port: default_dns_port(),
            encrypt: true,
            upstreams: vec![],
            records: vec![],
            server_rules: vec![],
        }
    }
}

/// How the traffic of containers is brought to the relay (only used while `capture_containers` is on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerMode {
    /// TPROXY in `prerouting`: TCP and UDP keep their original destination. Does NOT work while the kernel sends
    /// bridged packets through iptables (`net.bridge.bridge-nf-call-iptables=1`, which Docker setups usually have):
    /// the connection never reaches the relay. Then the rule is not installed and the status says why.
    #[default]
    Tproxy,
    /// nat REDIRECT of TCP only. Works with `br_netfilter`. UDP of containers (DNS to an outside resolver, NTP, QUIC)
    /// is NOT captured and goes out the normal way.
    Redirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    #[default]
    Block,
    /// Leave IPv6 alone (traffic is NOT captured and bypasses rules). Shown as such in status.
    Pass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Capture is applied only while this is true. A fresh install starts disabled: nothing changes
    /// on the system until the user explicitly enables Gozargah.
    #[serde(default)]
    pub enabled: bool,
    /// What happens to IPv6 while capture is enabled. The relay is IPv4-only for now, so `Block`
    /// is the safe default: otherwise IPv6 traffic would silently bypass every rule.
    #[serde(default)]
    pub ipv6: Ipv6Mode,
    #[serde(default)]
    pub dns: DnsSettings,
    #[serde(default)]
    pub kill_switch: KillSwitch,
    /// Name the DNS leak test resolves end-to-end through DoH.
    #[serde(default = "default_leak_name")]
    pub leak_dns_name: String,
    /// `[addr]:port` the IPv6 leak test tries to reach. It must be a stable public IPv6 endpoint.
    #[serde(default = "default_v6_target")]
    pub leak_v6_target: String,
    /// TPROXY listener port (TCP and UDP).
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    /// Send private/LAN ranges direct without asking the rules.
    #[serde(default = "yes")]
    pub lan_bypass: bool,
    /// EXPERIMENTAL. Also capture the traffic of containers (Docker, Podman: anything that reaches this machine over
    /// a bridge). Off by default: it changes how packets of other network namespaces are routed.
    #[serde(default)]
    pub capture_containers: bool,
    /// How container traffic reaches the relay. See [`ContainerMode`].
    #[serde(default)]
    pub container_mode: ContainerMode,
    /// Processes whose traffic is never captured (e.g. the v2rayN/sing-box core): exe globs.
    /// Needed to avoid routing loops; matched by executable, NOT by uid.
    #[serde(default)]
    pub bypass_exes: Vec<String>,
    /// Keep this many connections in the in-memory table.
    #[serde(default = "default_conn_log")]
    pub conn_log_size: usize,
    /// How often upstream proxies are probed, seconds.
    #[serde(default = "default_health_secs")]
    pub health_interval_secs: u64,
    /// URL (host:port/path over plain HTTP) used by health probes to learn the exit IP.
    #[serde(default = "default_probe")]
    pub probe_target: String,
}

fn default_leak_name() -> String {
    "example.com".into()
}
fn default_v6_target() -> String {
    "[2001:4860:4860::8888]:53".into()
}
fn default_listen_port() -> u16 {
    7890
}
fn default_conn_log() -> usize {
    5000
}
fn default_health_secs() -> u64 {
    30
}
fn default_probe() -> String {
    "ifconfig.me:80/ip".into()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv6: Ipv6Mode::Block,
            dns: DnsSettings::default(),
            kill_switch: KillSwitch::Off,
            leak_dns_name: default_leak_name(),
            leak_v6_target: default_v6_target(),
            listen_port: default_listen_port(),
            lan_bypass: true,
            capture_containers: false,
            container_mode: ContainerMode::default(),
            bypass_exes: vec![],
            conn_log_size: default_conn_log(),
            health_interval_secs: default_health_secs(),
            probe_target: default_probe(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub schema: u32,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    pub profiles: Vec<Profile>,
    pub active_profile: String,
    #[serde(default)]
    pub settings: Settings,
}

impl Default for Config {
    /// A fresh install is closed on purpose: no proxies, default action Block would cut the user off,
    /// so the first profile is "Direct" and nothing is captured differently until the user adds a proxy.
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            proxies: vec![],
            profiles: vec![Profile {
                id: "direct".into(),
                kind: ProfileKind::Normal,
                name: "Direct".into(),
                color: Some("#4cc38a".into()),
                rules: vec![],
                default_action: Action::Direct,
            }],
            active_profile: "direct".into(),
            settings: Settings::default(),
        }
    }
}

impl Config {
    pub fn proxy(&self, id: &str) -> Option<&Proxy> {
        self.proxies.iter().find(|p| p.id == id)
    }
    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
    pub fn active(&self) -> &Profile {
        self.profile(&self.active_profile)
            .expect("validated config always has its active profile")
    }

    /// Fill what an older file may lack and drop nothing. Currently only the schema number.
    pub fn normalize(mut self) -> Self {
        if self.schema == 0 {
            self.schema = SCHEMA;
        }
        self
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema > SCHEMA {
            return Err(bad(
                "schema",
                format!(
                    "file schema {} is newer than supported {SCHEMA}",
                    self.schema
                ),
            ));
        }
        let mut ids = HashSet::new();
        for (i, p) in self.proxies.iter().enumerate() {
            let at = format!("proxies[{i}]");
            check_id(&p.id, &format!("{at}.id"))?;
            if !ids.insert(&p.id) {
                return Err(bad(
                    format!("{at}.id"),
                    format!("duplicate proxy id {:?}", p.id),
                ));
            }
            check_name(&p.name, &format!("{at}.name"))?;
            if p.host.trim().is_empty() || p.host.contains(char::is_whitespace) {
                return Err(bad(format!("{at}.host"), "empty or contains spaces"));
            }
            if p.port == 0 {
                return Err(bad(format!("{at}.port"), "must be 1..65535"));
            }
            if p.kind == ProxyKind::Socks5
                && p.auth
                    .as_ref()
                    .is_some_and(|a| a.user.len() > 255 || a.pass.len() > 255)
            {
                return Err(bad(
                    format!("{at}.auth"),
                    "SOCKS5 user/pass are limited to 255 bytes",
                ));
            }
        }
        if self.profiles.is_empty() {
            return Err(bad("profiles", "at least one profile is required"));
        }
        let mut pids = HashSet::new();
        for (i, pr) in self.profiles.iter().enumerate() {
            let at = format!("profiles[{i}]");
            check_id(&pr.id, &format!("{at}.id"))?;
            if !pids.insert(&pr.id) {
                return Err(bad(
                    format!("{at}.id"),
                    format!("duplicate profile id {:?}", pr.id),
                ));
            }
            check_name(&pr.name, &format!("{at}.name"))?;
            self.check_action(&pr.default_action, &format!("{at}.default_action"))?;
            if pr.kind == ProfileKind::Virtual {
                if !pr.rules.is_empty() {
                    return Err(bad(
                        format!("{at}.rules"),
                        "a virtual profile has no rules: it is only a switchable destination",
                    ));
                }
                if matches!(pr.default_action, Action::Profile { .. }) {
                    return Err(bad(
                        format!("{at}.default_action"),
                        "a virtual profile points at a proxy, direct or block, not at another profile",
                    ));
                }
            }
            let mut rids = HashSet::new();
            for (j, r) in pr.rules.iter().enumerate() {
                let rat = format!("{at}.rules[{j}]");
                check_id(&r.id, &format!("{rat}.id"))?;
                if !rids.insert(&r.id) {
                    return Err(bad(
                        format!("{rat}.id"),
                        format!("duplicate rule id {:?}", r.id),
                    ));
                }
                self.check_action(&r.action, &format!("{rat}.action"))?;
                for (k, m) in r.matchers.iter().enumerate() {
                    check_matcher(m, &format!("{rat}.matchers[{k}]"))?;
                }
            }
        }
        if let Some(path) = self.profile_cycle() {
            let names: Vec<String> = path
                .iter()
                .map(|id| {
                    self.profile(id)
                        .map_or(id.clone(), |p| format!("{:?}", p.name))
                })
                .collect();
            return Err(bad(
                "profiles",
                format!("profiles lead back to themselves: {}", names.join(" -> ")),
            ));
        }
        if !pids.contains(&self.active_profile) {
            return Err(bad(
                "active_profile",
                format!("no profile {:?}", self.active_profile),
            ));
        }
        let s = &self.settings;
        if s.listen_port == 0 {
            return Err(bad("settings.listen_port", "must be 1..65535"));
        }
        if !(100..=1_000_000).contains(&s.conn_log_size) {
            return Err(bad("settings.conn_log_size", "must be 100..1000000"));
        }
        if !(5..=3600).contains(&s.health_interval_secs) {
            return Err(bad("settings.health_interval_secs", "must be 5..3600"));
        }
        let d = &s.dns;
        if crate::doh::server_for(d).is_err() {
            return Err(bad(
                "settings.dns.provider",
                crate::doh::server_for(d).err().unwrap_or_default(),
            ));
        }
        if let DnsRoute::Proxy { proxy_id } = &d.route {
            if self.proxy(proxy_id).is_none() {
                return Err(bad(
                    "settings.dns.route",
                    format!("unknown proxy {proxy_id:?}"),
                ));
            }
        }
        if d.port == 0 || d.port == s.listen_port || d.port == 53 {
            return Err(bad(
                "settings.dns.port",
                "must be 1..65535, not 53 and different from listen_port",
            ));
        }
        if s.kill_switch == KillSwitch::On && s.ipv6 != Ipv6Mode::Block {
            return Err(bad(
                "settings.kill_switch",
                "the kill switch requires ipv6 = block (IPv6 is not captured)",
            ));
        }
        if !(16..=100_000).contains(&d.cache_size) {
            return Err(bad("settings.dns.cache_size", "must be 16..100000"));
        }
        if d.ca_file.as_deref().is_some_and(|f| f.trim().is_empty()) {
            return Err(bad("settings.dns.ca_file", "empty path"));
        }
        Ok(())
    }

    fn check_action(&self, a: &Action, at: &str) -> Result<(), ValidationError> {
        match a {
            Action::Proxy { proxy_id } if self.proxy(proxy_id).is_none() => {
                Err(bad(at, format!("unknown proxy {proxy_id:?}")))
            }
            Action::Profile { profile_id } if self.profile(profile_id).is_none() => {
                Err(bad(at, format!("unknown profile {profile_id:?}")))
            }
            _ => Ok(()),
        }
    }

    /// How many rules and default actions point at profile `id` through `Action::Profile`.
    pub fn profile_references(&self, id: &str) -> usize {
        let hit = |a: &Action| matches!(a, Action::Profile { profile_id } if profile_id == id);
        self.profiles
            .iter()
            .map(|p| {
                p.rules.iter().filter(|r| hit(&r.action)).count()
                    + usize::from(hit(&p.default_action))
            })
            .sum()
    }

    /// A profile that leads back to itself through `Action::Profile` links, or `None`. The path is returned so the
    /// message can name it ("a -> b -> a").
    pub fn profile_cycle(&self) -> Option<Vec<String>> {
        fn visit<'a>(
            c: &'a Config,
            id: &'a str,
            stack: &mut Vec<&'a str>,
            done: &mut HashSet<&'a str>,
        ) -> Option<Vec<String>> {
            if let Some(i) = stack.iter().position(|s| *s == id) {
                let mut path: Vec<String> = stack[i..].iter().map(|s| s.to_string()).collect();
                path.push(id.to_string());
                return Some(path);
            }
            if done.contains(id) {
                return None;
            }
            let p = c.profile(id)?;
            stack.push(id);
            let targets = p
                .rules
                .iter()
                .map(|r| &r.action)
                .chain(std::iter::once(&p.default_action))
                .filter_map(|a| match a {
                    Action::Profile { profile_id } => Some(profile_id.as_str()),
                    _ => None,
                });
            for t in targets {
                if let Some(found) = visit(c, t, stack, done) {
                    return Some(found);
                }
            }
            stack.pop();
            done.insert(id);
            None
        }
        let mut done = HashSet::new();
        self.profiles
            .iter()
            .find_map(|p| visit(self, &p.id, &mut Vec::new(), &mut done))
    }
}

fn check_id(id: &str, at: &str) -> Result<(), ValidationError> {
    let ok = !id.is_empty()
        && id.len() <= 48
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(bad(at, "ids are 1..48 chars of [A-Za-z0-9_-]"))
    }
}

fn check_name(n: &str, at: &str) -> Result<(), ValidationError> {
    if n.trim().is_empty() || n.chars().count() > MAX_NAME {
        Err(bad(at, format!("name must be 1..{MAX_NAME} characters")))
    } else {
        Ok(())
    }
}

fn check_matcher(m: &Matcher, at: &str) -> Result<(), ValidationError> {
    let nonempty = |s: &str, what: &str| {
        if s.trim().is_empty() {
            Err(bad(at, format!("{what} is empty")))
        } else {
            Ok(())
        }
    };
    match m {
        Matcher::App { exe } => nonempty(exe, "exe"),
        Matcher::AppName { name } => nonempty(name, "name"),
        Matcher::Cmdline { glob } => nonempty(glob, "glob"),
        Matcher::DomainExact { domain } => nonempty(domain, "domain"),
        Matcher::DomainSuffix { suffix } => nonempty(suffix, "suffix"),
        Matcher::DomainKeyword { keyword } => nonempty(keyword, "keyword"),
        Matcher::DomainRegex { regex } => regex::Regex::new(regex)
            .map(|_| ())
            .map_err(|e| bad(at, format!("bad regex: {e}"))),
        Matcher::Port { from, to } => {
            if *from == 0 || from > to {
                Err(bad(at, "port range must satisfy 1 <= from <= to"))
            } else {
                Ok(())
            }
        }
        Matcher::Ip { .. }
        | Matcher::Cidr { .. }
        | Matcher::Protocol { .. }
        | Matcher::UnknownProcess => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_proxy() -> Config {
        let mut c = Config::default();
        c.proxies.push(Proxy {
            id: "v2".into(),
            name: "v2rayN".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        });
        c
    }

    #[test]
    fn default_config_is_valid_and_open() {
        let c = Config::default();
        c.validate().unwrap();
        assert_eq!(c.active().default_action, Action::Direct);
    }

    #[test]
    fn round_trip_json_is_stable() {
        let mut c = cfg_with_proxy();
        c.profiles[0].rules.push(Rule {
            id: "r1".into(),
            priority: 5,
            group: Some("dev".into()),
            enabled: true,
            matchers: vec![
                Matcher::App {
                    exe: "*/curl".into(),
                },
                Matcher::Cidr {
                    cidr: "10.0.0.0/8".parse().unwrap(),
                },
                Matcher::Port { from: 80, to: 443 },
            ],
            action: Action::Proxy {
                proxy_id: "v2".into(),
            },
            expires_at: Some(1_900_000_000),
            note: None,
        });
        c.validate().unwrap();
        let s = serde_json::to_string_pretty(&c).unwrap();
        let back: Config = serde_json::from_str(&s).unwrap();
        assert_eq!(c, back);
        assert!(s.contains(r#""type": "cidr""#));
    }

    #[test]
    fn old_files_without_new_fields_still_load() {
        let json = r#"{"schema":1,"profiles":[{"id":"p","name":"P","default_action":{"type":"direct"}}],"active_profile":"p"}"#;
        let c: Config = serde_json::from_str(json).unwrap();
        c.validate().unwrap();
        assert!(c.settings.lan_bypass);
        assert_eq!(c.settings.listen_port, 7890);
    }

    #[test]
    fn rejects_unknown_proxy_and_duplicates_and_bad_input() {
        let mut c = cfg_with_proxy();
        c.profiles[0].default_action = Action::Proxy {
            proxy_id: "nope".into(),
        };
        assert!(c.validate().unwrap_err().path.ends_with("default_action"));

        let mut c = cfg_with_proxy();
        c.proxies.push(c.proxies[0].clone());
        assert!(c.validate().unwrap_err().msg.contains("duplicate"));

        let mut c = cfg_with_proxy();
        c.proxies[0].port = 0;
        assert!(c.validate().is_err());

        let mut c = cfg_with_proxy();
        c.proxies[0].host = "a b".into();
        assert!(c.validate().is_err());

        let c = Config {
            active_profile: "ghost".into(),
            ..Config::default()
        };
        assert_eq!(c.validate().unwrap_err().path, "active_profile");

        let mut c = Config::default();
        c.profiles[0].rules.push(Rule {
            id: "r".into(),
            priority: 0,
            group: None,
            enabled: true,
            matchers: vec![Matcher::DomainRegex { regex: "(".into() }],
            action: Action::Block,
            expires_at: None,
            note: None,
        });
        assert!(c.validate().unwrap_err().msg.contains("regex"));

        let mut c = Config::default();
        c.profiles[0].rules.push(Rule {
            id: "r".into(),
            priority: 0,
            group: None,
            enabled: true,
            matchers: vec![Matcher::Port { from: 90, to: 80 }],
            action: Action::Block,
            expires_at: None,
            note: None,
        });
        assert!(c.validate().is_err());
    }

    #[test]
    fn newer_schema_is_refused_not_downgraded() {
        let c = Config {
            schema: SCHEMA + 1,
            ..Config::default()
        };
        assert!(c.validate().unwrap_err().msg.contains("newer"));
    }

    #[test]
    fn ids_are_restricted() {
        assert!(check_id("a-b_1", "x").is_ok());
        assert!(check_id("a b", "x").is_err());
        assert!(check_id("", "x").is_err());
        assert!(check_id("اب", "x").is_err());
    }

    #[test]
    fn dns_names_and_servers_are_read_the_way_dnsmasq_users_write_them() {
        assert_eq!(clean_dns_name("*.Example.COM."), Some("example.com".into()));
        assert_eq!(clean_dns_name(" .corp.test "), Some("corp.test".into()));
        for bad in [
            "",
            "a..b",
            "-a.test",
            "a_b c.test",
            "a/b.test",
            &"x".repeat(64),
        ] {
            assert_eq!(clean_dns_name(bad), None, "{bad:?}");
        }
        assert!(dns_covers("a.test", "a.test") && dns_covers("a.test", "x.y.a.test"));
        assert!(!dns_covers("a.test", "ba.test") && !dns_covers("a.test", "a.test.evil"));
        assert_eq!(
            parse_upstream("8.8.8.8"),
            Some("8.8.8.8:53".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("8.8.8.8:5353"),
            Some("8.8.8.8:5353".parse().unwrap())
        );
        assert_eq!(parse_upstream("::1"), Some("[::1]:53".parse().unwrap()));
        assert_eq!(
            parse_upstream("[::1]:5353"),
            Some("[::1]:5353".parse().unwrap())
        );
        for bad in ["", "dns.google", "8.8.8.8:0", "8.8.8.8:x", "1.2.3"] {
            assert_eq!(parse_upstream(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_old_config_without_the_new_dns_fields_still_loads_with_encryption_on() {
        let d: DnsSettings = serde_json::from_str("{}").unwrap();
        assert!(d.encrypt, "an upgrade must never switch encryption off");
        assert!(d.upstreams.is_empty() && d.records.is_empty() && d.server_rules.is_empty());
    }
}

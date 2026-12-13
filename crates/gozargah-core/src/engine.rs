//! Pure rule engine: (profile, connection facts) -> decision + a human-readable trace.
//! The trace is what the UI shows as "Why this decision"; it is built here so UI never re-derives it.
//! Order: LAN bypass -> rules by ascending `priority` (ties keep file order, first match wins) -> default action.
//! Health overlay: a Proxy action whose proxy is down becomes Block (fail-closed), never Direct.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::glob::glob_match;
use crate::model::{Action, Config, DnsScope, Matcher, Profile, Proto, Rule};

/// Facts about one connection. `exe`/`cmdline` are `None` when the process could not be identified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnFacts {
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub proto: Proto,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// From our DNS map or SNI sniffing. `None` when unknown.
    pub dst_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum TraceStep {
    /// Process is on the bypass list (e.g. the proxy core itself): always direct, rules are not consulted.
    Bypass {
        glob: String,
    },
    LanBypass {
        cidr: String,
    },
    RuleMatched {
        rule_id: String,
        priority: i32,
    },
    RuleSkipped {
        rule_id: String,
        why: String,
    },
    DefaultAction,
    /// A rule (or a default) sent the decision to another profile.
    EnterProfile {
        profile_id: String,
        name: String,
    },
    /// The chosen proxy is down, so the connection is blocked instead of going direct.
    ProxyDown {
        proxy_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    pub rule_id: Option<String>,
    pub trace: Vec<TraceStep>,
}

const LAN: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
];

fn lan_cidr(ip: IpAddr) -> Option<&'static str> {
    LAN.iter()
        .copied()
        .find(|c| c.parse::<IpNet>().is_ok_and(|n| n.contains(&ip)))
}

pub struct Context<'a> {
    pub cfg: &'a Config,
    pub now_unix: u64,
    /// Proxies currently considered down.
    pub down: &'a HashSet<String>,
}

/// How many profile-to-profile hops are followed. `Config::validate` rejects loops, so this only protects against a
/// config that bypassed validation.
const MAX_PROFILE_HOPS: usize = 16;

pub fn decide(ctx: &Context, c: &ConnFacts) -> Decision {
    let mut trace = Vec::new();

    // the bypass list and the LAN rule come before ANY profile, once
    if let Some(exe) = c.exe.as_deref() {
        if let Some(g) = ctx
            .cfg
            .settings
            .bypass_exes
            .iter()
            .find(|g| glob_match(g, exe))
        {
            trace.push(TraceStep::Bypass { glob: g.clone() });
            return Decision {
                action: Action::Direct,
                rule_id: None,
                trace,
            };
        }
    }
    if ctx.cfg.settings.lan_bypass {
        if let Some(cidr) = lan_cidr(c.dst_ip) {
            trace.push(TraceStep::LanBypass { cidr: cidr.into() });
            return Decision {
                action: Action::Direct,
                rule_id: None,
                trace,
            };
        }
    }

    let mut profile = ctx.cfg.active();
    let mut re_cache: HashMap<&str, Option<Regex>> = HashMap::new();
    // the LAST rule that actually matched along the chain: a rule that hands off to a virtual destination (which has
    // no rules, only an action) is still the rule the user will look for in "why"
    let mut decided_by: Option<String> = None;
    for _ in 0..MAX_PROFILE_HOPS {
        let (action, rule_id) = pick_in(ctx, c, profile, &mut trace, &mut re_cache);
        if rule_id.is_some() {
            decided_by = rule_id;
        }
        match action {
            Action::Profile { profile_id } => match ctx.cfg.profile(&profile_id) {
                Some(next) => {
                    trace.push(TraceStep::EnterProfile {
                        profile_id: next.id.clone(),
                        name: next.name.clone(),
                    });
                    profile = next;
                }
                None => break,
            },
            other => return finish(ctx, other, decided_by, trace),
        }
    }
    // a broken link or too many hops: never guess, never send direct
    Decision {
        action: Action::Block,
        rule_id: None,
        trace,
    }
}

/// The first matching rule of ONE profile (by priority), or its default action.
fn pick_in<'a>(
    ctx: &Context,
    c: &ConnFacts,
    profile: &'a Profile,
    trace: &mut Vec<TraceStep>,
    re_cache: &mut HashMap<&'a str, Option<Regex>>,
) -> (Action, Option<String>) {
    let mut ordered: Vec<&Rule> = profile.rules.iter().collect();
    ordered.sort_by_key(|r| r.priority); // stable: equal priorities keep file order
    for r in ordered {
        if !r.enabled {
            continue;
        }
        if r.expires_at.is_some_and(|e| ctx.now_unix >= e) {
            trace.push(TraceStep::RuleSkipped {
                rule_id: r.id.clone(),
                why: "expired".into(),
            });
            continue;
        }
        if r.matchers.iter().all(|m| matches(m, c, re_cache)) {
            trace.push(TraceStep::RuleMatched {
                rule_id: r.id.clone(),
                priority: r.priority,
            });
            return (r.action.clone(), Some(r.id.clone()));
        }
    }
    trace.push(TraceStep::DefaultAction);
    (profile.default_action.clone(), None)
}

fn finish(
    ctx: &Context,
    action: Action,
    rule_id: Option<String>,
    mut trace: Vec<TraceStep>,
) -> Decision {
    if let Action::Proxy { proxy_id } = &action {
        if ctx.down.contains(proxy_id) {
            trace.push(TraceStep::ProxyDown {
                proxy_id: proxy_id.clone(),
            });
            return Decision {
                action: Action::Block,
                rule_id,
                trace,
            };
        }
    }
    Decision {
        action,
        rule_id,
        trace,
    }
}

fn matches<'a>(
    m: &'a Matcher,
    c: &ConnFacts,
    re_cache: &mut HashMap<&'a str, Option<Regex>>,
) -> bool {
    match m {
        Matcher::App { exe } => c.exe.as_deref().is_some_and(|e| glob_match(exe, e)),
        Matcher::AppName { name } => c
            .exe
            .as_deref()
            .is_some_and(|e| glob_match(name, e.rsplit('/').next().unwrap_or(e))),
        Matcher::Cmdline { glob } => c.cmdline.as_deref().is_some_and(|l| glob_match(glob, l)),
        Matcher::DomainExact { domain } => c
            .dst_domain
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case(domain)),
        Matcher::DomainSuffix { suffix } => c.dst_domain.as_deref().is_some_and(|d| {
            let (d, s) = (
                d.to_ascii_lowercase(),
                suffix
                    .trim_start_matches("*.")
                    .trim_start_matches('.')
                    .to_ascii_lowercase(),
            );
            d == s || d.ends_with(&format!(".{s}"))
        }),
        Matcher::DomainKeyword { keyword } => c.dst_domain.as_deref().is_some_and(|d| {
            d.to_ascii_lowercase()
                .contains(&keyword.to_ascii_lowercase())
        }),
        Matcher::DomainRegex { regex } => {
            let re = re_cache
                .entry(regex.as_str())
                .or_insert_with(|| Regex::new(regex).ok());
            re.as_ref()
                .zip(c.dst_domain.as_deref())
                .is_some_and(|(re, d)| re.is_match(d))
        }
        Matcher::Ip { ip } => *ip == c.dst_ip,
        Matcher::Cidr { cidr } => cidr.contains(&c.dst_ip),
        Matcher::Port { from, to } => (*from..=*to).contains(&c.dst_port),
        Matcher::Protocol { proto } => *proto == c.proto,
        Matcher::UnknownProcess => c.exe.is_none(),
    }
}

/// How one DNS lookup is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsPath {
    /// Over DoH, through the configured route.
    Encrypt,
    /// By the system resolver, outside the encrypted scope.
    Direct(DirectWhy),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectWhy {
    /// The asking program is on the bypass list (the proxy core itself). Always direct, whatever the scope:
    /// its lookups find the proxy server, so sending them through that same proxy can never succeed.
    Bypass,
    /// Scope is "proxied only" and no rule would send this name through a proxy.
    NotProxied,
    /// Encryption is switched off (`dns.encrypt`): Gozargah answers every lookup itself, in plain text.
    Disabled,
}

/// System resolver daemons ask on behalf of the programs that use them (`/etc/resolv.conf` points at 127.0.0.53 or
/// similar), so the socket we see belongs to the daemon, not to the program the user wrote a rule about.
pub fn is_resolver_daemon(exe: &str) -> bool {
    let base = exe.rsplit('/').next().unwrap_or(exe);
    matches!(
        base,
        "systemd-resolved"
            | "dnsmasq"
            | "unbound"
            | "named"
            | "nscd"
            | "resolvconf"
            | "NetworkManager"
            | "dnscrypt-proxy"
    )
}

/// Decide how to answer a lookup of `name` asked by the program `exe`.
///
/// When a name is asked, the destination address, port and protocol of the connection that will follow are not
/// known yet, so matchers on those are "maybe". The answer is `Encrypt` unless it is certain that no proxy rule can
/// apply: a rule that MAY match and proxies keeps the lookup encrypted, so the scope can only ever be too wide,
/// never too narrow.
pub fn dns_path(
    cfg: &Config,
    now_unix: u64,
    exe: Option<&str>,
    cmdline: Option<&str>,
    name: &str,
) -> DnsPath {
    if let Some(exe) = exe {
        if cfg.settings.bypass_exes.iter().any(|g| glob_match(g, exe)) {
            return DnsPath::Direct(DirectWhy::Bypass);
        }
    }
    if !cfg.settings.dns.encrypt {
        return DnsPath::Direct(DirectWhy::Disabled);
    }
    if cfg.settings.dns.scope == DnsScope::All {
        return DnsPath::Encrypt;
    }
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    // behind a resolver daemon the real asker is unknown: app rules then "may" match, which keeps the lookup encrypted
    let (exe, cmdline) = match exe {
        Some(e) if is_resolver_daemon(e) => (None, None),
        other => (other, cmdline),
    };
    let profile = cfg.active();
    let mut ordered: Vec<&Rule> = profile.rules.iter().collect();
    ordered.sort_by_key(|r| r.priority);
    let mut re_cache: HashMap<&str, Option<Regex>> = HashMap::new();
    let mut maybe_proxy = false;
    let verdict = |a: &Action, maybe_proxy: bool| {
        if matches!(a, Action::Proxy { .. }) || maybe_proxy {
            DnsPath::Encrypt
        } else {
            DnsPath::Direct(DirectWhy::NotProxied)
        }
    };
    for r in ordered {
        if !r.enabled || r.expires_at.is_some_and(|e| now_unix >= e) {
            continue;
        }
        let mut certain = true;
        let mut excluded = false;
        for m in &r.matchers {
            match matches_early(m, exe, cmdline, &name, &mut re_cache) {
                Some(false) => {
                    excluded = true;
                    break;
                }
                Some(true) => {}
                None => certain = false,
            }
        }
        if excluded {
            continue;
        }
        if certain {
            return verdict(&r.action, maybe_proxy);
        }
        maybe_proxy |= matches!(r.action, Action::Proxy { .. });
    }
    verdict(&profile.default_action, maybe_proxy)
}

/// A matcher judged with what is known when a name is asked: `None` means "depends on the connection that follows".
fn matches_early<'a>(
    m: &'a Matcher,
    exe: Option<&str>,
    cmdline: Option<&str>,
    name: &str,
    re_cache: &mut HashMap<&'a str, Option<Regex>>,
) -> Option<bool> {
    // a program that could not be identified might match any app rule: stay on the encrypted side
    let known = |hit: fn(&str, &str) -> bool, pat: &str, v: Option<&str>| v.map(|v| hit(pat, v));
    match m {
        Matcher::App { exe: pat } => known(glob_match, pat, exe),
        Matcher::AppName { name: pat } => {
            exe.map(|e| glob_match(pat, e.rsplit('/').next().unwrap_or(e)))
        }
        Matcher::Cmdline { glob } => known(glob_match, glob, cmdline),
        // "unknown" is exactly what we cannot tell behind a resolver daemon, so it never excludes a rule
        Matcher::UnknownProcess => exe.is_some().then_some(false),
        Matcher::Ip { .. }
        | Matcher::Cidr { .. }
        | Matcher::Port { .. }
        | Matcher::Protocol { .. } => None,
        Matcher::DomainExact { domain } => Some(name.eq_ignore_ascii_case(domain)),
        Matcher::DomainSuffix { suffix } => {
            let s = suffix
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_ascii_lowercase();
            Some(name == s || name.ends_with(&format!(".{s}")))
        }
        Matcher::DomainKeyword { keyword } => Some(name.contains(&keyword.to_ascii_lowercase())),
        Matcher::DomainRegex { regex } => {
            let re = re_cache
                .entry(regex.as_str())
                .or_insert_with(|| Regex::new(regex).ok());
            // an invalid regex never matches, like in `matches`
            Some(re.as_ref().is_some_and(|re| re.is_match(name)))
        }
    }
}

/// Convenience for tests and the CLI: decide with no proxies down.
pub fn decide_simple(cfg: &Config, c: &ConnFacts, now_unix: u64) -> Decision {
    decide(
        &Context {
            cfg,
            now_unix,
            down: &HashSet::new(),
        },
        c,
    )
}

pub fn profile_summary(p: &Profile) -> String {
    format!("{} ({} rules)", p.name, p.rules.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProfileKind, Proxy, ProxyKind, UdpMode};

    fn conn(exe: Option<&str>, ip: &str, port: u16, domain: Option<&str>) -> ConnFacts {
        ConnFacts {
            exe: exe.map(Into::into),
            cmdline: exe.map(|e| format!("{e} --flag")),
            proto: Proto::Tcp,
            dst_ip: ip.parse().unwrap(),
            dst_port: port,
            dst_domain: domain.map(Into::into),
        }
    }

    fn rule(id: &str, prio: i32, matchers: Vec<Matcher>, action: Action) -> Rule {
        Rule {
            id: id.into(),
            priority: prio,
            group: None,
            enabled: true,
            matchers,
            action,
            expires_at: None,
            note: None,
        }
    }

    fn cfg(rules: Vec<Rule>, default: Action) -> Config {
        let c = cfg_unchecked(rules, default);
        c.validate().unwrap();
        c
    }
    /// Same, but not validated: a link to a profile that does not exist yet is legal to build, not to validate.
    fn cfg_unchecked(rules: Vec<Rule>, default: Action) -> Config {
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
        c.profiles[0].rules = rules;
        c.profiles[0].default_action = default;
        c
    }
    fn via() -> Action {
        Action::Proxy {
            proxy_id: "v2".into(),
        }
    }

    #[test]
    fn lowest_priority_number_wins_and_ties_keep_order() {
        let c = cfg(
            vec![
                rule("late", 10, vec![], Action::Block),
                rule("early", 1, vec![], Action::Direct),
                rule("early2", 1, vec![], Action::Block),
            ],
            via(),
        );
        let d = decide_simple(&c, &conn(Some("/usr/bin/x"), "8.8.8.8", 53, None), 0);
        assert_eq!(d.rule_id.as_deref(), Some("early"));
        assert_eq!(d.action, Action::Direct);
    }

    #[test]
    fn matchers_are_anded() {
        let c = cfg(
            vec![rule(
                "r",
                0,
                vec![
                    Matcher::AppName {
                        name: "curl".into(),
                    },
                    Matcher::Port { from: 443, to: 443 },
                ],
                via(),
            )],
            Action::Block,
        );
        assert_eq!(
            decide_simple(&c, &conn(Some("/usr/bin/curl"), "1.1.1.1", 443, None), 0).action,
            via()
        );
        assert_eq!(
            decide_simple(&c, &conn(Some("/usr/bin/curl"), "1.1.1.1", 80, None), 0).action,
            Action::Block
        );
        assert_eq!(
            decide_simple(&c, &conn(Some("/usr/bin/wget"), "1.1.1.1", 443, None), 0).action,
            Action::Block
        );
    }

    #[test]
    fn domain_suffix_boundaries() {
        let c = cfg(
            vec![rule(
                "r",
                0,
                vec![Matcher::DomainSuffix {
                    suffix: "example.com".into(),
                }],
                via(),
            )],
            Action::Direct,
        );
        for (d, hit) in [
            ("example.com", true),
            ("www.example.com", true),
            ("WWW.Example.COM", true),
            ("badexample.com", false),
            ("example.com.evil.io", false),
        ] {
            let r = decide_simple(&c, &conn(None, "1.1.1.1", 443, Some(d)), 0);
            assert_eq!(r.action == via(), hit, "{d}");
        }
    }

    #[test]
    fn domain_rules_never_match_without_a_domain() {
        let c = cfg(
            vec![rule(
                "r",
                0,
                vec![Matcher::DomainKeyword {
                    keyword: "x".into(),
                }],
                Action::Block,
            )],
            Action::Direct,
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "1.1.1.1", 443, None), 0).action,
            Action::Direct
        );
    }

    #[test]
    fn regex_cidr_ip_proto() {
        let c = cfg(
            vec![
                rule(
                    "re",
                    0,
                    vec![Matcher::DomainRegex {
                        regex: r"^cdn\d+\.foo\.io$".into(),
                    }],
                    Action::Block,
                ),
                rule(
                    "net",
                    1,
                    vec![Matcher::Cidr {
                        cidr: "203.0.113.0/24".parse().unwrap(),
                    }],
                    via(),
                ),
                rule(
                    "one",
                    2,
                    vec![Matcher::Ip {
                        ip: "198.51.100.9".parse().unwrap(),
                    }],
                    Action::Direct,
                ),
            ],
            Action::Direct,
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "1.1.1.1", 1, Some("cdn7.foo.io")), 0)
                .rule_id
                .as_deref(),
            Some("re")
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "203.0.113.77", 1, None), 0)
                .rule_id
                .as_deref(),
            Some("net")
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "198.51.100.9", 1, None), 0)
                .rule_id
                .as_deref(),
            Some("one")
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "198.51.100.10", 1, None), 0).rule_id,
            None
        );
    }

    #[test]
    fn unknown_process_matcher_and_default() {
        let c = cfg(
            vec![rule("u", 0, vec![Matcher::UnknownProcess], Action::Block)],
            via(),
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "1.1.1.1", 1, None), 0).action,
            Action::Block
        );
        assert_eq!(
            decide_simple(&c, &conn(Some("/x"), "1.1.1.1", 1, None), 0).action,
            via()
        );
        // an app matcher must not match an unknown process
        let c = cfg(
            vec![rule(
                "a",
                0,
                vec![Matcher::App { exe: "*".into() }],
                Action::Direct,
            )],
            Action::Block,
        );
        assert_eq!(
            decide_simple(&c, &conn(None, "1.1.1.1", 1, None), 0).action,
            Action::Block
        );
    }

    #[test]
    fn expiry_and_disabled() {
        let mut r = rule("t", 0, vec![], Action::Block);
        r.expires_at = Some(100);
        let c = cfg(vec![r.clone()], Action::Direct);
        let f = conn(None, "1.1.1.1", 1, None);
        assert_eq!(decide_simple(&c, &f, 99).action, Action::Block);
        let d = decide_simple(&c, &f, 100);
        assert_eq!(d.action, Action::Direct);
        assert!(d.trace.contains(&TraceStep::RuleSkipped {
            rule_id: "t".into(),
            why: "expired".into()
        }));
        r.expires_at = None;
        r.enabled = false;
        assert_eq!(
            decide_simple(&cfg(vec![r], Action::Direct), &f, 0).action,
            Action::Direct
        );
    }

    #[test]
    fn lan_bypass_wins_and_can_be_turned_off() {
        let mut c = cfg(vec![rule("all", 0, vec![], Action::Block)], Action::Block);
        let f = conn(None, "192.168.1.5", 80, None);
        let d = decide_simple(&c, &f, 0);
        assert_eq!(d.action, Action::Direct);
        assert!(matches!(d.trace[0], TraceStep::LanBypass { .. }));
        c.settings.lan_bypass = false;
        assert_eq!(decide_simple(&c, &f, 0).action, Action::Block);
        // public address is not LAN
        c.settings.lan_bypass = true;
        assert_eq!(
            decide_simple(&c, &conn(None, "172.32.0.1", 80, None), 0).action,
            Action::Block
        );
    }

    #[test]
    fn proxy_down_blocks_never_direct() {
        let c = cfg(vec![rule("r", 0, vec![], via())], Action::Direct);
        let mut down = HashSet::new();
        down.insert("v2".to_string());
        let d = decide(
            &Context {
                cfg: &c,
                now_unix: 0,
                down: &down,
            },
            &conn(None, "1.1.1.1", 1, None),
        );
        assert_eq!(d.action, Action::Block);
        assert!(d.trace.contains(&TraceStep::ProxyDown {
            proxy_id: "v2".into()
        }));
        assert_eq!(d.rule_id.as_deref(), Some("r"));
    }

    #[test]
    fn bypass_exes_go_direct_before_rules_and_even_when_proxy_is_down() {
        let mut c = cfg(vec![rule("all", 0, vec![], via())], Action::Block);
        c.settings.bypass_exes = vec!["*/sing-box".into()];
        let f = conn(
            Some("/home/u/.local/share/v2rayN/bin/sing_box/sing-box"),
            "203.0.113.9",
            443,
            None,
        );
        let mut down = HashSet::new();
        down.insert("v2".to_string());
        let d = decide(
            &Context {
                cfg: &c,
                now_unix: 0,
                down: &down,
            },
            &f,
        );
        assert_eq!(d.action, Action::Direct);
        assert!(matches!(d.trace[0], TraceStep::Bypass { .. }));
        // other processes are unaffected
        let o = decide(
            &Context {
                cfg: &c,
                now_unix: 0,
                down: &down,
            },
            &conn(Some("/usr/bin/curl"), "203.0.113.9", 443, None),
        );
        assert_eq!(o.action, Action::Block);
    }

    #[test]
    fn trace_explains_default() {
        let c = cfg(vec![], Action::Direct);
        let d = decide_simple(&c, &conn(None, "1.1.1.1", 1, None), 0);
        assert_eq!(d.trace, vec![TraceStep::DefaultAction]);
    }

    // ---- dns_path: which lookups are encrypted

    fn scoped(rules: Vec<Rule>, default: Action, scope: DnsScope) -> Config {
        let mut c = cfg(rules, default);
        c.settings.dns.scope = scope;
        c.settings.bypass_exes = vec!["*/sing-box".into()];
        c
    }
    fn path(c: &Config, exe: Option<&str>, name: &str) -> DnsPath {
        dns_path(c, 0, exe, None, name)
    }

    #[test]
    fn with_encryption_off_every_lookup_is_answered_in_plain_text_by_us_whatever_the_scope() {
        for scope in [DnsScope::All, DnsScope::Proxied] {
            let mut c = scoped(vec![rule("r", 0, vec![], via())], Action::Direct, scope);
            c.settings.dns.encrypt = false;
            assert_eq!(
                path(&c, Some("/usr/bin/curl"), "a.com"),
                DnsPath::Direct(DirectWhy::Disabled),
                "{scope:?}"
            );
            c.settings.dns.encrypt = true;
            assert_ne!(
                path(&c, Some("/usr/bin/curl"), "a.com"),
                DnsPath::Direct(DirectWhy::Disabled)
            );
        }
    }

    #[test]
    fn scope_all_encrypts_everything_except_the_bypass_list() {
        let c = scoped(vec![], Action::Direct, DnsScope::All);
        assert_eq!(
            path(&c, Some("/usr/bin/curl"), "example.com"),
            DnsPath::Encrypt
        );
        assert_eq!(path(&c, None, "example.com"), DnsPath::Encrypt);
        assert_eq!(
            path(&c, Some("/opt/v2rayN/sing-box"), "example.com"),
            DnsPath::Direct(DirectWhy::Bypass),
            "the proxy core's own lookups can never go through that proxy"
        );
    }

    #[test]
    fn the_bypass_list_wins_even_when_the_scope_is_proxied_and_a_rule_matches() {
        let c = scoped(
            vec![rule(
                "r",
                0,
                vec![Matcher::DomainSuffix {
                    suffix: "x.com".into(),
                }],
                via(),
            )],
            Action::Direct,
            DnsScope::Proxied,
        );
        assert_eq!(
            path(&c, Some("/a/sing-box"), "x.com"),
            DnsPath::Direct(DirectWhy::Bypass)
        );
    }

    #[test]
    fn proxied_scope_encrypts_names_a_proxy_rule_covers_and_only_those() {
        let c = scoped(
            vec![rule(
                "r",
                0,
                vec![Matcher::DomainSuffix {
                    suffix: "github.com".into(),
                }],
                via(),
            )],
            Action::Direct,
            DnsScope::Proxied,
        );
        let e = Some("/usr/bin/curl");
        assert_eq!(path(&c, e, "api.github.com"), DnsPath::Encrypt);
        assert_eq!(
            path(&c, e, "GitHub.com."),
            DnsPath::Encrypt,
            "case and trailing dot do not matter"
        );
        assert_eq!(
            path(&c, e, "example.com"),
            DnsPath::Direct(DirectWhy::NotProxied)
        );
        assert_eq!(
            path(&c, e, "notgithub.com"),
            DnsPath::Direct(DirectWhy::NotProxied),
            "suffix is not a substring"
        );
    }

    #[test]
    fn proxied_scope_follows_the_default_action_when_no_rule_decides() {
        let e = Some("/usr/bin/curl");
        let proxy_by_default = scoped(vec![], via(), DnsScope::Proxied);
        assert_eq!(path(&proxy_by_default, e, "anything.org"), DnsPath::Encrypt);
        let direct_by_default = scoped(vec![], Action::Direct, DnsScope::Proxied);
        assert_eq!(
            path(&direct_by_default, e, "anything.org"),
            DnsPath::Direct(DirectWhy::NotProxied)
        );
        let block_by_default = scoped(vec![], Action::Block, DnsScope::Proxied);
        assert_eq!(
            path(&block_by_default, e, "anything.org"),
            DnsPath::Direct(DirectWhy::NotProxied),
            "a blocked connection needs no encrypted lookup"
        );
    }

    /// The dangerous mistake would be an unencrypted lookup for something that then goes through a proxy.
    /// A rule that depends on the connection (address, port, protocol) may still send it there: stay encrypted.
    #[test]
    fn a_rule_that_depends_on_the_connection_keeps_the_lookup_encrypted() {
        let e = Some("/usr/bin/curl");
        for m in [
            Matcher::Port { from: 443, to: 443 },
            Matcher::Protocol { proto: Proto::Tcp },
            Matcher::Ip {
                ip: "1.2.3.4".parse().unwrap(),
            },
            Matcher::Cidr {
                cidr: "10.0.0.0/8".parse().unwrap(),
            },
        ] {
            let c = scoped(
                vec![rule("r", 0, vec![m.clone()], via())],
                Action::Direct,
                DnsScope::Proxied,
            );
            assert_eq!(path(&c, e, "example.com"), DnsPath::Encrypt, "{m:?}");
        }
        // ... but only when that rule would proxy
        let c = scoped(
            vec![rule(
                "r",
                0,
                vec![Matcher::Port { from: 443, to: 443 }],
                Action::Direct,
            )],
            Action::Direct,
            DnsScope::Proxied,
        );
        assert_eq!(
            path(&c, e, "example.com"),
            DnsPath::Direct(DirectWhy::NotProxied)
        );
    }

    #[test]
    fn app_rules_are_judged_by_the_asking_program() {
        let c = scoped(
            vec![rule(
                "r",
                0,
                vec![Matcher::AppName {
                    name: "firefox".into(),
                }],
                via(),
            )],
            Action::Direct,
            DnsScope::Proxied,
        );
        assert_eq!(
            path(&c, Some("/usr/lib/firefox/firefox"), "a.com"),
            DnsPath::Encrypt
        );
        assert_eq!(
            path(&c, Some("/usr/bin/curl"), "a.com"),
            DnsPath::Direct(DirectWhy::NotProxied)
        );
        assert_eq!(
            path(&c, None, "a.com"),
            DnsPath::Encrypt,
            "an unidentified program might be firefox: encrypt"
        );
    }

    #[test]
    fn a_rule_in_front_with_an_earlier_exact_answer_decides() {
        // direct for github.com first, proxy for everything else (a catch-all)
        let c = scoped(
            vec![
                rule(
                    "a",
                    0,
                    vec![Matcher::DomainSuffix {
                        suffix: "github.com".into(),
                    }],
                    Action::Direct,
                ),
                rule("b", 1, vec![], via()),
            ],
            Action::Direct,
            DnsScope::Proxied,
        );
        let e = Some("/usr/bin/curl");
        assert_eq!(
            path(&c, e, "github.com"),
            DnsPath::Direct(DirectWhy::NotProxied)
        );
        assert_eq!(path(&c, e, "other.com"), DnsPath::Encrypt);
    }

    #[test]
    fn disabled_and_expired_rules_do_not_keep_a_lookup_encrypted() {
        let mut off = rule("a", 0, vec![], via());
        off.enabled = false;
        let mut old = rule("b", 1, vec![], via());
        old.expires_at = Some(5);
        let c = scoped(vec![off, old], Action::Direct, DnsScope::Proxied);
        assert_eq!(
            dns_path(&c, 10, Some("/usr/bin/curl"), None, "a.com"),
            DnsPath::Direct(DirectWhy::NotProxied)
        );
    }

    #[test]
    fn behind_a_resolver_daemon_an_app_rule_still_keeps_the_lookup_encrypted() {
        // resolv.conf -> 127.0.0.53: firefox asks systemd-resolved, and resolved asks the network
        let c = scoped(
            vec![rule(
                "r",
                0,
                vec![Matcher::AppName {
                    name: "firefox".into(),
                }],
                via(),
            )],
            Action::Direct,
            DnsScope::Proxied,
        );
        for d in [
            "/usr/lib/systemd/systemd-resolved",
            "/usr/sbin/dnsmasq",
            "/usr/bin/NetworkManager",
        ] {
            assert_eq!(path(&c, Some(d), "a.com"), DnsPath::Encrypt, "{d}");
        }
        assert!(is_resolver_daemon("/usr/lib/systemd/systemd-resolved"));
        assert!(!is_resolver_daemon("/usr/bin/curl"));
        // an "unknown process" rule that would block/proxy cannot be excluded either
        let c = scoped(
            vec![rule("u", 0, vec![Matcher::UnknownProcess], via())],
            Action::Direct,
            DnsScope::Proxied,
        );
        assert_eq!(
            path(&c, Some("/usr/lib/systemd/systemd-resolved"), "a.com"),
            DnsPath::Encrypt
        );
    }

    // ---- profile -> profile links (SwitchyOmega's "result: a switch profile")

    fn two_profiles(
        link_rules: Vec<Rule>,
        link_default: Action,
        inner_rules: Vec<Rule>,
        inner_default: Action,
    ) -> Config {
        let mut c = cfg_unchecked(link_rules, link_default);
        c.profiles[0].id = "outer".into();
        c.profiles[0].name = "Outer".into();
        c.active_profile = "outer".into();
        c.profiles.push(Profile {
            id: "inner".into(),
            kind: ProfileKind::Normal,
            name: "Direct sw".into(),
            color: None,
            rules: inner_rules,
            default_action: inner_default,
        });
        c
    }
    fn goto_inner() -> Action {
        Action::Profile {
            profile_id: "inner".into(),
        }
    }
    fn suffix(s: &str) -> Matcher {
        Matcher::DomainSuffix { suffix: s.into() }
    }

    #[test]
    fn a_rule_can_hand_the_decision_to_another_profile() {
        let c = two_profiles(
            vec![rule("go", 0, vec![suffix("delino.com")], goto_inner())],
            via(),
            vec![rule("in", 0, vec![suffix("delino.com")], Action::Direct)],
            Action::Block,
        );
        c.validate().unwrap();
        let d = decide_simple(
            &c,
            &conn(
                Some("/usr/bin/curl"),
                "8.8.8.8",
                443,
                Some("www.delino.com"),
            ),
            0,
        );
        assert_eq!(d.action, Action::Direct, "the inner profile's rule decided");
        assert_eq!(
            d.rule_id.as_deref(),
            Some("in"),
            "the rule that really decided is the one reported"
        );
        assert!(d
            .trace
            .iter()
            .any(|t| matches!(t, TraceStep::EnterProfile { name, .. } if name == "Direct sw")));
        // not matching the link rule: the outer default
        let d = decide_simple(
            &c,
            &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some("other.com")),
            0,
        );
        assert_eq!(d.action, via());
    }

    #[test]
    fn the_inner_profiles_default_applies_when_none_of_its_rules_match() {
        let c = two_profiles(
            vec![rule("go", 0, vec![suffix("a.com")], goto_inner())],
            Action::Direct,
            vec![],
            Action::Block,
        );
        let d = decide_simple(
            &c,
            &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some("a.com")),
            0,
        );
        assert_eq!(d.action, Action::Block);
        // the inner profile fell to ITS default, but the rule that sent the connection there is the one the user
        // wrote and will look for in "why"
        assert_eq!(d.rule_id.as_deref(), Some("go"));
        assert!(d
            .trace
            .iter()
            .any(|t| matches!(t, TraceStep::DefaultAction)));
    }

    #[test]
    fn a_default_action_can_be_a_link_too() {
        let c = two_profiles(vec![], goto_inner(), vec![], Action::Direct);
        let d = decide_simple(
            &c,
            &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some("a.com")),
            0,
        );
        assert_eq!(d.action, Action::Direct);
    }

    #[test]
    fn links_chain_and_the_down_proxy_overlay_still_blocks() {
        let mut c = two_profiles(
            vec![],
            goto_inner(),
            vec![],
            Action::Profile {
                profile_id: "third".into(),
            },
        );
        c.profiles.push(Profile {
            id: "third".into(),
            kind: ProfileKind::Normal,
            name: "Third".into(),
            color: None,
            rules: vec![],
            default_action: via(),
        });
        c.validate().unwrap();
        let down: HashSet<String> = ["v2".to_string()].into();
        let d = decide(
            &Context {
                cfg: &c,
                now_unix: 0,
                down: &down,
            },
            &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, None),
        );
        assert_eq!(
            d.action,
            Action::Block,
            "the proxy at the end of the chain is down: blocked, never direct"
        );
        assert!(d
            .trace
            .iter()
            .any(|t| matches!(t, TraceStep::ProxyDown { .. })));
    }

    #[test]
    fn the_bypass_list_and_the_lan_rule_are_checked_once_before_any_profile() {
        let mut c = two_profiles(vec![], goto_inner(), vec![], Action::Block);
        c.settings.bypass_exes = vec!["*/sing-box".into()];
        let d = decide_simple(&c, &conn(Some("/opt/sing-box"), "8.8.8.8", 443, None), 0);
        assert_eq!(d.action, Action::Direct);
        assert_eq!(
            d.trace.len(),
            1,
            "no EnterProfile: the bypass answered first"
        );
        let d = decide_simple(&c, &conn(Some("/usr/bin/curl"), "192.168.1.5", 80, None), 0);
        assert_eq!(d.action, Action::Direct);
        assert!(matches!(d.trace[0], TraceStep::LanBypass { .. }));
    }

    #[test]
    fn a_loop_is_rejected_when_the_config_is_validated() {
        let mut c = two_profiles(
            vec![rule("go", 0, vec![], goto_inner())],
            Action::Direct,
            vec![rule(
                "back",
                0,
                vec![],
                Action::Profile {
                    profile_id: "outer".into(),
                },
            )],
            Action::Direct,
        );
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("lead back to themselves")
                && err.contains("Outer")
                && err.contains("Direct sw"),
            "{err}"
        );
        // a profile that links to itself
        c.profiles[1].rules.clear();
        c.profiles[1].default_action = Action::Profile {
            profile_id: "inner".into(),
        };
        c.profiles[0].rules.clear();
        assert!(c.validate().unwrap_err().to_string().contains("lead back"));
        // a diamond (two paths to the same profile) is NOT a loop
        let d = two_profiles(
            vec![
                rule("a", 0, vec![suffix("a.com")], goto_inner()),
                rule("b", 1, vec![suffix("b.com")], goto_inner()),
            ],
            Action::Direct,
            vec![],
            Action::Direct,
        );
        d.validate().unwrap();
    }

    /// If a loop got past validation (a hand-edited file), the engine must not spin: it ends in Block.
    #[test]
    fn a_loop_that_bypassed_validation_ends_in_block_not_in_a_hang() {
        let c = two_profiles(
            vec![],
            goto_inner(),
            vec![],
            Action::Profile {
                profile_id: "outer".into(),
            },
        );
        let d = decide_simple(&c, &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, None), 0);
        assert_eq!(d.action, Action::Block);
    }

    #[test]
    fn a_link_to_a_deleted_profile_is_invalid_and_blocks_if_it_ever_runs() {
        let mut c = two_profiles(
            vec![rule("go", 0, vec![], goto_inner())],
            Action::Direct,
            vec![],
            Action::Direct,
        );
        c.profiles.pop(); // "inner" is gone
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("unknown profile"));
        let d = decide_simple(&c, &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, None), 0);
        assert_eq!(
            d.action,
            Action::Block,
            "an unresolvable link never means 'direct'"
        );
    }

    // ---- virtual profiles: a named destination that many rules share

    fn with_virtual(proxy: &str) -> Config {
        let mut c = cfg_unchecked(
            vec![
                rule(
                    "r1",
                    0,
                    vec![suffix("a.com")],
                    Action::Profile {
                        profile_id: "dest".into(),
                    },
                ),
                rule(
                    "r2",
                    1,
                    vec![suffix("b.com")],
                    Action::Profile {
                        profile_id: "dest".into(),
                    },
                ),
                rule("r3", 2, vec![suffix("c.com")], Action::Direct),
            ],
            Action::Direct,
        );
        c.proxies.push(Proxy {
            id: "p2".into(),
            name: "second".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10809,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        });
        c.profiles.push(Profile {
            id: "dest".into(),
            name: "Abroad".into(),
            kind: ProfileKind::Virtual,
            color: None,
            rules: vec![],
            default_action: Action::Proxy {
                proxy_id: proxy.into(),
            },
        });
        c
    }

    #[test]
    fn many_rules_follow_one_virtual_destination_and_repointing_it_moves_all_of_them() {
        let mut c = with_virtual("v2");
        c.validate().unwrap();
        let go = |c: &Config, d: &str| {
            decide_simple(c, &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some(d)), 0)
        };
        assert_eq!(
            go(&c, "a.com").action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
        assert_eq!(
            go(&c, "www.b.com").action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
        assert_eq!(
            go(&c, "c.com").action,
            Action::Direct,
            "a rule that does not use it is untouched"
        );
        // ONE change: the destination now means the second proxy
        c.profiles[1].default_action = Action::Proxy {
            proxy_id: "p2".into(),
        };
        c.validate().unwrap();
        assert_eq!(
            go(&c, "a.com").action,
            Action::Proxy {
                proxy_id: "p2".into()
            }
        );
        assert_eq!(
            go(&c, "www.b.com").action,
            Action::Proxy {
                proxy_id: "p2".into()
            }
        );
        assert_eq!(go(&c, "c.com").action, Action::Direct);
        // the rule that decided is still the user's own rule, so "why" names it
        assert_eq!(go(&c, "a.com").rule_id.as_deref(), Some("r1"));
    }

    #[test]
    fn the_virtual_destination_can_also_be_direct_or_block() {
        let mut c = with_virtual("v2");
        let go = |c: &Config| {
            decide_simple(
                c,
                &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some("a.com")),
                0,
            )
            .action
        };
        c.profiles[1].default_action = Action::Direct;
        assert_eq!(go(&c), Action::Direct);
        c.profiles[1].default_action = Action::Block;
        assert_eq!(go(&c), Action::Block);
    }

    #[test]
    fn a_down_proxy_behind_a_virtual_destination_blocks_it_never_goes_direct() {
        let c = with_virtual("v2");
        let down: HashSet<String> = ["v2".to_string()].into();
        let d = decide(
            &Context {
                cfg: &c,
                now_unix: 0,
                down: &down,
            },
            &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some("a.com")),
        );
        assert_eq!(d.action, Action::Block);
        assert!(d
            .trace
            .iter()
            .any(|t| matches!(t, TraceStep::ProxyDown { proxy_id } if proxy_id == "v2")));
        // ... and switching the destination to the healthy second proxy is exactly the fix
        let mut c2 = c.clone();
        c2.profiles[1].default_action = Action::Proxy {
            proxy_id: "p2".into(),
        };
        let d = decide(
            &Context {
                cfg: &c2,
                now_unix: 0,
                down: &down,
            },
            &conn(Some("/usr/bin/curl"), "8.8.8.8", 443, Some("a.com")),
        );
        assert_eq!(
            d.action,
            Action::Proxy {
                proxy_id: "p2".into()
            }
        );
    }

    #[test]
    fn a_virtual_profile_with_rules_or_a_link_is_rejected() {
        let mut c = with_virtual("v2");
        c.profiles[1]
            .rules
            .push(rule("x", 0, vec![], Action::Direct));
        assert!(c.validate().unwrap_err().to_string().contains("no rules"));
        c.profiles[1].rules.clear();
        c.profiles.push(Profile {
            id: "other".into(),
            name: "Other".into(),
            kind: ProfileKind::Normal,
            color: None,
            rules: vec![],
            default_action: Action::Direct,
        });
        c.profiles[1].default_action = Action::Profile {
            profile_id: "other".into(),
        };
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("not at another profile"));
    }

    #[test]
    fn references_are_counted_for_the_delete_guard() {
        let c = with_virtual("v2");
        assert_eq!(c.profile_references("dest"), 2);
        assert_eq!(c.profile_references("default"), 0);
    }
}

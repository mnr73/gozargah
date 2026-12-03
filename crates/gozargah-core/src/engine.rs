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
use crate::model::{Action, Config, Matcher, Profile, Proto, Rule};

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

pub fn decide(ctx: &Context, c: &ConnFacts) -> Decision {
    let profile = ctx.cfg.active();
    let mut trace = Vec::new();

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

    let mut ordered: Vec<&Rule> = profile.rules.iter().collect();
    ordered.sort_by_key(|r| r.priority); // stable: equal priorities keep file order

    let mut re_cache: HashMap<&str, Option<Regex>> = HashMap::new();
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
        if r.matchers.iter().all(|m| matches(m, c, &mut re_cache)) {
            trace.push(TraceStep::RuleMatched {
                rule_id: r.id.clone(),
                priority: r.priority,
            });
            return finish(ctx, r.action.clone(), Some(r.id.clone()), trace);
        }
    }
    trace.push(TraceStep::DefaultAction);
    finish(ctx, profile.default_action.clone(), None, trace)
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
    use crate::model::{Proxy, ProxyKind, UdpMode};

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
        c.validate().unwrap();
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
}

//! Export and import of one profile with its rules, between machines. Pure: no I/O.
//!
//! The ids inside a config (`pmx7xker3`, `rmxa1geax`) are random and mean nothing on another machine, so the file
//! never carries them. Everything is referred to by NAME:
//!
//! * a rule that sends traffic through a proxy says `{"type": "proxy", "proxy": "v2rayN"}`; the file also lists each
//!   proxy it needs (kind, address, UDP mode, whether it signs in) so the importer can find or create it.
//!   **Passwords are never exported.**
//! * a rule that decides with another profile says `{"type": "profile", "profile": "Abroad"}`; those profiles travel
//!   in `depends_on`.
//! * rules keep their order; priorities are rebuilt on import.
//!
//! Import never turns a proxy into "direct": every proxy the file names ends up as an existing local proxy or a new
//! one (which, if it does not work, blocks, as every dead proxy does).

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::ids::new_id;
use crate::model::{
    Action, Config, Matcher, Profile, ProfileKind, Proxy, ProxyKind, Rule, UdpMode, MAX_NAME,
};

pub const FORMAT: &str = "gozargah-profile";
pub const VERSION: u32 = 1;
/// Upper bound on what one file may hold (the HTTP body limit is the first line of defence; this is the second).
const MAX_RULES: usize = 100_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IoError {
    #[error("{0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
}

fn invalid<T>(m: impl Into<String>) -> Result<T, IoError> {
    Err(IoError::Invalid(m.into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PortableAction {
    Proxy { proxy: String },
    Direct,
    Block,
    Profile { profile: String },
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableRule {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    pub action: PortableAction,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableProfile {
    pub name: String,
    #[serde(default)]
    pub kind: ProfileKind,
    #[serde(default)]
    pub color: Option<String>,
    pub default_action: PortableAction,
    #[serde(default)]
    pub rules: Vec<PortableRule>,
}

/// What the importer needs to know about a proxy to find or create it. No password, ever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableProxy {
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub udp: UdpMode,
    /// The original signs in with a user name and password. The password is not in the file.
    #[serde(default)]
    pub has_auth: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub format: String,
    pub version: u32,
    pub profile: PortableProfile,
    /// Other profiles the rules point at (virtual profiles, usually), each by name.
    #[serde(default)]
    pub depends_on: Vec<PortableProfile>,
    #[serde(default)]
    pub proxies: Vec<PortableProxy>,
    #[serde(default)]
    pub exported_with: Option<String>,
}

// ------------------------------------------------------------------ export

/// Build the file content for profile `id`. Rules that already expired are left out.
pub fn export(cfg: &Config, id: &str, now_unix: u64, version: &str) -> Result<Bundle, IoError> {
    let main = cfg
        .profile(id)
        .ok_or_else(|| IoError::NotFound(format!("profile {id}")))?;
    // the profiles the main one needs, found by following `Action::Profile` (a loop is rejected elsewhere)
    let mut order: Vec<&Profile> = vec![main];
    let mut seen: HashSet<&str> = HashSet::from([main.id.as_str()]);
    let mut i = 0;
    while i < order.len() {
        let p = order[i];
        i += 1;
        let acts = std::iter::once(&p.default_action).chain(p.rules.iter().map(|r| &r.action));
        for a in acts {
            if let Action::Profile { profile_id } = a {
                if let Some(q) = cfg.profile(profile_id) {
                    if seen.insert(q.id.as_str()) {
                        order.push(q);
                    }
                }
            }
        }
    }
    let mut names: HashMap<&str, &str> = HashMap::new();
    let mut taken: HashSet<&str> = HashSet::new();
    for p in &order {
        if !taken.insert(p.name.as_str()) {
            return invalid(format!(
                "two of the profiles involved are both called {:?}; rename one before exporting",
                p.name
            ));
        }
        names.insert(p.id.as_str(), p.name.as_str());
    }
    // proxy ids -> unique portable names
    let mut proxy_names: HashMap<&str, String> = HashMap::new();
    let mut used: HashSet<String> = HashSet::new();
    let mut proxies: Vec<PortableProxy> = Vec::new();
    let mut want: Vec<&str> = Vec::new();
    for p in &order {
        let acts = std::iter::once(&p.default_action).chain(p.rules.iter().map(|r| &r.action));
        for a in acts {
            if let Action::Proxy { proxy_id } = a {
                if !want.contains(&proxy_id.as_str()) {
                    want.push(proxy_id);
                }
            }
        }
    }
    for pid in want {
        let px = cfg
            .proxy(pid)
            .ok_or_else(|| IoError::NotFound(format!("proxy {pid}")))?;
        let name = unique(&px.name, |n| used.contains(n));
        used.insert(name.clone());
        proxy_names.insert(pid, name.clone());
        proxies.push(PortableProxy {
            name,
            kind: px.kind,
            host: px.host.clone(),
            port: px.port,
            udp: px.udp,
            has_auth: px.auth.is_some(),
        });
    }
    let conv = |a: &Action| -> PortableAction {
        match a {
            Action::Proxy { proxy_id } => PortableAction::Proxy {
                proxy: proxy_names[proxy_id.as_str()].clone(),
            },
            Action::Direct => PortableAction::Direct,
            Action::Block => PortableAction::Block,
            Action::Profile { profile_id } => PortableAction::Profile {
                profile: names
                    .get(profile_id.as_str())
                    .map_or_else(|| profile_id.clone(), |n| (*n).to_string()),
            },
        }
    };
    let portable = |p: &Profile| -> PortableProfile {
        let mut rules: Vec<(usize, &Rule)> = p.rules.iter().enumerate().collect();
        rules.sort_by_key(|(i, r)| (r.priority, *i));
        PortableProfile {
            name: p.name.clone(),
            kind: p.kind,
            color: p.color.clone(),
            default_action: conv(&p.default_action),
            rules: rules
                .into_iter()
                .map(|(_, r)| r)
                .filter(|r| r.expires_at.is_none_or(|t| t > now_unix))
                .map(|r| PortableRule {
                    enabled: r.enabled,
                    group: r.group.clone(),
                    matchers: r.matchers.clone(),
                    action: conv(&r.action),
                    expires_at: r.expires_at,
                    note: r.note.clone(),
                })
                .collect(),
        }
    };
    Ok(Bundle {
        format: FORMAT.into(),
        version: VERSION,
        profile: portable(main),
        depends_on: order[1..].iter().map(|p| portable(p)).collect(),
        proxies,
        exported_with: Some(format!("gozargah {version}")),
    })
}

// ------------------------------------------------------------------ import

/// What to do with one proxy the file names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Mapping {
    /// Use this local proxy.
    Existing { id: String },
    /// Add a new proxy with the address from the file (no password: add it afterwards if it needs one).
    Create,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Resolved {
    Existing {
        id: String,
        name: String,
        /// The local proxy has the same kind, address and port as the one in the file.
        same_address: bool,
    },
    Create {
        /// The name it will get (made unique when needed).
        as_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyPlan {
    /// The proxy as the file names it.
    pub name_in_file: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub has_auth: bool,
    #[serde(flatten)]
    pub resolved: Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub dry_run: bool,
    /// The profile that received the rules (`None` in a dry run that would create a new one).
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub rules: usize,
    pub proxies: Vec<ProxyPlan>,
    /// Profiles the import adds because the rules point at them.
    pub new_profiles: Vec<String>,
    /// Virtual profiles that already exist here under the same name and are used as they are.
    pub reused_profiles: Vec<String>,
    pub warnings: Vec<String>,
}

fn unique(base: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(base) {
        return base.to_string();
    }
    (2..)
        .map(|i| format!("{base} ({i})"))
        .find(|c| !taken(c))
        .expect("an unbounded range has a free name")
}

fn same_address(p: &Proxy, f: &PortableProxy) -> bool {
    p.kind == f.kind && p.port == f.port && p.host.eq_ignore_ascii_case(&f.host)
}

/// Best local match for a proxy of the file: same name and address, then the same address, then the same name.
fn find_local<'a>(cfg: &'a Config, f: &PortableProxy) -> Option<(&'a Proxy, bool)> {
    let by_name = |p: &&Proxy| p.name == f.name;
    cfg.proxies
        .iter()
        .find(|p| by_name(p) && same_address(p, f))
        .map(|p| (p, true))
        .or_else(|| {
            cfg.proxies
                .iter()
                .find(|p| same_address(p, f))
                .map(|p| (p, true))
        })
        .or_else(|| cfg.proxies.iter().find(by_name).map(|p| (p, false)))
}

/// Check the file itself, before looking at any config.
pub fn check(b: &Bundle) -> Result<(), IoError> {
    if b.format != FORMAT {
        return invalid(format!(
            "this is not a Gozargah profile file (format is {:?}, expected {FORMAT:?})",
            b.format
        ));
    }
    if b.version > VERSION {
        return invalid(format!(
            "the file was written by a newer Gozargah (file version {}, this one reads up to {VERSION}); update first",
            b.version
        ));
    }
    let total: usize =
        b.profile.rules.len() + b.depends_on.iter().map(|p| p.rules.len()).sum::<usize>();
    if total > MAX_RULES {
        return invalid(format!(
            "the file holds {total} rules; the limit is {MAX_RULES}"
        ));
    }
    let mut names = HashSet::new();
    for p in std::iter::once(&b.profile).chain(&b.depends_on) {
        if p.name.trim().is_empty() || p.name.chars().count() > MAX_NAME {
            return invalid(format!(
                "a profile name must be 1..{MAX_NAME} characters, got {:?}",
                p.name
            ));
        }
        if !names.insert(p.name.as_str()) {
            return invalid(format!("the file has two profiles called {:?}", p.name));
        }
    }
    let mut pn = HashSet::new();
    for p in &b.proxies {
        if !pn.insert(p.name.as_str()) {
            return invalid(format!("the file lists the proxy {:?} twice", p.name));
        }
    }
    for p in std::iter::once(&b.profile).chain(&b.depends_on) {
        let acts = std::iter::once(&p.default_action).chain(p.rules.iter().map(|r| &r.action));
        for a in acts {
            match a {
                PortableAction::Proxy { proxy } if !pn.contains(proxy.as_str()) => {
                    return invalid(format!(
                        "the profile {:?} uses the proxy {proxy:?}, which the file does not describe",
                        p.name
                    ));
                }
                PortableAction::Profile { profile } if !names.contains(profile.as_str()) => {
                    return invalid(format!(
                        "the profile {:?} points at the profile {profile:?}, which is not in the file",
                        p.name
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Apply the file to `cfg`. `into` = append the main profile's rules to this existing normal profile instead of
/// creating a new one. The caller validates the result (`Config::validate`) and saves it.
pub fn apply(
    cfg: &mut Config,
    b: &Bundle,
    mapping: &BTreeMap<String, Mapping>,
    into: Option<&str>,
    now_ms: u64,
    dry_run: bool,
) -> Result<Report, IoError> {
    check(b)?;
    for k in mapping.keys() {
        if !b.proxies.iter().any(|p| &p.name == k) {
            return invalid(format!("the file has no proxy called {k:?} to map"));
        }
    }
    let mut warnings = Vec::new();

    // ---- proxies: every one the file names becomes a local proxy
    let mut proxy_ids: HashMap<String, String> = HashMap::new();
    let mut plans = Vec::new();
    for f in &b.proxies {
        let choice = match mapping.get(&f.name) {
            Some(m) => m.clone(),
            None => match find_local(cfg, f) {
                Some((p, _)) => Mapping::Existing { id: p.id.clone() },
                None => Mapping::Create,
            },
        };
        let resolved = match choice {
            Mapping::Existing { id } => {
                let p = cfg
                    .proxy(&id)
                    .ok_or_else(|| IoError::NotFound(format!("proxy {id}")))?;
                let same = same_address(p, f);
                if !same {
                    warnings.push(format!(
                        "{:?} in the file is {}:{}, but here you chose {:?} ({}:{})",
                        f.name, f.host, f.port, p.name, p.host, p.port
                    ));
                }
                proxy_ids.insert(f.name.clone(), p.id.clone());
                Resolved::Existing {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    same_address: same,
                }
            }
            Mapping::Create => {
                let as_name = unique(&f.name, |n| cfg.proxies.iter().any(|p| p.name == n));
                let id = new_id("p", now_ms, |i| cfg.proxy(i).is_some());
                cfg.proxies.push(Proxy {
                    id: id.clone(),
                    name: as_name.clone(),
                    kind: f.kind,
                    host: f.host.clone(),
                    port: f.port,
                    auth: None,
                    udp: f.udp,
                    color: None,
                });
                if f.has_auth {
                    warnings.push(format!(
                        "{as_name:?} signs in with a user name and password in the original. Passwords are never exported: after importing, open Proxies, edit {as_name:?} and enter them"
                    ));
                }
                proxy_ids.insert(f.name.clone(), id);
                Resolved::Create { as_name }
            }
        };
        plans.push(ProxyPlan {
            name_in_file: f.name.clone(),
            kind: f.kind,
            host: f.host.clone(),
            port: f.port,
            has_auth: f.has_auth,
            resolved,
        });
    }

    // ---- profiles: allocate ids first (rules may point at each other), then fill them in
    let mut profile_ids: HashMap<String, String> = HashMap::new();
    let mut new_profiles = Vec::new();
    let mut reused = Vec::new();
    let mut to_create: Vec<&PortableProfile> = Vec::new();
    for d in &b.depends_on {
        let existing = cfg.profiles.iter().find(|p| {
            p.name == d.name && p.kind == ProfileKind::Virtual && d.kind == ProfileKind::Virtual
        });
        if let Some(p) = existing {
            profile_ids.insert(d.name.clone(), p.id.clone());
            reused.push(d.name.clone());
        } else {
            to_create.push(d);
        }
    }
    let target_id = match into {
        Some(id) => {
            let p = cfg
                .profile(id)
                .ok_or_else(|| IoError::NotFound(format!("profile {id}")))?;
            if p.kind == ProfileKind::Virtual {
                return invalid("a virtual profile has no rules to add to");
            }
            profile_ids.insert(b.profile.name.clone(), p.id.clone());
            p.id.clone()
        }
        None => {
            to_create.insert(0, &b.profile);
            String::new()
        }
    };
    let mut created: Vec<(String, &PortableProfile)> = Vec::new();
    for p in to_create {
        let name = unique(&p.name, |n| {
            cfg.profiles.iter().any(|x| x.name == n) || created.iter().any(|(_, c)| c.name == n)
        });
        let id = new_id("f", now_ms, |i| {
            cfg.profile(i).is_some() || created.iter().any(|(c, _)| c == i)
        });
        // the id is reserved by pushing a placeholder so the next call sees it taken
        cfg.profiles.push(Profile {
            id: id.clone(),
            name: name.clone(),
            kind: p.kind,
            color: p.color.clone(),
            rules: vec![],
            default_action: Action::Direct,
        });
        profile_ids.insert(p.name.clone(), id.clone());
        if p.name != name {
            warnings.push(format!(
                "a profile called {:?} already exists, so this one is named {name:?}",
                p.name
            ));
        }
        new_profiles.push(name);
        created.push((id, p));
    }
    let to_action = |a: &PortableAction| -> Action {
        match a {
            PortableAction::Proxy { proxy } => Action::Proxy {
                proxy_id: proxy_ids[proxy.as_str()].clone(),
            },
            PortableAction::Direct => Action::Direct,
            PortableAction::Block => Action::Block,
            PortableAction::Profile { profile } => Action::Profile {
                profile_id: profile_ids[profile.as_str()].clone(),
            },
        }
    };
    let mut taken: HashSet<String> = cfg
        .profiles
        .iter()
        .flat_map(|p| p.rules.iter().map(|r| r.id.clone()))
        .collect();
    let base = new_id("r", now_ms, |i| taken.contains(i));
    let mut n = 0usize;
    let mut fill = |cfg: &mut Config, id: &str, p: &PortableProfile, set_default: bool| {
        let slot = cfg
            .profiles
            .iter_mut()
            .find(|x| x.id == id)
            .expect("the profile was just created or checked");
        if set_default {
            slot.default_action = to_action(&p.default_action);
        }
        let first = slot
            .rules
            .iter()
            .map(|x| x.priority)
            .max()
            .map_or(0, |m| m + 1);
        for (k, r) in p.rules.iter().enumerate() {
            n += 1;
            let mut rid = format!("{base}-{n}");
            while taken.contains(&rid) {
                rid.push('x');
            }
            taken.insert(rid.clone());
            slot.rules.push(Rule {
                id: rid,
                priority: first + k as i32,
                group: r.group.clone(),
                enabled: r.enabled,
                matchers: r.matchers.clone(),
                action: to_action(&r.action),
                expires_at: r.expires_at,
                note: r.note.clone(),
            });
        }
    };
    let mut main_id = target_id;
    for (id, p) in &created {
        if p.name == b.profile.name && into.is_none() {
            main_id = id.clone();
        }
        fill(cfg, id, p, true);
    }
    if into.is_some() {
        fill(cfg, &main_id, &b.profile, false);
    }
    let main_name = cfg
        .profile(&main_id)
        .map_or_else(|| b.profile.name.clone(), |p| p.name.clone());
    Ok(Report {
        dry_run,
        profile_id: (!dry_run).then_some(main_id),
        profile_name: main_name,
        rules: b.profile.rules.len(),
        proxies: plans,
        new_profiles,
        reused_profiles: reused,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Auth, Proto};

    fn proxy(id: &str, name: &str, host: &str, port: u16) -> Proxy {
        Proxy {
            id: id.into(),
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: host.into(),
            port,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        }
    }

    fn rule(id: &str, prio: i32, m: Matcher, a: Action) -> Rule {
        Rule {
            id: id.into(),
            priority: prio,
            group: None,
            enabled: true,
            matchers: vec![m],
            action: a,
            expires_at: None,
            note: None,
        }
    }

    fn suffix(s: &str) -> Matcher {
        Matcher::DomainSuffix { suffix: s.into() }
    }

    /// Machine A: proxy "v2rayN" (with a password) and a virtual profile "Abroad" pointing at it.
    fn machine_a() -> Config {
        let mut c = Config::default();
        let mut p = proxy("pmx7xker3", "v2rayN", "127.0.0.1", 10808);
        p.auth = Some(Auth {
            user: "me".into(),
            pass: "SECRET-PASSWORD".into(),
        });
        c.proxies.push(p);
        c.proxies.push(proxy("pother", "Work", "10.0.0.9", 1080));
        c.profiles.push(Profile {
            id: "fabroad".into(),
            name: "Abroad".into(),
            kind: ProfileKind::Virtual,
            color: None,
            rules: vec![],
            default_action: Action::Proxy {
                proxy_id: "pmx7xker3".into(),
            },
        });
        c.profiles.push(Profile {
            id: "fwork".into(),
            name: "Work".into(),
            kind: ProfileKind::Normal,
            color: Some("#112233".into()),
            rules: vec![
                rule("rb", 5, suffix("b.test"), Action::Direct),
                rule(
                    "ra",
                    1,
                    suffix("a.test"),
                    Action::Proxy {
                        proxy_id: "pmx7xker3".into(),
                    },
                ),
                rule(
                    "rc",
                    9,
                    suffix("c.test"),
                    Action::Profile {
                        profile_id: "fabroad".into(),
                    },
                ),
                rule(
                    "rd",
                    10,
                    Matcher::Protocol { proto: Proto::Udp },
                    Action::Block,
                ),
            ],
            default_action: Action::Proxy {
                proxy_id: "pother".into(),
            },
        });
        c
    }

    fn export_work(c: &Config) -> Bundle {
        export(c, "fwork", 1_000, "test").unwrap()
    }

    #[test]
    fn the_file_never_holds_ids_or_passwords() {
        let c = machine_a();
        let text = serde_json::to_string(&export_work(&c)).unwrap();
        for secret in [
            "SECRET-PASSWORD",
            "pmx7xker3",
            "pother",
            "fabroad",
            "fwork",
            "\"ra\"",
            "rb",
        ] {
            assert!(!text.contains(secret), "{secret} must not be in the file");
        }
        let b: Bundle = serde_json::from_str(&text).unwrap();
        assert!(
            b.proxies
                .iter()
                .find(|p| p.name == "v2rayN")
                .unwrap()
                .has_auth
        );
    }

    #[test]
    fn rules_keep_their_order_and_the_virtual_profile_travels_along() {
        let b = export_work(&machine_a());
        let order: Vec<_> = b
            .profile
            .rules
            .iter()
            .map(|r| match &r.matchers[0] {
                Matcher::DomainSuffix { suffix } => suffix.clone(),
                _ => "udp".into(),
            })
            .collect();
        assert_eq!(
            order,
            ["a.test", "b.test", "c.test", "udp"],
            "priority order, not file order"
        );
        assert_eq!(b.depends_on.len(), 1);
        assert_eq!(b.depends_on[0].name, "Abroad");
        assert_eq!(b.proxies.len(), 2, "only the proxies that are used");
    }

    #[test]
    fn importing_on_a_machine_with_other_ids_finds_the_proxy_by_name_and_address() {
        let b = export_work(&machine_a());
        // machine B: the same v2rayN under another id, and an unrelated proxy
        let mut c = Config::default();
        c.proxies.push(proxy("zzz1", "v2rayN", "127.0.0.1", 10808));
        c.proxies.push(proxy("zzz2", "Work", "192.168.9.9", 3128));
        let r = apply(&mut c, &b, &BTreeMap::new(), None, 5_000, false).unwrap();
        c.validate().unwrap();
        let p = c.profile(r.profile_id.as_deref().unwrap()).unwrap();
        assert_eq!(p.name, "Work");
        assert_eq!(p.rules.len(), 4);
        // the rule that used v2rayN now uses B's id for it
        assert!(p.rules.iter().any(|x| x.action
            == Action::Proxy {
                proxy_id: "zzz1".into()
            }));
        // "Work" has the same name but another address: used, and flagged
        assert_eq!(
            p.default_action,
            Action::Proxy {
                proxy_id: "zzz2".into()
            }
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("10.0.0.9")),
            "{:?}",
            r.warnings
        );
        assert_eq!(c.proxies.len(), 2, "nothing was created");
    }

    #[test]
    fn a_proxy_that_does_not_exist_here_is_created_without_its_password_never_direct() {
        let b = export_work(&machine_a());
        let mut c = Config::default();
        let r = apply(&mut c, &b, &BTreeMap::new(), None, 5_000, false).unwrap();
        c.validate().unwrap();
        assert_eq!(c.proxies.len(), 2);
        let v2 = c.proxies.iter().find(|p| p.name == "v2rayN").unwrap();
        assert!(v2.auth.is_none(), "the password was never in the file");
        assert!(r
            .warnings
            .iter()
            .any(|w| w.contains("Passwords are never exported")));
        let p = c.profile(r.profile_id.as_deref().unwrap()).unwrap();
        assert!(!p.rules.iter().any(|x| x.action == Action::Direct && matches!(&x.matchers[0], Matcher::DomainSuffix { suffix } if suffix == "a.test")),
            "a rule that said proxy must still say proxy");
        // the virtual profile came along and points at the new proxy
        let ab = c.profiles.iter().find(|p| p.name == "Abroad").unwrap();
        assert_eq!(
            ab.default_action,
            Action::Proxy {
                proxy_id: v2.id.clone()
            }
        );
    }

    #[test]
    fn the_user_can_map_a_proxy_of_the_file_to_any_local_one() {
        let b = export_work(&machine_a());
        let mut c = Config::default();
        c.proxies.push(proxy("mine", "Whatever", "1.2.3.4", 1));
        let map = BTreeMap::from([
            (
                "v2rayN".to_string(),
                Mapping::Existing { id: "mine".into() },
            ),
            ("Work".to_string(), Mapping::Existing { id: "mine".into() }),
        ]);
        let r = apply(&mut c, &b, &map, None, 5_000, false).unwrap();
        c.validate().unwrap();
        assert_eq!(c.proxies.len(), 1, "nothing created");
        let p = c.profile(r.profile_id.as_deref().unwrap()).unwrap();
        assert!(p
            .rules
            .iter()
            .chain(std::iter::empty())
            .all(|x| !matches!(&x.action, Action::Proxy { proxy_id } if proxy_id != "mine")));
        assert!(matches!(
            apply(
                &mut c,
                &b,
                &BTreeMap::from([(
                    "v2rayN".to_string(),
                    Mapping::Existing { id: "nope".into() }
                )]),
                None,
                1,
                true
            ),
            Err(IoError::NotFound(_))
        ));
        assert!(matches!(
            apply(
                &mut c,
                &b,
                &BTreeMap::from([("ghost".to_string(), Mapping::Create)]),
                None,
                1,
                true
            ),
            Err(IoError::Invalid(_))
        ));
    }

    #[test]
    fn importing_twice_gives_two_profiles_with_distinct_names_and_ids() {
        let b = export_work(&machine_a());
        let mut c = Config::default();
        let r1 = apply(&mut c, &b, &BTreeMap::new(), None, 5_000, false).unwrap();
        let r2 = apply(&mut c, &b, &BTreeMap::new(), None, 5_000, false).unwrap();
        c.validate().unwrap();
        assert_eq!(r1.profile_name, "Work");
        assert_eq!(r2.profile_name, "Work (2)");
        assert_ne!(r1.profile_id, r2.profile_id);
        assert_eq!(
            c.proxies.len(),
            2,
            "the second import reuses the proxies the first one made"
        );
        assert_eq!(
            c.profiles.iter().filter(|p| p.name == "Abroad").count(),
            1,
            "the virtual profile is reused"
        );
        assert_eq!(r2.reused_profiles, ["Abroad"]);
    }

    #[test]
    fn rules_can_be_added_to_an_existing_profile() {
        let b = export_work(&machine_a());
        let mut c = Config::default();
        c.profiles[0]
            .rules
            .push(rule("old", 0, suffix("keep.test"), Action::Block));
        let r = apply(&mut c, &b, &BTreeMap::new(), Some("direct"), 5_000, false).unwrap();
        c.validate().unwrap();
        let p = c.profile("direct").unwrap();
        assert_eq!(p.rules.len(), 5);
        assert_eq!(p.rules[0].id, "old");
        assert!(
            p.rules.windows(2).all(|w| w[0].priority < w[1].priority),
            "added after the old ones"
        );
        assert_eq!(r.profile_id.as_deref(), Some("direct"));
        assert_eq!(
            p.default_action,
            Action::Direct,
            "the default action of the target is left alone"
        );
        assert!(
            apply(&mut c, &b, &BTreeMap::new(), Some("fabroad"), 1, true).is_err(),
            "not into a virtual one"
        );
    }

    #[test]
    fn expired_temporary_rules_are_not_exported() {
        let mut c = machine_a();
        c.profile("fwork").unwrap();
        c.profiles[2].rules[0].expires_at = Some(500);
        let b = export(&c, "fwork", 1_000, "t").unwrap();
        assert_eq!(b.profile.rules.len(), 3);
    }

    #[test]
    fn duplicate_proxy_names_are_told_apart_in_the_file() {
        let mut c = machine_a();
        c.proxies.push(proxy("pdup", "v2rayN", "9.9.9.9", 1));
        c.profiles[2].rules.push(rule(
            "rx",
            20,
            suffix("x.test"),
            Action::Proxy {
                proxy_id: "pdup".into(),
            },
        ));
        let b = export(&c, "fwork", 1_000, "t").unwrap();
        let names: HashSet<_> = b.proxies.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names.len(), 3);
        assert!(names.contains("v2rayN (2)"));
    }

    #[test]
    fn a_broken_file_is_refused_and_the_config_is_untouched() {
        let good = export_work(&machine_a());
        let mut c = Config::default();
        let before = c.clone();
        let mut cases: Vec<(&str, Bundle)> = Vec::new();
        let mut b = good.clone();
        b.format = "something-else".into();
        cases.push(("not a Gozargah", b));
        let mut b = good.clone();
        b.version = VERSION + 1;
        cases.push(("newer", b));
        let mut b = good.clone();
        b.proxies.retain(|p| p.name != "v2rayN");
        cases.push(("does not describe", b));
        let mut b = good.clone();
        b.depends_on.clear();
        cases.push(("not in the file", b));
        let mut b = good.clone();
        b.profile.name = " ".into();
        cases.push(("profile name", b));
        for (why, b) in cases {
            let e = apply(&mut c, &b, &BTreeMap::new(), None, 1, false)
                .unwrap_err()
                .to_string();
            assert!(e.contains(why), "{why}: {e}");
            assert_eq!(c, before, "{why}: a refused file must change nothing");
        }
    }

    #[test]
    fn a_rule_the_validator_rejects_fails_the_whole_import_after_apply() {
        let mut b = export_work(&machine_a());
        b.profile.rules[0].matchers = vec![Matcher::DomainRegex { regex: "(".into() }];
        let mut c = Config::default();
        apply(&mut c, &b, &BTreeMap::new(), None, 1, false).unwrap();
        assert!(
            c.validate().is_err(),
            "the caller validates and refuses to save"
        );
    }

    #[test]
    fn two_profiles_that_point_at_each_other_are_caught_by_the_validator() {
        let mut b = export_work(&machine_a());
        b.depends_on = vec![PortableProfile {
            name: "Abroad".into(),
            kind: ProfileKind::Normal,
            color: None,
            default_action: PortableAction::Profile {
                profile: "Work".into(),
            },
            rules: vec![],
        }];
        let mut c = Config::default();
        apply(&mut c, &b, &BTreeMap::new(), None, 1, false).unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn the_file_round_trips_through_json_unchanged() {
        let b = export_work(&machine_a());
        let again: Bundle =
            serde_json::from_str(&serde_json::to_string_pretty(&b).unwrap()).unwrap();
        assert_eq!(b, again);
    }
}

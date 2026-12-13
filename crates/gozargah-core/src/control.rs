//! Control protocol: one JSON object per line over a Unix socket. The CLI now, the HTTP API (phase 3) later:
//! both are thin wrappers over `App`, which owns all rules about validation and persistence.
//! Request: `{"cmd": "...", ...args}`   Reply: `{"ok": true, "data": ...}` or `{"ok": false, "error": "..."}`.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::app::{App, AppError};
use crate::engine::TraceStep;
use crate::model::{Action, Matcher, Profile, Proxy, Rule};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Enable,
    Disable,
    ConfigShow,
    ProxyList,
    ProxyAdd {
        proxy: Proxy,
    },
    ProxyRm {
        id: String,
    },
    ProxyTest {
        id: String,
    },
    RuleList {
        profile: Option<String>,
    },
    RuleAdd {
        profile: Option<String>,
        rule: Rule,
        priority: Option<i32>,
    },
    RuleRm {
        id: String,
    },
    RuleMove {
        id: String,
        priority: i32,
    },
    RuleEnable {
        id: String,
        enabled: bool,
    },
    ProfileList,
    ProfileAdd {
        profile: Profile,
    },
    /// Repoint a virtual profile.
    ProfilePoint {
        id: String,
        to: Action,
    },
    RulesImport {
        profile: Option<String>,
        text: String,
        default: Option<Action>,
        group: Option<String>,
        dry_run: bool,
    },
    ProfileUse {
        id: String,
    },
    ProfileRm {
        id: String,
    },
    /// The portable content of a profile (names instead of ids, no passwords).
    ProfileExport {
        id: String,
    },
    /// Read a profile file. `mapping` says which local proxy stands for a proxy of the file (by the file's name).
    ProfileImport {
        bundle: crate::profile_io::Bundle,
        #[serde(default)]
        mapping: std::collections::BTreeMap<String, crate::profile_io::Mapping>,
        #[serde(default)]
        into: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    BypassSet {
        exes: Vec<String>,
    },
    Conns {
        limit: Option<usize>,
    },
    Settings {
        patch: crate::app::SettingsPatch,
    },
    DnsStatus,
    DnsLog {
        limit: Option<usize>,
    },
    /// Resolve a name through the full path (cache, DoH, route) exactly as an application would get it.
    DnsQuery {
        name: String,
        qtype: Option<String>,
    },
    /// Read a dnsmasq file (`address=`, `server=`). `replace` swaps the current lists, otherwise entries are added.
    DnsImport {
        text: String,
        replace: bool,
        dry_run: bool,
    },
    /// The upstreams, records and server rules as dnsmasq lines.
    DnsExport,
    LeakTest,
    Why {
        id: u64,
    },
    /// Stream events (one JSON line each) until the client disconnects.
    Follow,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Machine-readable failure class for the HTTP API: `not_found`, `invalid` or `system`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

fn ok(v: impl Serialize) -> Reply {
    Reply {
        ok: true,
        data: Some(serde_json::to_value(v).unwrap_or(Value::Null)),
        error: None,
        kind: None,
    }
}
fn err(e: impl ToString) -> Reply {
    Reply {
        ok: false,
        data: None,
        error: Some(e.to_string()),
        kind: Some("invalid".into()),
    }
}
fn not_found(e: impl ToString) -> Reply {
    let mut r = err(e);
    r.kind = Some("not_found".into());
    r
}
fn res<T: Serialize>(r: Result<T, AppError>) -> Reply {
    match r {
        Ok(v) => ok(v),
        Err(e) => {
            let kind = match &e {
                AppError::NotFound(_) => "not_found",
                AppError::Invalid(_) | AppError::Store(_) => "invalid",
                AppError::System(_) => "system",
            };
            let mut r = err(e);
            r.kind = Some(kind.into());
            r
        }
    }
}

pub fn describe_trace(t: &[TraceStep]) -> Vec<String> {
    t.iter()
        .map(|s| match s {
            TraceStep::Bypass { glob } => {
                format!("process is on the bypass list ({glob}): direct, rules not consulted")
            }
            TraceStep::LanBypass { cidr } => {
                format!("destination is in the LAN range {cidr}: direct")
            }
            TraceStep::RuleMatched { rule_id, priority } => {
                format!("rule {rule_id} (priority {priority}) matched")
            }
            TraceStep::RuleSkipped { rule_id, why } => format!("rule {rule_id} skipped: {why}"),
            TraceStep::DefaultAction => "no rule matched: profile default action".into(),
            TraceStep::EnterProfile { name, .. } => {
                format!("continuing with the rules of profile {name:?}")
            }
            TraceStep::ProxyDown { proxy_id } => {
                format!("proxy {proxy_id} is down: BLOCKED instead of going direct")
            }
        })
        .collect()
}

pub async fn handle(app: &Arc<App>, req: Request) -> Reply {
    match req {
        Request::Status => ok(app.status()),
        Request::Enable => res(app.enable().await.map(|_| app.status())),
        Request::Disable => res(app.disable().await.map(|_| app.status())),
        Request::ConfigShow => ok(&*app.cfg()),
        Request::ProxyList => ok(app.status().proxies),
        Request::ProxyAdd { proxy } => res(app.proxy_add(proxy)),
        Request::ProxyRm { id } => res(app.proxy_rm(&id)),
        Request::ProxyTest { id } => res(app.probe_one(&id).await),
        Request::RuleList { profile } => {
            let cfg = app.cfg();
            match profile
                .as_deref()
                .map(|p| cfg.profile(p))
                .unwrap_or(Some(cfg.active()))
            {
                Some(p) => {
                    let mut rules: Vec<&Rule> = p.rules.iter().collect();
                    rules.sort_by_key(|r| r.priority);
                    ok(json!({"profile": p.id, "default_action": p.default_action, "rules": rules}))
                }
                None => not_found("no such profile"),
            }
        }
        Request::RuleAdd {
            profile,
            rule,
            priority,
        } => res(app.rule_add(profile.as_deref(), rule, priority)),
        Request::RuleRm { id } => res(app.rule_rm(&id)),
        Request::RuleMove { id, priority } => res(app.rule_set_priority(&id, priority)),
        Request::RuleEnable { id, enabled } => res(app.rule_set_enabled(&id, enabled)),
        Request::ProfileList => {
            let cfg = app.cfg();
            ok(
                json!({"active": cfg.active_profile, "profiles": cfg.profiles.iter().map(|p| json!({"id": p.id, "name": p.name, "kind": p.kind, "used_by": cfg.profile_references(&p.id), "rules": p.rules.len(), "default_action": p.default_action})).collect::<Vec<_>>()}),
            )
        }
        Request::ProfileAdd { profile } => res(app.profile_add(profile)),
        Request::ProfileUse { id } => res(app.profile_use(&id)),
        Request::ProfilePoint { id, to } => res(app.virtual_set(&id, to)),
        Request::RulesImport {
            profile,
            text,
            default,
            group,
            dry_run,
        } => res(app
            .rules_import(profile.as_deref(), &text, default, group, dry_run)
            .map(|added| json!({"added": added, "dry_run": dry_run}))),
        Request::ProfileRm { id } => res(app.profile_rm(&id)),
        Request::ProfileExport { id } => res(app.profile_export(&id)),
        Request::ProfileImport {
            bundle,
            mapping,
            into,
            dry_run,
        } => res(app.profile_import(&bundle, &mapping, into.as_deref(), dry_run)),
        Request::BypassSet { exes } => match app.set_bypass_exes(exes) {
            Ok(()) => res(app.reapply().await),
            Err(e) => err(e),
        },
        Request::Settings { patch } => res(app.settings_set(patch).await.map(|_| app.status())),
        Request::DnsStatus => {
            let s = app.status();
            ok(
                serde_json::json!({"dns": s.dns, "features": s.features, "cache_ips": app.domains.len()}),
            )
        }
        Request::DnsImport {
            text,
            replace,
            dry_run,
        } => res(app.dns_import(&text, replace, dry_run).await),
        Request::DnsExport => ok(serde_json::json!({"text": app.dns_export()})),
        Request::DnsLog { limit } => ok(app.resolver.log(limit.unwrap_or(50).min(2000))),
        Request::DnsQuery { name, qtype } => {
            let t = match qtype
                .as_deref()
                .unwrap_or("A")
                .to_ascii_uppercase()
                .as_str()
            {
                "A" => crate::dnswire::TYPE_A,
                "AAAA" => crate::dnswire::TYPE_AAAA,
                o => return err(format!("qtype must be A or AAAA, not {o}")),
            };
            let cfg = app.cfg();
            let down = app.health.down_set();
            let ctx = crate::resolver::Ctx {
                dns: &cfg.settings.dns,
                proxies: &cfg.proxies,
                down: &down,
                now_ms: crate::net::now_ms(),
                exe: Some("gzg".into()),
                pid: None,
                // no program asked, so there is no "resolver the program asked": the system's own is the stand-in
                asked: crate::dnsserver::current_system_resolver(),
                // the SAME path a program's lookup takes (plain text when encryption is off, a bypass-list or
                // scope decision otherwise), so the answer shown is the answer a program would get
                path: crate::engine::dns_path(
                    &cfg,
                    crate::net::now_ms() / 1000,
                    Some("gzg"),
                    None,
                    &name,
                ),
            };
            let q = crate::dnswire::build_query(0x4747, &name, t);
            let a2 = app.clone();
            let r = app
                .resolver
                .handle(&q, &ctx, &move |ip, n, ttl| {
                    a2.domains
                        .insert(ip, n, u64::from(ttl) * 1000, crate::net::now_ms())
                })
                .await;
            let answers: Vec<String> = crate::dnswire::answers(&r)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|a| a.ip.map(|i| i.to_string()).or(a.cname))
                .collect();
            ok(json!({"rcode": crate::dnswire::rcode(&r), "answers": answers}))
        }
        Request::LeakTest => ok(app.run_leak_tests().await),
        Request::Conns { limit } => ok(app.conns.recent(limit.unwrap_or(50).min(5000))),
        Request::Why { id } => match app.conns.get(id) {
            Some(c) => ok(json!({"connection": &c, "explanation": describe_trace(&c.trace)})),
            None => not_found(format!("connection {id} is not in the table (too old?)")),
        },
        Request::Follow => err("follow is handled by the connection loop"),
    }
}

async fn serve_conn(app: Arc<App>, stream: UnixStream) {
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = w
                    .write_all(
                        format!(
                            "{}\n",
                            serde_json::to_string(&err(format!("bad request: {e}"))).unwrap()
                        )
                        .as_bytes(),
                    )
                    .await;
                continue;
            }
        };
        if matches!(req, Request::Follow) {
            let mut rx = app.bus.subscribe();
            let _ = w
                .write_all(
                    format!("{}\n", serde_json::to_string(&ok("following")).unwrap()).as_bytes(),
                )
                .await;
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let Ok(mut s) = serde_json::to_string(&ev) else {
                            continue;
                        };
                        s.push('\n');
                        if w.write_all(s.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => return,
                }
            }
        }
        let reply = handle(&app, req).await;
        let mut s = serde_json::to_string(&reply).unwrap();
        s.push('\n');
        if w.write_all(s.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// Bind the control socket. Permissions 0660: owner + the socket's group (the packaging creates group `gozargah`).
/// A stale socket file from a crashed run is replaced only if nothing answers on it.
pub async fn bind(path: &Path, group: Option<u32>) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("another gozargahd already listens on {}", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    if let Some(g) = group {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path; uid -1 = unchanged.
        if unsafe { libc::chown(c.as_ptr(), u32::MAX, g) } != 0 {
            // Not fatal (root can still use the socket) but never silent: without the group nobody else can connect.
            tracing::warn!(
                "cannot give {} to group {g}: {} (the service needs CAP_CHOWN); only root can use it",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(l)
}

pub async fn serve(app: Arc<App>, listener: UnixListener) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                tokio::spawn(serve_conn(app.clone(), s));
            }
            Err(e) => {
                tracing::warn!("control accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

/// Client side, used by the CLI and tests.
pub async fn call(path: &Path, req: &Request) -> std::io::Result<Reply> {
    let mut s = UnixStream::connect(path).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "cannot reach gozargahd at {} ({e}); is the daemon running?",
                path.display()
            ),
        )
    })?;
    s.write_all(format!("{}\n", serde_json::to_string(req).unwrap()).as_bytes())
        .await?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).await?;
    serde_json::from_str(&line).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("bad reply: {e}"))
    })
}

pub fn action_label(a: &Action) -> String {
    match a {
        Action::Proxy { proxy_id } => format!("proxy:{proxy_id}"),
        Action::Direct => "direct".into(),
        Action::Block => "block".into(),
        Action::Profile { profile_id } => format!("profile:{profile_id}"),
    }
}

pub fn matcher_label(m: &Matcher) -> String {
    match m {
        Matcher::App { exe } => format!("app={exe}"),
        Matcher::AppName { name } => format!("name={name}"),
        Matcher::Cmdline { glob } => format!("cmdline={glob}"),
        Matcher::DomainExact { domain } => format!("domain={domain}"),
        Matcher::DomainSuffix { suffix } => format!("suffix={suffix}"),
        Matcher::DomainKeyword { keyword } => format!("keyword={keyword}"),
        Matcher::DomainRegex { regex } => format!("regex={regex}"),
        Matcher::Ip { ip } => format!("ip={ip}"),
        Matcher::Cidr { cidr } => format!("cidr={cidr}"),
        Matcher::Port { from, to } if from == to => format!("port={from}"),
        Matcher::Port { from, to } => format!("port={from}-{to}"),
        Matcher::Protocol { proto } => format!(
            "proto={}",
            match proto {
                crate::model::Proto::Tcp => "tcp",
                crate::model::Proto::Udp => "udp",
            }
        ),
        Matcher::UnknownProcess => "unknown-process".into(),
    }
}

/// Parse the CLI's compact matcher syntax: `name=curl`, `app=*/firefox*`, `suffix=example.com`, `cidr=10.0.0.0/8`, `port=80-443`, `proto=udp`, `unknown-process`.
pub fn parse_matcher(s: &str) -> Result<Matcher, String> {
    if s == "unknown-process" {
        return Ok(Matcher::UnknownProcess);
    }
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| format!("matcher {s:?} must look like kind=value"))?;
    let v = v.to_string();
    Ok(match k {
        "app" => Matcher::App { exe: v },
        "name" => Matcher::AppName { name: v },
        "cmdline" => Matcher::Cmdline { glob: v },
        "domain" => Matcher::DomainExact { domain: v },
        "suffix" => Matcher::DomainSuffix { suffix: v },
        "keyword" => Matcher::DomainKeyword { keyword: v },
        "regex" => Matcher::DomainRegex { regex: v },
        "ip" => Matcher::Ip {
            ip: v.parse().map_err(|e| format!("bad ip {v:?}: {e}"))?,
        },
        "cidr" => Matcher::Cidr {
            cidr: v.parse().map_err(|e| format!("bad cidr {v:?}: {e}"))?,
        },
        "port" => {
            let (a, b) = v.split_once('-').unwrap_or((&v, &v));
            Matcher::Port {
                from: a.parse().map_err(|_| format!("bad port {a:?}"))?,
                to: b.parse().map_err(|_| format!("bad port {b:?}"))?,
            }
        }
        "proto" => Matcher::Protocol {
            proto: match v.as_str() {
                "tcp" => crate::model::Proto::Tcp,
                "udp" => crate::model::Proto::Udp,
                o => return Err(format!("proto must be tcp or udp, not {o:?}")),
            },
        },
        o => return Err(format!("unknown matcher kind {o:?}")),
    })
}

pub fn parse_action(s: &str) -> Result<Action, String> {
    match s {
        "direct" => Ok(Action::Direct),
        "block" => Ok(Action::Block),
        o => crate::rulelist::parse_destination(o).map_err(|_| {
            format!("action must be direct, block, proxy:<id> or profile:<id>, not {s:?}")
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_syntax_round_trips() {
        for s in [
            "app=*/firefox*",
            "name=curl",
            "suffix=example.com",
            "cidr=10.0.0.0/8",
            "port=80-443",
            "port=22",
            "proto=udp",
            "ip=1.2.3.4",
            "unknown-process",
            "keyword=ads",
            "domain=a.b",
        ] {
            assert_eq!(matcher_label(&parse_matcher(s).unwrap()), s);
        }
        assert!(parse_matcher("nonsense").is_err());
        assert!(parse_matcher("proto=icmp").is_err());
        assert!(parse_matcher("port=abc").is_err());
        assert!(parse_matcher("cidr=300.0.0.0/8").is_err());
        assert!(parse_matcher("zzz=1").is_err());
    }

    #[test]
    fn action_syntax() {
        assert_eq!(parse_action("direct").unwrap(), Action::Direct);
        assert_eq!(
            parse_action("proxy:v2").unwrap(),
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
        assert!(parse_action("proxy:").is_err());
        assert!(parse_action("allow").is_err());
        assert_eq!(action_label(&parse_action("proxy:v2").unwrap()), "proxy:v2");
    }

    #[test]
    fn requests_use_snake_case_cmd_tag() {
        let r: Request = serde_json::from_str(r#"{"cmd":"rule_rm","id":"x"}"#).unwrap();
        assert!(matches!(r, Request::RuleRm { id } if id == "x"));
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"explode"}"#).is_err());
    }
}

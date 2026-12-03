//! gzg: command-line client for gozargahd. Talks only to the control socket; never touches the system itself.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use gozargah_core::control::{
    self, action_label, matcher_label, parse_action, parse_matcher, Reply, Request,
};
use gozargah_core::model::{Action, Auth, Profile, Proxy, ProxyKind, Rule, UdpMode};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Parser)]
#[command(name = "gzg", version, about = "Gozargah (گذرگاه) command line")]
struct Cli {
    /// Control socket of gozargahd.
    #[arg(
        long,
        env = "GOZARGAH_SOCKET",
        default_value = "/run/gozargah/control.sock",
        global = true
    )]
    socket: PathBuf,
    /// Print raw JSON instead of tables.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show capture state, verification and proxies.
    Status,
    /// Start capturing traffic (installs the firewall rules).
    Enable,
    /// Stop capturing; traffic flows normally again.
    Disable,
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    Rule {
        #[command(subcommand)]
        cmd: RuleCmd,
    },
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// Processes that are never captured (the proxy core itself). Replaces the list.
    Bypass { exes: Vec<String> },
    /// Recent connections, newest first.
    Conns {
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
        /// Keep running and print connections as they open.
        #[arg(short, long)]
        follow: bool,
    },
    /// Explain why a connection got its decision.
    Why { id: u64 },
    /// Print the whole config as JSON.
    Config,
}

#[derive(Subcommand)]
enum ProxyCmd {
    List,
    Add {
        name: String,
        /// socks5 | http | https
        kind: String,
        /// host:port
        addr: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, env = "GOZARGAH_PROXY_PASS")]
        pass: Option<String>,
        /// auto | on | off
        #[arg(long, default_value = "auto")]
        udp: String,
    },
    Rm {
        id: String,
    },
    /// Probe the proxy now: latency, exit IP, UDP support.
    Test {
        id: String,
    },
}

#[derive(Subcommand)]
enum RuleCmd {
    List {
        #[arg(long)]
        profile: Option<String>,
    },
    /// gzg rule add <action> [matcher...]   e.g.  gzg rule add proxy:v2 name=firefox suffix=example.com
    Add {
        /// direct | block | proxy:<id>
        action: String,
        /// kind=value, ANDed: app= name= cmdline= domain= suffix= keyword= regex= ip= cidr= port= proto= | unknown-process
        matchers: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        priority: Option<i32>,
        #[arg(long)]
        note: Option<String>,
        /// Expire after this many minutes.
        #[arg(long)]
        minutes: Option<u64>,
    },
    Rm {
        id: String,
    },
    /// Change a rule's priority (lower number = checked first).
    Move {
        id: String,
        priority: i32,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
}

#[derive(Subcommand)]
enum ProfileCmd {
    List,
    Add {
        name: String,
        /// Default action when no rule matches: direct | block | proxy:<id>
        #[arg(long, default_value = "direct")]
        default: String,
    },
    Use {
        id: String,
    },
    Rm {
        id: String,
    },
}

async fn ask(cli: &Cli, req: Request) -> Result<Value> {
    let r: Reply = control::call(&cli.socket, &req).await?;
    if !r.ok {
        bail!("{}", r.error.unwrap_or_else(|| "unknown error".into()));
    }
    Ok(r.data.unwrap_or(Value::Null))
}

fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => "-".into(),
        o => o.to_string(),
    }
}

fn act(v: &Value) -> String {
    serde_json::from_value::<Action>(v.clone())
        .map(|a| action_label(&a))
        .unwrap_or_else(|_| v.to_string())
}

fn print_status(d: &Value) {
    println!(
        "Gozargah {}   profile: {} ({})",
        s(d, "version"),
        s(d, "profile_name"),
        s(d, "active_profile")
    );
    let sec = &d["security"];
    let line = match sec["state"].as_str() {
        Some("ok") => "VERIFIED: capture rules are installed and match the system".to_string(),
        Some("degraded") => format!("DEGRADED: {}", s(sec, "reason")),
        _ => "OFF: nothing is captured".to_string(),
    };
    println!(
        "capture: {}   ({line})",
        if d["enabled"] == true {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "ipv6: {}   listen port: {}   connections in table: {}",
        s(d, "ipv6"),
        s(d, "listen_port"),
        s(d, "connections")
    );
    if let Some(ps) = d["proxies"].as_array() {
        for p in ps {
            let h = &p["health"];
            println!(
                "proxy {:<10} {:<24} {:<8} {}ms  exit={}  udp={}  {}",
                s(&p["proxy"], "id"),
                format!(
                    "{}://{}:{}",
                    s(&p["proxy"], "kind"),
                    s(&p["proxy"], "host"),
                    s(&p["proxy"], "port")
                ),
                s(h, "state"),
                s(h, "latency_ms"),
                s(h, "exit_ip"),
                s(h, "udp"),
                if h["last_error"].is_null() {
                    String::new()
                } else {
                    s(h, "last_error")
                }
            );
        }
    }
}

fn print_conns(rows: &[Value]) {
    println!(
        "{:>6}  {:<22} {:<26} {:<5} {:<14} {:>9} {:>9}  result",
        "id", "app", "destination", "proto", "action", "up", "down"
    );
    for c in rows {
        let dst = if c["dst_domain"].is_null() {
            format!("{}:{}", s(c, "dst_ip"), s(c, "dst_port"))
        } else {
            format!("{}:{}", s(c, "dst_domain"), s(c, "dst_port"))
        };
        let exe = c["exe"]
            .as_str()
            .map(|e| e.rsplit('/').next().unwrap_or(e).to_string())
            .unwrap_or_else(|| "<unknown>".into());
        println!(
            "{:>6}  {:<22} {:<26} {:<5} {:<14} {:>9} {:>9}  {}",
            s(c, "id"),
            exe,
            dst,
            s(c, "proto"),
            act(&c["action"]),
            s(c, "bytes_up"),
            s(c, "bytes_down"),
            c["error"].as_str().unwrap_or("")
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let out = |cli: &Cli, v: &Value| {
        if cli.json {
            println!("{}", serde_json::to_string_pretty(v).unwrap());
            true
        } else {
            false
        }
    };
    match &cli.cmd {
        Cmd::Status => {
            let d = ask(&cli, Request::Status).await?;
            if !out(&cli, &d) {
                print_status(&d)
            }
        }
        Cmd::Enable | Cmd::Disable => {
            let d = ask(
                &cli,
                if matches!(cli.cmd, Cmd::Enable) {
                    Request::Enable
                } else {
                    Request::Disable
                },
            )
            .await?;
            if !out(&cli, &d) {
                print_status(&d)
            }
        }
        Cmd::Config => println!(
            "{}",
            serde_json::to_string_pretty(&ask(&cli, Request::ConfigShow).await?)?
        ),
        Cmd::Proxy { cmd } => {
            match cmd {
                ProxyCmd::List => {
                    let d = ask(&cli, Request::ProxyList).await?;
                    if !out(&cli, &d) {
                        for p in d.as_array().cloned().unwrap_or_default() {
                            let h = &p["health"];
                            println!(
                                "{:<10} {:<16} {}://{}:{}  {}  {}ms  exit={}  udp={}",
                                s(&p["proxy"], "id"),
                                s(&p["proxy"], "name"),
                                s(&p["proxy"], "kind"),
                                s(&p["proxy"], "host"),
                                s(&p["proxy"], "port"),
                                s(h, "state"),
                                s(h, "latency_ms"),
                                s(h, "exit_ip"),
                                s(h, "udp")
                            );
                        }
                    }
                }
                ProxyCmd::Add {
                    name,
                    kind,
                    addr,
                    id,
                    user,
                    pass,
                    udp,
                } => {
                    let kind = match kind.as_str() {
                        "socks5" => ProxyKind::Socks5,
                        "http" => ProxyKind::Http,
                        "https" => ProxyKind::Https,
                        o => bail!("kind must be socks5, http or https, not {o:?}"),
                    };
                    let (host, port) = addr
                        .rsplit_once(':')
                        .ok_or_else(|| anyhow!("addr must be host:port"))?;
                    let udp = match udp.as_str() {
                        "auto" => UdpMode::Auto,
                        "on" => UdpMode::On,
                        "off" => UdpMode::Off,
                        o => bail!("udp must be auto, on or off, not {o:?}"),
                    };
                    let auth = match (user, pass) { (Some(u), Some(p)) => Some(Auth { user: u.clone(), pass: p.clone() }), (None, None) => None, _ => bail!("--user and --pass go together (pass can come from GOZARGAH_PROXY_PASS)") };
                    let proxy = Proxy {
                        id: id.clone().unwrap_or_default(),
                        name: name.clone(),
                        kind,
                        host: host.trim_matches(|c| c == '[' || c == ']').to_string(),
                        port: port.parse()?,
                        auth,
                        udp,
                        color: None,
                    };
                    println!(
                        "added proxy {}",
                        s(
                            &serde_json::json!({"id": ask(&cli, Request::ProxyAdd { proxy }).await?}),
                            "id"
                        )
                    );
                }
                ProxyCmd::Rm { id } => {
                    ask(&cli, Request::ProxyRm { id: id.clone() }).await?;
                    println!("removed {id}");
                }
                ProxyCmd::Test { id } => {
                    let d = ask(&cli, Request::ProxyTest { id: id.clone() }).await?;
                    if !out(&cli, &d) {
                        println!(
                            "{}: {}  latency={}ms exit={} udp={} {}",
                            id,
                            s(&d, "state"),
                            s(&d, "latency_ms"),
                            s(&d, "exit_ip"),
                            s(&d, "udp"),
                            s(&d, "last_error")
                        )
                    }
                }
            }
        }
        Cmd::Rule { cmd } => match cmd {
            RuleCmd::List { profile } => {
                let d = ask(
                    &cli,
                    Request::RuleList {
                        profile: profile.clone(),
                    },
                )
                .await?;
                if !out(&cli, &d) {
                    println!(
                        "profile {}   default: {}",
                        s(&d, "profile"),
                        act(&d["default_action"])
                    );
                    for r in d["rules"].as_array().cloned().unwrap_or_default() {
                        let rule: Rule = serde_json::from_value(r.clone())?;
                        println!(
                            "{:>4} {:<12} {} {:<14} {}{}",
                            rule.priority,
                            rule.id,
                            if rule.enabled { "on " } else { "off" },
                            action_label(&rule.action),
                            rule.matchers
                                .iter()
                                .map(matcher_label)
                                .collect::<Vec<_>>()
                                .join(" "),
                            rule.expires_at
                                .map(|e| format!(
                                    "  (expires in {} min)",
                                    e.saturating_sub(now_s) / 60
                                ))
                                .unwrap_or_default()
                        );
                    }
                }
            }
            RuleCmd::Add {
                action,
                matchers,
                profile,
                priority,
                note,
                minutes,
            } => {
                let action = parse_action(action).map_err(|e| anyhow!(e))?;
                let ms = matchers
                    .iter()
                    .map(|m| parse_matcher(m))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| anyhow!(e))?;
                let rule = Rule {
                    id: String::new(),
                    priority: 0,
                    group: None,
                    enabled: true,
                    matchers: ms,
                    action,
                    expires_at: minutes.map(|m| now_s + m * 60),
                    note: note.clone(),
                };
                let id = ask(
                    &cli,
                    Request::RuleAdd {
                        profile: profile.clone(),
                        rule,
                        priority: *priority,
                    },
                )
                .await?;
                println!("added rule {}", id.as_str().unwrap_or("?"));
            }
            RuleCmd::Rm { id } => {
                ask(&cli, Request::RuleRm { id: id.clone() }).await?;
                println!("removed {id}");
            }
            RuleCmd::Move { id, priority } => {
                ask(
                    &cli,
                    Request::RuleMove {
                        id: id.clone(),
                        priority: *priority,
                    },
                )
                .await?;
                println!("{id} priority = {priority}");
            }
            RuleCmd::Enable { id } => {
                ask(
                    &cli,
                    Request::RuleEnable {
                        id: id.clone(),
                        enabled: true,
                    },
                )
                .await?;
                println!("{id} enabled");
            }
            RuleCmd::Disable { id } => {
                ask(
                    &cli,
                    Request::RuleEnable {
                        id: id.clone(),
                        enabled: false,
                    },
                )
                .await?;
                println!("{id} disabled");
            }
        },
        Cmd::Profile { cmd } => match cmd {
            ProfileCmd::List => {
                let d = ask(&cli, Request::ProfileList).await?;
                if !out(&cli, &d) {
                    for p in d["profiles"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "{} {:<12} {:<20} {} rules, default {}",
                            if p["id"] == d["active"] { "*" } else { " " },
                            s(&p, "id"),
                            s(&p, "name"),
                            s(&p, "rules"),
                            act(&p["default_action"])
                        );
                    }
                }
            }
            ProfileCmd::Add { name, default } => {
                let profile = Profile {
                    id: String::new(),
                    name: name.clone(),
                    color: None,
                    rules: vec![],
                    default_action: parse_action(default).map_err(|e| anyhow!(e))?,
                };
                println!(
                    "added profile {}",
                    ask(&cli, Request::ProfileAdd { profile })
                        .await?
                        .as_str()
                        .unwrap_or("?")
                );
            }
            ProfileCmd::Use { id } => {
                ask(&cli, Request::ProfileUse { id: id.clone() }).await?;
                println!("active profile: {id}");
            }
            ProfileCmd::Rm { id } => {
                ask(&cli, Request::ProfileRm { id: id.clone() }).await?;
                println!("removed {id}");
            }
        },
        Cmd::Bypass { exes } => {
            ask(&cli, Request::BypassSet { exes: exes.clone() }).await?;
            println!(
                "bypass list: {}",
                if exes.is_empty() {
                    "(empty)".into()
                } else {
                    exes.join(", ")
                }
            );
        }
        Cmd::Conns { limit, follow } => {
            if *follow {
                let mut st = tokio::net::UnixStream::connect(&cli.socket)
                    .await
                    .map_err(|e| {
                        anyhow!("cannot reach gozargahd at {} ({e})", cli.socket.display())
                    })?;
                st.write_all(b"{\"cmd\":\"follow\"}\n").await?;
                let mut lines = BufReader::new(st).lines();
                let _ = lines.next_line().await?; // ack
                println!(
                    "{:>6}  {:<22} {:<26} {:<5} {:<14}  why",
                    "id", "app", "destination", "proto", "action"
                );
                while let Some(l) = lines.next_line().await? {
                    let v: Value = serde_json::from_str(&l)?;
                    if v["event"] == "connection_opened" {
                        let c = &v["conn"];
                        let dst = if c["dst_domain"].is_null() {
                            format!("{}:{}", s(c, "dst_ip"), s(c, "dst_port"))
                        } else {
                            format!("{}:{}", s(c, "dst_domain"), s(c, "dst_port"))
                        };
                        let exe = c["exe"]
                            .as_str()
                            .map(|e| e.rsplit('/').next().unwrap_or(e).to_string())
                            .unwrap_or_else(|| "<unknown>".into());
                        let why = c["trace"]
                            .as_array()
                            .and_then(|t| t.last())
                            .map(|t| s(t, "rule_id"))
                            .unwrap_or_default();
                        println!(
                            "{:>6}  {:<22} {:<26} {:<5} {:<14}  {}",
                            s(c, "id"),
                            exe,
                            dst,
                            s(c, "proto"),
                            act(&c["action"]),
                            if c["rule_id"].is_null() {
                                s(
                                    &c["trace"]
                                        .as_array()
                                        .and_then(|t| t.last())
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                    "step",
                                )
                            } else {
                                s(c, "rule_id")
                            }
                        );
                        let _ = why;
                    } else if v["event"] == "proxy_state_changed" {
                        println!("-- proxy {} is now {}", s(&v, "proxy_id"), s(&v, "state"));
                    }
                }
            } else {
                let d = ask(
                    &cli,
                    Request::Conns {
                        limit: Some(*limit),
                    },
                )
                .await?;
                if !out(&cli, &d) {
                    print_conns(d.as_array().map(|v| v.as_slice()).unwrap_or(&[]))
                }
            }
        }
        Cmd::Why { id } => {
            let d = ask(&cli, Request::Why { id: *id }).await?;
            if !out(&cli, &d) {
                let c = &d["connection"];
                println!(
                    "connection {}: {} -> {}:{}  ({})",
                    s(c, "id"),
                    c["exe"].as_str().unwrap_or("<unknown process>"),
                    if c["dst_domain"].is_null() {
                        s(c, "dst_ip")
                    } else {
                        s(c, "dst_domain")
                    },
                    s(c, "dst_port"),
                    s(c, "proto")
                );
                println!(
                    "pid={} uid={}  result: {}",
                    s(c, "pid"),
                    s(c, "uid"),
                    act(&c["action"])
                );
                for (i, line) in d["explanation"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                {
                    println!("  {}. {}", i + 1, line.as_str().unwrap_or(""));
                }
                if let Some(e) = c["error"].as_str() {
                    println!("  outcome: {e}");
                }
            }
        }
    }
    Ok(())
}

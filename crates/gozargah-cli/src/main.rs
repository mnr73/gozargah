//! gzg: command-line client for gozargahd. Talks only to the control socket; never touches the system itself.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use gozargah_core::control::{
    self, action_label, matcher_label, parse_action, parse_matcher, Reply, Request,
};
use gozargah_core::model::{Action, Auth, Profile, ProfileKind, Proxy, ProxyKind, Rule, UdpMode};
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
    /// Unix socket of the HTTP API (used by `gzg auth`).
    /// Default: `api.sock` next to --socket.
    #[arg(long, env = "GOZARGAH_API_SOCKET", global = true)]
    api_socket: Option<PathBuf>,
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
    /// Password and TOTP for the HTTP API (loopback / remote access).
    Auth {
        #[command(subcommand)]
        cmd: AuthCmd,
    },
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
    /// DNS: resolver status, query log, test resolution, provider.
    Dns {
        #[command(subcommand)]
        cmd: DnsCmd,
    },
    /// Security switches: ipv6, kill switch, LAN bypass.
    Set {
        #[command(subcommand)]
        cmd: SetCmd,
    },
    /// Run the leak tests now (DNS, IP, IPv6, UDP, kill switch).
    LeakTest,
}

#[derive(Subcommand)]
enum DnsCmd {
    /// Resolver state: provider, route, encrypted share, failures, fallbacks.
    Status,
    /// Recent queries, newest first.
    Log {
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
    },
    /// Resolve a name through the full path, exactly as an application would.
    Query {
        name: String,
        #[arg(default_value = "A")]
        qtype: String,
    },
    /// cloudflare | google | quad9 | adguard | custom (with --url)
    Provider {
        id: String,
        #[arg(long)]
        url: Option<String>,
        /// Addresses of a custom server, for direct connections (comma separated).
        #[arg(long, value_delimiter = ',')]
        bootstrap: Vec<std::net::IpAddr>,
    },
    /// Where DoH requests travel: auto | direct | proxy:<id>
    Route { route: String },
    /// Step 2 when DoH fails: ask the servers you listed (`dns upstream`), in plain text: on | off. Off by default;
    /// every use is counted.
    Fallback { state: String },
    /// Step 3, the last resort when the steps before it failed: ask the system's own resolver: on | off. Off by
    /// default; every use is counted and shown as not encrypted.
    FallbackSystem { state: String },
    /// Drop DNS-over-TLS (port 853): on | off
    BlockDot { state: String },
    /// Drop HTTPS to well-known public DoH resolvers: on | off
    BlockKnownDoh { state: String },
    /// Whether Gozargah answers programs' DNS at all: on | off (alias of `dns mode`; nothing is caught while capture is off).
    Intercept { state: String },
    /// Which lookups are encrypted: all | proxied (only names a proxy rule may apply to)
    Scope { scope: String },
    /// PEM file with an extra trusted CA for the DoH server.
    Ca { path: String },
    /// How DNS is handled, as one choice: encrypted (Gozargah answers over DoH, recommended) | plain (Gozargah
    /// answers from your records and servers, nothing is encrypted) | off (programs ask their own servers).
    Mode { mode: String },
    /// Plain DNS servers used while encryption is off (ip or ip:port). With no address, shows the list.
    Upstream {
        #[arg(value_delimiter = ',')]
        servers: Vec<String>,
        /// Remove the listed servers instead of adding them.
        #[arg(long)]
        remove: bool,
        /// Replace the whole list with these.
        #[arg(long)]
        set: bool,
    },
    /// Fixed answers (dnsmasq `address=`). `gzg dns record api.example.com 10.0.0.5`; no address blocks the name.
    Record {
        /// The name; its sub-domains are covered too. Without it the records are listed.
        name: Option<String>,
        #[arg(value_delimiter = ',')]
        ips: Vec<std::net::IpAddr>,
        /// Remove the record for this name.
        #[arg(long)]
        remove: bool,
    },
    /// A different set of plain servers for one domain (dnsmasq `server=/domain/ip`).
    ServerRule {
        /// The domain; its sub-domains are covered too. Without it the rules are listed.
        domain: Option<String>,
        #[arg(value_delimiter = ',')]
        servers: Vec<String>,
        /// Remove the rule for this domain.
        #[arg(long)]
        remove: bool,
    },
    /// Read a dnsmasq file (`address=`, `server=`); shows the lines it does not use. `--replace` swaps the lists.
    Import {
        path: String,
        #[arg(long)]
        replace: bool,
        /// Only check: show what would happen, store nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print the lists as dnsmasq lines.
    Export,
}

#[derive(Subcommand)]
enum SetCmd {
    /// block | pass
    Ipv6 { mode: String },
    /// on | off
    KillSwitch { state: String },
    /// on | off
    LanBypass { state: String },
    /// EXPERIMENTAL: also capture the traffic of Docker / Podman containers. on | off
    Containers { state: String },
    /// How containers are captured: tproxy (TCP and UDP, does not work with br_netfilter) | redirect (TCP only)
    ContainerMode { mode: String },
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
    /// Add a whole list at once, one rule per line (see docs): gzg rule import direct --file iran.txt
    Import {
        /// Destination for lines that do not name one: direct | block | proxy:<id> | profile:<id>. Omit it when
        /// every line carries its own.
        action: Option<String>,
        /// Read the list from this file ("-" or no file: stdin).
        #[arg(long)]
        file: Option<String>,
        /// Tag the new rules so they can be found and removed together.
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        /// Check the list and say what would be added, change nothing.
        #[arg(long)]
        dry_run: bool,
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
    /// A virtual profile: a named destination many rules can share. gzg profile virtual Abroad --to proxy:p1
    Virtual {
        name: String,
        /// Where it points now: direct | block | proxy:<id>
        #[arg(long)]
        to: String,
    },
    /// Repoint a virtual profile; every rule that uses it follows: gzg profile point <id> proxy:p2
    Point {
        id: String,
        to: String,
    },
    /// Write a profile and its rules to a file you can take to another machine (no ids, no passwords):
    /// gzg profile export <id> --file work.json   (without --file: standard output)
    Export {
        id: String,
        #[arg(short, long)]
        file: Option<String>,
    },
    /// Read such a file. Proxies are matched by name and address, or created; --map picks one yourself:
    /// gzg profile import work.json --map "v2rayN=pabc123"  (use --dry-run first; --into adds to an existing profile)
    Import {
        /// The file, or - for standard input.
        file: String,
        /// "name in the file=local proxy id", or "name in the file=new" to always create it. Repeatable.
        #[arg(long = "map")]
        map: Vec<String>,
        /// Add the rules to this existing profile instead of creating one.
        #[arg(long)]
        into: Option<String>,
        /// Check and report; change nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum AuthCmd {
    /// Is a password set, is TOTP enabled.
    Info,
    /// Set or change the API password (asked without echo, or read from stdin when piped).
    SetPassword,
    /// Start TOTP enrolment: prints the secret and an otpauth:// URI for your authenticator app.
    TotpEnroll,
    /// Finish enrolment with a code from the app; from then on logins need a code.
    TotpConfirm { code: String },
    /// Turn TOTP off.
    TotpDisable,
}

/// One HTTP/1.1 request over the API's Unix socket (the socket needs no login: file permissions decide).
async fn api(cli: &Cli, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
    use tokio::io::AsyncReadExt;
    let sock = cli.api_socket.clone().unwrap_or_else(|| {
        cli.socket
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("api.sock")
    });
    let mut st = tokio::net::UnixStream::connect(&sock).await.map_err(|e| {
        anyhow!(
            "cannot reach the API socket {} ({e}); is gozargahd running?",
            sock.display()
        )
    })?;
    let b = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} /api/v1{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
        b.len()
    );
    st.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    st.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("malformed answer from the API"))?;
    let mut body = rest.to_string();
    if head.to_lowercase().contains("transfer-encoding: chunked") {
        let (mut out, mut r) = (String::new(), rest);
        while let Some((len, tail)) = r.split_once("\r\n") {
            let n = usize::from_str_radix(len.trim(), 16).unwrap_or(0);
            if n == 0 || tail.len() < n {
                break;
            }
            out.push_str(&tail[..n]);
            r = tail.get(n + 2..).unwrap_or("");
        }
        body = out;
    }
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if status >= 400 {
        bail!(
            "{}",
            v["error"]["message"].as_str().unwrap_or("request failed")
        );
    }
    Ok(v)
}

/// Read a password: without echo on a terminal, one line from stdin otherwise. Never from the command line.
fn read_password(prompt: &str) -> Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    let tty = std::io::stdin().is_terminal();
    let mut line = String::new();
    if tty {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        let _ = std::process::Command::new("stty").arg("-echo").status();
        let r = std::io::stdin().lock().read_line(&mut line);
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
        r?;
    } else {
        std::io::stdin().lock().read_line(&mut line)?;
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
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
    if let Some(why) = d["container_problem"].as_str() {
        println!("containers: NOT CAPTURED. {why}");
    } else if d["capture_containers"] == true && d["enabled"] == true {
        let how = if d["features"]["container_redirect"] == true {
            "redirect mode: TCP only, UDP of containers is not captured"
        } else {
            "tproxy mode: TCP and UDP"
        };
        println!("containers: captured ({how})");
    }
    println!(
        "ipv6: {}   listen port: {}   connections in table: {}",
        s(d, "ipv6"),
        s(d, "listen_port"),
        s(d, "connections")
    );
    let f = &d["features"];
    let on = |b: &Value| if *b == true { "yes" } else { "NO" };
    if d["enabled"] == true {
        println!("verified in the running ruleset: dns-redirect {}  ipv6-block {}  kill-switch {}  dot-block {}", on(&f["dns_redirect"]), on(&f["ipv6_block"]), on(&f["kill_switch"]), on(&f["dot_block"]));
        println!(
            "dns: {}% encrypted, {} queries, {} fallbacks, {} failures   kill switch setting: {}",
            s(&d["dns"]["stats"], "encrypted_pct"),
            s(&d["dns"]["stats"], "total"),
            s(&d["dns"]["stats"], "plain_fallbacks"),
            s(&d["dns"]["stats"], "failures"),
            s(d, "kill_switch")
        );
        if let Some(ts) = d["leak_tests"].as_array() {
            for t in ts {
                println!("leak test {:<12} {}", s(t, "kind"), s(t, "outcome"));
            }
        }
    }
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
        Cmd::LeakTest => {
            let d = ask(&cli, Request::LeakTest).await?;
            if !out(&cli, &d) {
                let mut bad = 0;
                for t in d.as_array().cloned().unwrap_or_default() {
                    let o = s(&t, "outcome");
                    if o == "fail" {
                        bad += 1;
                    }
                    println!(
                        "{:<8} {:<12} {}",
                        match o.as_str() {
                            "pass" => "PASS",
                            "fail" => "FAIL",
                            _ => "unknown",
                        },
                        s(&t, "kind"),
                        s(&t, "detail")
                    );
                }
                if bad > 0 {
                    std::process::exit(2);
                }
            }
        }
        Cmd::Set { cmd } => {
            use gozargah_core::app::SettingsPatch;
            use gozargah_core::model::{Ipv6Mode, KillSwitch};
            let onoff = |v: &str| -> Result<bool> {
                match v {
                    "on" => Ok(true),
                    "off" => Ok(false),
                    o => bail!("expected on or off, not {o:?}"),
                }
            };
            let mut p = SettingsPatch::default();
            match cmd {
                SetCmd::Ipv6 { mode } => {
                    p.ipv6 = Some(match mode.as_str() {
                        "block" => Ipv6Mode::Block,
                        "pass" => Ipv6Mode::Pass,
                        o => bail!("mode must be block or pass, not {o:?}"),
                    })
                }
                SetCmd::KillSwitch { state } => {
                    p.kill_switch = Some(if onoff(state)? {
                        KillSwitch::On
                    } else {
                        KillSwitch::Off
                    })
                }
                SetCmd::LanBypass { state } => p.lan_bypass = Some(onoff(state)?),
                SetCmd::Containers { state } => p.capture_containers = Some(onoff(state)?),
                SetCmd::ContainerMode { mode } => {
                    p.container_mode = Some(match mode.as_str() {
                        "tproxy" => gozargah_core::model::ContainerMode::Tproxy,
                        "redirect" => gozargah_core::model::ContainerMode::Redirect,
                        o => bail!("mode must be tproxy or redirect, not {o:?}"),
                    })
                }
            }
            let d = ask(&cli, Request::Settings { patch: p }).await?;
            if !out(&cli, &d) {
                print_status(&d)
            }
        }
        Cmd::Dns { cmd } => {
            use gozargah_core::app::SettingsPatch;
            let onoff = |v: &str| -> Result<bool> {
                match v {
                    "on" => Ok(true),
                    "off" => Ok(false),
                    o => bail!("expected on or off, not {o:?}"),
                }
            };
            let mut p = SettingsPatch::default();
            match cmd {
                DnsCmd::Status => {
                    let d = ask(&cli, Request::DnsStatus).await?;
                    if !out(&cli, &d) {
                        let (x, st, f) = (&d["dns"], &d["dns"]["stats"], &d["features"]);
                        println!(
                            "DNS: {}   scope: {}   provider: {}   route: {}",
                            match (x["enabled"] == true, x["active"] == true, x["encrypt"] != false) {
                                (_, true, true) => "ACTIVE, encrypted (verified in the firewall)",
                                (_, true, false) => "ACTIVE, PLAIN TEXT (verified in the firewall; nothing is encrypted)",
                                (true, false, _) => "set to answer, NOT active (capture is off)",
                                (false, _, _) => "off (programs ask their own servers)",
                            },
                            match x["scope"].as_str() {
                                Some("proxied") => "only names that go through a proxy",
                                _ => "all lookups",
                            },
                            s(x, "provider"),
                            match x["route"]["type"].as_str() {
                                Some("proxy") => format!("proxy:{}", s(&x["route"], "proxy_id")),
                                Some(t) => t.to_string(),
                                None => "-".into(),
                            }
                        );
                        if x["encrypt"] == false && x["enabled"] == true {
                            println!(
                                "PLAIN TEXT MODE: lookups are answered in plain text by {}",
                                {
                                    let u: Vec<&str> = x["upstreams"]
                                        .as_array()
                                        .into_iter()
                                        .flatten()
                                        .filter_map(|v| v.as_str())
                                        .collect();
                                    if u.is_empty() {
                                        "the resolver the program asked".to_string()
                                    } else {
                                        u.join(", ")
                                    }
                                }
                            );
                        }
                        println!(
                            "records: {}   server rules: {}",
                            s(x, "records"),
                            s(x, "server_rules")
                        );
                        let count = |k: &str| x[k].as_u64().unwrap_or(0);
                        let in_use = count("records") + count("server_rules") > 0
                            || x["upstreams"].as_array().is_some_and(|u| !u.is_empty());
                        if x["active"] != true && in_use {
                            println!(
                                "NOT IN EFFECT: {}. The records, server rules and servers are saved, but no program is using them.",
                                if x["enabled"] == false {
                                    "DNS is set to off (gzg dns mode encrypted)"
                                } else {
                                    "the port-53 redirect is not in the firewall (capture is off)"
                                }
                            );
                        }
                        println!("upstream: {}", s(st, "upstream"));
                        println!("queries: {} (doh {}, cache {}, plain fallbacks {}, failures {})   encrypted: {}%", s(st, "total"), s(st, "doh"), s(st, "cache"), s(st, "plain_fallbacks"), s(st, "failures"), s(st, "encrypted_pct"));
                        // the chain, in the order it is tried when DoH fails
                        let step = |on: bool| if on { "ON (plain text)" } else { "off" };
                        println!(
                            "when DoH fails: 1. your servers: {}   2. the system resolver: {}{}",
                            step(x["fallback_plain"] == true),
                            step(x["fallback_system"] == true),
                            if x["fallback_plain"] != true && x["fallback_system"] != true {
                                "   (so the lookup fails, nothing is sent in plain text)"
                            } else {
                                ""
                            }
                        );
                        if !st["last_error"].is_null() {
                            println!("last error: {}", s(st, "last_error"));
                        }
                        let tick = |b: &Value| if *b == true { "present" } else { "ABSENT" };
                        println!("in the running ruleset: redirect {}, leak guard {} ({} packets caught), DoT block {}, known-DoH block {}", tick(&f["dns_redirect"]), tick(&f["dns_leak_guard"]), s(f, "dns_leak_packets"), tick(&f["dot_block"]), tick(&f["doh_block"]));
                    }
                    return Ok(());
                }
                DnsCmd::Log { limit } => {
                    let d = ask(
                        &cli,
                        Request::DnsLog {
                            limit: Some(*limit),
                        },
                    )
                    .await?;
                    if !out(&cli, &d) {
                        println!(
                            "{:<28} {:>5} {:<8} {:>6}  {:<14} answer",
                            "name", "type", "source", "ms", "app"
                        );
                        for e in d.as_array().cloned().unwrap_or_default() {
                            let exe = e["exe"]
                                .as_str()
                                .map(|x| x.rsplit('/').next().unwrap_or(x).to_string())
                                .unwrap_or_else(|| "-".into());
                            let ans = e["answers"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| x.as_str())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                })
                                .unwrap_or_default();
                            println!(
                                "{:<28} {:>5} {:<8} {:>6}  {:<14} {}",
                                s(&e, "name"),
                                s(&e, "qtype"),
                                s(&e, "source"),
                                s(&e, "latency_ms"),
                                exe,
                                ans
                            );
                        }
                    }
                    return Ok(());
                }
                DnsCmd::Query { name, qtype } => {
                    let d = ask(
                        &cli,
                        Request::DnsQuery {
                            name: name.clone(),
                            qtype: Some(qtype.clone()),
                        },
                    )
                    .await?;
                    if !out(&cli, &d) {
                        println!(
                            "rcode {}  {}",
                            s(&d, "rcode"),
                            d["answers"]
                                .as_array()
                                .map(|a| a
                                    .iter()
                                    .filter_map(|x| x.as_str())
                                    .collect::<Vec<_>>()
                                    .join(" "))
                                .unwrap_or_default()
                        );
                    }
                    return Ok(());
                }
                DnsCmd::Provider { id, url, bootstrap } => {
                    p.dns_provider = Some(id.clone());
                    if let Some(u) = url {
                        p.dns_custom_url = Some(u.clone());
                    }
                    if !bootstrap.is_empty() {
                        p.dns_bootstrap = Some(bootstrap.clone());
                    }
                }
                DnsCmd::Route { route } => {
                    use gozargah_core::model::DnsRoute;
                    p.dns_route = Some(match route.as_str() {
                        "auto" => DnsRoute::Auto,
                        "direct" => DnsRoute::Direct,
                        r => match r.strip_prefix("proxy:") {
                            Some(id) if !id.is_empty() => DnsRoute::Proxy {
                                proxy_id: id.into(),
                            },
                            _ => bail!("route must be auto, direct or proxy:<id>"),
                        },
                    });
                }
                DnsCmd::Fallback { state } => p.dns_fallback_plain = Some(onoff(state)?),
                DnsCmd::FallbackSystem { state } => p.dns_fallback_system = Some(onoff(state)?),
                DnsCmd::BlockDot { state } => p.dns_block_dot = Some(onoff(state)?),
                DnsCmd::BlockKnownDoh { state } => p.dns_block_known_doh = Some(onoff(state)?),
                DnsCmd::Intercept { state } => p.dns_enabled = Some(onoff(state)?),
                DnsCmd::Scope { scope } => {
                    use gozargah_core::model::DnsScope;
                    p.dns_scope = Some(match scope.as_str() {
                        "all" => DnsScope::All,
                        "proxied" => DnsScope::Proxied,
                        o => bail!("scope must be all or proxied, not {o:?}"),
                    });
                }
                DnsCmd::Ca { path } => p.dns_ca_file = Some(path.clone()),
                DnsCmd::Mode { mode } => match mode.as_str() {
                    "encrypted" => {
                        p.dns_enabled = Some(true);
                        p.dns_encrypt = Some(true);
                    }
                    "plain" => {
                        p.dns_enabled = Some(true);
                        p.dns_encrypt = Some(false);
                    }
                    "off" => p.dns_enabled = Some(false), // keeps the encrypted/plain choice for later
                    o => bail!("mode must be encrypted, plain or off, not {o:?}"),
                },
                DnsCmd::Upstream {
                    servers,
                    remove,
                    set,
                } => {
                    let d = ask(&cli, Request::ConfigShow).await?;
                    let cur: Vec<String> = d["settings"]["dns"]["upstreams"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    if servers.is_empty() && !*set {
                        if !out(&cli, &d["settings"]["dns"]["upstreams"]) {
                            for u in &cur {
                                println!("{u}");
                            }
                            if cur.is_empty() {
                                println!("(none: the resolver the program asked is used)");
                            }
                        }
                        return Ok(());
                    }
                    let new: Vec<String> = if *set {
                        servers.clone()
                    } else if *remove {
                        cur.into_iter().filter(|u| !servers.contains(u)).collect()
                    } else {
                        cur.into_iter().chain(servers.iter().cloned()).collect()
                    };
                    p.dns_upstreams = Some(new);
                }
                DnsCmd::Record { name, ips, remove } => {
                    let d = ask(&cli, Request::ConfigShow).await?;
                    let mut cur: Vec<gozargah_core::model::DnsRecord> =
                        serde_json::from_value(d["settings"]["dns"]["records"].clone())
                            .unwrap_or_default();
                    let Some(name) = name else {
                        if !out(&cli, &d["settings"]["dns"]["records"]) {
                            for r in &cur {
                                let ips: Vec<String> =
                                    r.ips.iter().map(|i| i.to_string()).collect();
                                println!(
                                    "{:<40} {}{}",
                                    r.name,
                                    if ips.is_empty() {
                                        "(blocked)".into()
                                    } else {
                                        ips.join(", ")
                                    },
                                    if r.enabled { "" } else { "   [off]" }
                                );
                            }
                            if cur.is_empty() {
                                println!("(no records)");
                            }
                        }
                        return Ok(());
                    };
                    let key = gozargah_core::model::clean_dns_name(name)
                        .ok_or_else(|| anyhow::anyhow!("{name:?} is not a valid domain name"))?;
                    cur.retain(|r| r.name != key);
                    if !*remove {
                        cur.push(gozargah_core::model::DnsRecord {
                            name: key,
                            ips: ips.clone(),
                            enabled: true,
                        });
                    }
                    p.dns_records = Some(cur);
                }
                DnsCmd::ServerRule {
                    domain,
                    servers,
                    remove,
                } => {
                    let d = ask(&cli, Request::ConfigShow).await?;
                    let mut cur: Vec<gozargah_core::model::DnsServerRule> =
                        serde_json::from_value(d["settings"]["dns"]["server_rules"].clone())
                            .unwrap_or_default();
                    let Some(domain) = domain else {
                        if !out(&cli, &d["settings"]["dns"]["server_rules"]) {
                            for r in &cur {
                                println!(
                                    "{:<40} {}{}",
                                    r.domain,
                                    r.servers.join(", "),
                                    if r.enabled { "" } else { "   [off]" }
                                );
                            }
                            if cur.is_empty() {
                                println!("(no server rules)");
                            }
                        }
                        return Ok(());
                    };
                    let key = gozargah_core::model::clean_dns_name(domain)
                        .ok_or_else(|| anyhow::anyhow!("{domain:?} is not a valid domain name"))?;
                    cur.retain(|r| r.domain != key);
                    if !*remove {
                        cur.push(gozargah_core::model::DnsServerRule {
                            domain: key,
                            servers: servers.clone(),
                            enabled: true,
                        });
                    }
                    p.dns_server_rules = Some(cur);
                }
                DnsCmd::Import {
                    path,
                    replace,
                    dry_run,
                } => {
                    let text = std::fs::read_to_string(path)
                        .map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
                    let d = ask(
                        &cli,
                        Request::DnsImport {
                            text,
                            replace: *replace,
                            dry_run: *dry_run,
                        },
                    )
                    .await?;
                    if !out(&cli, &d) {
                        println!(
                            "{}: {} upstream(s), {} record(s), {} server rule(s)",
                            if *dry_run { "would add" } else { "added" },
                            s(&d, "upstreams"),
                            s(&d, "records"),
                            s(&d, "server_rules")
                        );
                        for k in d["skipped"].as_array().into_iter().flatten() {
                            println!(
                                "  not used, line {}: {}   ({})",
                                s(k, "line"),
                                s(k, "text"),
                                s(k, "reason")
                            );
                        }
                    }
                    return Ok(());
                }
                DnsCmd::Export => {
                    let d = ask(&cli, Request::DnsExport).await?;
                    if !out(&cli, &d) {
                        print!("{}", s(&d, "text"));
                    }
                    return Ok(());
                }
            }
            let d = ask(&cli, Request::Settings { patch: p }).await?;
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
        Cmd::Rule { cmd } => {
            match cmd {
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
                RuleCmd::Import {
                    action,
                    file,
                    group,
                    profile,
                    dry_run,
                } => {
                    use std::io::Read;
                    let default = action
                        .as_deref()
                        .map(parse_action)
                        .transpose()
                        .map_err(|e| anyhow!(e))?;
                    let mut text = String::new();
                    match file.as_deref() {
                        Some(f) if f != "-" => {
                            text = std::fs::read_to_string(f).map_err(|e| anyhow!("{f}: {e}"))?
                        }
                        _ => {
                            std::io::stdin().read_to_string(&mut text)?;
                        }
                    }
                    let d = ask(
                        &cli,
                        Request::RulesImport {
                            profile: profile.clone(),
                            text,
                            default,
                            group: group.clone(),
                            dry_run: *dry_run,
                        },
                    )
                    .await?;
                    if !out(&cli, &d) {
                        let n = d["added"].as_u64().unwrap_or(0);
                        if *dry_run {
                            println!("the list is valid: {n} rule(s) would be added (nothing was changed)");
                        } else {
                            println!("added {n} rule(s)");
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
            }
        }
        Cmd::Profile { cmd } => match cmd {
            ProfileCmd::List => {
                let d = ask(&cli, Request::ProfileList).await?;
                if !out(&cli, &d) {
                    for p in d["profiles"].as_array().cloned().unwrap_or_default() {
                        let virt = p["kind"] == "virtual";
                        println!(
                            "{} {:<12} {:<20} {}",
                            if p["id"] == d["active"] { "*" } else { " " },
                            s(&p, "id"),
                            s(&p, "name"),
                            if virt {
                                format!(
                                    "virtual -> {}   ({} rule(s) use it)",
                                    act(&p["default_action"]),
                                    s(&p, "used_by")
                                )
                            } else {
                                format!(
                                    "{} rules, default {}",
                                    s(&p, "rules"),
                                    act(&p["default_action"])
                                )
                            }
                        );
                    }
                }
            }
            ProfileCmd::Add { name, default } => {
                let profile = Profile {
                    id: String::new(),
                    kind: ProfileKind::Normal,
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
            ProfileCmd::Virtual { name, to } => {
                let profile = Profile {
                    id: String::new(),
                    kind: ProfileKind::Virtual,
                    name: name.clone(),
                    color: None,
                    rules: vec![],
                    default_action: parse_action(to).map_err(|e| anyhow!(e))?,
                };
                println!(
                    "added virtual profile {}   use it in rules as: profile:{0}",
                    ask(&cli, Request::ProfileAdd { profile })
                        .await?
                        .as_str()
                        .unwrap_or("?")
                );
            }
            ProfileCmd::Export { id, file } => {
                let d = ask(&cli, Request::ProfileExport { id: id.clone() }).await?;
                let text = serde_json::to_string_pretty(&d)? + "\n";
                match file {
                    Some(f) => {
                        std::fs::write(f, &text).map_err(|e| anyhow!("{f}: {e}"))?;
                        let n = d["profile"]["rules"].as_array().map_or(0, Vec::len);
                        eprintln!("wrote {n} rule(s) to {f} (proxy passwords are never included)");
                    }
                    None => print!("{text}"),
                }
            }
            ProfileCmd::Import {
                file,
                map,
                into,
                dry_run,
            } => {
                use std::io::Read;
                let mut text = String::new();
                if file == "-" {
                    std::io::stdin().read_to_string(&mut text)?;
                } else {
                    text = std::fs::read_to_string(file).map_err(|e| anyhow!("{file}: {e}"))?;
                }
                let bundle: gozargah_core::profile_io::Bundle = serde_json::from_str(&text)
                    .map_err(|e| anyhow!("{file} is not a Gozargah profile file: {e}"))?;
                let mut mapping = std::collections::BTreeMap::new();
                for m in map {
                    let (name, to) = m.rsplit_once('=').ok_or_else(|| {
                        anyhow!("--map wants \"name in the file=proxy id\", got {m:?}")
                    })?;
                    mapping.insert(
                        name.to_string(),
                        if to == "new" {
                            gozargah_core::profile_io::Mapping::Create
                        } else {
                            gozargah_core::profile_io::Mapping::Existing { id: to.to_string() }
                        },
                    );
                }
                let d = ask(
                    &cli,
                    Request::ProfileImport {
                        bundle,
                        mapping,
                        into: into.clone(),
                        dry_run: *dry_run,
                    },
                )
                .await?;
                if !out(&cli, &d) {
                    for p in d["proxies"].as_array().cloned().unwrap_or_default() {
                        let line = if p["result"] == "existing" {
                            format!(
                                "uses your proxy {} ({}){}",
                                s(&p, "name"),
                                s(&p, "id"),
                                if p["same_address"] == false {
                                    "   <- different address"
                                } else {
                                    ""
                                }
                            )
                        } else {
                            format!("will be added as {}", s(&p, "as_name"))
                        };
                        println!("  proxy {:<18} {line}", s(&p, "name_in_file"));
                    }
                    for n in d["new_profiles"].as_array().cloned().unwrap_or_default() {
                        println!("  new profile  {}", n.as_str().unwrap_or("?"));
                    }
                    for n in d["reused_profiles"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "  existing virtual profile used as it is: {}",
                            n.as_str().unwrap_or("?")
                        );
                    }
                    for w in d["warnings"].as_array().cloned().unwrap_or_default() {
                        println!("  ! {}", w.as_str().unwrap_or("?"));
                    }
                    if *dry_run {
                        println!(
                            "valid: {} rule(s) would be added (nothing was changed)",
                            s(&d, "rules")
                        );
                    } else {
                        println!(
                            "imported {} rule(s) into {} ({})",
                            s(&d, "rules"),
                            s(&d, "profile_name"),
                            s(&d, "profile_id")
                        );
                    }
                }
            }
            ProfileCmd::Point { id, to } => {
                ask(
                    &cli,
                    Request::ProfilePoint {
                        id: id.clone(),
                        to: parse_action(to).map_err(|e| anyhow!(e))?,
                    },
                )
                .await?;
                println!("{id} now points at {to}; every rule that uses it follows");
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
        Cmd::Auth { cmd } => {
            match cmd {
                AuthCmd::Info => {
                    let d = api(&cli, "GET", "/auth/info", None).await?;
                    if !out(&cli, &d) {
                        println!(
                            "password: {}   TOTP: {}",
                            if d["password_set"] == true {
                                "set"
                            } else {
                                "NOT set"
                            },
                            if d["totp_enabled"] == true {
                                "enabled"
                            } else {
                                "off"
                            }
                        );
                    }
                }
                AuthCmd::SetPassword => {
                    let pw = read_password("new password (min 10 characters): ")?;
                    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                        let again = read_password("again: ")?;
                        if again != pw {
                            bail!("the two entries differ");
                        }
                    }
                    api(
                        &cli,
                        "POST",
                        "/auth/password",
                        Some(serde_json::json!({"new_password": pw})),
                    )
                    .await?;
                    println!("password set; every existing login session was ended");
                }
                AuthCmd::TotpEnroll => {
                    let d = api(&cli, "POST", "/auth/totp/enroll", None).await?;
                    if !out(&cli, &d) {
                        println!("secret:  {}", s(&d, "secret"));
                        println!("uri:     {}", s(&d, "otpauth_uri"));
                        println!("Add it to your authenticator app, then run: gzg auth totp-confirm <code>");
                        println!("Until then TOTP is NOT required.");
                    }
                }
                AuthCmd::TotpConfirm { code } => {
                    api(
                        &cli,
                        "POST",
                        "/auth/totp/confirm",
                        Some(serde_json::json!({"code": code})),
                    )
                    .await?;
                    println!("TOTP is enabled: logins over the network now need a code");
                }
                AuthCmd::TotpDisable => {
                    api(
                        &cli,
                        "POST",
                        "/auth/totp/disable",
                        Some(serde_json::json!({})),
                    )
                    .await?;
                    println!("TOTP is off");
                }
            }
        }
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

//! Guard: the only code that touches nftables / ip rule / ip route.
//! Everything lives in ONE table (`inet gozargah`), one fwmark and one route table, so removal is exact
//! and other tables (docker, firewalld, ufw) are never touched.
//!
//! Verification (principle: never show a feature as active unless its system state was verified):
//! after `apply` we store the kernel's own normalised `nft list table` text as a baseline; `verify` re-reads the
//! system and compares. Packet counters are normalised away (they change with traffic); any other difference
//! (rule deleted, table flushed by someone else) => `Degraded`. Per-feature states (`Features`) are read from the
//! same fresh listing through rule comments, so the UI can show "IPv6 blocked: verified" only when that very rule
//! exists in the running ruleset.

use std::io;
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::doh::KNOWN_DOH_IPS;
use crate::model::{Ipv6Mode, KillSwitch, Settings};
use crate::net::{BYPASS_MARK, CAPTURE_MARK};

pub const TABLE: &str = "gozargah";
pub const ROUTE_TABLE: u32 = 2380;

const LAN4: &str =
    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255";

pub const C_DNS: &str = "gzg-dns";
pub const C_DNS_LEAK: &str = "gzg-dnsleak";
pub const C_DOT: &str = "gzg-dot";
pub const C_DOH: &str = "gzg-doh";
pub const C_KS: &str = "gzg-ks";
pub const C_V6: &str = "gzg-v6";
pub const C_CT: &str = "gzg-ct";

/// Interfaces that carry container traffic: the default Docker / Podman bridge and user-defined networks
/// (`br-<hash>`, Compose). Matched by name, so a network created later is covered without re-applying.
const CT_IFACES: &str = r#"{ "docker0", "br-*", "podman*", "cni-podman*" }"#;
/// Destinations a container must be able to reach WITHOUT the proxy: other containers, the host, the LAN.
const CT_LOCAL4: &str =
    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255";

/// The complete nft script for the given settings. Pure: tested without root.
pub fn render_ruleset(s: &Settings) -> String {
    let (byp, cap) = (format!("0x{BYPASS_MARK:x}"), format!("0x{CAPTURE_MARK:x}"));
    let dns = s.dns.enabled;
    let lan_return = if s.lan_bypass {
        format!("    ip daddr {{ {LAN4} }} return\n")
    } else {
        String::new()
    };
    // port 53 is never marked for capture: it is redirected (nat) to the internal resolver instead
    let dns_skip = if dns { "    th dport 53 return\n" } else { "" };

    let mut out = format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n  chain ctinit {{\n    type filter hook output priority raw; policy accept;\n    ct state invalid return\n  }}\n  chain out {{\n    type route hook output priority mangle; policy accept;\n    meta mark {byp} return\n    ip daddr 127.0.0.0/8 return\n    fib daddr type local return\n{lan_return}{dns_skip}    ct mark {cap} meta mark set {cap} return\n    ct state != new return\n    meta l4proto tcp tcp flags & (syn | ack) != syn return\n    meta l4proto {{ tcp, udp }} meta mark set {cap} ct mark set {cap}\n  }}\n  chain pre {{\n    type filter hook prerouting priority mangle; policy accept;\n    meta mark {cap} meta l4proto {{ tcp, udp }} tproxy ip to :{port}\n  }}\n",
        port = s.listen_port,
    );

    if s.capture_containers {
        out.push_str(&container_chains(s));
    }

    if dns {
        out.push_str(&format!(
            "  chain dnsnat {{\n    type nat hook output priority dstnat; policy accept;\n    meta mark {byp} return\n    ip daddr 127.0.0.0/8 return\n    meta nfproto ipv4 udp dport 53 redirect to :{p} comment \"{C_DNS}\"\n    meta nfproto ipv4 tcp dport 53 redirect to :{p} comment \"{C_DNS}\"\n  }}\n",
            p = s.dns.port
        ));
    }

    // filter-stage guards (after the capture mark, so only OUR sockets carry the bypass mark here)
    let mut f = String::new();
    if dns {
        // anything still heading to a real resolver on :53 means the redirect failed: count it and drop it
        f.push_str(&format!(
            "    th dport 53 counter drop comment \"{C_DNS_LEAK}\"\n"
        ));
    }
    if s.dns.block_dot {
        f.push_str(&format!("    tcp dport 853 reject with tcp reset comment \"{C_DOT}\"\n    udp dport 853 reject comment \"{C_DOT}\"\n"));
    }
    if s.dns.block_known_doh {
        let ips = KNOWN_DOH_IPS.join(", ");
        f.push_str(&format!("    ip daddr {{ {ips} }} tcp dport 443 reject with tcp reset comment \"{C_DOH}\"\n    ip daddr {{ {ips} }} udp dport 443 reject comment \"{C_DOH}\"\n"));
    }
    if s.kill_switch == KillSwitch::On {
        // protocols that cannot go through a TCP/UDP proxy would leave the machine unprotected
        // `ct direction reply`: the answer to something that came IN (a ping, an SSH login) is not a leak, and a
        // server must keep answering its admin; only packets that START a conversation are dropped
        f.push_str(&format!("    meta nfproto ipv4 meta l4proto != {{ tcp, udp }} ct direction original ip daddr != {{ {LAN4} }} counter drop comment \"{C_KS}\"\n"));
    }
    if !f.is_empty() {
        out.push_str(&format!("  chain guard {{\n    type filter hook output priority filter; policy accept;\n    meta mark {byp} return\n    ip daddr 127.0.0.0/8 return\n{f}  }}\n"));
    }

    if s.ipv6 == Ipv6Mode::Block {
        out.push_str(&format!(
            "  chain out6 {{\n    type filter hook output priority filter; policy accept;\n    meta mark {byp} return\n    oifname \"lo\" return\n    meta nfproto ipv6 ip6 daddr {{ fe80::/10, fc00::/7, ff02::/16 }} return\n    meta nfproto ipv6 ct direction reply return\n    meta nfproto ipv6 counter reject with icmpx type admin-prohibited comment \"{C_V6}\"\n  }}\n"
        ));
    }
    out.push_str("}\n");
    out
}

/// The extra chain of "capture containers". Packets of a container enter the host over a bridge, so they are caught in
/// `prerouting` (our `out` chain only sees packets the host itself sends).
///
/// TCP and UDP from a container interface to a destination OUTSIDE the private ranges go to the same transparent
/// listener as the host's own traffic. Container to container, container to the host and the LAN are left alone.
/// Replies (`ct direction reply`) are never touched: the answer of a published port (`docker -p`) to a client on the
/// internet leaves through the same bridge and must not be proxied.
///
/// Fail-closed: with the daemon gone there is no listener behind the TPROXY rule, so the packet dies instead of leaving
/// directly (tested in the lab with the daemon killed; no separate drop rule is needed).
///
/// DNS of a container is ordinary port-53 traffic: it follows the rules like any other connection and is NOT encrypted
/// by DoH. (Redirecting it to the internal resolver does not work: that listens on 127.0.0.1 only.)
fn container_chains(s: &Settings) -> String {
    let (cap, byp) = (format!("0x{CAPTURE_MARK:x}"), format!("0x{BYPASS_MARK:x}"));
    let local = if s.lan_bypass {
        CT_LOCAL4
    } else {
        "127.0.0.0/8"
    };
    format!(
        "  chain ctpre {{\n    type filter hook prerouting priority mangle; policy accept;\n    iifname != {CT_IFACES} return\n    ct direction reply return\n    meta mark {byp} return\n    ip daddr {{ {local} }} return\n    fib daddr type local return\n    meta l4proto {{ tcp, udp }} meta mark set {cap} tproxy ip to :{port} counter comment \"{C_CT}\"\n  }}\n",
        port = s.listen_port,
    )
}

/// Replace `packets N bytes M` so two listings of the same rules compare equal while traffic flows.
pub fn normalize_listing(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut it = t.split(' ').peekable();
    while let Some(tok) = it.next() {
        if tok == "packets" {
            out.push_str("packets _ bytes _");
            it.next(); // N
            if it.peek() == Some(&"bytes") {
                it.next();
                it.next(); // M
            }
        } else {
            out.push_str(tok);
        }
        if it.peek().is_some() {
            out.push(' ');
        }
    }
    out
}

/// Packets counted by the rule carrying `comment` (0 if the rule or counter is missing).
pub fn counter_for(listing: &str, comment: &str) -> u64 {
    listing
        .lines()
        .find(|l| l.contains(&format!("\"{comment}\"")))
        .and_then(|l| l.split("packets ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Which protections are PRESENT in a (fresh) listing. Presence of the rule, not intent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Features {
    pub dns_redirect: bool,
    pub dns_leak_guard: bool,
    pub dot_block: bool,
    pub doh_block: bool,
    pub kill_switch: bool,
    pub ipv6_block: bool,
    /// Container traffic is caught (`prerouting` chain present) and cut off when the daemon is gone.
    pub container_capture: bool,
    pub dns_leak_packets: u64,
    pub ipv6_block_packets: u64,
    pub ks_packets: u64,
}

pub fn features_from(listing: &str) -> Features {
    let has = |c: &str| listing.contains(&format!("\"{c}\""));
    Features {
        dns_redirect: has(C_DNS),
        dns_leak_guard: has(C_DNS_LEAK),
        dot_block: has(C_DOT),
        doh_block: has(C_DOH),
        kill_switch: has(C_KS),
        ipv6_block: has(C_V6),
        container_capture: has(C_CT),
        dns_leak_packets: counter_for(listing, C_DNS_LEAK),
        ipv6_block_packets: counter_for(listing, C_V6),
        ks_packets: counter_for(listing, C_KS),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Verified {
    /// Nothing is applied (capture disabled).
    Off,
    /// System state re-read and equal to what we applied, at this time.
    Ok { at_ms: u64 },
    /// Applied but the system no longer matches (or could not be read).
    Degraded { reason: String, at_ms: u64 },
}

pub struct Guard {
    nft: String,
    ip: String,
    baseline: tokio::sync::Mutex<Option<String>>,
}

impl Guard {
    pub fn new() -> Self {
        Self {
            nft: "nft".into(),
            ip: "ip".into(),
            baseline: Default::default(),
        }
    }

    async fn run(
        &self,
        bin: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> io::Result<(bool, String)> {
        let mut c = Command::new(bin);
        c.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = c
            .spawn()
            .map_err(|e| io::Error::new(e.kind(), format!("cannot run {bin}: {e}")))?;
        if let (Some(text), Some(mut si)) = (stdin, child.stdin.take()) {
            si.write_all(text.as_bytes()).await?;
        }
        let out = child.wait_with_output().await?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok((out.status.success(), text))
    }

    /// Raw listing (with live counters).
    pub async fn listing(&self) -> io::Result<String> {
        let (ok, t) = self
            .run(&self.nft, &["list", "table", "inet", TABLE], None)
            .await?;
        if ok {
            Ok(t)
        } else {
            Err(io::Error::other(format!(
                "nft list table failed: {}",
                t.trim()
            )))
        }
    }

    async fn rule_present(&self) -> io::Result<bool> {
        let (_, t) = self.run(&self.ip, &["-4", "rule", "show"], None).await?;
        let want = format!("fwmark 0x{CAPTURE_MARK:x}");
        Ok(t.lines()
            .any(|l| l.contains(&want) && l.contains(&format!("lookup {ROUTE_TABLE}"))))
    }

    /// Install (or atomically replace) the capture rules and policy routing, then record the baseline.
    pub async fn apply(&self, s: &Settings) -> io::Result<()> {
        let (ok, t) = self
            .run(&self.nft, &["-f", "-"], Some(&render_ruleset(s)))
            .await?;
        if !ok {
            return Err(io::Error::other(format!(
                "nft refused the ruleset: {}",
                t.trim()
            )));
        }
        if !self.rule_present().await? {
            let (ok, t) = self
                .run(
                    &self.ip,
                    &[
                        "-4",
                        "rule",
                        "add",
                        "fwmark",
                        &format!("0x{CAPTURE_MARK:x}"),
                        "lookup",
                        &ROUTE_TABLE.to_string(),
                    ],
                    None,
                )
                .await?;
            if !ok {
                let _ = self.remove().await;
                return Err(io::Error::other(format!(
                    "ip rule add failed: {}",
                    t.trim()
                )));
            }
        }
        let (ok, t) = self
            .run(
                &self.ip,
                &[
                    "-4",
                    "route",
                    "replace",
                    "local",
                    "default",
                    "dev",
                    "lo",
                    "table",
                    &ROUTE_TABLE.to_string(),
                ],
                None,
            )
            .await?;
        if !ok {
            let _ = self.remove().await;
            return Err(io::Error::other(format!(
                "ip route replace failed: {}",
                t.trim()
            )));
        }
        *self.baseline.lock().await = Some(normalize_listing(&self.listing().await?));
        Ok(())
    }

    /// Re-read the system and compare with what we applied. Also returns the protections present in the fresh listing.
    pub async fn verify(&self, now_ms: u64) -> (Verified, Features) {
        let Some(base) = self.baseline.lock().await.clone() else {
            return (Verified::Off, Features::default());
        };
        let degraded = |reason: String, f: Features| {
            (
                Verified::Degraded {
                    reason,
                    at_ms: now_ms,
                },
                f,
            )
        };
        let (cur, feats) = match self.listing().await {
            Err(e) => {
                return degraded(
                    format!("nft table missing or unreadable: {e}"),
                    Features::default(),
                )
            }
            Ok(t) => (normalize_listing(&t), features_from(&t)),
        };
        if cur != base {
            return degraded("nft ruleset differs from the applied one".into(), feats);
        }
        match self.rule_present().await {
            Ok(true) => {}
            Ok(false) => return degraded("ip rule for the capture mark is missing".into(), feats),
            Err(e) => return degraded(format!("cannot read ip rules: {e}"), feats),
        }
        match self
            .run(
                &self.ip,
                &["-4", "route", "show", "table", &ROUTE_TABLE.to_string()],
                None,
            )
            .await
        {
            Ok((true, t)) if t.contains("local default dev lo") => {
                (Verified::Ok { at_ms: now_ms }, feats)
            }
            Ok(_) => degraded("capture route table is empty".into(), feats),
            Err(e) => degraded(format!("cannot read route table: {e}"), feats),
        }
    }

    /// Remove everything we installed. Idempotent; the same steps as `scripts/panic-reset.sh`.
    pub async fn remove(&self) -> io::Result<()> {
        *self.baseline.lock().await = None;
        let _ = self
            .run(&self.nft, &["delete", "table", "inet", TABLE], None)
            .await;
        for _ in 0..8 {
            let (ok, _) = self
                .run(
                    &self.ip,
                    &[
                        "-4",
                        "rule",
                        "del",
                        "fwmark",
                        &format!("0x{CAPTURE_MARK:x}"),
                        "lookup",
                        &ROUTE_TABLE.to_string(),
                    ],
                    None,
                )
                .await?;
            if !ok {
                break;
            }
        }
        let _ = self
            .run(
                &self.ip,
                &["-4", "route", "flush", "table", &ROUTE_TABLE.to_string()],
                None,
            )
            .await;
        Ok(())
    }
}

impl Default for Guard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s() -> Settings {
        Settings::default()
    }

    #[test]
    fn container_capture_is_off_by_default_and_only_catches_bridges_and_new_packets() {
        assert!(!render_ruleset(&s()).contains("ctpre"));
        let on = render_ruleset(&Settings {
            capture_containers: true,
            ..s()
        });
        let chain = on.split("chain ctpre").nth(1).expect("ctpre chain");
        let chain = chain.split("\n  }").next().unwrap();
        assert!(chain.contains("hook prerouting"));
        assert!(chain.contains("iifname != { \"docker0\", \"br-*\"")); // only bridges
        assert!(chain.contains("ct direction reply return")); // docker -p answers
        assert!(chain.contains("fib daddr type local return")); // the host itself
        assert!(chain.contains("tproxy ip to :7890"));
        // the private ranges are left alone only while lan_bypass is on
        assert!(chain.contains("172.16.0.0/12"));
        let strict = render_ruleset(&Settings {
            capture_containers: true,
            lan_bypass: false,
            ..s()
        });
        assert!(!strict
            .split("chain ctpre")
            .nth(1)
            .unwrap()
            .contains("172.16.0.0/12"));
    }

    #[test]
    fn the_kill_switch_and_ipv6_block_only_stop_packets_that_start_a_conversation() {
        // a server must keep answering its admin: the reply to an inbound ping / ssh login is a "reply" packet
        let out = render_ruleset(&Settings {
            kill_switch: KillSwitch::On,
            ipv6: Ipv6Mode::Block,
            ..s()
        });
        let ks = out
            .lines()
            .find(|l| l.contains(C_KS))
            .expect("kill switch rule");
        assert!(ks.contains("ct direction original"), "{ks}");
        let v6: Vec<&str> = out.lines().filter(|l| l.contains("nfproto ipv6")).collect();
        let reply = v6
            .iter()
            .position(|l| l.contains("ct direction reply return"))
            .expect("reply exemption");
        let reject = v6
            .iter()
            .position(|l| l.contains("reject"))
            .expect("reject");
        assert!(reply < reject, "the exemption must come BEFORE the reject");
    }

    #[test]
    fn ruleset_has_capture_bypass_and_tproxy() {
        let t = render_ruleset(&s());
        assert!(
            t.starts_with("table inet gozargah\ndelete table inet gozargah\ntable inet gozargah {")
        );
        assert!(t.contains("meta mark 0x475a return"));
        assert!(t.contains("meta l4proto { tcp, udp } meta mark set 0x4741"));
        assert!(t.contains("tproxy ip to :7890"));
        assert!(t.contains("192.168.0.0/16"));
        // the bypass return must come before the capture mark, or our own sockets loop
        assert!(t.find("0x475a return").unwrap() < t.find("mark set 0x4741").unwrap());
    }

    #[test]
    fn conntrack_is_activated_by_the_ruleset_itself() {
        // Without conntrack already tracking a flow, enabling capture resets it (measured in the lab, spike test 17).
        // A rule that merely mentions `ct` makes the kernel track flows from the moment the table loads.
        let t = render_ruleset(&s());
        assert!(t.contains("chain ctinit"));
        let (ct, out) = (
            t.find("chain ctinit").unwrap(),
            t.find("chain out {").unwrap(),
        );
        assert!(ct < out && t[ct..out].contains("ct state"));
    }

    #[test]
    fn capture_applies_to_new_flows_only_so_existing_connections_survive_enable() {
        let t = render_ruleset(&s());
        let out = &t[t.find("chain out {").unwrap()..t.find("chain pre").unwrap()];
        let cont = out
            .find("ct mark 0x4741 meta mark set 0x4741 return")
            .expect("continuing captured flows");
        let skip = out
            .find("ct state != new return")
            .expect("pre-existing flows are left alone");
        let mark = out
            .find("meta mark set 0x4741 ct mark set 0x4741")
            .expect("new flows are marked in the packet AND the conntrack entry");
        assert!(
            cont < skip && skip < mark,
            "order matters: continue captured, skip old, then mark new"
        );
        // a flow conntrack never saw (it started before the table loaded) looks "new" on its first packet; a real new
        // TCP connection starts with a bare SYN, anything else is the middle of an existing one
        let syn = out
            .find("tcp flags & (syn | ack) != syn return")
            .expect("only a bare SYN starts a captured TCP flow");
        assert!(skip < syn && syn < mark);
        assert!(out.find("th dport 53 return").unwrap() < cont);
    }

    #[test]
    fn host_local_and_private_v6_destinations_are_never_captured_or_blocked() {
        let t = render_ruleset(&s());
        let out = &t[t.find("chain out {").unwrap()..t.find("chain pre").unwrap()];
        assert!(out.contains("fib daddr type local return"));
        assert!(
            out.find("fib daddr type local return").unwrap() < out.find("mark set 0x4741").unwrap()
        );
        let v6 = &t[t.find("chain out6").unwrap()..];
        assert!(
            v6.contains("fe80::/10, fc00::/7, ff02::/16"),
            "ULA must stay reachable: {v6}"
        );
        let blocked_pos = v6.find("gzg-v6").unwrap();
        assert!(v6.find("fc00::/7").unwrap() < blocked_pos);
    }

    #[test]
    fn dns_interception_is_wired_end_to_end() {
        let t = render_ruleset(&s());
        assert!(t.contains("chain dnsnat"));
        assert!(t.contains("udp dport 53 redirect to :7891 comment \"gzg-dns\""));
        assert!(t.contains("tcp dport 53 redirect to :7891"));
        // port 53 must not be marked for capture, otherwise the redirect is bypassed by the proxy path
        let out = &t[t.find("chain out {").unwrap()..t.find("chain pre").unwrap()];
        assert!(out.contains("th dport 53 return"));
        assert!(out.find("th dport 53 return").unwrap() < out.find("mark set 0x4741").unwrap());
        assert!(t.contains("th dport 53 counter drop comment \"gzg-dnsleak\""));
        // our own marked sockets are exempt from the redirect
        let nat = &t[t.find("chain dnsnat").unwrap()..];
        assert!(nat.find("0x475a return").unwrap() < nat.find("redirect").unwrap());
    }

    #[test]
    fn dns_off_removes_all_dns_rules() {
        let mut x = s();
        x.dns.enabled = false;
        let t = render_ruleset(&x);
        for needle in ["dnsnat", "gzg-dns", "th dport 53"] {
            assert!(!t.contains(needle), "{needle}");
        }
    }

    #[test]
    fn toggles_change_the_script() {
        let mut x = s();
        x.lan_bypass = false;
        x.ipv6 = Ipv6Mode::Pass;
        x.listen_port = 9000;
        x.dns.block_dot = false;
        let t = render_ruleset(&x);
        assert!(!t.contains("192.168.0.0/16"));
        assert!(!t.contains("chain out6"));
        assert!(!t.contains("gzg-dot"));
        assert!(t.contains("tproxy ip to :9000"));
        let mut y = s();
        y.dns.block_known_doh = true;
        y.kill_switch = KillSwitch::On;
        let t = render_ruleset(&y);
        assert!(
            t.contains("gzg-doh")
                && t.contains("1.1.1.1")
                && t.contains("gzg-ks")
                && t.contains("gzg-dot")
        );
        assert!(t.contains("gzg-v6"));
        assert!(!render_ruleset(&s()).contains("gzg-ks"));
    }

    #[test]
    fn only_our_table_is_ever_named() {
        for x in [
            s(),
            Settings {
                kill_switch: KillSwitch::On,
                ..s()
            },
        ] {
            let t = render_ruleset(&x);
            for line in t
                .lines()
                .filter(|l| l.trim_start().starts_with("table ") || l.starts_with("delete table"))
            {
                assert!(line.contains("inet gozargah"), "{line}");
            }
        }
    }

    #[test]
    fn counters_are_normalised_but_rules_are_not() {
        let a = "  th dport 53 counter packets 0 bytes 0 drop comment \"gzg-dnsleak\"";
        let b = "  th dport 53 counter packets 17 bytes 1234 drop comment \"gzg-dnsleak\"";
        assert_eq!(normalize_listing(a), normalize_listing(b));
        let c = "  th dport 54 counter packets 0 bytes 0 drop comment \"gzg-dnsleak\"";
        assert_ne!(normalize_listing(a), normalize_listing(c));
        assert_eq!(counter_for(b, C_DNS_LEAK), 17);
        assert_eq!(counter_for(a, C_DNS_LEAK), 0);
        assert_eq!(counter_for(a, C_V6), 0);
    }

    #[test]
    fn features_are_read_from_the_listing_not_from_settings() {
        let listing = render_ruleset(&Settings {
            kill_switch: KillSwitch::On,
            ..s()
        })
        .replace("counter drop", "counter packets 3 bytes 9 drop")
        .replace("counter reject", "counter packets 5 bytes 9 reject");
        let f = features_from(&listing);
        assert!(f.dns_redirect && f.dns_leak_guard && f.dot_block && f.kill_switch && f.ipv6_block);
        assert!(!f.doh_block);
        assert_eq!(
            (f.dns_leak_packets, f.ks_packets, f.ipv6_block_packets),
            (3, 3, 5)
        );
        // a listing where someone deleted the v6 rule must say so
        let tampered: String = listing
            .lines()
            .filter(|l| !l.contains("gzg-v6"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!features_from(&tampered).ipv6_block);
        assert_eq!(features_from(""), Features::default());
    }
}

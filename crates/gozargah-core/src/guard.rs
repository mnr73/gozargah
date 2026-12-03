//! Guard: the only code that touches nftables / ip rule / ip route.
//! Everything lives in ONE table (`inet gozargah`), one fwmark and one route table, so removal is exact
//! and other tables (docker, firewalld, ufw) are never touched.
//!
//! Verification (principle: never show a feature as active unless its system state was verified):
//! after `apply` we store the kernel's own normalised `nft list table` text as a baseline; `verify` re-reads the
//! system and compares. Any difference (rule deleted, table flushed by someone else) => `Degraded`.
//! The capture rules contain no counters, so the text is stable while traffic flows.

use std::io;
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::model::{Ipv6Mode, Settings};
use crate::net::{BYPASS_MARK, CAPTURE_MARK};

pub const TABLE: &str = "gozargah";
pub const ROUTE_TABLE: u32 = 2380;

/// The complete nft script for the given settings. Pure: tested without root.
pub fn render_ruleset(s: &Settings) -> String {
    let lan = if s.lan_bypass {
        "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return\n"
    } else {
        ""
    };
    let v6 = match s.ipv6 {
        Ipv6Mode::Block => format!(
            "  chain out6 {{\n    type filter hook output priority filter; policy accept;\n    meta mark 0x{BYPASS_MARK:x} return\n    meta nfproto ipv6 oifname != \"lo\" ip6 daddr != fe80::/10 drop\n  }}\n"
        ),
        Ipv6Mode::Pass => String::new(),
    };
    format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n  chain out {{\n    type route hook output priority mangle; policy accept;\n    meta mark 0x{BYPASS_MARK:x} return\n    ip daddr 127.0.0.0/8 return\n{lan}    meta l4proto {{ tcp, udp }} meta mark set 0x{CAPTURE_MARK:x}\n  }}\n  chain pre {{\n    type filter hook prerouting priority mangle; policy accept;\n    meta mark 0x{CAPTURE_MARK:x} meta l4proto {{ tcp, udp }} tproxy ip to :{port}\n  }}\n{v6}}}\n",
        port = s.listen_port,
    )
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

    async fn list_table(&self) -> io::Result<String> {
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
        *self.baseline.lock().await = Some(self.list_table().await?);
        Ok(())
    }

    /// Re-read the system and compare with what we applied.
    pub async fn verify(&self, now_ms: u64) -> Verified {
        let Some(base) = self.baseline.lock().await.clone() else {
            return Verified::Off;
        };
        let degraded = |reason: String| Verified::Degraded {
            reason,
            at_ms: now_ms,
        };
        match self.list_table().await {
            Err(e) => return degraded(format!("nft table missing or unreadable: {e}")),
            Ok(cur) if cur != base => {
                return degraded("nft ruleset differs from the applied one".into())
            }
            Ok(_) => {}
        }
        match self.rule_present().await {
            Ok(true) => {}
            Ok(false) => return degraded("ip rule for the capture mark is missing".into()),
            Err(e) => return degraded(format!("cannot read ip rules: {e}")),
        }
        match self
            .run(
                &self.ip,
                &["-4", "route", "show", "table", &ROUTE_TABLE.to_string()],
                None,
            )
            .await
        {
            Ok((true, t)) if t.contains("local default dev lo") => Verified::Ok { at_ms: now_ms },
            Ok(_) => degraded("capture route table is empty".into()),
            Err(e) => degraded(format!("cannot read route table: {e}")),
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

    #[test]
    fn ruleset_has_capture_bypass_and_tproxy() {
        let t = render_ruleset(&Settings::default());
        assert!(
            t.starts_with("table inet gozargah\ndelete table inet gozargah\ntable inet gozargah {")
        );
        assert!(t.contains("meta mark 0x475a return"));
        assert!(t.contains("meta l4proto { tcp, udp } meta mark set 0x4741"));
        assert!(t.contains("tproxy ip to :7890"));
        assert!(t.contains("ip daddr 127.0.0.0/8 return"));
        assert!(t.contains("192.168.0.0/16"));
        assert!(t.contains("chain out6"));
        // the bypass return must come before the capture mark, or our own sockets loop
        assert!(t.find("0x475a return").unwrap() < t.find("mark set 0x4741").unwrap());
        assert!(!t.contains("counter"));
    }

    #[test]
    fn options_change_the_script() {
        let s = Settings {
            lan_bypass: false,
            ipv6: Ipv6Mode::Pass,
            listen_port: 9000,
            ..Settings::default()
        };
        let t = render_ruleset(&s);
        assert!(!t.contains("192.168.0.0/16"));
        assert!(!t.contains("out6"));
        assert!(t.contains("tproxy ip to :9000"));
    }

    #[test]
    fn only_our_table_is_ever_named() {
        let t = render_ruleset(&Settings::default());
        for line in t.lines().filter(|l| l.contains("table ")) {
            assert!(line.contains("inet gozargah"), "{line}");
        }
    }
}

//! Leak tests. Each test either proves a property by observation or says exactly what it could not prove.
//! A test result is `Pass`, `Fail` (a leak was observed) or `Unknown` (could not run / not applicable): `Unknown`
//! is never shown as green.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::dnswire as w;
use crate::guard::Features;
use crate::model::Settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestResult {
    pub kind: String,
    pub outcome: Outcome,
    pub detail: String,
    pub at_ms: u64,
}

fn res(kind: &str, outcome: Outcome, detail: impl Into<String>, at_ms: u64) -> TestResult {
    TestResult {
        kind: kind.into(),
        outcome,
        detail: detail.into(),
        at_ms,
    }
}

/// DNS: send a canary query to an arbitrary external resolver address through a normal (unmarked) UDP socket, as an
/// application would. It must be answered by OUR resolver (the canary counter rises) and the DNS-leak drop counter
/// must not have moved. Needs the interception to be installed.
pub async fn dns_test(
    resolver: &crate::resolver::Resolver,
    before: &Features,
    after: impl std::future::Future<Output = Features>,
    enabled: bool,
    now_ms: u64,
) -> TestResult {
    const KIND: &str = "dns";
    if !enabled {
        return res(
            KIND,
            Outcome::Unknown,
            "DNS interception is off, so apps use their own resolvers",
            now_ms,
        );
    }
    if !before.dns_redirect {
        return res(
            KIND,
            Outcome::Fail,
            "the port-53 redirect rule is not present in the running ruleset",
            now_ms,
        );
    }
    let name = resolver.new_canary();
    let q = w::build_query(0x6711, &name, w::TYPE_A);
    // a TEST-NET address that nothing answers: if the packet is not intercepted it times out
    let target: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let got = async {
        let s = tokio::net::UdpSocket::bind("0.0.0.0:0").await?; // unmarked, like an app
        s.send_to(&q, target).await?;
        let mut b = vec![0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), s.recv_from(&mut b))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no reply"))??;
        b.truncate(n);
        Ok::<_, std::io::Error>(b)
    }
    .await;
    let after = after.await;
    let leaked = after
        .dns_leak_packets
        .saturating_sub(before.dns_leak_packets);
    match got {
        Ok(r) if resolver.canary_hits(&name) >= 1 && w::answers(&r).map(|a| a.iter().any(|x| x.ip == Some(IpAddr::from([127, 0, 0, 1])))).unwrap_or(false) && leaked == 0 => {
            res(KIND, Outcome::Pass, format!("a query aimed at {target} was answered by the internal resolver; 0 packets reached the DNS-leak guard"), now_ms)
        }
        Ok(_) if leaked > 0 => res(KIND, Outcome::Fail, format!("{leaked} DNS packet(s) hit the leak guard: something bypassed the redirect"), now_ms),
        Ok(_) => res(KIND, Outcome::Fail, "a reply arrived but it did not come from the internal resolver", now_ms),
        Err(e) if leaked > 0 => res(KIND, Outcome::Fail, format!("query was not intercepted ({e}); {leaked} packet(s) reached the leak guard"), now_ms),
        Err(e) => res(KIND, Outcome::Fail, format!("query to an external resolver was not answered by the internal resolver ({e})"), now_ms),
    }
}

/// IP: with at least one working proxy, its exit address must differ from our direct address. Reports Unknown when
/// either address could not be learned (never a pass by default).
pub fn ip_test(proxy_exit: Option<&str>, direct_ip: Option<&str>, now_ms: u64) -> TestResult {
    const KIND: &str = "ip";
    match (proxy_exit, direct_ip) {
        (Some(p), Some(d)) if p == d => res(KIND, Outcome::Fail, format!("the proxy exit address equals your direct address ({d}): traffic is not being tunnelled"), now_ms),
        (Some(p), Some(d)) => res(KIND, Outcome::Pass, format!("proxy exit {p} differs from your direct address {d}"), now_ms),
        (Some(p), None) => res(KIND, Outcome::Unknown, format!("proxy exit is {p} but your direct address could not be determined (no direct route to the probe target?)"), now_ms),
        (None, _) => res(KIND, Outcome::Unknown, "no proxy exit address known yet: run a proxy test first", now_ms),
    }
}

/// IPv6: the configured target must NOT be reachable when IPv6 is blocked. A refusal/unreachable is the expected pass;
/// a successful connect is a leak; a timeout is inconclusive (could be a dead target rather than a block).
pub async fn ipv6_test(s: &Settings, f: &Features, now_ms: u64) -> TestResult {
    const KIND: &str = "ipv6";
    if s.ipv6 != crate::model::Ipv6Mode::Block {
        return res(
            KIND,
            Outcome::Unknown,
            "IPv6 is set to pass: it is neither captured nor blocked",
            now_ms,
        );
    }
    if !f.ipv6_block {
        return res(
            KIND,
            Outcome::Fail,
            "IPv6 should be blocked but the block rule is not in the running ruleset",
            now_ms,
        );
    }
    let Ok(target) = s.leak_v6_target.parse::<SocketAddr>() else {
        return res(
            KIND,
            Outcome::Unknown,
            format!(
                "settings.leak_v6_target {:?} is not a valid [addr]:port",
                s.leak_v6_target
            ),
            now_ms,
        );
    };
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(target),
    )
    .await;
    match conn {
        Ok(Ok(_)) => res(
            KIND,
            Outcome::Fail,
            format!("connected to {target} over IPv6 although IPv6 is blocked"),
            now_ms,
        ),
        Ok(Err(e)) => res(
            KIND,
            Outcome::Pass,
            format!("IPv6 connection to {target} was refused locally ({e})"),
            now_ms,
        ),
        Err(_) => res(
            KIND,
            Outcome::Unknown,
            format!("connection to {target} timed out: cannot tell a block from a dead target"),
            now_ms,
        ),
    }
}

/// UDP/STUN: UDP for a proxied app must not reach the network directly. Evidence comes from the connection table:
/// any UDP connection that a PROXY rule matched but that was recorded as `direct` would be a leak. Pure over data.
pub fn udp_test(proxy_rule_udp_direct: usize, udp_seen: usize, now_ms: u64) -> TestResult {
    const KIND: &str = "udp";
    if proxy_rule_udp_direct > 0 {
        return res(
            KIND,
            Outcome::Fail,
            format!("{proxy_rule_udp_direct} UDP flow(s) of a proxied rule went direct"),
            now_ms,
        );
    }
    if udp_seen == 0 {
        return res(
            KIND,
            Outcome::Unknown,
            "no UDP traffic observed yet, so there is nothing to judge",
            now_ms,
        );
    }
    res(
        KIND,
        Outcome::Pass,
        format!("{udp_seen} UDP flow(s) observed; none of the proxied ones went direct"),
        now_ms,
    )
}

/// Kill switch: every protection that is configured must be present in the running ruleset.
pub fn killswitch_test(s: &Settings, f: &Features, now_ms: u64) -> TestResult {
    const KIND: &str = "kill_switch";
    match s.kill_switch {
        crate::model::KillSwitch::Off => res(KIND, Outcome::Unknown, "kill switch is off", now_ms),
        crate::model::KillSwitch::On if f.kill_switch && f.ipv6_block => res(
            KIND,
            Outcome::Pass,
            "non-TCP/UDP traffic and IPv6 are dropped by rules present in the running ruleset",
            now_ms,
        ),
        crate::model::KillSwitch::On => res(
            KIND,
            Outcome::Fail,
            format!(
                "kill switch is on but rules are missing (non-TCP/UDP drop: {}, IPv6 block: {})",
                f.kill_switch, f.ipv6_block
            ),
            now_ms,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ipv6Mode, KillSwitch};

    #[test]
    fn ip_test_needs_both_addresses_and_flags_equality() {
        assert_eq!(
            ip_test(Some("1.1.1.1"), Some("2.2.2.2"), 0).outcome,
            Outcome::Pass
        );
        assert_eq!(
            ip_test(Some("1.1.1.1"), Some("1.1.1.1"), 0).outcome,
            Outcome::Fail
        );
        assert_eq!(ip_test(Some("1.1.1.1"), None, 0).outcome, Outcome::Unknown);
        assert_eq!(ip_test(None, Some("2.2.2.2"), 0).outcome, Outcome::Unknown);
    }

    #[test]
    fn udp_test_is_unknown_without_evidence() {
        assert_eq!(udp_test(0, 0, 0).outcome, Outcome::Unknown);
        assert_eq!(udp_test(0, 5, 0).outcome, Outcome::Pass);
        assert_eq!(udp_test(1, 5, 0).outcome, Outcome::Fail);
    }

    #[test]
    fn killswitch_test_reads_features() {
        let mut s = Settings::default();
        let mut f = Features::default();
        assert_eq!(killswitch_test(&s, &f, 0).outcome, Outcome::Unknown);
        s.kill_switch = KillSwitch::On;
        assert_eq!(killswitch_test(&s, &f, 0).outcome, Outcome::Fail);
        f.kill_switch = true;
        assert_eq!(
            killswitch_test(&s, &f, 0).outcome,
            Outcome::Fail,
            "ipv6 block missing"
        );
        f.ipv6_block = true;
        assert_eq!(killswitch_test(&s, &f, 0).outcome, Outcome::Pass);
    }

    #[tokio::test]
    async fn ipv6_test_refuses_to_pass_without_the_rule_or_when_not_blocking() {
        let mut s = Settings::default();
        let mut f = Features::default();
        assert_eq!(
            ipv6_test(&s, &f, 0).await.outcome,
            Outcome::Fail,
            "block expected but rule missing"
        );
        s.ipv6 = Ipv6Mode::Pass;
        assert_eq!(ipv6_test(&s, &f, 0).await.outcome, Outcome::Unknown);
        s.ipv6 = Ipv6Mode::Block;
        f.ipv6_block = true;
        s.leak_v6_target = "garbage".into();
        assert_eq!(ipv6_test(&s, &f, 0).await.outcome, Outcome::Unknown);
    }

    #[tokio::test]
    async fn dns_test_states_without_a_network() {
        let r = crate::resolver::Resolver::new();
        let f = Features::default();
        let t = dns_test(&r, &f, async { Features::default() }, false, 0).await;
        assert_eq!(t.outcome, Outcome::Unknown);
        let t = dns_test(&r, &f, async { Features::default() }, true, 0).await;
        assert_eq!(t.outcome, Outcome::Fail);
        assert!(t.detail.contains("redirect rule"));
    }
}

//! What the tray and the notifications know about the service, derived from the `status` message of the event stream.
//!
//! Pure functions only (no Tauri), so every rule here has a unit test. The principle of the product applies: the
//! tray is green only when the daemon says the security state was read back from the firewall (`security.state == ok`).

use std::collections::BTreeMap;

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Verified from the firewall.
    Ok,
    /// Capture is on but the firewall does not match what it should hold.
    Degraded,
    /// Capture is off: nothing is routed.
    Off,
    /// The service cannot be reached.
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyInfo {
    pub id: String,
    pub name: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub tone: Tone,
    pub reason: Option<String>,
    pub profile_id: String,
    pub profile_name: String,
    pub proxies: Vec<ProxyInfo>,
    /// kind -> detail of every leak test that currently FAILS (unknown is not a failure).
    pub failed_leaks: BTreeMap<String, String>,
}

pub fn offline() -> Snapshot {
    Snapshot {
        tone: Tone::Offline,
        reason: None,
        profile_id: String::new(),
        profile_name: String::new(),
        proxies: Vec::new(),
        failed_leaks: BTreeMap::new(),
    }
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// `data` is the object inside `{"type":"status","data":{...}}` (same shape as `GET /api/v1/status`).
pub fn snapshot_from_status(data: &Value) -> Option<Snapshot> {
    let security = data.get("security")?;
    let tone = match security.get("state").and_then(Value::as_str)? {
        "ok" => Tone::Ok,
        "degraded" => Tone::Degraded,
        "off" => Tone::Off,
        _ => return None,
    };
    let proxies = data
        .get("proxies")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|p| {
                    let proxy = p.get("proxy")?;
                    Some(ProxyInfo {
                        id: text(proxy, "id"),
                        name: text(proxy, "name"),
                        state: p
                            .get("health")
                            .map(|h| text(h, "state"))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "unknown".into()),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let failed_leaks = data
        .get("leak_tests")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|t| t.get("outcome").and_then(Value::as_str) == Some("fail"))
                .map(|t| (text(t, "kind"), text(t, "detail")))
                .collect()
        })
        .unwrap_or_default();
    Some(Snapshot {
        tone,
        reason: security
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_string),
        profile_id: text(data, "active_profile"),
        profile_name: text(data, "profile_name"),
        proxies,
        failed_leaks,
    })
}

pub fn tooltip(s: &Snapshot) -> String {
    let profile = if s.profile_name.is_empty() {
        String::new()
    } else {
        format!(" · profile {}", s.profile_name)
    };
    match s.tone {
        Tone::Ok => format!("Gozargah: protected, verified from the firewall{profile}"),
        Tone::Degraded => format!("Gozargah: protection degraded{profile}"),
        Tone::Off => format!("Gozargah: capture is off{profile}"),
        Tone::Offline => "Gozargah: the service is not reachable".into(),
    }
}

/// One line for the first (disabled) item of the tray menu.
pub fn headline(s: &Snapshot) -> String {
    match s.tone {
        Tone::Ok => "Protected (verified)".into(),
        Tone::Degraded => format!("Degraded: {}", s.reason.as_deref().unwrap_or("see the app")),
        Tone::Off => "Capture is off".into(),
        Tone::Offline => "Service not reachable".into(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
}

/// What deserves a desktop notification when going from `prev` to `next`. Only transitions notify, and a proxy that is
/// unknown in `prev` (the first snapshot after the app started or the service came back) never does.
pub fn notes(prev: &Snapshot, next: &Snapshot) -> Vec<Note> {
    let mut out = Vec::new();
    for n in &next.proxies {
        let Some(p) = prev.proxies.iter().find(|p| p.id == n.id) else {
            continue;
        };
        if p.state != "down" && n.state == "down" {
            out.push(Note {
                title: format!("Proxy {} is down", n.name),
                body: "Traffic that should use it is blocked. It is never sent directly.".into(),
            });
        } else if p.state == "down" && n.state == "up" {
            out.push(Note {
                title: format!("Proxy {} is back", n.name),
                body: "Traffic that uses it flows again.".into(),
            });
        }
    }
    if prev.tone == Tone::Ok && next.tone == Tone::Degraded {
        out.push(Note {
            title: "Protection degraded".into(),
            body: next
                .reason
                .clone()
                .unwrap_or_else(|| "The firewall no longer matches what Gozargah expects.".into()),
        });
    }
    for (kind, detail) in &next.failed_leaks {
        if !prev.failed_leaks.contains_key(kind) {
            out.push(Note {
                title: format!("Leak test failed: {kind}"),
                body: detail.clone(),
            });
        }
    }
    if prev.tone != Tone::Offline && next.tone == Tone::Offline {
        out.push(Note {
            title: "Gozargah service stopped".into(),
            body: "The service is not reachable. Open Gozargah to start it again.".into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn status(state: &str, proxy_state: &str, leak: &str) -> Value {
        json!({
            "active_profile": "work", "profile_name": "Work",
            "security": if state == "degraded" { json!({"state": state, "reason": "rule missing", "at_ms": 1}) } else { json!({"state": state}) },
            "proxies": [{"proxy": {"id": "lab", "name": "Lab"}, "health": {"state": proxy_state}}],
            "leak_tests": [{"kind": "dns", "outcome": leak, "detail": "x"}, {"kind": "udp", "outcome": "unknown", "detail": "no data"}],
        })
    }

    #[test]
    fn green_only_when_the_daemon_verified_the_firewall() {
        for (state, tone) in [
            ("ok", Tone::Ok),
            ("degraded", Tone::Degraded),
            ("off", Tone::Off),
        ] {
            assert_eq!(
                snapshot_from_status(&status(state, "up", "pass"))
                    .unwrap()
                    .tone,
                tone
            );
        }
        // a malformed or unknown state is not guessed at, and never becomes Ok
        assert!(snapshot_from_status(&json!({"security": {"state": "maybe"}})).is_none());
        assert!(snapshot_from_status(&json!({"enabled": true})).is_none());
        assert!(
            !tooltip(&snapshot_from_status(&status("off", "up", "pass")).unwrap())
                .contains("protected")
        );
    }

    #[test]
    fn reads_profile_proxies_and_only_real_failures() {
        let s = snapshot_from_status(&status("ok", "down", "fail")).unwrap();
        assert_eq!(
            (s.profile_id.as_str(), s.profile_name.as_str()),
            ("work", "Work")
        );
        assert_eq!(
            s.proxies,
            vec![ProxyInfo {
                id: "lab".into(),
                name: "Lab".into(),
                state: "down".into()
            }]
        );
        assert_eq!(s.failed_leaks.keys().collect::<Vec<_>>(), ["dns"]); // "unknown" udp is not a failure
        assert!(tooltip(&s).contains("Work"));
        assert_eq!(
            headline(&snapshot_from_status(&status("degraded", "up", "pass")).unwrap()),
            "Degraded: rule missing"
        );
    }

    #[test]
    fn notifies_on_transitions_only() {
        let up = snapshot_from_status(&status("ok", "up", "pass")).unwrap();
        let down = snapshot_from_status(&status("ok", "down", "pass")).unwrap();
        assert_eq!(notes(&up, &down)[0].title, "Proxy Lab is down");
        assert!(
            notes(&down, &down).is_empty(),
            "no repeat while it stays down"
        );
        assert_eq!(notes(&down, &up)[0].title, "Proxy Lab is back");
        assert!(notes(&up, &up).is_empty());
        // first snapshot after start: the proxy is unknown before, so no notification even if it is down
        assert!(notes(&offline(), &down).is_empty());
    }

    #[test]
    fn notifies_degradation_leaks_and_a_stopped_service() {
        let ok = snapshot_from_status(&status("ok", "up", "pass")).unwrap();
        let degraded = snapshot_from_status(&status("degraded", "up", "pass")).unwrap();
        assert_eq!(notes(&ok, &degraded)[0].body, "rule missing");
        let off = snapshot_from_status(&status("off", "up", "pass")).unwrap();
        assert!(
            notes(&ok, &off).is_empty(),
            "turning capture off yourself is not an alert"
        );
        let leak = snapshot_from_status(&status("ok", "up", "fail")).unwrap();
        let n = notes(&ok, &leak);
        assert_eq!((n.len(), n[0].title.as_str()), (1, "Leak test failed: dns"));
        assert!(
            notes(&leak, &leak).is_empty(),
            "a failure that stays does not repeat"
        );
        assert_eq!(notes(&ok, &offline())[0].title, "Gozargah service stopped");
        assert!(notes(&offline(), &offline()).is_empty());
    }
}

//! Shared daemon state + the operations on it. Everything the control socket (and later the HTTP API) can do
//! goes through here, so rules about validation, persistence and re-applying capture live in ONE place.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use tokio::task::JoinHandle;

use crate::conntable::ConnTable;
use crate::domains::DomainMap;
use crate::engine::{self, ConnFacts, Context, Decision};
use crate::events::{Bus, Event, ProxyState};
use crate::guard::{Guard, Verified};
use crate::health::{self, Health, ProxyHealth};
use crate::ids::new_id;
use crate::model::{Action, Config, Profile, Proxy, Rule};
use crate::net::now_ms;
use crate::procmon::ProcMon;
use crate::store::{Store, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("system: {0}")]
    System(String),
}

pub struct App {
    cfg: RwLock<Arc<Config>>,
    store: Store,
    pub bus: Bus,
    pub conns: ConnTable,
    pub health: Health,
    pub domains: DomainMap,
    pub procmon: ProcMon,
    pub guard: Guard,
    security: Mutex<Verified>,
    listeners: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
    /// Port the relay is currently serving on; lets `reapply` skip restarting the relay when only rules changed.
    serving_port: Mutex<Option<u16>>,
    /// Serialises enable/disable/apply so two commands cannot interleave nft changes.
    sys: tokio::sync::Mutex<()>,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active_profile: String,
    pub profile_name: String,
    pub listen_port: u16,
    pub security: Verified,
    pub ipv6: crate::model::Ipv6Mode,
    pub proxies: Vec<ProxyStatus>,
    pub connections: usize,
    pub version: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ProxyStatus {
    pub proxy: Proxy,
    pub health: ProxyHealth,
}

impl App {
    pub fn open(store: Store) -> Result<Arc<Self>, AppError> {
        let cfg = store.load()?.into_config();
        let conns = ConnTable::new(cfg.settings.conn_log_size);
        Ok(Arc::new(Self {
            cfg: RwLock::new(Arc::new(cfg)),
            store,
            bus: Bus::new(),
            conns,
            health: Health::new(),
            domains: DomainMap::new(),
            procmon: ProcMon::new(),
            guard: Guard::new(),
            security: Mutex::new(Verified::Off),
            listeners: Default::default(),
            serving_port: Mutex::new(None),
            sys: Default::default(),
        }))
    }

    pub fn cfg(&self) -> Arc<Config> {
        self.cfg.read().unwrap().clone()
    }

    pub fn security(&self) -> Verified {
        self.security.lock().unwrap().clone()
    }

    pub fn decide(&self, facts: &ConnFacts) -> Decision {
        let cfg = self.cfg();
        let down = self.health.down_set();
        engine::decide(
            &Context {
                cfg: &cfg,
                now_unix: now_ms() / 1000,
                down: &down,
            },
            facts,
        )
    }

    pub fn status(&self) -> Status {
        let cfg = self.cfg();
        let hs = self.health.all();
        Status {
            enabled: cfg.settings.enabled,
            active_profile: cfg.active_profile.clone(),
            profile_name: cfg.active().name.clone(),
            listen_port: cfg.settings.listen_port,
            security: self.security(),
            ipv6: cfg.settings.ipv6,
            proxies: cfg
                .proxies
                .iter()
                .map(|p| ProxyStatus {
                    proxy: p.clone(),
                    health: hs.get(&p.id).cloned().unwrap_or_default(),
                })
                .collect(),
            connections: self.conns.len(),
            version: env!("CARGO_PKG_VERSION"),
        }
    }

    // ---------------------------------------------------------------- config mutation

    /// Clone, edit, validate, save, swap. The running config is replaced only after the file is on disk.
    pub fn mutate<R>(
        &self,
        f: impl FnOnce(&mut Config) -> Result<R, AppError>,
    ) -> Result<R, AppError> {
        let mut next = (*self.cfg()).clone();
        let r = f(&mut next)?;
        self.store.save(&next)?;
        self.conns.resize(next.settings.conn_log_size);
        let keep: HashSet<String> = next.proxies.iter().map(|p| p.id.clone()).collect();
        self.health.forget_missing(&keep);
        *self.cfg.write().unwrap() = Arc::new(next);
        self.bus.emit(Event::ConfigChanged);
        Ok(r)
    }

    pub fn proxy_add(&self, mut p: Proxy) -> Result<String, AppError> {
        self.mutate(|c| {
            if p.id.is_empty() {
                p.id = new_id("p", now_ms(), |i| c.proxy(i).is_some());
            }
            let id = p.id.clone();
            c.proxies.push(p);
            Ok(id)
        })
    }

    pub fn proxy_rm(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            if c.proxy(id).is_none() {
                return Err(AppError::NotFound(format!("proxy {id}")));
            }
            let used = c.profiles.iter().any(|pr| {
                matches!(&pr.default_action, Action::Proxy { proxy_id } if proxy_id == id)
                    || pr
                        .rules
                        .iter()
                        .any(|r| matches!(&r.action, Action::Proxy { proxy_id } if proxy_id == id))
            });
            if used {
                return Err(AppError::Invalid(format!(
                    "proxy {id} is used by a rule or default action; remove those first"
                )));
            }
            c.proxies.retain(|p| p.id != id);
            Ok(())
        })
    }

    /// Add to the ACTIVE profile unless `profile` is given. Priority defaults to "after every existing rule".
    pub fn rule_add(
        &self,
        profile: Option<&str>,
        mut r: Rule,
        priority: Option<i32>,
    ) -> Result<String, AppError> {
        self.mutate(|c| {
            let pid = profile.unwrap_or(&c.active_profile).to_string();
            let taken: HashSet<String> = c
                .profiles
                .iter()
                .flat_map(|p| p.rules.iter().map(|r| r.id.clone()))
                .collect();
            if r.id.is_empty() {
                r.id = new_id("r", now_ms(), |i| taken.contains(i));
            }
            let p = c
                .profiles
                .iter_mut()
                .find(|p| p.id == pid)
                .ok_or_else(|| AppError::NotFound(format!("profile {pid}")))?;
            r.priority = priority.unwrap_or_else(|| {
                p.rules
                    .iter()
                    .map(|x| x.priority)
                    .max()
                    .map_or(0, |m| m + 1)
            });
            let id = r.id.clone();
            p.rules.push(r);
            Ok(id)
        })
    }

    pub fn rule_rm(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(i) = p.rules.iter().position(|r| r.id == id) {
                    p.rules.remove(i);
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    pub fn rule_set_priority(&self, id: &str, priority: i32) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(r) = p.rules.iter_mut().find(|r| r.id == id) {
                    r.priority = priority;
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    pub fn rule_set_enabled(&self, id: &str, enabled: bool) -> Result<(), AppError> {
        self.mutate(|c| {
            for p in &mut c.profiles {
                if let Some(r) = p.rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = enabled;
                    return Ok(());
                }
            }
            Err(AppError::NotFound(format!("rule {id}")))
        })
    }

    pub fn profile_add(&self, mut p: Profile) -> Result<String, AppError> {
        self.mutate(|c| {
            if p.id.is_empty() {
                p.id = new_id("f", now_ms(), |i| c.profile(i).is_some());
            }
            let id = p.id.clone();
            c.profiles.push(p);
            Ok(id)
        })
    }

    pub fn profile_use(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            if c.profile(id).is_none() {
                return Err(AppError::NotFound(format!("profile {id}")));
            }
            c.active_profile = id.to_string();
            Ok(())
        })
    }

    pub fn profile_rm(&self, id: &str) -> Result<(), AppError> {
        self.mutate(|c| {
            if c.active_profile == id {
                return Err(AppError::Invalid("cannot remove the active profile".into()));
            }
            let n = c.profiles.len();
            c.profiles.retain(|p| p.id != id);
            if c.profiles.len() == n {
                Err(AppError::NotFound(format!("profile {id}")))
            } else {
                Ok(())
            }
        })
    }

    pub fn set_bypass_exes(&self, v: Vec<String>) -> Result<(), AppError> {
        self.mutate(|c| {
            c.settings.bypass_exes = v;
            Ok(())
        })
    }

    // ---------------------------------------------------------------- capture lifecycle

    /// Start listeners FIRST, then install the rules, so capture never points at nothing.
    pub async fn enable(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        self.enable_locked().await
    }

    async fn enable_locked(self: &Arc<Self>) -> Result<(), AppError> {
        let s = self.cfg().settings.clone();
        let running = *self.serving_port.lock().unwrap() == Some(s.listen_port)
            && !self.listeners.lock().await.is_empty();
        if running {
            // Only the ruleset changed: the relay keeps serving (no gap, no re-bind race).
            if let Err(e) = self.guard.apply(&s).await {
                *self.security.lock().unwrap() = self.guard.verify(now_ms()).await;
                return Err(AppError::System(format!(
                    "{e}; previous rules left in place"
                )));
            }
        } else {
            self.stop_listeners().await;
            let hs = crate::relay::spawn_listeners(self.clone(), s.listen_port).map_err(|e| {
                AppError::System(format!(
                    "cannot start relay on :{} ({e}); capture NOT enabled",
                    s.listen_port
                ))
            })?;
            if let Err(e) = self.guard.apply(&s).await {
                for h in hs {
                    h.abort();
                    let _ = h.await;
                }
                *self.security.lock().unwrap() = Verified::Off;
                return Err(AppError::System(format!("{e}; capture NOT enabled")));
            }
            *self.listeners.lock().await = hs;
            *self.serving_port.lock().unwrap() = Some(s.listen_port);
        }
        if !s.enabled {
            self.mutate(|c| {
                c.settings.enabled = true;
                Ok(())
            })?;
        }
        *self.security.lock().unwrap() = self.guard.verify(now_ms()).await;
        Ok(())
    }

    pub async fn disable(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        self.disable_locked(true).await
    }

    async fn disable_locked(&self, persist: bool) -> Result<(), AppError> {
        // rules first (traffic flows normally again), then stop the relay
        self.guard
            .remove()
            .await
            .map_err(|e| AppError::System(e.to_string()))?;
        self.stop_listeners().await;
        *self.security.lock().unwrap() = Verified::Off;
        if persist && self.cfg().settings.enabled {
            self.mutate(|c| {
                c.settings.enabled = false;
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Abort AND wait: a task's sockets are only closed once the task is really dropped, and the next bind on the
    /// same port would otherwise fail with "address in use".
    async fn stop_listeners(&self) {
        let hs: Vec<_> = self.listeners.lock().await.drain(..).collect();
        for h in hs {
            h.abort();
            let _ = h.await;
        }
        *self.serving_port.lock().unwrap() = None;
    }

    /// Startup: bring the system in line with the saved config. Stale rules from a crashed run are replaced
    /// (enabled) or removed (disabled).
    pub async fn startup(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        if self.cfg().settings.enabled {
            self.enable_locked().await
        } else {
            self.disable_locked(false).await
        }
    }

    /// Re-apply after a settings change that affects the ruleset (port, LAN bypass, IPv6 mode).
    pub async fn reapply(self: &Arc<Self>) -> Result<(), AppError> {
        let _g = self.sys.lock().await;
        if self.cfg().settings.enabled {
            self.enable_locked().await
        } else {
            Ok(())
        }
    }

    /// Periodic verification; on a mismatch try ONE re-apply and verify again. Never reports Ok without reading the system.
    pub async fn verify_and_heal(self: &Arc<Self>) {
        if !self.cfg().settings.enabled {
            return;
        }
        let _g = self.sys.lock().await;
        let mut v = self.guard.verify(now_ms()).await;
        if let Verified::Degraded { reason, .. } = &v {
            tracing::warn!("capture degraded ({reason}); re-applying");
            if self.guard.apply(&self.cfg().settings).await.is_ok() {
                v = self.guard.verify(now_ms()).await;
            }
        }
        let changed = *self.security.lock().unwrap() != v
            && !matches!(
                (&*self.security.lock().unwrap(), &v),
                (Verified::Ok { .. }, Verified::Ok { .. })
            );
        *self.security.lock().unwrap() = v;
        if changed {
            self.bus.emit(Event::NetworkChanged);
        }
    }

    pub async fn shutdown(self: &Arc<Self>, remove_rules: bool) {
        let _g = self.sys.lock().await;
        if remove_rules {
            let _ = self.disable_locked(false).await;
        } else {
            self.stop_listeners().await; // rules stay: capture without a relay = fail-closed
        }
    }

    // ---------------------------------------------------------------- health

    pub async fn probe_one(self: &Arc<Self>, id: &str) -> Result<ProxyHealth, AppError> {
        let cfg = self.cfg();
        let p = cfg
            .proxy(id)
            .ok_or_else(|| AppError::NotFound(format!("proxy {id}")))?
            .clone();
        let r = health::probe(&p, &cfg.settings.probe_target).await;
        let change = match r {
            Ok(ok) => {
                self.health
                    .record_success(&p.id, ok.latency_ms, ok.exit_ip, ok.udp, now_ms())
            }
            Err(e) => self.health.record_failure(&p.id, &e),
        };
        if let Some(state) = change {
            self.bus.emit(Event::ProxyStateChanged {
                proxy_id: p.id.clone(),
                state,
            });
        }
        Ok(self.health.get(&p.id))
    }

    /// Called by the relay when a real connection to the proxy fails for a proxy-side reason.
    pub fn report_proxy_failure(&self, id: &str, err: &str) {
        if let Some(state) = self.health.record_failure(id, err) {
            self.bus.emit(Event::ProxyStateChanged {
                proxy_id: id.to_string(),
                state,
            });
        }
    }

    pub fn report_proxy_success(&self, id: &str) {
        if self.health.get(id).state != ProxyState::Up {
            if let Some(state) = self.health.record_success(
                id,
                self.health.get(id).latency_ms.unwrap_or(0),
                None,
                None,
                now_ms(),
            ) {
                self.bus.emit(Event::ProxyStateChanged {
                    proxy_id: id.to_string(),
                    state,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Matcher, ProxyKind, UdpMode};

    fn app(name: &str) -> Arc<App> {
        let d = std::env::temp_dir().join(format!("gozargah-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        App::open(Store::new(d.join("config.json"))).unwrap()
    }
    fn proxy(id: &str) -> Proxy {
        Proxy {
            id: id.into(),
            name: "v2".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            auth: None,
            udp: UdpMode::Auto,
            color: None,
        }
    }
    fn rule(action: Action, matchers: Vec<Matcher>) -> Rule {
        Rule {
            id: String::new(),
            priority: 0,
            group: None,
            enabled: true,
            matchers,
            action,
            expires_at: None,
            note: None,
        }
    }

    #[test]
    fn mutations_persist_and_invalid_ones_leave_everything_unchanged() {
        let a = app("mut");
        let pid = a.proxy_add(proxy("")).unwrap();
        assert!(pid.starts_with('p'));
        // a rule pointing to a missing proxy is refused and the config is untouched
        let err = a
            .rule_add(
                None,
                rule(
                    Action::Proxy {
                        proxy_id: "ghost".into(),
                    },
                    vec![],
                ),
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("unknown proxy"), "{err}");
        assert!(a.cfg().active().rules.is_empty());
        // good rule, priorities append
        let r1 = a
            .rule_add(
                None,
                rule(
                    Action::Proxy {
                        proxy_id: pid.clone(),
                    },
                    vec![Matcher::AppName {
                        name: "curl".into(),
                    }],
                ),
                None,
            )
            .unwrap();
        let r2 = a.rule_add(None, rule(Action::Block, vec![]), None).unwrap();
        let cfg = a.cfg();
        let rules = &cfg.active().rules;
        assert_eq!((rules[0].priority, rules[1].priority), (0, 1));
        assert_ne!(r1, r2);
        // a proxy in use cannot be removed
        assert!(a
            .proxy_rm(&pid)
            .unwrap_err()
            .to_string()
            .contains("used by"));
        a.rule_rm(&r1).unwrap();
        a.proxy_rm(&pid).unwrap();
        // reopening reads the same file
        let again = App::open(Store::new(a.store.path())).unwrap();
        assert_eq!(again.cfg().active().rules.len(), 1);
        assert!(again.cfg().proxies.is_empty());
    }

    #[test]
    fn profile_rules_and_decide_use_the_active_profile() {
        let a = app("prof");
        let pid = a.proxy_add(proxy("v2")).unwrap();
        a.profile_add(Profile {
            id: "strict".into(),
            name: "Strict".into(),
            color: None,
            rules: vec![],
            default_action: Action::Block,
        })
        .unwrap();
        let facts = ConnFacts {
            exe: Some("/usr/bin/x".into()),
            cmdline: None,
            proto: crate::model::Proto::Tcp,
            dst_ip: "8.8.8.8".parse().unwrap(),
            dst_port: 443,
            dst_domain: None,
        };
        assert_eq!(a.decide(&facts).action, Action::Direct);
        a.profile_use("strict").unwrap();
        assert_eq!(a.decide(&facts).action, Action::Block);
        assert!(a.profile_rm("strict").is_err()); // active
        a.profile_use("direct").unwrap();
        a.profile_rm("strict").unwrap();
        assert!(a.profile_use("strict").is_err());
        let _ = pid;
    }

    #[test]
    fn down_proxy_blocks_through_app_decide() {
        let a = app("down");
        a.proxy_add(proxy("v2")).unwrap();
        a.rule_add(
            None,
            rule(
                Action::Proxy {
                    proxy_id: "v2".into(),
                },
                vec![],
            ),
            None,
        )
        .unwrap();
        let facts = ConnFacts {
            exe: None,
            cmdline: None,
            proto: crate::model::Proto::Tcp,
            dst_ip: "8.8.8.8".parse().unwrap(),
            dst_port: 443,
            dst_domain: None,
        };
        assert_eq!(
            a.decide(&facts).action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
        a.report_proxy_failure("v2", "refused");
        assert_eq!(
            a.decide(&facts).action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        ); // degraded: still try
        a.report_proxy_failure("v2", "refused");
        assert_eq!(a.decide(&facts).action, Action::Block); // down: fail-closed
        a.report_proxy_success("v2");
        assert_eq!(
            a.decide(&facts).action,
            Action::Proxy {
                proxy_id: "v2".into()
            }
        );
    }

    #[test]
    fn broken_config_file_stops_startup_instead_of_being_replaced() {
        let d = std::env::temp_dir().join(format!("gozargah-app-broken-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("config.json"), "{ nope").unwrap();
        assert!(App::open(Store::new(d.join("config.json"))).is_err());
        assert_eq!(
            std::fs::read_to_string(d.join("config.json")).unwrap(),
            "{ nope"
        );
    }
}

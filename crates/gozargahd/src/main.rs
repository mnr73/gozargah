//! gozargahd: the privileged daemon. Config at `$GOZARGAH_CONFIG` (default /var/lib/gozargah/config.json),
//! control socket at `$GOZARGAH_SOCKET` (default /run/gozargah/control.sock).
//!
//! Shutdown policy: SIGTERM/SIGINT removes the capture rules (traffic flows normally again) unless
//! `GOZARGAH_KEEP_RULES=1`, in which case the rules stay and, with no relay, capture fails closed.
//! A crash (SIGKILL) always leaves rules in place = fail-closed; the next start replaces or removes them.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use gozargah_api::{ApiState, Options};
use gozargah_core::app::App;
use gozargah_core::auth::AuthStore;
use gozargah_core::control;
use gozargah_core::net::now_ms;
use gozargah_core::store::Store;
use tokio::signal::unix::{signal, SignalKind};

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn group_id(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: valid NUL-terminated string; getgrnam returns a pointer to static storage or null.
    let g = unsafe { libc_getgrnam(c.as_ptr()) };
    if g.is_null() {
        None
    } else {
        Some(unsafe { (*g).gr_gid })
    }
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct group {
    gr_name: *mut std::ffi::c_char,
    gr_passwd: *mut std::ffi::c_char,
    gr_gid: u32,
    gr_mem: *mut *mut std::ffi::c_char,
}
extern "C" {
    #[link_name = "getgrnam"]
    fn libc_getgrnam(name: *const std::ffi::c_char) -> *mut group;
}

/// The soft limit of a systemd service is 1024; a captured flow holds two descriptors. Raise it to the hard limit (capped
/// at 65536) before anything is opened, and say what we got, so a low limit is visible in the log.
fn raise_fd_limit() -> (u64, u64) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain syscalls on a local struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return (0, 0);
        }
        let before = lim.rlim_cur;
        let want = lim.rlim_max.min(65536);
        if want > lim.rlim_cur {
            lim.rlim_cur = want;
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim);
        }
        (before, lim.rlim_cur)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "gozargahd=info,gozargah_core=info".into()),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    let (fd_before, fd_now) = raise_fd_limit();
    tracing::info!("open-file limit {fd_before} -> {fd_now}");

    let cfg_path = env_path("GOZARGAH_CONFIG", "/var/lib/gozargah/config.json");
    let sock_path = env_path("GOZARGAH_SOCKET", "/run/gozargah/control.sock");
    let keep_env = std::env::var("GOZARGAH_KEEP_RULES").is_ok_and(|v| v == "1");

    // A broken config file stops startup; it is never replaced by defaults.
    let app = App::open(Store::new(&cfg_path))
        .with_context(|| format!("loading {}", cfg_path.display()))?;
    let listener = control::bind(&sock_path, group_id("gozargah"))
        .await
        .with_context(|| format!("binding {}", sock_path.display()))?;
    tracing::info!(
        "gozargahd {} up; config {}, socket {}",
        env!("CARGO_PKG_VERSION"),
        cfg_path.display(),
        sock_path.display()
    );

    tokio::spawn(control::serve(app.clone(), listener));

    // HTTP/WebSocket API. Credentials live next to the config. Every listener is optional and OFF unless asked for.
    let state_dir = cfg_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let auth = Arc::new(
        AuthStore::open(env_path(
            "GOZARGAH_AUTH",
            &state_dir.join("auth.json").to_string_lossy(),
        ))
        .context("opening the credential store")?,
    );
    let secure = std::env::var_os("GOZARGAH_API_TLS").is_some();
    let api = ApiState::new(
        app.clone(),
        auth.clone(),
        Options {
            static_dir: std::env::var_os("GOZARGAH_UI_DIR").map(PathBuf::from),
            allowed_origins: std::env::var("GOZARGAH_API_ORIGINS")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            secure_cookie: secure,
        },
    );
    // The API is a convenience layer: if its socket cannot be created the daemon keeps capturing and says so.
    let api_sock = std::env::var_os("GOZARGAH_API_SOCKET").map_or_else(
        || {
            sock_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("api.sock")
        },
        PathBuf::from,
    );
    match gozargah_api::serve::bind_unix(&api_sock, group_id("gozargah")).await {
        Ok(l) => {
            tokio::spawn(gozargah_api::serve::serve_unix(api.clone(), l));
            tracing::info!("api: unix socket {}", api_sock.display());
        }
        Err(e) => tracing::error!(
            "api: cannot bind {}: {e}; the HTTP API is NOT available",
            api_sock.display()
        ),
    }
    if let Ok(addr) = std::env::var("GOZARGAH_API_LISTEN") {
        let addr: SocketAddr = addr
            .parse()
            .with_context(|| format!("GOZARGAH_API_LISTEN={addr:?}"))?;
        let api2 = api.clone();
        tokio::spawn(async move {
            if let Err(e) = gozargah_api::serve::serve_tcp(api2, addr).await {
                tracing::error!("api tcp listener: {e}");
            }
        });
        tracing::info!("api: http://{addr} (loopback only; login required)");
    }
    if let Ok(addr) = std::env::var("GOZARGAH_API_TLS") {
        let addr: SocketAddr = addr
            .parse()
            .with_context(|| format!("GOZARGAH_API_TLS={addr:?}"))?;
        let names: Vec<String> = std::env::var("GOZARGAH_API_TLS_NAMES")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let cert = std::env::var_os("GOZARGAH_API_CERT").map(PathBuf::from);
        let key = std::env::var_os("GOZARGAH_API_KEY").map(PathBuf::from);
        let tls = gozargah_api::tls::load(cert.as_deref(), key.as_deref(), &state_dir, &names)
            .context("TLS certificate for the remote API")?;
        if !auth.info().totp_enabled {
            tracing::warn!("api: remote listener is up but TOTP is not enrolled, so nobody can log in remotely yet");
        }
        tracing::info!(
            "api: https://{addr}  certificate sha256 {}{}",
            tls.fingerprint,
            if tls.generated {
                " (self-signed, just generated)"
            } else {
                ""
            }
        );
        let api2 = api.clone();
        tokio::spawn(async move {
            if let Err(e) = gozargah_api::serve::serve_tls(api2, addr, tls.config).await {
                tracing::error!("api tls listener: {e}");
            }
        });
    }

    if let Err(e) = app.startup().await {
        // stay up so the user can see the error with `gzg status` and fix it; capture is NOT active
        tracing::error!("startup: {e}");
    }

    // health probes + verification loop
    let a = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        let mut last_probe = 0u64;
        loop {
            tick.tick().await;
            a.verify_and_heal().await;
            let cfg = a.cfg();
            if now_ms().saturating_sub(last_probe) >= cfg.settings.health_interval_secs * 1000 {
                last_probe = now_ms();
                for p in &cfg.proxies {
                    let a2 = a.clone();
                    let id = p.id.clone();
                    tokio::spawn(async move {
                        let _ = a2.probe_one(&id).await;
                    });
                }
            }
        }
    });

    // network changes: re-apply, verify, re-run the leak tests
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            let a2 = a.clone();
            if let Err(e) = gozargah_core::netwatch::watch(move || {
                let a3 = a2.clone();
                async move { a3.network_changed().await }
            })
            .await
            {
                tracing::error!("network watcher stopped: {e}; retrying");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    // leak tests: shortly after start and then every 10 minutes
    let a = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop {
            a.run_leak_tests().await;
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM"),
        _ = int.recv() => tracing::info!("SIGINT"),
    }
    // with the kill switch ON the rules outlive the daemon (the machine is cut off instead of leaking); `gzg disable`
    // is the explicit way to remove them
    let keep_rules = keep_env
        || app.cfg().settings.kill_switch == gozargah_core::model::KillSwitch::On
            && app.cfg().settings.enabled;
    app.shutdown(!keep_rules).await;
    let _ = std::fs::remove_file(&sock_path);
    tracing::info!(
        "bye (rules {})",
        if keep_rules {
            "kept: capture is fail-closed until the daemon returns"
        } else {
            "removed"
        }
    );
    // Dropping the runtime would wait for every blocking task (process lookups) and every open flow; with thousands of
    // them that took longer than systemd waits, and the unit ended in SIGKILL. The rules were dealt with above.
    std::process::exit(0);
}

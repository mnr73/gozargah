//! Gozargah desktop shell (Tauri 2).
//!
//! It is thin on purpose. The window shows the same web UI the daemon serves; the shell adds what a browser cannot do:
//! a tray icon that tells the truth about protection, desktop notifications, start at login, and starting the service
//! when it is not running. It talks to the daemon over `api.sock` (the kernel decides who may connect, so there is no
//! login) and never touches the firewall itself.

mod autostart;
mod notify;
mod relay;
mod state;
mod unix_http;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::Value;
use tauri::image::Image;
use tauri::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

use state::{Snapshot, Tone};

const TRAY_ID: &str = "main";

fn socket_path() -> PathBuf {
    std::env::var_os("GOZARGAH_API_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/gozargah/api.sock"))
}

#[derive(Serialize)]
struct Reply {
    status: u16,
    body: String,
}

/// The one door from the page to the daemon. A missing socket becomes the error text `offline: ...` so the page can
/// show its "service not reachable" state instead of a generic failure.
#[tauri::command]
async fn api(method: String, path: String, body: Option<String>) -> Result<Reply, String> {
    match unix_http::request(&socket_path(), &method, &path, body.as_deref()).await {
        Ok(r) => Ok(Reply {
            status: r.status,
            body: r.body,
        }),
        Err(e) if e.is_unreachable() => Err(format!("offline: {}", e.message())),
        Err(e) => Err(e.message().to_string()),
    }
}

/// What the "Start the service" button can find out before asking for a password.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
enum ServiceCheck {
    /// The unit file is not there: nothing to start, the package has to be installed first.
    NotInstalled,
    /// systemd knows the unit and it is not running yet.
    Installed,
}

/// `systemctl cat` fails when no unit file exists. Asking is free (no password) and tells the page what to say.
#[tauri::command]
async fn service_check() -> ServiceCheck {
    let ok = tokio::process::Command::new("systemctl")
        .args(["cat", "gozargahd.service"])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok {
        ServiceCheck::Installed
    } else {
        ServiceCheck::NotInstalled
    }
}

/// Words for what `pkexec systemctl ...` printed and returned. Never empty: a silent failure is the worst answer.
fn describe_start_failure(code: Option<i32>, stderr: &str) -> String {
    let err = stderr.trim();
    match code {
        Some(126) => "The password request was cancelled or you are not allowed to do this.".into(),
        Some(127) => "Authentication did not complete (no polkit agent answered). Use the terminal command shown below the button instead.".into(),
        _ if err.contains("not found") || err.contains("does not exist") => {
            "The Gozargah service is not installed on this computer. Install the Gozargah package first.".into()
        }
        _ if err.is_empty() => format!("The service could not be started (exit code {}).", code.map_or("none".into(), |c| c.to_string())),
        _ => err.to_string(),
    }
}

/// Run a command to completion, but give up after `limit`: `Ok(None)` then, and the process is killed (it must not
/// linger behind a window nobody can answer).
async fn run_within(
    mut cmd: tokio::process::Command,
    limit: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    match tokio::time::timeout(limit, cmd.kill_on_drop(true).output()).await {
        Ok(out) => out.map(Some),
        Err(_) => Ok(None),
    }
}

/// The packaged helper that polkit knows by path (ir.shivadev.gozargah.policy); it runs `systemctl enable --now gozargahd`.
const SERVICE_HELPER: &str = "/usr/lib/gozargah/gozargah-service";
/// How long the password window may stay unanswered before the button gives up.
const START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Ask polkit to start the system service. The only privileged action of the shell, and it goes through pkexec, so the
/// desktop's own authentication dialog decides. Waits until the daemon's socket answers, so "success" means it runs.
#[tauri::command]
async fn start_service() -> Result<(), String> {
    if service_check().await == ServiceCheck::NotInstalled {
        return Err(describe_start_failure(
            Some(5),
            "Unit gozargahd.service not found.",
        ));
    }
    // pkexec waits for a polkit agent to show the password window; with no agent it never returns and never fails.
    // A ceiling turns that into an answer.
    let mut cmd = tokio::process::Command::new("pkexec");
    cmd.args([SERVICE_HELPER, "start"]);
    let out = match run_within(cmd, START_TIMEOUT).await {
        Ok(Some(out)) => out,
        Ok(None) => {
            return Err(format!(
                "No password window appeared within {} seconds (this desktop may have no polkit agent). \
                 Use the terminal command shown below the button instead.",
                START_TIMEOUT.as_secs()
            ))
        }
        Err(e) => return Err(format!("Could not run pkexec: {e}")),
    };
    if !out.status.success() {
        return Err(describe_start_failure(
            out.status.code(),
            &String::from_utf8_lossy(&out.stderr),
        ));
    }
    for _ in 0..20 {
        if unix_http::request(&socket_path(), "GET", "/api/v1/auth/info", None)
            .await
            .is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(
        "The service was started but does not answer yet. Check `systemctl status gozargahd`."
            .into(),
    )
}

#[tauri::command]
fn autostart_get() -> bool {
    autostart::dir().is_some_and(|d| autostart::is_enabled(&d))
}

#[tauri::command]
fn autostart_set(enabled: bool) -> Result<(), String> {
    let dir = autostart::dir().ok_or("no home directory")?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    autostart::set(&dir, &exe, enabled).map_err(|e| e.to_string())
}

struct Shared {
    snapshot: Mutex<Snapshot>,
    profiles: Mutex<Vec<(String, String)>>, // (id, name)
}

fn icon_for(tone: Tone) -> Image<'static> {
    let bytes: &[u8] = match tone {
        Tone::Ok => include_bytes!("../icons/tray-ok.png"),
        Tone::Degraded => include_bytes!("../icons/tray-degraded.png"),
        Tone::Off => include_bytes!("../icons/tray-off.png"),
        Tone::Offline => include_bytes!("../icons/tray-offline.png"),
    };
    Image::from_bytes(bytes).expect("embedded tray icon is a valid PNG")
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn build_menu(
    app: &AppHandle,
    snap: &Snapshot,
    profiles: &[(String, String)],
) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(
        app,
        "status",
        state::headline(snap),
        false,
        None::<&str>,
    )?)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(
        app,
        "open",
        "Open Gozargah",
        true,
        None::<&str>,
    )?)?;
    if snap.tone != Tone::Offline {
        let label = if snap.tone == Tone::Off {
            "Turn capture on"
        } else {
            "Turn capture off"
        };
        menu.append(&MenuItem::with_id(
            app,
            "toggle",
            label,
            true,
            None::<&str>,
        )?)?;
        menu.append(&MenuItem::with_id(
            app,
            "dns-toggle",
            state::dns_label(snap),
            true,
            None::<&str>,
        )?)?;
        if !profiles.is_empty() {
            menu.append(&PredefinedMenuItem::separator(app)?)?;
            for (id, name) in profiles {
                let active = *id == snap.profile_id;
                let label = if active {
                    format!("● {name}")
                } else {
                    format!("   {name}")
                };
                menu.append(&MenuItem::with_id(
                    app,
                    format!("profile:{id}"),
                    label,
                    !active,
                    None::<&str>,
                )?)?;
            }
        }
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(
        app,
        "quit",
        "Quit (protection keeps running)",
        true,
        None::<&str>,
    )?)?;
    Ok(menu)
}

fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn refresh_tray(app: &AppHandle) {
    let shared = app.state::<Arc<Shared>>();
    let snap = shared.snapshot.lock().unwrap().clone();
    let profiles = shared.profiles.lock().unwrap().clone();
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_icon(Some(icon_for(snap.tone)));
        let _ = tray.set_tooltip(Some(state::tooltip(&snap)));
        if let Ok(menu) = build_menu(app, &snap, &profiles) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

async fn load_profiles(app: &AppHandle) {
    let Ok(r) = unix_http::request(&socket_path(), "GET", "/api/v1/profiles", None).await else {
        return;
    };
    let Ok(v) = serde_json::from_str::<Value>(&r.body) else {
        return;
    };
    let list: Vec<(String, String)> = v
        .get("profiles")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    Some((
                        p.get("id")?.as_str()?.to_string(),
                        p.get("name")?.as_str()?.to_string(),
                    ))
                })
                .filter(|(id, _)| safe_id(id))
                .collect()
        })
        .unwrap_or_default();
    *app.state::<Arc<Shared>>().profiles.lock().unwrap() = list;
}

fn notify_all(notes: Vec<state::Note>) {
    for n in notes {
        let urgent = !n.title.ends_with("is back");
        tauri::async_runtime::spawn_blocking(move || {
            if let Err(e) = notify::send(&n.title, &n.body, urgent) {
                eprintln!("gozargah: notification failed: {e}");
            }
        });
    }
}

async fn on_item(app: AppHandle, item: relay::Item) {
    match item {
        relay::Item::Connected => {
            load_profiles(&app).await;
        }
        relay::Item::Message(v) => {
            let _ = app.emit("gzg-event", &v);
            let kind = v.get("type").and_then(Value::as_str).unwrap_or_default();
            let config_changed = kind == "events"
                && v.get("items").and_then(Value::as_array).is_some_and(|a| {
                    a.iter()
                        .any(|e| e.get("event").and_then(Value::as_str) == Some("config_changed"))
                });
            if config_changed {
                load_profiles(&app).await;
            }
            if kind == "status" {
                if let Some(next) = v.get("data").and_then(state::snapshot_from_status) {
                    let shared = app.state::<Arc<Shared>>();
                    let (prev, changed) = {
                        let mut cur = shared.snapshot.lock().unwrap();
                        let prev = cur.clone();
                        let changed = *cur != next;
                        *cur = next.clone();
                        (prev, changed)
                    };
                    if changed {
                        notify_all(state::notes(&prev, &next));
                        refresh_tray(&app);
                    }
                }
            }
        }
        relay::Item::Closed => {
            let _ = app.emit("gzg-event", serde_json::json!({"type": "closed"}));
            let shared = app.state::<Arc<Shared>>();
            let (prev, changed) = {
                let mut cur = shared.snapshot.lock().unwrap();
                let prev = cur.clone();
                let next = state::offline();
                let changed = *cur != next;
                *cur = next;
                (prev, changed)
            };
            if changed {
                notify_all(state::notes(&prev, &state::offline()));
                refresh_tray(&app);
            }
        }
    }
}

fn on_menu(app: &AppHandle, ev: MenuEvent) {
    let id = ev.id().as_ref().to_string();
    match id.as_str() {
        "open" => show_window(app),
        "quit" => app.exit(0),
        "toggle" => {
            let on = app.state::<Arc<Shared>>().snapshot.lock().unwrap().tone == Tone::Off;
            let path = if on {
                "/api/v1/capture/enable"
            } else {
                "/api/v1/capture/disable"
            };
            tauri::async_runtime::spawn(async move {
                if let Err(e) = unix_http::request(&socket_path(), "POST", path, None).await {
                    eprintln!("gozargah: {path}: {}", e.message());
                }
            });
        }
        "dns-toggle" => {
            // the setting flips; what it MEANS (active or waiting for capture) is shown by the label afterwards
            let turn_on = !app
                .state::<Arc<Shared>>()
                .snapshot
                .lock()
                .unwrap()
                .dns_enabled;
            let body = format!("{{\"dns_enabled\":{turn_on}}}");
            tauri::async_runtime::spawn(async move {
                if let Err(e) =
                    unix_http::request(&socket_path(), "PATCH", "/api/v1/settings", Some(&body))
                        .await
                {
                    eprintln!("gozargah: dns toggle: {}", e.message());
                }
            });
        }
        other => {
            if let Some(pid) = other.strip_prefix("profile:").filter(|p| safe_id(p)) {
                let path = format!("/api/v1/profiles/{pid}/activate");
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = unix_http::request(&socket_path(), "POST", &path, None).await {
                        eprintln!("gozargah: {path}: {}", e.message());
                    }
                });
            }
        }
    }
}

pub fn run() {
    let hidden = std::env::args().any(|a| a == "--hidden");
    let shared = Arc::new(Shared {
        snapshot: Mutex::new(state::offline()),
        profiles: Mutex::new(Vec::new()),
    });
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_window(app)
        }))
        .manage(shared)
        .invoke_handler(tauri::generate_handler![
            api,
            start_service,
            autostart_get,
            autostart_set
        ])
        .on_window_event(|window, event| {
            // closing the window only hides it: the tray stays, protection never depends on this process
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let _tray: TrayIcon = TrayIconBuilder::with_id(TRAY_ID)
                .icon(icon_for(Tone::Offline))
                .tooltip(state::tooltip(&state::offline()))
                .menu(&build_menu(&handle, &state::offline(), &[])?)
                .show_menu_on_left_click(false)
                .on_menu_event(on_menu)
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = ev
                    {
                        show_window(tray.app_handle());
                    }
                })
                .build(app)?;
            // the window and the taskbar use the app icon (the dark tile); the tray uses the bare mark per state
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.set_icon(Image::from_bytes(include_bytes!("../icons/128x128.png"))?);
            }
            if !hidden {
                show_window(&handle);
            }
            let relay_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                relay::run(&socket_path(), move |item| {
                    on_item(relay_handle.clone(), item)
                })
                .await;
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running the Gozargah desktop shell");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_start_always_says_something_useful() {
        assert!(describe_start_failure(Some(126), "").contains("cancelled"));
        assert!(describe_start_failure(Some(127), "").contains("Authentication"));
        assert!(
            describe_start_failure(Some(5), "Unit gozargahd.service not found.")
                .contains("not installed")
        );
        assert!(
            describe_start_failure(Some(1), "Failed to enable unit: Access denied")
                .contains("Access denied")
        );
        let empty = describe_start_failure(Some(3), "  ");
        assert!(empty.contains("exit code 3"), "{empty}");
        assert!(describe_start_failure(None, "").contains("none"));
    }

    #[tokio::test]
    async fn a_command_that_never_returns_is_given_up_on_and_killed() {
        let mut sleeper = tokio::process::Command::new("sleep");
        sleeper.arg("30");
        let started = std::time::Instant::now();
        let got = run_within(sleeper, std::time::Duration::from_millis(300))
            .await
            .unwrap();
        assert!(got.is_none(), "a hung command must report 'no answer'");
        assert!(
            started.elapsed().as_secs() < 5,
            "it must not wait for the command"
        );
        let mut quick = tokio::process::Command::new("true");
        quick.arg("--version");
        let done = run_within(quick, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            done.is_some_and(|o| o.status.success()),
            "a command that finishes is returned"
        );
    }
}

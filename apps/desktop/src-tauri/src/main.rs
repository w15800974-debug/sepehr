//! Sepehr desktop: a thin Tauri v2 shell around `sepehr-core`.
//!
//! * The GUI never runs as root. TUN mode talks to `sepehr-helper` (Polkit/systemd).
//! * Closing the window hides it into the tray — the tunnel keeps running. The only
//!   way out is "Quit / خروج" in the tray menu.
//! * If a session is already owned by the CLI, the GUI *attaches* to it through the
//!   control socket: it shows the live status and can disconnect it.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use sepehr_core::config::{Mode, Settings};
use sepehr_core::session::{Phase, Session, Status};
use sepehr_core::{control, diagnose, regions, sysproxy};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};

const TRAY_IDLE: &[u8] = include_bytes!("../icons/tray-idle.png");
const TRAY_CONNECTING: &[u8] = include_bytes!("../icons/tray-connecting.png");
const TRAY_CONNECTED: &[u8] = include_bytes!("../icons/tray-connected.png");
const TRAY_ERROR: &[u8] = include_bytes!("../icons/tray-error.png");

#[derive(Default)]
struct App {
    session: Mutex<Option<(Session, control::Guard)>>,
}

struct TrayItems {
    toggle: MenuItem<tauri::Wry>,
    mode_aether: CheckMenuItem<tauri::Wry>,
    mode_chain: CheckMenuItem<tauri::Wry>,
}

/// Which tray icon belongs to a phase.
fn tray_kind(phase: Phase) -> &'static str {
    match phase {
        Phase::Connected => "connected",
        Phase::Connecting | Phase::Reconnecting | Phase::Disconnecting => "connecting",
        Phase::Error => "error",
        Phase::Idle => "idle",
    }
}

fn tray_icon(kind: &str) -> Option<Image<'static>> {
    let bytes = match kind {
        "connected" => TRAY_CONNECTED,
        "connecting" => TRAY_CONNECTING,
        "error" => TRAY_ERROR,
        _ => TRAY_IDLE,
    };
    Image::from_bytes(bytes).ok()
}

/// Our own session if there is one, otherwise a session owned by the CLI
/// (attached), otherwise "disconnected".
async fn current_status(app: &App) -> Status {
    let own = {
        let g = app.session.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|(s, _)| s.status())
    };
    if let Some(s) = own {
        return s;
    }
    if let Some(st) = control::attached_status().await {
        return st;
    }
    Status {
        phase: Phase::Idle,
        message: "disconnected".into(),
        ..Default::default()
    }
}

#[tauri::command]
fn bootstrap() -> Value {
    let settings = Settings::load();
    let list: Vec<Value> = regions::all()
        .into_iter()
        .map(|(code, name, _flag)| json!({"code": code, "name": name}))
        .collect();
    json!({
        "env": sysproxy::env_exports("127.0.0.1", settings.bridge_port, settings.bridge_port),
        "settings": settings,
        "regions": list,
        "version": sepehr_core::VERSION,
    })
}

#[tauri::command]
async fn status(app: State<'_, App>) -> Result<Status, String> {
    Ok(current_status(&app).await)
}

#[tauri::command]
fn save_settings(settings: Settings) -> Result<Settings, String> {
    let s = settings.sanitize();
    s.save().map_err(|e| e.to_string())?;
    Ok(s)
}

#[tauri::command]
async fn connect(app: State<'_, App>, settings: Settings) -> Result<(), String> {
    let s = settings.sanitize();
    s.save().map_err(|e| e.to_string())?;
    let old = app.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((old, guard)) = old {
        drop(guard);
        old.stop().await;
    }
    if control::is_running().await {
        return Err(
            "another sepehr session (CLI) is already running — the GUI is attached to it; disconnect it first"
                .into(),
        );
    }
    let session = Session::start(s);
    let guard = control::serve(session.subscribe(), session.cancel_handle())
        .await
        .map_err(|e| e.to_string())?;
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = Some((session, guard));
    Ok(())
}

#[tauri::command]
async fn disconnect(app: State<'_, App>) -> Result<(), String> {
    let old = app.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((s, guard)) = old {
        s.stop().await;
        drop(guard);
        return Ok(());
    }
    // attached to a CLI-owned session: ask its owner to disconnect
    if control::is_running().await {
        control::request(json!({"cmd": "disconnect"}))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn run_diagnostics(app: State<'_, App>) -> Result<diagnose::Report, String> {
    let st = current_status(&app).await;
    let bridge = (st.phase == Phase::Connected)
        .then(|| st.bridge.parse().ok())
        .flatten();
    Ok(diagnose::run(bridge).await)
}

#[tauri::command]
async fn logs(app: State<'_, App>) -> Result<Vec<String>, String> {
    let own = app
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    if !own && control::is_running().await {
        if let Ok(v) = control::request(json!({"cmd": "logs", "n": 300})).await {
            if let Some(a) = v.get("logs").and_then(|l| l.as_array()) {
                return Ok(a
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect());
            }
        }
    }
    Ok(sepehr_core::log::tail(300))
}

fn shutdown(app: &AppHandle) {
    let state = app.state::<App>();
    let old = state
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some((s, guard)) = old {
        tauri::async_runtime::block_on(s.stop());
        drop(guard);
    }
    sysproxy::recover(false);
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Connect when idle, disconnect otherwise (tray action).
async fn toggle(handle: &AppHandle) {
    let state = handle.state::<App>();
    let st = current_status(&state).await;
    if matches!(st.phase, Phase::Idle | Phase::Error) && !st.attached {
        let _ = connect(state, Settings::load()).await;
    } else {
        let _ = disconnect(state).await;
    }
}

/// Tray action: pick the mode; reconnect right away when a session of ours is up.
async fn set_mode(handle: &AppHandle, mode: Mode) {
    let mut s = Settings::load();
    if s.mode == mode {
        return;
    }
    s.mode = mode;
    let _ = s.save();
    let state = handle.state::<App>();
    let active = state
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    if active {
        let _ = connect(state, s).await;
    }
    let _ = handle.emit("settings-changed", ());
}

/// Keeps the tray icon, tooltip and menu in step with the session.
async fn tray_loop(handle: AppHandle) {
    let mut last = String::new();
    loop {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let state = handle.state::<App>();
        let st = current_status(&state).await;
        let settings = Settings::load();
        let kind = tray_kind(st.phase);
        let key = format!("{kind}|{:?}|{}", settings.mode, st.attached);
        if key == last {
            continue;
        }
        last = key;
        if let Some(tray) = handle.tray_by_id("main") {
            if let Some(icon) = tray_icon(kind) {
                let _ = tray.set_icon(Some(icon));
            }
            let tip = match st.phase {
                Phase::Connected => "Sepehr — connected / متصل",
                Phase::Connecting | Phase::Reconnecting => "Sepehr — connecting / در حال اتصال",
                Phase::Disconnecting => "Sepehr — disconnecting / در حال قطع",
                Phase::Error => "Sepehr — error / خطا",
                Phase::Idle => "Sepehr — disconnected / قطع",
            };
            let _ = tray.set_tooltip(Some(tip));
        }
        if let Some(items) = handle.try_state::<TrayItems>() {
            let on = !matches!(st.phase, Phase::Idle | Phase::Error);
            let _ = items.toggle.set_text(if on {
                "Disconnect — قطع اتصال"
            } else {
                "Connect — اتصال"
            });
            let _ = items.mode_aether.set_checked(settings.mode == Mode::Aether);
            let _ = items.mode_chain.set_checked(settings.mode == Mode::Chain);
        }
    }
}

fn main() {
    sysproxy::recover(false); // a crashed run may have left the proxy on
    let app = tauri::Builder::default()
        .manage(App::default())
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            status,
            save_settings,
            connect,
            disconnect,
            run_diagnostics,
            logs
        ])
        .setup(|app| {
            let settings = Settings::load();
            let show = MenuItem::with_id(app, "show", "Show / نمایش پنجره", true, None::<&str>)?;
            let toggle_item =
                MenuItem::with_id(app, "toggle", "Connect — اتصال", true, None::<&str>)?;
            let mode_aether = CheckMenuItem::with_id(
                app,
                "mode_aether",
                "Aether only / فقط اتر",
                true,
                settings.mode == Mode::Aether,
                None::<&str>,
            )?;
            let mode_chain = CheckMenuItem::with_id(
                app,
                "mode_chain",
                "Aether + Psiphon / اتر + سایفون",
                true,
                settings.mode == Mode::Chain,
                None::<&str>,
            )?;
            let quit = MenuItem::with_id(app, "quit", "Quit / خروج", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(
                app,
                &[
                    &show,
                    &toggle_item,
                    &sep1,
                    &mode_aether,
                    &mode_chain,
                    &sep2,
                    &quit,
                ],
            )?;
            let mut tray = TrayIconBuilder::with_id("main")
                .tooltip("Sepehr — Disconnected / قطع")
                .menu(&menu);
            if let Some(icon) = tray_icon("idle").or_else(|| app.default_window_icon().cloned()) {
                tray = tray.icon(icon);
            }
            tray.on_menu_event(|app, event| match event.id.as_ref() {
                "show" => show_main(app),
                "toggle" => {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move { toggle(&handle).await });
                }
                "mode_aether" | "mode_chain" => {
                    let mode = if event.id.as_ref() == "mode_chain" {
                        Mode::Chain
                    } else {
                        Mode::Aether
                    };
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move { set_mode(&handle, mode).await });
                }
                "quit" => {
                    shutdown(app);
                    app.exit(0);
                }
                _ => {}
            })
            .build(app)?;
            app.manage(TrayItems {
                toggle: toggle_item,
                mode_aether,
                mode_chain,
            });
            tauri::async_runtime::spawn(tray_loop(app.handle().clone()));
            Ok(())
        })
        .on_window_event(|window, event| {
            // closing the window keeps the tunnel alive in the tray
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Sepehr");
    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            shutdown(handle);
        }
    });
}

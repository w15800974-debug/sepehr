//! Sepehr desktop: a thin Tauri v2 shell around `sepehr-core`.
//!
//! The GUI never runs as root. TUN mode talks to `sepehr-helper` (Polkit/systemd).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use sepehr_core::config::Settings;
use sepehr_core::session::{Phase, Session, Status};
use sepehr_core::{control, diagnose, regions, sysproxy};
use serde_json::{json, Value};
use std::sync::Mutex;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, State, WindowEvent};

#[derive(Default)]
struct App {
    session: Mutex<Option<(Session, control::Guard)>>,
}

fn current_status(app: &App) -> Status {
    let g = app.session.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_ref() {
        Some((s, _)) => s.status(),
        None => Status {
            phase: Phase::Idle,
            message: "disconnected".into(),
            ..Default::default()
        },
    }
}

#[tauri::command]
fn bootstrap() -> Value {
    let list: Vec<Value> = regions::all()
        .into_iter()
        .map(|(code, name, flag)| json!({"code": code, "name": name, "flag": flag}))
        .collect();
    json!({
        "settings": Settings::load(),
        "regions": list,
        "version": sepehr_core::VERSION,
        "env": sysproxy::env_exports("127.0.0.1", Settings::load().bridge_port, Settings::load().bridge_port),
    })
}

#[tauri::command]
fn status(app: State<'_, App>) -> Status {
    current_status(&app)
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
            "another sepehr session (CLI) is already running — run `sepehr disconnect` first"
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
    }
    Ok(())
}

#[tauri::command]
async fn run_diagnostics(app: State<'_, App>) -> Result<diagnose::Report, String> {
    let st = current_status(&app);
    let bridge = (st.phase == Phase::Connected)
        .then(|| st.bridge.parse().ok())
        .flatten();
    Ok(diagnose::run(bridge).await)
}

#[tauri::command]
fn logs() -> Vec<String> {
    sepehr_core::log::tail(300)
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
            let show = MenuItem::with_id(app, "show", "Show / نمایش", true, None::<&str>)?;
            let toggle = MenuItem::with_id(
                app,
                "toggle",
                "Connect / Disconnect — اتصال / قطع",
                true,
                None::<&str>,
            )?;
            let quit = MenuItem::with_id(app, "quit", "Quit / خروج", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &toggle, &quit])?;
            let mut tray = TrayIconBuilder::with_id("main")
                .tooltip("Sepehr — سپهر")
                .menu(&menu);
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.on_menu_event(|app, event| match event.id.as_ref() {
                "show" => show_main(app),
                "toggle" => {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let state = handle.state::<App>();
                        let active = state
                            .session
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_some();
                        if active {
                            let _ = disconnect(state).await;
                        } else {
                            let _ = connect(state, Settings::load()).await;
                        }
                    });
                }
                "quit" => {
                    shutdown(app);
                    app.exit(0);
                }
                _ => {}
            })
            .build(app)?;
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

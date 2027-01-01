//! Sepehr desktop: a thin Tauri v2 shell around `sepehr-core`.
//!
//! * The GUI never runs as root. TUN mode talks to `sepehr-helper` (Polkit/systemd).
//! * Closing the window **destroys the WebView** (WebKitWebProcess and the GPU
//!   compositor go away: zero GPU/RAM in the background) while the Rust backend
//!   and the tray icon keep the tunnel alive. "Show" in the tray (or starting the
//!   app again) rebuilds the window and re-attaches it to the live session. The
//!   only way out is "Quit / خروج" in the tray menu.
//! * Single instance: starting Sepehr again only brings the first window back.
//! * If a session is already owned by the CLI, the GUI *attaches* to it through the
//!   control socket: it shows the live status and can disconnect it.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use sepehr_core::config::{Mode, Settings};
#[cfg(target_os = "linux")]
use sepehr_core::ikesetup;
use sepehr_core::session::{Command, Phase, Session, Status};
use sepehr_core::{
    control, diagnose, engine, lan, memory, paths, regions, routes, sysproxy, updater, windscribe,
    wsaccounts, wsproto,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{
    AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

const TRAY_IDLE: &[u8] = include_bytes!("../icons/tray-idle.png");
const TRAY_CONNECTING: &[u8] = include_bytes!("../icons/tray-connecting.png");
const TRAY_CONNECTED: &[u8] = include_bytes!("../icons/tray-connected.png");
const TRAY_ERROR: &[u8] = include_bytes!("../icons/tray-error.png");

#[derive(Default)]
struct App {
    session: Mutex<Option<(Session, control::Guard)>>,
    /// Serializes connect/disconnect/toggle/mode-switch lifecycle transitions.
    op_lock: tokio::sync::Mutex<()>,
    /// Settings live in memory; the tray loop never re-reads settings.json.
    settings: Mutex<Option<Settings>>,
    /// A Windscribe login that waits for the user's CAPTCHA answer. Lives in memory only (the
    /// password is never written anywhere) and is dropped on success, failure and cancel.
    ws_pending: Mutex<Option<PendingLogin>>,
    /// A hashed-account sign-up that waits for the CAPTCHA (memory only, like `ws_pending`).
    ws_signup: Mutex<Option<PendingSignup>>,
    /// An update is being downloaded / installed (one at a time; cleared by [`Busy`]).
    update_busy: AtomicBool,
    /// An update finished installing and is waiting for the user to restart.
    update_ready: AtomicBool,
    /// Last notice sequence acknowledged by the UI (survives closing to tray).
    last_notice_seq: AtomicU64,
    /// Monotonic token so older mode-switch watchers never overwrite newer choices.
    mode_watch_seq: AtomicU64,
    /// The IKEv2 prerequisites are being installed.
    ike_busy: AtomicBool,
    /// Throttle window geometry writes during live resizing.
    win_saved_at: Mutex<Option<Instant>>,
}

/// Holds a busy flag and clears it when dropped, so an error (or a panic) can never leave the
/// UI locked behind "already running".
struct Busy<'a>(&'a AtomicBool);

impl<'a> Busy<'a> {
    fn take(flag: &'a AtomicBool) -> Option<Busy<'a>> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Busy(flag))
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

struct PendingSignup {
    username: String,
    password: String,
    via_aether: bool,
    ticket: windscribe::Ticket,
}

struct PendingLogin {
    username: String,
    password: String,
    code: String,
    via_aether: bool,
    ticket: windscribe::Ticket,
}

fn cached(app: &App) -> Settings {
    let mut g = app.settings.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Settings::load).clone()
}

fn store(app: &App, s: &Settings) {
    *app.settings.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
}

struct TrayItems {
    status_line: MenuItem<tauri::Wry>,
    toggle: MenuItem<tauri::Wry>,
    ai_mode: CheckMenuItem<tauri::Wry>,
    mode_aether: CheckMenuItem<tauri::Wry>,
    mode_chain: CheckMenuItem<tauri::Wry>,
    mode_windscribe: CheckMenuItem<tauri::Wry>,
    mode_aether_windscribe: CheckMenuItem<tauri::Wry>,
    rotate: MenuItem<tauri::Wry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WindowGeom {
    width: f64,
    height: f64,
}

const DEFAULT_WIN_W: f64 = 960.0;
const DEFAULT_WIN_H: f64 = 740.0;
const MIN_WIN_W: f64 = 420.0;
const MIN_WIN_H: f64 = 640.0;

fn window_geom_path() -> std::path::PathBuf {
    paths::data_dir().join("ui-window.json")
}

fn load_window_geom() -> (f64, f64) {
    let g: Option<WindowGeom> = std::fs::read(window_geom_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    match g {
        Some(g) if g.width.is_finite() && g.height.is_finite() => (
            g.width.clamp(MIN_WIN_W, 3840.0),
            g.height.clamp(MIN_WIN_H, 2160.0),
        ),
        _ => (DEFAULT_WIN_W, DEFAULT_WIN_H),
    }
}

fn save_window_geom(window: &tauri::Window, force: bool) {
    if window.is_minimized().unwrap_or(false) || window.is_maximized().unwrap_or(false) {
        return;
    }
    let state = window.state::<App>();
    {
        let mut t = state.win_saved_at.lock().unwrap_or_else(|e| e.into_inner());
        if !force && t.is_some_and(|last| last.elapsed() < Duration::from_millis(400)) {
            return;
        }
        *t = Some(Instant::now());
    }
    let Ok(size) = window.inner_size() else {
        return;
    };
    let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
    let width = (size.width as f64 / scale).clamp(MIN_WIN_W, 3840.0);
    let height = (size.height as f64 / scale).clamp(MIN_WIN_H, 2160.0);
    let _ = paths::ensure_dir(&paths::data_dir());
    if let Ok(bytes) = serde_json::to_vec(&WindowGeom { width, height }) {
        let _ = std::fs::write(window_geom_path(), bytes);
    }
}

fn tray_notify(title: &str, body: &str) {
    sepehr_core::log::warn("tray", &format!("{title}: {body}"));
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("notify-send")
        .args(["--app-name=Sepehr", title, body])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(target_os = "linux")]
fn shell_quote(a: &str) -> String {
    format!("'{}'", a.replace('\'', "'\\''"))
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
fn bootstrap(app: State<'_, App>) -> Value {
    let settings = Settings::load();
    store(&app, &settings);
    let list: Vec<Value> = regions::all()
        .into_iter()
        .map(|(code, name, _flag)| json!({"code": code, "name": name}))
        .collect();
    json!({
        "env": sysproxy::env_exports("127.0.0.1", settings.bridge_port, settings.bridge_port),
        "settings": settings,
        "regions": list,
        "windscribe": windscribe::public_view(),
        "version": sepehr_core::VERSION,
        "platform": std::env::consts::OS,
        // the window may have been closed (and rebuilt) while an update was running
        "update_busy": app.update_busy.load(Ordering::SeqCst),
        "update_ready": app.update_ready.load(Ordering::SeqCst),
        "last_notice_seq": app.last_notice_seq.load(Ordering::SeqCst),
    })
}

#[tauri::command]
fn ack_notice(app: State<'_, App>, seq: u64) {
    app.last_notice_seq.fetch_max(seq, Ordering::SeqCst);
}

#[tauri::command]
async fn status(app: State<'_, App>) -> Result<Status, String> {
    Ok(current_status(&app).await)
}

#[tauri::command]
fn save_settings(app: State<'_, App>, settings: Settings) -> Result<Settings, String> {
    let s = settings.sanitize();
    s.save().map_err(|e| e.to_string())?;
    store(&app, &s);
    Ok(s)
}

async fn connect_inner(app: &App, settings: Settings) -> Result<Settings, String> {
    let s = settings.sanitize();
    if s.mode.uses_windscribe() && windscribe::Stored::load().is_none() {
        return Err(windscribe::WsError::NotLoggedIn.to_string());
    }
    s.save().map_err(|e| e.to_string())?;
    store(app, &s);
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
    let session = Session::start(s.clone());
    let guard = match control::serve(
        session.subscribe(),
        session.cancel_handle(),
        session.commands(),
    )
    .await
    {
        Ok(g) => g,
        Err(e) => {
            session.stop().await;
            return Err(e.to_string());
        }
    };
    *app.session.lock().unwrap_or_else(|e| e.into_inner()) = Some((session, guard));
    Ok(s)
}

async fn disconnect_inner(app: &App) -> Result<(), String> {
    let old = app.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((s, guard)) = old {
        s.stop().await;
        drop(guard);
        return Ok(());
    }
    // attached to a CLI-owned session: ask its owner to disconnect
    if control::is_running().await {
        let r = control::request(json!({"cmd": "disconnect"}))
            .await
            .map_err(|e| e.to_string())?;
        if r["ok"] != true {
            return Err(r["error"]
                .as_str()
                .unwrap_or("the running session refused to disconnect")
                .to_string());
        }
    }
    Ok(())
}

#[tauri::command]
async fn connect(app: State<'_, App>, settings: Settings) -> Result<Settings, String> {
    let _op = app.op_lock.lock().await;
    connect_inner(&app, settings).await
}

#[tauri::command]
async fn disconnect(app: State<'_, App>) -> Result<(), String> {
    let _op = app.op_lock.lock().await;
    disconnect_inner(&app).await
}

/// Live switch on a running session (own or CLI-owned): Aether-only <-> Aether + Psiphon
/// and Aether-only <-> Aether + Windscribe never drop Aether; any other change reconnects.
/// Persists `settings.mode` only after the session confirms `st.mode == mode`.
async fn live_mode_inner(app: &App, handle: &AppHandle, mode: Mode) -> Result<(), String> {
    if mode.uses_windscribe() && windscribe::Stored::load().is_none() {
        return Err(windscribe::WsError::NotLoggedIn.to_string());
    }
    let own = app
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(sess, _)| sess.commands());
    let running = own.is_some() || control::is_running().await;
    if !running {
        app.mode_watch_seq.fetch_add(1, Ordering::SeqCst);
        let mut s = cached(app);
        s.mode = mode;
        s.save().map_err(|e| e.to_string())?;
        store(app, &s);
        let _ = handle.emit("settings-changed", ());
        return Ok(());
    }
    if let Some(tx) = own {
        tx.send(Command::SetMode(mode)).map_err(|e| e.to_string())?;
    } else {
        let r = control::request(json!({"cmd": "mode", "mode": mode.id()}))
            .await
            .map_err(|e| e.to_string())?;
        if r["ok"] != true {
            return Err(r["error"]
                .as_str()
                .unwrap_or("the session refused the mode switch")
                .to_string());
        }
    }
    let watch_seq = app.mode_watch_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let h = handle.clone();
    tauri::async_runtime::spawn(async move {
        let mut saw_switch = false;
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let state = h.state::<App>();
            if state.mode_watch_seq.load(Ordering::SeqCst) != watch_seq {
                return;
            }
            let st = current_status(&state).await;
            if !st.switching.is_empty() {
                saw_switch = true;
                continue;
            }
            if st.phase == Phase::Connected && st.mode == mode {
                let mut s = cached(&state);
                if s.mode != mode {
                    s.mode = mode;
                    if s.save().is_ok() {
                        store(&state, &s);
                    }
                }
                let _ = h.emit("settings-changed", ());
                return;
            }
            if (saw_switch && st.switching.is_empty())
                || matches!(st.phase, Phase::Idle | Phase::Error)
            {
                let _ = h.emit("settings-changed", ());
                return;
            }
        }
    });
    Ok(())
}

#[tauri::command]
async fn set_mode_live(app: State<'_, App>, handle: AppHandle, mode: String) -> Result<(), String> {
    let m = Mode::parse(&mode).ok_or_else(|| format!("unknown mode '{mode}'"))?;
    let _op = app.op_lock.lock().await;
    live_mode_inner(&app, &handle, m).await
}

// ------------------------------------------------------------ Windscribe --

/// The Windscribe API for the GUI. "via Aether" sends the request only through the real Aether
/// stage-1 SOCKS5 address (`st.stage1_addr`, even when parallel race chose 18191/18192), never
/// through the bridge. User-configured extra API domains are always attached.
async fn ws_api_for(app: &App, via_aether: bool) -> windscribe::Api {
    let s = cached(app);
    let st = current_status(app).await;
    let stage1 = (st.phase == Phase::Connected && st.stage1 && st.mode != Mode::Windscribe)
        .then(|| st.stage1_addr.parse::<std::net::SocketAddr>().ok())
        .flatten();
    windscribe::Api::for_bridge(via_aether, stage1).with_extra_domains(&s.windscribe_api_domains)
}

/// JSON for the page after a login step: `{ok, account}`, `{need_2fa}` or `{captcha, wrong}`.
/// A CAPTCHA keeps the credentials in memory (`ws_pending`) until it is answered or cancelled.
fn ws_step(
    app: &App,
    step: Result<windscribe::LoginStep, windscribe::WsError>,
    (username, password, code, via_aether): (String, String, String, bool),
) -> Result<Value, String> {
    let mut pending = app.ws_pending.lock().unwrap_or_else(|e| e.into_inner());
    *pending = None;
    match step {
        Ok(windscribe::LoginStep::Done(_)) => {
            Ok(json!({"ok": true, "account": windscribe::public_view()}))
        }
        Ok(windscribe::LoginStep::Captcha { ticket, wrong }) => {
            let view = json!({"captcha": ticket.challenge.view(), "wrong": wrong});
            *pending = Some(PendingLogin {
                username,
                password,
                code,
                via_aether,
                ticket,
            });
            Ok(view)
        }
        Err(windscribe::WsError::Need2fa) if code.is_empty() => Ok(json!({"need_2fa": true})),
        Err(e) => Err(e.to_string()),
    }
}

/// Log in. The password is only sent to Windscribe, never stored or logged. Returns
/// `{need_2fa: true}` when the account asks for a code and `{captcha: {...}}` when Windscribe wants
/// a CAPTCHA first (answer it with `ws_login_captcha`).
#[tauri::command]
async fn ws_login(
    app: State<'_, App>,
    username: String,
    password: String,
    code: Option<String>,
    via_aether: bool,
) -> Result<Value, String> {
    if username.trim().is_empty() || password.is_empty() {
        return Err("Windscribe: enter the username and the password".into());
    }
    *app.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let creds = (
        username.trim().to_string(),
        password,
        code.unwrap_or_default().trim().to_string(),
        via_aether,
    );
    let step = ws_api_for(&app, via_aether)
        .await
        .login_begin(&creds.0, &creds.1, &creds.2)
        .await;
    ws_step(&app, step, creds)
}

/// Take the waiting login out of its slot (so two clicks never answer the same CAPTCHA twice).
fn ws_take_pending(app: &App) -> Result<PendingLogin, String> {
    app.ws_pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| "Windscribe: no login is waiting for a CAPTCHA".to_string())
}

/// Result of a step that continues a waiting login. After a transport error the CAPTCHA is still
/// valid: it stays pending so the user can send the answer again.
fn ws_after(
    app: &App,
    step: Result<windscribe::LoginStep, windscribe::WsError>,
    p: PendingLogin,
) -> Result<Value, String> {
    if let Err(e) = &step {
        if e.is_network() {
            let msg = e.to_string();
            *app.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
            return Err(msg);
        }
    }
    ws_step(app, step, (p.username, p.password, p.code, p.via_aether))
}

/// Answer the CAPTCHA of the waiting login. `trail_*` is the pointer path of the slider variant
/// (empty for the text variant); `code` an optional 2FA code typed next to the CAPTCHA.
#[tauri::command]
async fn ws_login_captcha(
    app: State<'_, App>,
    answer: String,
    trail_x: Option<Vec<f32>>,
    trail_y: Option<Vec<f32>>,
    code: Option<String>,
) -> Result<Value, String> {
    let answer = answer.trim().to_string();
    if answer.is_empty() || answer.chars().count() > 32 {
        return Err("Windscribe: enter the CAPTCHA answer".into());
    }
    let mut p = ws_take_pending(&app)?;
    if let Some(c) = code.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        p.code = c.to_string();
    }
    let solution = windscribe::Solution {
        answer,
        trail_x: trail_x.unwrap_or_default().into_iter().take(500).collect(),
        trail_y: trail_y.unwrap_or_default().into_iter().take(500).collect(),
    };
    let step = ws_api_for(&app, p.via_aether)
        .await
        .login_solve((&p.username, &p.password, &p.code), &p.ticket, &solution)
        .await;
    ws_after(&app, step, p)
}

/// A fresh CAPTCHA for the waiting login (the current one is unreadable).
#[tauri::command]
async fn ws_login_captcha_new(app: State<'_, App>) -> Result<Value, String> {
    let p = ws_take_pending(&app)?;
    let step = ws_api_for(&app, p.via_aether)
        .await
        .login_again((&p.username, &p.password, &p.code), &p.ticket, false)
        .await;
    ws_after(&app, step, p)
}

/// Give up the waiting login (the password leaves memory).
#[tauri::command]
fn ws_login_cancel(app: State<'_, App>) {
    *app.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The saved account; `refresh` asks the API for the current plan and data usage.
#[tauri::command]
async fn ws_status(app: State<'_, App>, refresh: bool) -> Result<Value, String> {
    let mut err = Value::Null;
    if refresh && windscribe::Stored::load().is_some() {
        if let Err(e) = ws_api_for(&app, false).await.status().await {
            err = Value::String(e.to_string());
        }
    }
    let mut v = windscribe::public_view();
    v["error"] = err;
    v["accounts"] = wsaccounts::public_list()["accounts"].clone();
    Ok(v)
}

// ---- accounts (v0.5.0) ----

/// Saved accounts (no hashes, no passwords) and what the protocol picker needs.
#[tauri::command]
fn ws_accounts(app: State<'_, App>) -> Value {
    let mut v = wsaccounts::public_list();
    v["strongswan"] = json!(wsproto::strongswan_installed());
    v["install_hint"] = json!(if cfg!(target_os = "linux") {
        wsproto::INSTALL_HINT
    } else {
        ""
    });
    // v0.5.6: what exactly is missing and whether the one-click install can run here
    #[cfg(target_os = "linux")]
    {
        v["ike"] = json!(ikesetup::readiness());
    }
    #[cfg(not(target_os = "linux"))]
    {
        v["ike"] = json!({
            "installed": true,
            "ready": true,
            "missing": [],
            "manager": Value::Null,
            "can_install": false,
            "md4_provider": "built-in"
        });
    }
    v["ike_busy"] = json!(app.ike_busy.load(Ordering::SeqCst));
    v
}

/// Is IKEv2 ready on this system? (`swanctl`, plugins, package manager on Linux; built-in pure-Rust on Windows)
#[tauri::command]
fn ike_status() -> Value {
    #[cfg(target_os = "linux")]
    {
        json!(ikesetup::readiness())
    }
    #[cfg(not(target_os = "linux"))]
    {
        json!({
            "installed": true,
            "ready": true,
            "missing": [],
            "manager": Value::Null,
            "can_install": false,
            "md4_provider": "built-in"
        })
    }
}

/// One-click install of the IKEv2 prerequisites on Linux; no-op on Windows (built-in pure-Rust).
#[tauri::command]
async fn install_ike_prereqs(app: State<'_, App>, handle: AppHandle) -> Result<Value, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (app, handle);
        Ok(json!({
            "via": "built-in",
            "readiness": {
                "installed": true,
                "ready": true,
                "missing": [],
                "manager": Value::Null,
                "can_install": false,
                "md4_provider": "built-in"
            }
        }))
    }
    #[cfg(target_os = "linux")]
    {
        let Some(_busy) = Busy::take(&app.ike_busy) else {
            return Err("the installation is already running".into());
        };
        let _ = handle.emit("ike-install", json!({ "state": "installing" }));
        let result = match ikesetup::install().await {
            Ok(via) => {
                let r = ikesetup::readiness();
                if r.installed {
                    Ok(json!({ "via": via, "readiness": r }))
                } else {
                    Err("the packages were installed but swanctl is still missing".to_string())
                }
            }
            Err(e) => Err(format!("{e:#}")),
        };
        match &result {
            Ok(v) => {
                let _ = handle.emit(
                    "ike-install",
                    json!({ "state": "ready", "via": v["via"].clone() }),
                );
            }
            Err(m) => {
                let _ = handle.emit("ike-install", json!({ "state": "error", "error": m }));
            }
        }
        result
    }
}

/// Refresh plan and usage of every saved account (one request each).
#[tauri::command]
async fn ws_accounts_refresh(app: State<'_, App>) -> Result<Value, String> {
    let api = ws_api_for(&app, false).await;
    let failed = wsaccounts::refresh_all(&api).await;
    let mut v = wsaccounts::public_list();
    v["failed"] = json!(failed);
    v["account"] = windscribe::public_view();
    Ok(v)
}

#[tauri::command]
fn ws_account_use(id: String) -> Result<Value, String> {
    wsaccounts::activate(&id)?;
    Ok(
        json!({"account": windscribe::public_view(), "accounts": wsaccounts::public_list()["accounts"]}),
    )
}

#[tauri::command]
fn ws_account_remove(id: String) -> Value {
    wsaccounts::remove(&id);
    json!({"account": windscribe::public_view(), "accounts": wsaccounts::public_list()["accounts"]})
}

/// The hash of one saved account, for the copy button (stays on this machine; never logged).
#[tauri::command]
fn ws_account_reveal(id: String) -> Result<String, String> {
    wsaccounts::reveal_hash(&id).ok_or_else(|| "no such account".to_string())
}

/// Log in with an account hash instead of a password. Official `0x...` hashes support in-app
/// CAPTCHA challenges via `ws_login_captcha`.
#[tauri::command]
async fn ws_login_hash(
    app: State<'_, App>,
    hash: String,
    via_aether: bool,
) -> Result<Value, String> {
    *app.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let hash = windscribe::normalize_account_hash(&hash);
    if !windscribe::valid_account_hash(&hash) {
        return Err(
            "Windscribe: the account hash is not valid (16 to 128 allowed characters)".into(),
        );
    }
    let official = windscribe::official_hash(&hash).unwrap_or_else(|| hash.clone());
    let step = ws_api_for(&app, via_aether)
        .await
        .login_hash_begin(&hash)
        .await;
    ws_step(
        &app,
        step,
        (official.clone(), official, String::new(), via_aether),
    )
}

/// JSON after a sign-up step: `{ok, created, account}` or `{captcha, wrong}`.
fn ws_signup_json(
    app: &App,
    step: Result<windscribe::SignupStep, windscribe::WsError>,
    (username, password, via_aether): (String, String, bool),
) -> Result<Value, String> {
    let mut pending = app.ws_signup.lock().unwrap_or_else(|e| e.into_inner());
    *pending = None;
    match step {
        Ok(windscribe::SignupStep::Done(_, made)) => Ok(json!({
            "ok": true,
            "created": {"username": made.username, "password": made.password, "hash": made.hash},
            "account": windscribe::public_view(),
        })),
        Ok(windscribe::SignupStep::Captcha { ticket, wrong }) => {
            let view = json!({"captcha": ticket.challenge.view(), "wrong": wrong});
            *pending = Some(PendingSignup {
                username,
                password,
                via_aether,
                ticket,
            });
            Ok(view)
        }
        Err(e) => Err(match windscribe::signup_refusal(&e) {
            Some(why) => format!("{e} — {why}"),
            None => e.to_string(),
        }),
    }
}

/// Create a hashed (anonymous) account online: generated name and password, then the CAPTCHA.
#[tauri::command]
async fn ws_signup(app: State<'_, App>, via_aether: bool) -> Result<Value, String> {
    *app.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let api = ws_api_for(&app, via_aether).await;
    let (user, pass) = api.generate_credentials().await;
    let step = api.signup_begin((&user, &pass)).await;
    ws_signup_json(&app, step, (user, pass, via_aether))
}

fn ws_take_signup(app: &App) -> Result<PendingSignup, String> {
    app.ws_signup
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| "Windscribe: no sign-up is waiting for a CAPTCHA".to_string())
}

fn ws_signup_after(
    app: &App,
    step: Result<windscribe::SignupStep, windscribe::WsError>,
    p: PendingSignup,
) -> Result<Value, String> {
    if let Err(e) = &step {
        if e.is_network() {
            let msg = e.to_string();
            *app.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
            return Err(msg);
        }
    }
    ws_signup_json(app, step, (p.username, p.password, p.via_aether))
}

#[tauri::command]
async fn ws_signup_captcha(
    app: State<'_, App>,
    answer: String,
    trail_x: Option<Vec<f32>>,
    trail_y: Option<Vec<f32>>,
) -> Result<Value, String> {
    let answer = answer.trim().to_string();
    if answer.is_empty() || answer.chars().count() > 32 {
        return Err("Windscribe: enter the CAPTCHA answer".into());
    }
    let p = ws_take_signup(&app)?;
    let solution = windscribe::Solution {
        answer,
        trail_x: trail_x.unwrap_or_default().into_iter().take(500).collect(),
        trail_y: trail_y.unwrap_or_default().into_iter().take(500).collect(),
    };
    let step = ws_api_for(&app, p.via_aether)
        .await
        .signup_solve((&p.username, &p.password), &p.ticket, &solution)
        .await;
    ws_signup_after(&app, step, p)
}

#[tauri::command]
async fn ws_signup_captcha_new(app: State<'_, App>) -> Result<Value, String> {
    let p = ws_take_signup(&app)?;
    let step = ws_api_for(&app, p.via_aether)
        .await
        .signup_again((&p.username, &p.password), &p.ticket, false)
        .await;
    ws_signup_after(&app, step, p)
}

#[tauri::command]
fn ws_signup_cancel(app: State<'_, App>) {
    *app.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[tauri::command]
async fn ws_logout(app: State<'_, App>) -> Result<Value, String> {
    *app.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *app.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
    ws_api_for(&app, false).await.logout().await;
    Ok(windscribe::public_view())
}

/// Windscribe locations/cities (Pro ones are marked `pro`; `locked` on a free account).
/// Enriches each datacenter with the selected node's `net_load` percentage when present.
#[tauri::command]
async fn ws_locations(app: State<'_, App>, refresh: bool) -> Result<Value, String> {
    let st =
        windscribe::Stored::load().ok_or_else(|| windscribe::WsError::NotLoggedIn.to_string())?;
    let inv = ws_api_for(&app, false)
        .await
        .inventory(refresh)
        .await
        .map_err(|e| e.to_string())?;
    let mut locations = windscribe::locations_view(&inv, st.info.is_premium);
    if let Some(arr) = locations.as_array_mut() {
        for loc in arr {
            if let Some(dcs) = loc.get_mut("dcs").and_then(|v| v.as_array_mut()) {
                for dc in dcs {
                    if let Some(id) = dc.get("id").and_then(|v| v.as_i64()) {
                        let load = inv.best_node(id).map(|n| n.net_load).unwrap_or(-1);
                        if load >= 0 {
                            dc["net_load"] = json!(load);
                        }
                    }
                }
            }
        }
    }
    Ok(json!({
        "premium": st.info.is_premium,
        "ports": windscribe::WG_PORTS,
        "locations": locations,
    }))
}

/// Replace only Psiphon (new server / IP); Aether stays connected.
#[tauri::command]
async fn rotate_server(app: State<'_, App>) -> Result<(), String> {
    let own = app
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(sess, _)| sess.commands());
    if let Some(tx) = own {
        return tx.send(Command::Rotate).map_err(|e| e.to_string());
    }
    let r = control::request(json!({"cmd": "rotate"}))
        .await
        .map_err(|e| e.to_string())?;
    if r["ok"] != true {
        return Err(r["error"]
            .as_str()
            .unwrap_or("the session refused to rotate")
            .to_string());
    }
    Ok(())
}

/// Terminal `export` lines for a given bridge port (live-updates the env box).
#[tauri::command]
fn env_for(port: u16) -> String {
    sysproxy::env_exports("127.0.0.1", port, port)
}

#[tauri::command]
fn lan_info(app: State<'_, App>) -> lan::LanInfo {
    let s = cached(&app);
    lan::info(s.bridge_port, &s.lan_password)
}

/// The local bridge when a session is connected, so GitHub is reachable under filtering.
async fn update_proxy(app: &App) -> Option<std::net::SocketAddr> {
    let st = current_status(app).await;
    (st.phase == Phase::Connected)
        .then(|| st.bridge.parse().ok())
        .flatten()
}

#[tauri::command]
async fn check_update(app: State<'_, App>) -> Result<updater::UpdateInfo, String> {
    let proxy = update_proxy(&app).await;
    updater::check(proxy).await.map_err(|e| format!("{e:#}"))
}

/// Re-checks the release itself (the UI is never trusted for what gets installed) and reports
/// every step - check, download (percent, MB, MB/s), SHA-256, install, ready - to the UI as
/// `update-progress` events. Failures arrive as a `stage: "error"` event and as the `Err`.
#[tauri::command]
async fn install_update(app: State<'_, App>, handle: AppHandle) -> Result<String, String> {
    let Some(_busy) = Busy::take(&app.update_busy) else {
        return Err("an update is already in progress".into());
    };
    let proxy = update_proxy(&app).await;
    let h = handle.clone();
    let report = move |ev: updater::UpdateEvent| {
        if ev.stage == updater::Stage::Ready {
            h.state::<App>().update_ready.store(true, Ordering::SeqCst);
        }
        let _ = h.emit("update-progress", ev);
    };
    let res = updater::run_update(proxy, &report)
        .await
        .map_err(|e| format!("{e:#}"))?;
    app.update_ready.store(true, Ordering::SeqCst);
    Ok(res)
}

fn resolve_restart_binary(handle: &AppHandle) -> Result<std::path::PathBuf, String> {
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        return Ok(std::path::PathBuf::from(appimage));
    }
    let bin = tauri::process::current_binary(&handle.env()).map_err(|e| e.to_string())?;
    Ok(clean_deleted_exe_path(&bin))
}

fn clean_deleted_exe_path(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Some(stripped) = path.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
            return std::path::PathBuf::from(std::ffi::OsStr::from_bytes(stripped));
        }
    }
    #[cfg(not(unix))]
    if let Some(stripped) = path.to_string_lossy().strip_suffix(" (deleted)") {
        return std::path::PathBuf::from(stripped);
    }
    path.to_path_buf()
}

/// After an update: resolve the new binary (`$APPIMAGE` on AppImage, otherwise `/proc/self/exe`
/// stripped of `" (deleted)"`), tear down the active session asynchronously so the GTK loop stays
/// responsive, wait up to 10 s for the current PID to finish exiting (so single-instance releases
/// cleanly), then `exec` the new version.
#[tauri::command]
async fn restart_app(handle: AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        let updates = paths::data_dir().join("updates");
        let nsis_marker = updates.join("pending-installer.path");
        let portable_marker = updates.join("pending-portable.path");
        if let Ok(inst_path) = std::fs::read_to_string(&nsis_marker) {
            let inst_path = std::path::PathBuf::from(inst_path.trim());
            if inst_path.is_file() {
                shutdown_async(&handle).await;
                // interactive on purpose: a silent install would not bring the app back
                sepehr_core::winnet::shell_execute(&inst_path)
                    .map_err(|e| format!("cannot start the installer: {e}"))?;
                let _ = std::fs::remove_file(&nsis_marker);
                handle.exit(0);
                return Ok(());
            }
            let _ = std::fs::remove_file(&nsis_marker);
        }
        if let Ok(zip_path) = std::fs::read_to_string(&portable_marker) {
            let zip_path = zip_path.trim().to_string();
            let _ = std::fs::remove_file(&portable_marker);
            if std::path::Path::new(&zip_path).is_file() {
                use std::os::windows::process::CommandExt;
                // explorer needs the quotes around the path only, not around the whole switch
                let _ = std::process::Command::new("explorer")
                    .raw_arg(format!("/select,\"{zip_path}\""))
                    .spawn();
                return Ok(());
            }
        }
        let bin = resolve_restart_binary(&handle)?;
        shutdown_async(&handle).await;
        let _ = std::process::Command::new(bin).spawn();
        handle.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let bin = resolve_restart_binary(&handle)?;
        shutdown_async(&handle).await;
        let pid = std::process::id().to_string();
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c")
            .arg(
                "pid=\"$1\"; bin=\"$2\"; i=0; \
                 while [ \"$i\" -lt 100 ] && kill -0 \"$pid\" 2>/dev/null; do \
                   case \"$(sed -n 's/.*) \\([A-Z]\\).*/\\1/p' \"/proc/$pid/stat\" 2>/dev/null)\" in \
                     Z) break ;; \
                   esac; \
                   if sleep 0.1 2>/dev/null; then i=$((i + 1)); else sleep 1; i=$((i + 10)); fi; \
                 done; \
                 exec \"$bin\"",
            )
            .arg("sepehr-restart")
            .arg(&pid)
            .arg(&bin)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd.spawn().map_err(|e| e.to_string())?;
        handle.exit(0);
        Ok(())
    }
}

#[tauri::command]
async fn reset_memory(app: State<'_, App>, warp: bool) -> Result<Vec<String>, String> {
    let st = current_status(&app).await;
    if !matches!(st.phase, Phase::Idle | Phase::Error) || st.attached {
        return Err("disconnect first".into());
    }
    memory::reset(warp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_diagnostics(app: State<'_, App>) -> Result<diagnose::Report, String> {
    let st = current_status(&app).await;
    let bridge = (st.phase == Phase::Connected)
        .then(|| st.bridge.parse().ok())
        .flatten();
    let ctx = diagnose::DiagContext {
        bridge,
        kernel_tun: st.tun && (st.ws_engine == "kernel" || st.ws_engine == "ikev2"),
        tun_mode: st.tun,
        private_dns: None,
    };
    Ok(diagnose::run_with_context(&ctx).await)
}

#[tauri::command]
fn run_bypass_app(command: String, args: Option<Vec<String>>) -> Result<(), String> {
    let program = command.trim();
    if program.is_empty() || program.contains('\0') {
        return Err("enter a valid application path or command".into());
    }
    let extra = args.unwrap_or_default();
    if extra.iter().any(|a| a.contains('\0')) {
        return Err("command arguments contain invalid characters".into());
    }
    #[cfg(target_os = "linux")]
    let tun = sepehr_core::TUN_IFACES
        .iter()
        .any(|iface| std::path::Path::new(&format!("/sys/class/net/{iface}")).exists());
    #[cfg(not(target_os = "linux"))]
    let tun = false;
    #[cfg(target_os = "linux")]
    let mut cmd = if tun {
        let mut parts = Vec::with_capacity(extra.len() + 1);
        parts.push(shell_quote(program));
        for a in &extra {
            parts.push(shell_quote(a));
        }
        let mut c = std::process::Command::new("sg");
        c.arg("sepehr")
            .arg("-c")
            .arg(format!("exec {}", parts.join(" ")));
        c
    } else {
        let mut c = std::process::Command::new(program);
        c.args(&extra);
        c
    };
    #[cfg(not(target_os = "linux"))]
    let mut cmd = {
        let _ = tun;
        let mut c = std::process::Command::new(program);
        c.args(&extra);
        c
    };
    for v in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(v);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()
        .map(|mut child| {
            // reap it, or every launched program stays a zombie while Sepehr runs
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        })
        .map_err(|e| {
            format!(
                "cannot start '{program}': {e}{}",
                if tun {
                    " (TUN bypass requires membership in group 'sepehr')"
                } else {
                    ""
                }
            )
        })
}

#[tauri::command]
async fn test_domain_route(
    app: State<'_, App>,
    domain: String,
) -> Result<routes::RouteExplanation, String> {
    let s = cached(&app);
    let st = current_status(&app).await;
    let mode = if st.phase == Phase::Connected {
        st.mode
    } else {
        s.mode
    };
    routes::RouteIndex::from_settings(&s)
        .explain_domain(&domain, mode)
        .ok_or_else(|| "invalid domain".to_string())
}

#[tauri::command]
async fn quick_ping_test(app: State<'_, App>) -> Result<Value, String> {
    let st = current_status(&app).await;
    let bridge: Option<std::net::SocketAddr> = (st.phase == Phase::Connected)
        .then(|| st.bridge.parse().ok())
        .flatten();
    let mut samples: Vec<Option<f64>> = Vec::with_capacity(3);
    for i in 0..3 {
        let s = match bridge {
            Some(addr) => engine::ping_ms(addr).await,
            None => engine::ping_direct().await,
        };
        samples.push(s);
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }
    let summary = diagnose::summarize_pings(&samples);
    let vals: Vec<f64> = samples.iter().flatten().copied().collect();
    let best = vals.iter().copied().reduce(f64::min);
    let avg = (!vals.is_empty())
        .then(|| summary.map(|(a, _, _)| a))
        .flatten();
    let jitter = (!vals.is_empty())
        .then(|| summary.map(|(_, j, _)| j))
        .flatten();
    Ok(json!({
        "via": if bridge.is_some() { "tunnel" } else if st.phase == Phase::Connected { "kernel" } else { "direct" },
        "avg_ms": avg,
        "jitter_ms": jitter,
        "loss_pct": summary.map(|(_, _, l)| l).unwrap_or(100.0),
        "best_ms": best,
        "samples": vals,
    }))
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

async fn shutdown_async(app: &AppHandle) {
    let state = app.state::<App>();
    let _op = state.op_lock.lock().await;
    let old = state
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some((s, guard)) = old {
        s.stop().await;
        drop(guard);
    }
    // only clean up when NO session (GUI or CLI) is alive: a CLI session on the
    // control socket owns the system proxy now
    if !control::is_running().await {
        let _ = tokio::task::spawn_blocking(|| sysproxy::recover(false)).await;
    }
}

#[cfg(unix)]
async fn quit_on_signal(handle: AppHandle) {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    ) else {
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
        _ = hup.recv() => {}
    }
    shutdown_async(&handle).await;
    handle.exit(0);
}

fn shutdown(app: &AppHandle) {
    tauri::async_runtime::block_on(shutdown_async(app));
}

/// (Re)create the WebView window. Used at start-up, from the tray and from a
/// second launch of the app.
fn create_main(app: &AppHandle) {
    sepehr_core::set_ui_visible(true);
    let (w, h) = load_window_geom();
    let r = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("سپهر — Sepehr")
        .inner_size(w, h)
        .min_inner_size(MIN_WIN_W, MIN_WIN_H)
        .resizable(true)
        .build();
    if let Err(e) = r {
        sepehr_core::log::error("gui", &format!("cannot create the window: {e}"));
    }
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        sepehr_core::set_ui_visible(true);
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    } else {
        create_main(app);
    }
}

/// Connect when idle, disconnect otherwise (tray action). Re-reads settings.json on connect so
/// CLI edits never drift from the tray.
async fn toggle(handle: &AppHandle) {
    let state = handle.state::<App>();
    let _op = state.op_lock.lock().await;
    let st = current_status(&state).await;
    if st.phase == Phase::Disconnecting {
        return;
    }
    if matches!(st.phase, Phase::Idle | Phase::Error) && !st.attached {
        let s = Settings::load();
        store(&state, &s);
        if let Err(e) = connect_inner(&state, s).await {
            tray_notify("Sepehr", &e);
        }
    } else if let Err(e) = disconnect_inner(&state).await {
        tray_notify("Sepehr", &e);
    }
}

/// Tray action: toggle AI Mode and persist it.
async fn toggle_ai_mode(handle: &AppHandle) {
    let state = handle.state::<App>();
    // not between a connect's own load and save of the settings
    let _op = state.op_lock.lock().await;
    let mut s = Settings::load();
    s.ai_mode = !s.ai_mode;
    if let Err(e) = s.save() {
        tray_notify("Sepehr", &e.to_string());
        return;
    }
    store(&state, &s);
    let _ = handle.emit("settings-changed", ());
}

/// Tray action: pick the mode. With a running session this is a LIVE switch:
/// Aether stays connected, only Psiphon or Windscribe is added or removed.
async fn set_mode(handle: &AppHandle, mode: Mode) {
    let state = handle.state::<App>();
    let _op = state.op_lock.lock().await;
    if let Err(e) = live_mode_inner(&state, handle, mode).await {
        tray_notify("Sepehr", &e);
    }
}

/// Keeps the tray icon, tooltip, live status line, and menu in step with the session.
async fn tray_loop(handle: AppHandle) {
    let mut last = String::new();
    loop {
        let visible = handle.get_webview_window("main").is_some();
        tokio::time::sleep(Duration::from_millis(if visible { 1000 } else { 3000 })).await;
        let state = handle.state::<App>();
        let st = current_status(&state).await;
        let s = cached(&state);
        let mode = if matches!(st.phase, Phase::Idle | Phase::Error) {
            s.mode
        } else {
            st.mode
        };
        let kind = tray_kind(st.phase);
        let key = format!(
            "{kind}|{mode:?}|{}|{}|{}|{}|{}|{}",
            st.attached, st.stage2, st.switching, st.exit_ip, st.exit_country, s.ai_mode
        );
        if key == last {
            continue;
        }
        last = key;
        let status_label = match st.phase {
            Phase::Connected if !st.exit_ip.is_empty() && !st.exit_country.is_empty() => {
                format!("Connected · {} ({})", st.exit_ip, st.exit_country)
            }
            Phase::Connected if !st.exit_ip.is_empty() => format!("Connected · {}", st.exit_ip),
            Phase::Connected => "Connected / متصل".to_string(),
            Phase::Connecting | Phase::Reconnecting => "Connecting / در حال اتصال…".to_string(),
            Phase::Disconnecting => "Disconnecting / در حال قطع…".to_string(),
            Phase::Error => "Error / خطا".to_string(),
            Phase::Idle => "Disconnected / قطع".to_string(),
        };
        if let Some(tray) = handle.tray_by_id("main") {
            if let Some(icon) = tray_icon(kind) {
                let _ = tray.set_icon(Some(icon));
            }
            let _ = tray.set_tooltip(Some(format!("Sepehr — {status_label}")));
        }
        if let Some(items) = handle.try_state::<TrayItems>() {
            let on = !matches!(st.phase, Phase::Idle | Phase::Error);
            let _ = items.status_line.set_text(&status_label);
            let _ = items.toggle.set_text(if on {
                "Disconnect — قطع اتصال"
            } else {
                "Connect — اتصال"
            });
            let _ = items.toggle.set_enabled(st.phase != Phase::Disconnecting);
            let _ = items.ai_mode.set_checked(s.ai_mode);
            let _ = items.mode_aether.set_checked(mode == Mode::Aether);
            let _ = items.mode_chain.set_checked(mode == Mode::Chain);
            let _ = items.mode_windscribe.set_checked(mode == Mode::Windscribe);
            let _ = items
                .mode_aether_windscribe
                .set_checked(mode == Mode::AetherWindscribe);
            let _ = items.rotate.set_enabled(
                st.phase == Phase::Connected
                    && st.stage2
                    && mode == Mode::Chain
                    && st.switching.is_empty(),
            );
        }
    }
}

fn main() {
    // run once at logon by Windows after a shutdown that left the system proxy on
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("recover-proxy") {
        if !control::is_running_blocking() {
            sysproxy::recover(false);
        }
        return;
    }
    let app = tauri::Builder::default()
        // must be the first plugin: a second launch only shows the first window
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .manage(App::default())
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            ack_notice,
            status,
            save_settings,
            set_mode_live,
            rotate_server,
            lan_info,
            env_for,
            check_update,
            install_update,
            restart_app,
            ike_status,
            install_ike_prereqs,
            ws_login,
            ws_login_captcha,
            ws_login_captcha_new,
            ws_login_cancel,
            ws_status,
            ws_logout,
            ws_locations,
            ws_accounts,
            ws_accounts_refresh,
            ws_account_use,
            ws_account_remove,
            ws_account_reveal,
            ws_login_hash,
            ws_signup,
            ws_signup_captcha,
            ws_signup_captcha_new,
            ws_signup_cancel,
            reset_memory,
            connect,
            disconnect,
            run_diagnostics,
            run_bypass_app,
            test_domain_route,
            quick_ping_test,
            logs
        ])
        .setup(|app| {
            let settings = Settings::load();
            store(&app.state::<App>(), &settings);
            // a crashed run may have left the proxy on - but never touch it while
            // a session (GUI or CLI) is alive
            if !control::is_running_blocking() {
                sysproxy::recover(false);
            }
            let status_line = MenuItem::with_id(
                app,
                "status_line",
                "Disconnected / قطع",
                false,
                None::<&str>,
            )?;
            let show = MenuItem::with_id(app, "show", "Show / نمایش پنجره", true, None::<&str>)?;
            let toggle_item =
                MenuItem::with_id(app, "toggle", "Connect — اتصال", true, None::<&str>)?;
            let ai_mode = CheckMenuItem::with_id(
                app,
                "ai_mode",
                "AI Mode / حالت هوش مصنوعی",
                true,
                settings.ai_mode,
                None::<&str>,
            )?;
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
            let mode_windscribe = CheckMenuItem::with_id(
                app,
                "mode_windscribe",
                "Windscribe only / فقط ویندسکرایب",
                true,
                settings.mode == Mode::Windscribe,
                None::<&str>,
            )?;
            let mode_aether_windscribe = CheckMenuItem::with_id(
                app,
                "mode_aether_windscribe",
                "Aether + Windscribe / اتر + ویندسکرایب",
                true,
                settings.mode == Mode::AetherWindscribe,
                None::<&str>,
            )?;
            let rotate_item = MenuItem::with_id(
                app,
                "rotate",
                "Change server / تعویض سرور",
                false,
                None::<&str>,
            )?;
            let quit = MenuItem::with_id(app, "quit", "Quit / خروج", true, None::<&str>)?;
            let sep0 = PredefinedMenuItem::separator(app)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_line,
                    &sep0,
                    &show,
                    &toggle_item,
                    &ai_mode,
                    &sep1,
                    &mode_aether,
                    &mode_chain,
                    &mode_windscribe,
                    &mode_aether_windscribe,
                    &rotate_item,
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
                "ai_mode" => {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move { toggle_ai_mode(&handle).await });
                }
                "rotate" => {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let state = handle.state::<App>();
                        if let Err(e) = rotate_server(state).await {
                            tray_notify("Sepehr", &e);
                        }
                    });
                }
                "mode_aether" | "mode_chain" | "mode_windscribe" | "mode_aether_windscribe" => {
                    let mode = match event.id.as_ref() {
                        "mode_chain" => Mode::Chain,
                        "mode_windscribe" => Mode::Windscribe,
                        "mode_aether_windscribe" => Mode::AetherWindscribe,
                        _ => Mode::Aether,
                    };
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move { set_mode(&handle, mode).await });
                }
                "quit" => {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        shutdown_async(&handle).await;
                        handle.exit(0);
                    });
                }
                _ => {}
            })
            .build(app)?;
            app.manage(TrayItems {
                status_line,
                toggle: toggle_item,
                ai_mode,
                mode_aether,
                mode_chain,
                mode_windscribe,
                mode_aether_windscribe,
                rotate: rotate_item,
            });
            create_main(app.handle());
            tauri::async_runtime::spawn(tray_loop(app.handle().clone()));
            // logout / shutdown / `kill`: without this the system proxy stays on,
            // pointing at a dead port, until Sepehr is opened again
            #[cfg(unix)]
            tauri::async_runtime::spawn(quit_on_signal(app.handle().clone()));
            Ok(())
        })
        .on_window_event(|window, event| {
            // closing the window lets Tauri destroy the WebView (no hide): the
            // tunnel lives on in the Rust backend and the tray
            match event {
                WindowEvent::Resized(_) => save_window_geom(window, false),
                WindowEvent::CloseRequested { .. } => {
                    save_window_geom(window, true);
                    sepehr_core::set_ui_visible(false);
                }
                WindowEvent::Destroyed => {
                    sepehr_core::set_ui_visible(false);
                    let state = window.state::<App>();
                    *state.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    *state.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                _ => {}
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Sepehr");
    app.run(|handle, event| match event {
        // the last window closed: stay alive for the tray (explicit exits carry a code)
        RunEvent::ExitRequested { code, api, .. } => {
            if code.is_none() {
                api.prevent_exit();
            }
        }
        RunEvent::Exit => shutdown(handle),
        _ => {}
    });
}

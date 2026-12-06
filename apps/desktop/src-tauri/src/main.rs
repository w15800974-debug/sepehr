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

use sepehr_core::config::{Mode, Settings};
use sepehr_core::session::{Command, Phase, Session, Status};
use sepehr_core::{
    control, diagnose, engine, ikesetup, lan, memory, regions, routes, sysproxy, updater,
    windscribe, wsaccounts, wsproto,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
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
    /// The IKEv2 prerequisites are being installed.
    ike_busy: AtomicBool,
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
    toggle: MenuItem<tauri::Wry>,
    mode_aether: CheckMenuItem<tauri::Wry>,
    mode_chain: CheckMenuItem<tauri::Wry>,
    mode_windscribe: CheckMenuItem<tauri::Wry>,
    mode_aether_windscribe: CheckMenuItem<tauri::Wry>,
    rotate: MenuItem<tauri::Wry>,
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
        // the window may have been closed (and rebuilt) while an update was running
        "update_busy": app.update_busy.load(Ordering::SeqCst),
    })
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

async fn connect_inner(app: &App, settings: Settings) -> Result<(), String> {
    let s = settings.sanitize();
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
    let session = Session::start(s);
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
    Ok(())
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
        control::request(json!({"cmd": "disconnect"}))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn connect(app: State<'_, App>, settings: Settings) -> Result<(), String> {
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
async fn live_mode_inner(app: &App, mode: Mode) -> Result<(), String> {
    let own = app
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(sess, _)| sess.commands());
    if let Some(tx) = own {
        tx.send(Command::SetMode(mode)).map_err(|e| e.to_string())?;
    } else if control::is_running().await {
        control::request(json!({"cmd": "mode", "mode": mode.id()}))
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut s = cached(app);
    s.mode = mode;
    s.save().map_err(|e| e.to_string())?;
    store(app, &s);
    Ok(())
}

#[tauri::command]
async fn set_mode_live(app: State<'_, App>, handle: AppHandle, mode: String) -> Result<(), String> {
    let m = Mode::parse(&mode).ok_or_else(|| format!("unknown mode '{mode}'"))?;
    let _op = app.op_lock.lock().await;
    live_mode_inner(&app, m).await?;
    let _ = handle.emit("settings-changed", ());
    Ok(())
}

// ------------------------------------------------------------ Windscribe --

/// The Windscribe API for the GUI. "via Aether" sends the request only through the local
/// Aether / active session bridge port; when a session is connected (including under parallel
/// race mode where Aether binds `18190+`), route via its active bridge (`st.bridge`), falling
/// back to `STAGE1_PORT` otherwise.
async fn ws_api_for(app: &App, via_aether: bool) -> windscribe::Api {
    let st = current_status(app).await;
    let bridge = (st.phase == Phase::Connected)
        .then(|| st.bridge.parse::<std::net::SocketAddr>().ok())
        .flatten();
    windscribe::Api::for_bridge(via_aether, bridge)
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
    v["install_hint"] = json!(wsproto::INSTALL_HINT);
    // v0.5.6: what exactly is missing and whether the one-click install can run here
    v["ike"] = json!(ikesetup::readiness());
    v["ike_busy"] = json!(app.ike_busy.load(Ordering::SeqCst));
    v
}

/// Is IKEv2 ready on this system? (`swanctl`, plugins, package manager) - read from disk, so it
/// works without root.
#[tauri::command]
fn ike_status() -> ikesetup::Readiness {
    ikesetup::readiness()
}

/// One-click install of the IKEv2 prerequisites: through `sepehr-helper` (no password), with
/// `pkexec` as the fallback. Live state goes to the UI as `ike-install` events
/// (`installing` / `ready` / `error`).
#[tauri::command]
async fn install_ike_prereqs(app: State<'_, App>, handle: AppHandle) -> Result<Value, String> {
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

/// Refresh plan and usage of every saved account (one request each).
#[tauri::command]
async fn ws_accounts_refresh(app: State<'_, App>) -> Result<Value, String> {
    let api = ws_api_for(&app, false).await;
    let failed = wsaccounts::refresh_all(&api).await;
    let mut v = wsaccounts::public_list();
    v["failed"] = json!(failed);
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

/// Log in with an account hash instead of a password.
#[tauri::command]
async fn ws_login_hash(
    app: State<'_, App>,
    hash: String,
    via_aether: bool,
) -> Result<Value, String> {
    let hash = windscribe::normalize_account_hash(&hash);
    if !windscribe::valid_account_hash(&hash) {
        return Err(
            "Windscribe: the account hash is not valid (it is 32+ letters and digits)".into(),
        );
    }
    ws_api_for(&app, via_aether)
        .await
        .login_hash(&hash)
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({"ok": true, "account": windscribe::public_view()}))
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
    ws_api_for(&app, false).await.logout().await;
    Ok(windscribe::public_view())
}

/// Windscribe locations/cities (Pro ones are marked `pro`; `locked` on a free account).
#[tauri::command]
async fn ws_locations(app: State<'_, App>, refresh: bool) -> Result<Value, String> {
    let st =
        windscribe::Stored::load().ok_or_else(|| windscribe::WsError::NotLoggedIn.to_string())?;
    let inv = ws_api_for(&app, false)
        .await
        .inventory(refresh)
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "premium": st.info.is_premium,
        "ports": windscribe::WG_PORTS,
        "locations": windscribe::locations_view(&inv, st.info.is_premium),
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
    control::request(json!({"cmd": "rotate"}))
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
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
    let report = move |ev: updater::UpdateEvent| {
        let _ = handle.emit("update-progress", ev);
    };
    updater::run_update(proxy, &report)
        .await
        .map_err(|e| format!("{e:#}"))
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
    Ok(diagnose::run(bridge).await)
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
        if i == 0 && s.is_none() {
            break;
        }
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }
    let summary = diagnose::summarize_pings(&samples);
    let vals: Vec<f64> = samples.iter().flatten().copied().collect();
    let best = vals.iter().copied().reduce(f64::min);
    Ok(json!({
        "via": if bridge.is_some() { "tunnel" } else if st.phase == Phase::Connected { "kernel" } else { "direct" },
        "avg_ms": summary.map(|(a, _, _)| a),
        "jitter_ms": summary.map(|(_, j, _)| j),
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

fn shutdown(app: &AppHandle) {
    tauri::async_runtime::block_on(shutdown_async(app));
}

/// (Re)create the WebView window. Used at start-up, from the tray and from a
/// second launch of the app.
fn create_main(app: &AppHandle) {
    sepehr_core::set_ui_visible(true);
    let r = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("سپهر — Sepehr")
        .inner_size(520.0, 840.0)
        .min_inner_size(420.0, 620.0)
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

/// Connect when idle, disconnect otherwise (tray action).
async fn toggle(handle: &AppHandle) {
    let state = handle.state::<App>();
    let _op = state.op_lock.lock().await;
    let st = current_status(&state).await;
    if matches!(st.phase, Phase::Idle | Phase::Error) && !st.attached {
        let s = cached(&state);
        let _ = connect_inner(&state, s).await;
    } else {
        let _ = disconnect_inner(&state).await;
    }
}

/// Tray action: pick the mode. With a running session this is a LIVE switch:
/// Aether stays connected, only Psiphon is added or removed.
async fn set_mode(handle: &AppHandle, mode: Mode) {
    let state = handle.state::<App>();
    let _op = state.op_lock.lock().await;
    if live_mode_inner(&state, mode).await.is_ok() {
        let _ = handle.emit("settings-changed", ());
    }
}

/// Keeps the tray icon, tooltip and menu in step with the session. Settings come
/// from memory (no disk read); with the window closed it only wakes every 3 s.
async fn tray_loop(handle: AppHandle) {
    let mut last = String::new();
    loop {
        let visible = handle.get_webview_window("main").is_some();
        tokio::time::sleep(Duration::from_millis(if visible { 1000 } else { 3000 })).await;
        let state = handle.state::<App>();
        let st = current_status(&state).await;
        let mode = if matches!(st.phase, Phase::Idle | Phase::Error) {
            cached(&state).mode
        } else {
            st.mode
        };
        let kind = tray_kind(st.phase);
        let key = format!(
            "{kind}|{mode:?}|{}|{}|{}",
            st.attached, st.stage2, st.switching
        );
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
            let _ = items.mode_aether.set_checked(mode == Mode::Aether);
            let _ = items.mode_chain.set_checked(mode == Mode::Chain);
            let _ = items.mode_windscribe.set_checked(mode == Mode::Windscribe);
            let _ = items
                .mode_aether_windscribe
                .set_checked(mode == Mode::AetherWindscribe);
            // "change server" replaces Psiphon only
            let _ = items
                .rotate
                .set_enabled(st.phase == Phase::Connected && st.stage2 && mode == Mode::Chain);
        }
    }
}

fn main() {
    let app = tauri::Builder::default()
        // must be the first plugin: a second launch only shows the first window
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .manage(App::default())
        .invoke_handler(tauri::generate_handler![
            bootstrap,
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
                "rotate" => {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let state = handle.state::<App>();
                        let _ = rotate_server(state).await;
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
                mode_windscribe,
                mode_aether_windscribe,
                rotate: rotate_item,
            });
            create_main(app.handle());
            tauri::async_runtime::spawn(tray_loop(app.handle().clone()));
            Ok(())
        })
        .on_window_event(|_window, event| {
            // closing the window lets Tauri destroy the WebView (no hide): the
            // tunnel lives on in the Rust backend and the tray
            if let WindowEvent::CloseRequested { .. } | WindowEvent::Destroyed = event {
                sepehr_core::set_ui_visible(false);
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

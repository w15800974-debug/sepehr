//! JNI native core for Sepehr Android (`libsepehr_android.so`).
#![allow(clippy::missing_safety_doc)]

pub mod hev;
pub mod jni_ffi;
pub mod tun_bridge;

use crate::jni_ffi::{
    jstring_to_string, log_android, string_to_jstring, JBoolean, JClass, JInt, JNIEnvPtr, JString,
};
use crate::tun_bridge::TunCoordinator;
use sepehr_core::config::{Mode, Routing, Settings};
use sepehr_core::session::{Command, Phase, Session, Status};
use sepehr_core::{
    diagnose, engine, lan, log, memory, netwatch, paths, regions, routes, windscribe, wsaccounts,
};
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::runtime::Runtime;

struct PendingLogin {
    username: String,
    password: String,
    code: String,
    via_aether: bool,
    ticket: windscribe::Ticket,
}

struct PendingSignup {
    username: String,
    password: String,
    via_aether: bool,
    ticket: windscribe::Ticket,
}

struct AppState {
    session: Arc<Mutex<Option<Session>>>,
    session_op: Mutex<()>,
    session_gen: Arc<AtomicU64>,
    last_status: Arc<Mutex<Option<Status>>>,
    settings: Mutex<Option<Settings>>,
    ws_pending: Mutex<Option<PendingLogin>>,
    ws_signup: Mutex<Option<PendingSignup>>,
    tun_coord: Arc<TunCoordinator>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            session: Arc::new(Mutex::new(None)),
            session_op: Mutex::new(()),
            session_gen: Arc::new(AtomicU64::new(0)),
            last_status: Arc::new(Mutex::new(None)),
            settings: Mutex::new(None),
            ws_pending: Mutex::new(None),
            ws_signup: Mutex::new(None),
            tun_coord: Arc::new(TunCoordinator::new()),
        }
    }
}

static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
static STATE: OnceLock<AppState> = OnceLock::new();

fn rt() -> Result<&'static Runtime, String> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(4)
                .thread_name("sepehr-rt")
                .build()
                .map_err(|e| format!("failed to build tokio runtime: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn state() -> &'static AppState {
    STATE.get_or_init(AppState::default)
}

fn ok_json(v: Value) -> String {
    json!({ "ok": true, "data": v }).to_string()
}

fn err_json(msg: impl ToString) -> String {
    json!({ "ok": false, "error": msg.to_string() }).to_string()
}

fn jni_wrap<F>(env: JNIEnvPtr, f: F) -> JString
where
    F: FnOnce() -> String,
{
    let out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(s) => s,
        Err(_) => err_json("internal panic in native core"),
    };
    unsafe { string_to_jstring(env, &out) }
}

fn cached_settings(st: &AppState) -> Settings {
    let mut g = st.settings.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Settings::load).clone()
}

fn store_settings(st: &AppState, s: &Settings) {
    *st.settings.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
}

fn current_status_sync(st: &AppState) -> Status {
    let gen_before = st.session_gen.load(Ordering::SeqCst);
    let live = {
        let g = st.session.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|sess| sess.status())
    };
    if let Some(s) = live {
        if st.session_gen.load(Ordering::SeqCst) == gen_before {
            *st.last_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
        }
        return s;
    }
    if let Some(prev) = st
        .last_status
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        if prev.phase == Phase::Error {
            return prev;
        }
    }
    Status {
        phase: Phase::Idle,
        message: "disconnected".into(),
        ..Default::default()
    }
}

async fn ws_api_for(st: &AppState, via_aether: bool) -> windscribe::Api {
    let cur = current_status_sync(st);
    let settings = cached_settings(st);
    let proxy = if via_aether {
        (cur.stage1 && !cur.stage1_addr.is_empty())
            .then(|| cur.stage1_addr.parse::<std::net::SocketAddr>().ok())
            .flatten()
    } else {
        (cur.phase == Phase::Connected)
            .then(|| cur.bridge.parse::<std::net::SocketAddr>().ok())
            .flatten()
    };
    windscribe::Api::for_bridge(via_aether, proxy)
        .with_extra_domains(&settings.windscribe_api_domains)
}

fn ws_step(
    st: &AppState,
    step: Result<windscribe::LoginStep, windscribe::WsError>,
    (username, password, code, via_aether): (String, String, String, bool),
) -> Result<Value, String> {
    let mut pending = st.ws_pending.lock().unwrap_or_else(|e| e.into_inner());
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

fn ws_after(
    st: &AppState,
    step: Result<windscribe::LoginStep, windscribe::WsError>,
    p: PendingLogin,
) -> Result<Value, String> {
    if let Err(e) = &step {
        if e.is_network() {
            let msg = e.to_string();
            *st.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
            return Err(msg);
        }
    }
    ws_step(st, step, (p.username, p.password, p.code, p.via_aether))
}

fn ws_signup_json(
    st: &AppState,
    step: Result<windscribe::SignupStep, windscribe::WsError>,
    (username, password, via_aether): (String, String, bool),
) -> Result<Value, String> {
    let mut pending = st.ws_signup.lock().unwrap_or_else(|e| e.into_inner());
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

fn ws_signup_after(
    st: &AppState,
    step: Result<windscribe::SignupStep, windscribe::WsError>,
    p: PendingSignup,
) -> Result<Value, String> {
    if let Err(e) = &step {
        if e.is_network() {
            let msg = e.to_string();
            *st.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
            return Err(msg);
        }
    }
    ws_signup_json(st, step, (p.username, p.password, p.via_aether))
}

fn parse_trail(raw: &str) -> Vec<f32> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<f32>>(raw)
        .unwrap_or_default()
        .into_iter()
        .take(500)
        .collect()
}

pub(crate) fn bootstrap_payload(st: &AppState) -> Value {
    let mut settings = Settings::load();
    if settings.routing != Routing::Tun {
        settings.routing = Routing::Tun;
    }
    store_settings(st, &settings);
    let list: Vec<Value> = regions::all()
        .into_iter()
        .map(|(code, name, _flag)| json!({"code": code, "name": name}))
        .collect();
    json!({
        "platform": "android",
        "settings": settings,
        "regions": list,
        "windscribe": windscribe::public_view(),
        "version": sepehr_core::VERSION,
    })
}

pub(crate) fn save_settings_json(st: &AppState, raw: &str) -> Result<Settings, String> {
    let parsed: Settings =
        serde_json::from_str(raw).map_err(|e| format!("invalid settings JSON: {e}"))?;
    let mut s = parsed.sanitize();
    s.routing = Routing::Tun;
    s.save().map_err(|e| e.to_string())?;
    store_settings(st, &s);
    Ok(s)
}

async fn watch_session_loop(
    mut rx: tokio::sync::watch::Receiver<Status>,
    coord: Arc<TunCoordinator>,
    session_slot: Arc<Mutex<Option<Session>>>,
    last_status: Arc<Mutex<Option<Status>>>,
    session_gen: Arc<AtomicU64>,
    my_gen: u64,
) {
    loop {
        match rx.changed().await {
            Ok(()) => {
                if session_gen.load(Ordering::SeqCst) != my_gen {
                    break;
                }
                let st_now = rx.borrow().clone();
                *last_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(st_now);
            }
            Err(_) => {
                let final_status = rx.borrow().clone();
                let mut slot = session_slot.lock().unwrap_or_else(|e| e.into_inner());
                // Checked under the slot lock: a newer start stores its session under it, and
                // clearing that one would leave a running session that nothing can stop.
                if session_gen.load(Ordering::SeqCst) == my_gen {
                    *slot = None;
                    *last_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(final_status);
                    // the ended session already stopped the relay; do not block a runtime worker
                    coord.signal_exit_fast();
                }
                break;
            }
        }
    }
}

pub(crate) fn start_session_impl(st: &AppState, raw_settings: &str) -> Result<Value, String> {
    let runtime = rt()?;
    let _op = st.session_op.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = if raw_settings.trim().is_empty() {
        cached_settings(st)
    } else {
        serde_json::from_str::<Settings>(raw_settings)
            .map_err(|e| format!("invalid settings JSON: {e}"))?
    }
    .sanitize();
    s.routing = Routing::Tun;
    s.save().map_err(|e| e.to_string())?;
    store_settings(st, &s);

    let my_gen = st.session_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let old = st.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(prev) = old {
        st.tun_coord.cancel_pending();
        runtime.block_on(prev.stop());
    }
    st.tun_coord.clear_events();
    *st.last_status.lock().unwrap_or_else(|e| e.into_inner()) = None;

    #[cfg(target_os = "android")]
    let sess = {
        let adapter = Arc::new(crate::tun_bridge::AndroidTunAdapter {
            coord: st.tun_coord.clone(),
        });
        let s2 = s.clone();
        runtime.block_on(async move { Session::start_android(s2, adapter) })
    };
    #[cfg(not(target_os = "android"))]
    let sess = {
        let s2 = s.clone();
        runtime.block_on(async move { Session::start(s2) })
    };

    let rx = sess.subscribe();
    let coord = st.tun_coord.clone();
    let session_slot = st.session.clone();
    let last_status = st.last_status.clone();
    let session_gen = st.session_gen.clone();
    runtime.spawn(watch_session_loop(
        rx,
        coord,
        session_slot,
        last_status,
        session_gen,
        my_gen,
    ));

    *st.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(sess);
    Ok(json!({ "started": true }))
}

pub(crate) fn stop_session_impl(st: &AppState) {
    let _op = st.session_op.lock().unwrap_or_else(|e| e.into_inner());
    st.session_gen.fetch_add(1, Ordering::SeqCst);
    let old = st.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    st.tun_coord.signal_exit();
    if let Some(sess) = old {
        if let Ok(runtime) = rt() {
            runtime.block_on(sess.stop());
        }
    }
    *st.last_status.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn run_diagnostics_impl(private_dns: &str) -> String {
    let runtime = match rt() {
        Ok(r) => r,
        Err(e) => return err_json(e),
    };
    let st = state();
    let cur = current_status_sync(st);
    let bridge = (cur.phase == Phase::Connected)
        .then(|| cur.bridge.parse().ok())
        .flatten();
    let pdns = (!private_dns.trim().is_empty()).then(|| private_dns.trim().to_string());
    let ctx = diagnose::DiagContext {
        bridge,
        kernel_tun: false,
        tun_mode: true,
        private_dns: pdns,
    };
    let rep = runtime.block_on(diagnose::run_with_context(&ctx));
    ok_json(json!(rep))
}

// ========================================================================= JNI

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_init(
    env: JNIEnvPtr,
    _cls: JClass,
    files_dir: JString,
    native_lib_dir: JString,
) -> JString {
    jni_wrap(env, || {
        let fdir = jstring_to_string(env, files_dir);
        let ldir = jstring_to_string(env, native_lib_dir);
        if fdir.is_empty() {
            return err_json("filesDir is empty");
        }
        paths::set_app_dirs(PathBuf::from(&fdir), PathBuf::from(&ldir));
        log::set_sink(crate::jni_ffi::android_log_sink);
        // stderr goes nowhere on Android
        std::panic::set_hook(Box::new(|info| {
            log_android(true, &log::redact(&info.to_string()));
        }));
        log::open_log_file();
        let st = state();
        if !ldir.is_empty() {
            st.tun_coord.set_native_lib_dir(PathBuf::from(&ldir));
        }
        if let Err(e) = rt() {
            log_android(true, &e);
            return err_json(e);
        }
        log_android(
            false,
            &format!("Sepehr core {} initialized", sepehr_core::VERSION),
        );
        ok_json(json!({ "version": sepehr_core::VERSION }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_getLang(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let lang = cached_settings(state()).lang;
        ok_json(json!({ "lang": lang }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_cancelTunWait(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        state().tun_coord.signal_exit_fast();
        ok_json(json!({ "cancelled": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_bootstrapJson(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || ok_json(bootstrap_payload(state())))
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_saveSettings(
    env: JNIEnvPtr,
    _cls: JClass,
    settings_json: JString,
) -> JString {
    jni_wrap(env, || {
        let raw = jstring_to_string(env, settings_json);
        match save_settings_json(state(), &raw) {
            Ok(s) => ok_json(json!(s)),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_startSession(
    env: JNIEnvPtr,
    _cls: JClass,
    settings_json: JString,
) -> JString {
    jni_wrap(env, || {
        let raw = jstring_to_string(env, settings_json);
        match start_session_impl(state(), &raw) {
            Ok(v) => ok_json(v),
            Err(e) => {
                log_android(true, &format!("startSession failed: {e}"));
                err_json(e)
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_stopSession(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        stop_session_impl(state());
        ok_json(json!({ "stopped": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_awaitTunEvent(
    env: JNIEnvPtr,
    _cls: JClass,
    timeout_ms: JInt,
) -> JString {
    jni_wrap(env, || {
        let ms = (timeout_ms.max(100) as u64).min(30_000);
        match state().tun_coord.await_event(Duration::from_millis(ms)) {
            Some(ev) => ev.wire_string(),
            None => "noop".to_string(),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_attachTunFd(
    env: JNIEnvPtr,
    _cls: JClass,
    mtu: JInt,
    tun_fd: JInt,
    err_msg: JString,
) -> JString {
    jni_wrap(env, || {
        let msg = jstring_to_string(env, err_msg);
        match state()
            .tun_coord
            .attach_tun_fd(mtu.max(576) as u32, tun_fd, &msg)
        {
            Ok(()) => ok_json(json!({ "attached": true })),
            Err(e) => err_json(format!("{e:#}")),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_ackTunDown(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        state().tun_coord.ack_down();
        ok_json(json!({ "ok": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_onVpnRevoked(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        st.tun_coord.mark_revoked();
        stop_session_impl(st);
        ok_json(json!({ "revoked": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_getStatusJson(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || ok_json(json!(current_status_sync(state()))))
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_setModeLive(
    env: JNIEnvPtr,
    _cls: JClass,
    mode_str: JString,
) -> JString {
    jni_wrap(env, || {
        let raw = jstring_to_string(env, mode_str);
        let Some(m) = Mode::parse(&raw) else {
            return err_json(format!("unknown mode '{raw}'"));
        };
        let st = state();
        let mut s = cached_settings(st);
        s.mode = m;
        let _ = s.save();
        store_settings(st, &s);
        let g = st.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sess) = g.as_ref() {
            if let Err(e) = sess.commands().send(Command::SetMode(m)) {
                return err_json(e);
            }
        }
        ok_json(json!({ "mode": m.id() }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_rotateServer(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        let g = st.session.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(sess) => match sess.commands().send(Command::Rotate) {
                Ok(()) => ok_json(json!({ "rotated": true })),
                Err(e) => err_json(e),
            },
            None => err_json("no active session"),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_notifyNetworkChanged(
    env: JNIEnvPtr,
    _cls: JClass,
    net_key: JString,
    signal_change: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let key = jstring_to_string(env, net_key);
        if !key.is_empty() {
            memory::set_network_key(&key);
        }
        if signal_change != 0 {
            netwatch::notify_network_changed();
        }
        ok_json(json!({ "ok": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_testDomainRoute(
    env: JNIEnvPtr,
    _cls: JClass,
    domain: JString,
) -> JString {
    jni_wrap(env, || {
        let dom = jstring_to_string(env, domain);
        let st = state();
        let s = cached_settings(st);
        let cur = current_status_sync(st);
        let mode = if cur.phase == Phase::Connected {
            cur.mode
        } else {
            s.mode
        };
        match routes::RouteIndex::from_settings(&s).explain_domain(&dom, mode) {
            Some(exp) => ok_json(json!(exp)),
            None => err_json("invalid domain"),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_quickPingTest(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        let cur = current_status_sync(st);
        let bridge: Option<std::net::SocketAddr> = (cur.phase == Phase::Connected)
            .then(|| cur.bridge.parse().ok())
            .flatten();
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let res = runtime.block_on(async move {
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
            json!({
                "via": if bridge.is_some() { "tunnel" } else { "direct" },
                "avg_ms": summary.map(|(a, _, _)| a),
                "jitter_ms": summary.map(|(_, j, _)| j),
                "loss_pct": summary.map(|(_, _, l)| l).unwrap_or(100.0),
                "best_ms": best,
                "samples": vals,
            })
        });
        ok_json(res)
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_runDiagnostics(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || run_diagnostics_impl(""))
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_runDiagnosticsWithContext(
    env: JNIEnvPtr,
    _cls: JClass,
    private_dns: JString,
) -> JString {
    jni_wrap(env, || {
        let pdns = jstring_to_string(env, private_dns);
        run_diagnostics_impl(&pdns)
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_getLogs(
    env: JNIEnvPtr,
    _cls: JClass,
    limit: JInt,
) -> JString {
    jni_wrap(env, || {
        let n = (limit.max(1) as usize).min(1000);
        ok_json(json!(log::tail(n)))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_resetMemory(
    env: JNIEnvPtr,
    _cls: JClass,
    warp: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        let cur = current_status_sync(st);
        if !matches!(cur.phase, Phase::Idle | Phase::Error) {
            return err_json("disconnect first");
        }
        match memory::reset(warp != 0) {
            Ok(done) => ok_json(json!(done)),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_lanInfo(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let s = cached_settings(state());
        ok_json(json!(lan::info(s.bridge_port, &s.lan_password)))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsStatus(
    env: JNIEnvPtr,
    _cls: JClass,
    refresh: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        let mut err = Value::Null;
        if refresh != 0 && windscribe::Stored::load().is_some() {
            match rt() {
                Ok(runtime) => {
                    if let Err(e) =
                        runtime.block_on(async { ws_api_for(st, false).await.status().await })
                    {
                        err = Value::String(e.to_string());
                    }
                }
                Err(e) => err = Value::String(e),
            }
        }
        let mut v = windscribe::public_view();
        v["error"] = err;
        v["accounts"] = wsaccounts::public_list()["accounts"].clone();
        ok_json(v)
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsAccounts(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let mut v = wsaccounts::public_list();
        v["strongswan"] = json!(sepehr_core::wsproto::ike_engine_available());
        ok_json(v)
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsAccountsRefresh(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let st = state();
        let failed = runtime.block_on(async {
            let api = ws_api_for(st, false).await;
            wsaccounts::refresh_all(&api).await
        });
        let mut v = wsaccounts::public_list();
        v["failed"] = json!(failed);
        v["account"] = windscribe::public_view();
        ok_json(v)
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsAccountUse(
    env: JNIEnvPtr,
    _cls: JClass,
    id: JString,
) -> JString {
    jni_wrap(env, || {
        let id = jstring_to_string(env, id);
        match wsaccounts::activate(&id) {
            Ok(_) => ok_json(json!({
                "account": windscribe::public_view(),
                "accounts": wsaccounts::public_list()["accounts"]
            })),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsAccountRemove(
    env: JNIEnvPtr,
    _cls: JClass,
    id: JString,
) -> JString {
    jni_wrap(env, || {
        let id = jstring_to_string(env, id);
        wsaccounts::remove(&id);
        ok_json(json!({
            "account": windscribe::public_view(),
            "accounts": wsaccounts::public_list()["accounts"]
        }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsAccountReveal(
    env: JNIEnvPtr,
    _cls: JClass,
    id: JString,
) -> JString {
    jni_wrap(env, || {
        let id = jstring_to_string(env, id);
        match wsaccounts::reveal_hash(&id) {
            Some(h) => ok_json(json!(h)),
            None => err_json("no such account"),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLogin(
    env: JNIEnvPtr,
    _cls: JClass,
    username: JString,
    password: JString,
    code: JString,
    via_aether: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let u = jstring_to_string(env, username).trim().to_string();
        let p = jstring_to_string(env, password);
        let c = jstring_to_string(env, code).trim().to_string();
        if u.is_empty() || p.is_empty() {
            return err_json("Windscribe: enter the username and the password");
        }
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let via = via_aether != 0;
        let st = state();
        let step =
            runtime.block_on(async { ws_api_for(st, via).await.login_begin(&u, &p, &c).await });
        match ws_step(st, step, (u, p, c, via)) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLoginCaptcha(
    env: JNIEnvPtr,
    _cls: JClass,
    answer: JString,
    trail_x_json: JString,
    trail_y_json: JString,
    code: JString,
) -> JString {
    jni_wrap(env, || {
        let ans = jstring_to_string(env, answer).trim().to_string();
        if ans.is_empty() || ans.chars().count() > 32 {
            return err_json("Windscribe: enter the CAPTCHA answer");
        }
        let tx = parse_trail(&jstring_to_string(env, trail_x_json));
        let ty = parse_trail(&jstring_to_string(env, trail_y_json));
        let c = jstring_to_string(env, code);
        let st = state();
        let Some(mut p) = st
            .ws_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return err_json("Windscribe: no login is waiting for a CAPTCHA");
        };
        let tc = c.trim();
        if !tc.is_empty() {
            p.code = tc.to_string();
        }
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let sol = windscribe::Solution {
            answer: ans,
            trail_x: tx,
            trail_y: ty,
        };
        let step = runtime.block_on(async {
            ws_api_for(st, p.via_aether)
                .await
                .login_solve((&p.username, &p.password, &p.code), &p.ticket, &sol)
                .await
        });
        match ws_after(st, step, p) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLoginCaptchaNew(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        let Some(p) = st
            .ws_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return err_json("Windscribe: no login is waiting for a CAPTCHA");
        };
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let step = runtime.block_on(async {
            ws_api_for(st, p.via_aether)
                .await
                .login_again((&p.username, &p.password, &p.code), &p.ticket, false)
                .await
        });
        match ws_after(st, step, p) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLoginCancel(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        *state().ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
        ok_json(json!({ "ok": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLoginHash(
    env: JNIEnvPtr,
    _cls: JClass,
    hash: JString,
    via_aether: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let h = windscribe::normalize_account_hash(&jstring_to_string(env, hash));
        if !windscribe::valid_account_hash(&h) {
            return err_json(
                "Windscribe: the account hash is not valid (it is 32+ letters and digits)",
            );
        }
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let via = via_aether != 0;
        let st = state();
        match runtime.block_on(async { ws_api_for(st, via).await.login_hash(&h).await }) {
            Ok(_) => ok_json(json!({ "ok": true, "account": windscribe::public_view() })),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsSignup(
    env: JNIEnvPtr,
    _cls: JClass,
    via_aether: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let via = via_aether != 0;
        let st = state();
        let (user, pass, step) = runtime.block_on(async {
            let api = ws_api_for(st, via).await;
            let (u, p) = api.generate_credentials().await;
            let res = api.signup_begin((&u, &p)).await;
            (u, p, res)
        });
        match ws_signup_json(st, step, (user, pass, via)) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsSignupCaptcha(
    env: JNIEnvPtr,
    _cls: JClass,
    answer: JString,
    trail_x_json: JString,
    trail_y_json: JString,
) -> JString {
    jni_wrap(env, || {
        let ans = jstring_to_string(env, answer).trim().to_string();
        if ans.is_empty() || ans.chars().count() > 32 {
            return err_json("Windscribe: enter the CAPTCHA answer");
        }
        let tx = parse_trail(&jstring_to_string(env, trail_x_json));
        let ty = parse_trail(&jstring_to_string(env, trail_y_json));
        let st = state();
        let Some(p) = st
            .ws_signup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return err_json("Windscribe: no sign-up is waiting for a CAPTCHA");
        };
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let sol = windscribe::Solution {
            answer: ans,
            trail_x: tx,
            trail_y: ty,
        };
        let step = runtime.block_on(async {
            ws_api_for(st, p.via_aether)
                .await
                .signup_solve((&p.username, &p.password), &p.ticket, &sol)
                .await
        });
        match ws_signup_after(st, step, p) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsSignupCaptchaNew(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let st = state();
        let Some(p) = st
            .ws_signup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return err_json("Windscribe: no sign-up is waiting for a CAPTCHA");
        };
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let step = runtime.block_on(async {
            ws_api_for(st, p.via_aether)
                .await
                .signup_again((&p.username, &p.password), &p.ticket, false)
                .await
        });
        match ws_signup_after(st, step, p) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsSignupCancel(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        *state().ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
        ok_json(json!({ "ok": true }))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLogout(
    env: JNIEnvPtr,
    _cls: JClass,
) -> JString {
    jni_wrap(env, || {
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let st = state();
        // a waiting CAPTCHA would otherwise sign the user back in later
        *st.ws_pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *st.ws_signup.lock().unwrap_or_else(|e| e.into_inner()) = None;
        runtime.block_on(async { ws_api_for(st, false).await.logout().await });
        ok_json(windscribe::public_view())
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_sepehr_app_NativeCore_wsLocations(
    env: JNIEnvPtr,
    _cls: JClass,
    refresh: JBoolean,
) -> JString {
    jni_wrap(env, || {
        let Some(stored) = windscribe::Stored::load() else {
            return err_json(windscribe::WsError::NotLoggedIn);
        };
        let runtime = match rt() {
            Ok(r) => r,
            Err(e) => return err_json(e),
        };
        let st = state();
        let r = refresh != 0;
        match runtime.block_on(async { ws_api_for(st, false).await.inventory(r).await }) {
            Ok(inv) => ok_json(json!({
                "premium": stored.info.is_premium,
                "ports": windscribe::WG_PORTS,
                "locations": windscribe::locations_view(&inv, stored.info.is_premium),
            })),
            Err(e) => err_json(e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_bootstrap_settings_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sepehr-android-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("SEPEHR_DATA_DIR", &dir);

        let st = AppState::default();
        let boot = bootstrap_payload(&st);
        assert_eq!(boot["platform"], "android");
        assert_eq!(boot["settings"]["routing"], "tun");

        let mut cfg: Settings = serde_json::from_value(boot["settings"].clone()).unwrap();
        cfg.ai_mode = true;
        cfg.split_bypass_packages = vec!["ir.mci.ecareapp".into(), "bad package".into()];
        let saved = save_settings_json(&st, &serde_json::to_string(&cfg).unwrap()).unwrap();
        assert!(saved.ai_mode);
        assert_eq!(saved.routing, Routing::Tun);
        assert_eq!(saved.split_bypass_packages, vec!["ir.mci.ecareapp"]);

        std::env::remove_var("SEPEHR_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_trail_handles_empty_and_invalid_json() {
        assert!(parse_trail("").is_empty());
        assert!(parse_trail("not json").is_empty());
        assert_eq!(parse_trail("[1.5, 2.25]"), vec![1.5, 2.25]);
    }

    #[tokio::test]
    async fn transient_error_updates_last_status_without_exiting_vpn_service() {
        use crate::tun_bridge::TunEvent;

        let (tx, rx) = tokio::sync::watch::channel(Status {
            phase: Phase::Connecting,
            ..Default::default()
        });
        let coord = Arc::new(TunCoordinator::new());
        let session_slot = Arc::new(Mutex::new(None));
        let last_status = Arc::new(Mutex::new(None));
        let session_gen = Arc::new(AtomicU64::new(1));

        let handle = tokio::spawn(watch_session_loop(
            rx,
            coord.clone(),
            session_slot.clone(),
            last_status.clone(),
            session_gen.clone(),
            1,
        ));

        tx.send_modify(|s| {
            s.phase = Phase::Error;
            s.message = "temporary failure".into();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert_eq!(
            last_status.lock().unwrap().as_ref().map(|s| s.phase),
            Some(Phase::Error)
        );
        assert!(
            coord.await_event(Duration::from_millis(50)).is_none(),
            "transient Phase::Error must not signal TunEvent::Exit"
        );

        tx.send_modify(|s| {
            s.phase = Phase::Connected;
            s.message = "connected".into();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            last_status.lock().unwrap().as_ref().map(|s| s.phase),
            Some(Phase::Connected)
        );

        drop(tx);
        handle.await.unwrap();
        assert_eq!(
            coord.await_event(Duration::from_millis(200)),
            Some(TunEvent::Exit)
        );
    }

    #[tokio::test]
    async fn stale_watcher_generation_does_not_signal_exit() {
        let (tx, rx) = tokio::sync::watch::channel(Status::default());
        let coord = Arc::new(TunCoordinator::new());
        let session_slot = Arc::new(Mutex::new(None));
        let last_status = Arc::new(Mutex::new(None));
        let session_gen = Arc::new(AtomicU64::new(2));

        let handle = tokio::spawn(watch_session_loop(
            rx,
            coord.clone(),
            session_slot,
            last_status,
            session_gen,
            1,
        ));
        drop(tx);
        handle.await.unwrap();
        assert!(coord.await_event(Duration::from_millis(50)).is_none());
    }
}

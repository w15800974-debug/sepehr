//! The session: brings the chain up, keeps it healthy, tears it down.
//!
//! ```text
//!  1. stage 1  Aether   — Smart planner, fair parallel race, adaptive brain
//!  2. stage 2  Psiphon  — only in chain mode, UpstreamProxyUrl → stage 1
//!  3. bridge   HTTP+SOCKS5 with smart routes (+ TUN shim in TUN/chain)
//!  4. gate     real HTTP + HTTPS request through the output port
//!  5. routing  system proxy (no root)  or  TUN through sepehr-helper
//!  ⇒  only now is the state "connected"
//! ```
use crate::bridge::{self, BridgeConfig, BridgeHandle, Stats};
use crate::config::{Mode, Routing, Settings};
use crate::engine::{self, Engine, EngineSpec, Failure};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::ipc::{self, Request};
#[cfg(target_os = "linux")]
use crate::localdns::{self, LocalResolver};
use crate::memory::{self, Memory};
use crate::plan::{self, Context, Dpi, Knowledge, Quality, Tactic};
use crate::psiphon::{self, Psiphon, PsiphonSpec};
use crate::routes::{self, RouteIndex};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::sysproxy;
#[cfg(target_os = "linux")]
use crate::tunshim::BypassMsg;
#[cfg(target_os = "android")]
use crate::tunshim::Shim;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::tunshim::{self, Shim};
use crate::uplink::{self, Uplink};
#[cfg(target_os = "linux")]
use crate::wgudp::{Relay, Upstream};
use crate::wsmode::{self, WsLive};
#[cfg(target_os = "linux")]
use crate::LOCAL_DNS_PORT;
use crate::{log, netwatch, paths, probe_period, procguard, SHIM_PORT, STAGE1_PORT, TUN_MTU};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::{FWMARK, TUN_NAME};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const TAG: &str = "session";
const STAGE1_DEADLINE: Duration = Duration::from_secs(240);
/// Ephemeral local port (`0` = OS-assigned free port; Psiphon prints `ListeningSocksProxyPort`).
const PSIPHON_LOCAL_PORT: u16 = 0;
const RACE_BASE_PORT: u16 = 18191;

/// Live commands for a running session (GUI, tray, CLI, control socket).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Hot-switch Aether-only <-> Aether + Psiphon / Aether + Windscribe without
    /// dropping Aether. Any other change reconnects.
    SetMode(Mode),
    /// Replace only stage 2 (new Psiphon server / IP); Aether stays up.
    Rotate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Idle,
    Connecting,
    Connected,
    Reconnecting,
    Error,
    Disconnecting,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Status {
    pub phase: Phase,
    pub message: String,
    pub mode: Mode,
    pub routing: Routing,
    pub region_selected: String,
    pub region_connected: String,
    pub tactic: String,
    pub stage1: bool,
    /// Actual loopback SOCKS5 address of Aether (stage 1), e.g. `127.0.0.1:18191` after race;
    /// empty when no Aether stage is running (v0.11.0).
    #[serde(default)]
    pub stage1_addr: String,
    pub stage2: bool,
    pub exit_ip: String,
    pub exit_country: String,
    pub colo: String,
    pub ping_ms: f64,
    pub jitter_ms: f64,
    pub down_bps: f64,
    pub up_bps: f64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub bridge: String,
    pub lan_share: String,
    pub tun: bool,
    pub system_proxy: bool,
    pub uptime_s: u64,
    pub knowledge: String,
    pub pid: u32,
    /// tunshim counters (TUN mode): DNS answered, ads refused, QUIC rejected, other UDP dropped.
    pub dns_answered: u64,
    pub ads_blocked: u64,
    pub quic_rejected: u64,
    pub udp_dropped: u64,
    /// Set when this status comes from a session owned by another process (CLI).
    #[serde(default)]
    pub attached: bool,
    /// Non-empty while a live switch runs: `to_chain`, `to_aether` or `rotating`.
    pub switching: String,
    /// One-shot message for the UI (e.g. why a live switch was rolled back).
    pub notice: String,
    pub notice_seq: u64,
    /// Windscribe stage: `"kernel"` (sepehrwg0) or `"userspace"`; empty when not used.
    pub ws_engine: String,
    /// WireGuard UDP port in use (443 or an alternative).
    pub ws_port: u16,
    /// Windscribe node host name.
    pub ws_location: String,
    /// Windscribe protocol in use: `"wireguard"` or `"ikev2"`; empty when not used (v0.5.0).
    pub ws_proto: String,
    /// True when Windscribe itself tunnels through Aether (`relay` present); false when direct (v0.7.0).
    #[serde(default)]
    pub ws_via_aether: bool,
    /// v0.6.0 smart lanes: `""` (not asked), `"three"` (Direct / Aether / Clean-IP all live with two
    /// engines) or `"single"` (AI Mode / Clean-IP rules asked, one engine: the UI shows a hint).
    pub smart: String,
    /// v0.6.0 lane counters: connections that went direct / through Aether / through the clean egress.
    pub lane_direct: u64,
    pub lane_aether: u64,
    pub lane_clean: u64,
}

pub struct Session {
    status: watch::Receiver<Status>,
    cancel: Arc<watch::Sender<bool>>,
    join: tokio::task::JoinHandle<()>,
    cmd: mpsc::UnboundedSender<Command>,
}

/// Platform TUN lifecycle adapter supplied by Android's `VpnService`.
#[cfg(target_os = "android")]
pub trait AndroidTun: Send + Sync + 'static {
    /// Bring up `VpnService` and `hev-socks5-tunnel` pointed at `127.0.0.1:SHIM_PORT`.
    fn start(&self, mtu: u32) -> Result<()>;
    /// Stop `hev-socks5-tunnel` and close the `VpnService` interface.
    fn stop(&self);
    /// Stop the relay but leave the interface open, so that nothing leaves the device outside
    /// the VPN while the session reconnects (the app itself is excluded from the VPN).
    fn hold(&self);
    /// Returns `true` while both the TUN fd and `hev-socks5-tunnel` are running.
    fn is_alive(&self) -> bool;
}

impl Session {
    #[cfg(not(target_os = "android"))]
    pub fn start(settings: Settings) -> Session {
        Self::start_inner(settings)
    }

    #[cfg(target_os = "android")]
    pub fn start(settings: Settings) -> Session {
        Self::start_inner(settings, None)
    }

    #[cfg(target_os = "android")]
    pub fn start_android(settings: Settings, tun: Arc<dyn AndroidTun>) -> Session {
        Self::start_inner(settings, Some(tun))
    }

    fn start_inner(
        settings: Settings,
        #[cfg(target_os = "android")] android_tun: Option<Arc<dyn AndroidTun>>,
    ) -> Session {
        let settings = settings.sanitize();
        let (stx, srx) = watch::channel(Status {
            phase: Phase::Connecting,
            mode: settings.mode,
            routing: settings.routing,
            region_selected: settings.region.clone(),
            message: "starting".into(),
            pid: std::process::id(),
            ..Default::default()
        });
        let (ctx, _) = watch::channel(false);
        let cancel = Arc::new(ctx);
        let c2 = cancel.clone();
        let (cmd, cmd_rx) = mpsc::unbounded_channel();
        #[cfg(target_os = "android")]
        let join = tokio::spawn(async move { run(settings, stx, c2, cmd_rx, android_tun).await });
        #[cfg(not(target_os = "android"))]
        let join = tokio::spawn(async move { run(settings, stx, c2, cmd_rx).await });
        Session {
            status: srx,
            cancel,
            join,
            cmd,
        }
    }

    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }
    pub fn subscribe(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }
    pub fn cancel_handle(&self) -> Arc<watch::Sender<bool>> {
        self.cancel.clone()
    }
    /// Sender for live commands (hot-switch, rotate).
    pub fn commands(&self) -> mpsc::UnboundedSender<Command> {
        self.cmd.clone()
    }
    pub fn is_finished(&self) -> bool {
        self.join.is_finished()
    }

    /// Disconnect and wait until everything (routes, proxy, children) is cleaned up.
    pub async fn stop(self) {
        let _ = self.cancel.send(true);
        let mut join = self.join;
        if tokio::time::timeout(Duration::from_secs(20), &mut join)
            .await
            .is_err()
        {
            log::warn(TAG, "session task did not stop within 20s; aborting");
            join.abort();
            let _ = join.await;
            // the aborted task never reached its teardown
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            let _ = tokio::task::spawn_blocking(sysproxy::restore).await;
        }
    }

    /// Wait for the session task to end (after `disconnect` from another place).
    pub async fn wait(self) {
        let _ = self.join.await;
    }
}

// ------------------------------------------------------------------ hold --

/// What outlives one connection attempt, so that the kill switch can stay up between two
/// tunnels (reconnect after a crash, a network change, sleep or a mode change).
#[derive(Default)]
struct Keep {
    /// The helper lease: its rules (and on Linux the Polkit grant) live as long as it does.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    helper: Option<ipc::Client>,
    /// Traffic is being held back: by the helper's rules, or on Android by the open VPN.
    holding: bool,
    /// Addresses the reconnect must still reach while traffic is held.
    permits: Vec<String>,
    /// The reconnect has host names to resolve (bridge server, Windscribe API).
    needs_dns: bool,
    /// Failed attempts since the last connection.
    failures: u32,
}

/// After this many failed attempts name resolution is let through the hold as well: names
/// only, but an engine that needs one would otherwise never get back.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
const HOLD_DNS_AFTER: u32 = 2;

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn hold_allows_dns(needs_dns: bool, failures: u32) -> bool {
    needs_dns || failures >= HOLD_DNS_AFTER
}

/// Ask the helper to hold traffic (and drop the current tunnel, if any).
#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn hold_traffic(
    helper: &mut ipc::Client,
    permits: &[String],
    needs_dns: bool,
    failures: u32,
) -> bool {
    let req = Request::Hold {
        permit: permits.to_vec(),
        dns: hold_allows_dns(needs_dns, failures),
    };
    match helper.call(&req).await {
        Ok(_) => true,
        Err(e) => {
            log::warn(
                TAG,
                &format!("the kill switch could not be kept while reconnecting: {e}"),
            );
            false
        }
    }
}

/// The session is over: give the user their network back.
async fn release(
    keep: &mut Keep,
    #[cfg(target_os = "android")] android_tun: Option<&Arc<dyn AndroidTun>>,
) {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Some(mut h) = keep.helper.take() {
        if keep.holding {
            let _ = tokio::time::timeout(Duration::from_secs(5), h.request(&Request::Down)).await;
        }
    }
    #[cfg(target_os = "android")]
    if keep.holding {
        if let Some(t) = android_tun {
            t.stop();
        }
    }
    keep.holding = false;
}

/// Plain IPv4/IPv6 addresses of the hosts a reconnect talks to itself (Linux needs them in the
/// hold rules; Windows permits Sepehr's programs and Android excludes the app from the VPN).
#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn resolve_permits(settings: &Settings) -> (Vec<String>, bool) {
    let mut hosts: Vec<String> = Vec::new();
    if settings.bridge_active() {
        hosts.extend(settings.bridges.iter().map(|b| b.host.clone()));
    }
    if settings.mode == Mode::Windscribe {
        hosts.extend(crate::windscribe::api_hosts(
            &settings.windscribe_api_domains,
        ));
    }
    let needs_dns = hosts.iter().any(|h| h.parse::<std::net::IpAddr>().is_err());
    let mut set = tokio::task::JoinSet::new();
    for h in hosts {
        set.spawn(async move {
            let lookup = tokio::net::lookup_host((h.as_str(), 443));
            match tokio::time::timeout(Duration::from_secs(3), lookup).await {
                Ok(Ok(a)) => a.map(|a| a.ip().to_string()).collect::<Vec<_>>(),
                _ => vec![],
            }
        });
    }
    let mut out = Vec::new();
    while let Some(Ok(ips)) = set.join_next().await {
        out.extend(ips);
    }
    out.sort();
    out.dedup();
    (out, needs_dns)
}

// ------------------------------------------------------------------ live --

#[allow(dead_code)]
struct Live {
    _bridge_server: Option<crate::upstream::Forwarder>,
    /// `None` in `windscribe` (direct) mode.
    engine: Option<Engine>,
    psiphon: Option<Psiphon>,
    bridges: Vec<BridgeHandle>,
    egress: Arc<RwLock<SocketAddr>>,
    stats: Arc<Stats>,
    uplink: Arc<Uplink>,
    shim: Option<Arc<Shim>>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    helper: Option<ipc::Client>,
    #[cfg(target_os = "android")]
    android_tun: Option<Arc<dyn AndroidTun>>,
    system_proxy: bool,
    tun: bool,
    stop_uplink: watch::Sender<bool>,
    health: Arc<psiphon::Health>,
    /// Currently running as Aether + Psiphon (changes with a hot-switch).
    chain: bool,
    stage1: SocketAddr,
    /// The Windscribe stage (kernel or userspace), when the mode uses it.
    ws: Option<WsLive>,
    /// The TUN parameters (kept to restore or live-update on hot-switches).
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    tun_params: Option<ipc::UpParams>,
    /// v0.6.0: the Aether lane of the bridges (Aether's SOCKS5 while two engines run, else `None`).
    aether_lane: Arc<RwLock<Option<SocketAddr>>>,
    /// The user's kill switch setting of this connection.
    kill_switch: bool,
}

/// Point the bridges' Aether lane at Aether when two engines run, and at nothing otherwise; follows
/// every live switch (v0.6.0). Returns the smart state to publish.
fn sync_aether_lane(live: &Live, settings: &Settings) -> &'static str {
    let mode = live_mode(live);
    let addr = routes::aether_lane_for(mode, live.stage1);
    *live.aether_lane.write().unwrap_or_else(|e| e.into_inner()) = addr;
    routes::smart_state(settings, mode).id()
}

fn live_mode(live: &Live) -> Mode {
    if live.ws.is_some() {
        if live.engine.is_some() {
            Mode::AetherWindscribe
        } else {
            Mode::Windscribe
        }
    } else if live.chain {
        Mode::Chain
    } else {
        Mode::Aether
    }
}

impl Live {
    /// `keep`: a reconnect follows, so traffic stays held back (TUN mode with the kill switch;
    /// on Android the VPN interface simply stays open).
    async fn teardown(mut self, keep: Option<&mut Keep>) {
        crate::windscribe::set_tunnel_proxy(None);
        let _ = self.stop_uplink.send(true);
        // 1. routing first, so the user never has a dead proxy/route
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            if self.system_proxy {
                let _ = sysproxy::restore();
            }
            if let Some(mut h) = self.helper.take() {
                let mut keep = keep;
                let held = match keep.as_mut() {
                    Some(k) if self.tun && self.kill_switch => {
                        hold_traffic(&mut h, &k.permits, k.needs_dns, 0).await
                    }
                    _ => false,
                };
                if held {
                    if let Some(k) = keep {
                        k.holding = true;
                        k.helper = Some(h);
                    }
                } else {
                    if self.tun {
                        let _ = h.request(&Request::Down).await;
                    }
                    #[cfg(target_os = "linux")]
                    let _ = h.request(&Request::UnblockUdp).await;
                    // a new helper means a new UAC prompt: the reconnect reuses this one
                    #[cfg(windows)]
                    if let Some(k) = keep.filter(|_| self.tun) {
                        k.helper = Some(h);
                    }
                }
            }
        }
        #[cfg(windows)]
        crate::winnet::set_physical_if_index(0);
        #[cfg(target_os = "android")]
        if let Some(t) = self.android_tun.take() {
            match keep {
                Some(k) if self.tun => {
                    t.hold();
                    k.holding = true;
                }
                _ => t.stop(),
            }
        }
        // 2. local listeners, 3. stage 2, 4. stage 1
        for b in &self.bridges {
            b.stop();
        }
        if let Some(mut p) = self.psiphon.take() {
            p.stop().await;
        }
        if let Some(mut w) = self.ws.take() {
            w.stop();
        }
        if let Some(mut e) = self.engine.take() {
            e.stop().await;
        }
        log::info(TAG, "torn down");
    }
}

fn publish(tx: &watch::Sender<Status>, f: impl FnOnce(&mut Status)) {
    tx.send_modify(f);
}

fn say(tx: &watch::Sender<Status>, phase: Phase, msg: &str) {
    log::info(TAG, msg);
    publish(tx, |s| {
        s.phase = phase;
        s.message = msg.to_string();
    });
}

async fn cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

// ------------------------------------------------------------------- run --

async fn run(
    settings: Settings,
    tx: watch::Sender<Status>,
    cancel: Arc<watch::Sender<bool>>,
    mut cmd_rx: mpsc::UnboundedReceiver<Command>,
    #[cfg(target_os = "android")] android_tun: Option<Arc<dyn AndroidTun>>,
) {
    let mut settings = settings;
    let mut crx = cancel.subscribe();
    // an earlier crash may have left the system proxy on
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    sysproxy::recover(false);
    let (nev_tx, mut nev_rx) = tokio::sync::mpsc::channel(8);
    let nw = tokio::spawn(netwatch::watch(nev_tx));
    let mut backoff = 3u64;
    let mut first = true;
    let mut keep = Keep::default();
    loop {
        if *crx.borrow() {
            break;
        }
        publish(&tx, |s| {
            reset_status(
                s,
                if first {
                    Phase::Connecting
                } else {
                    Phase::Reconnecting
                },
                if first {
                    "connecting…"
                } else {
                    "reconnecting…"
                },
            );
        });
        let started = Instant::now();
        #[cfg(target_os = "android")]
        let attempt = tokio::select! {
            _ = cancelled(&mut crx) => break,
            r = establish(&settings, &tx, android_tun.clone(), &mut keep) => r,
        };
        #[cfg(not(target_os = "android"))]
        let attempt = tokio::select! {
            _ = cancelled(&mut crx) => break,
            r = establish(&settings, &tx, &mut keep) => r,
        };
        match attempt {
            Ok(mut live) => {
                first = false;
                backoff = 3;
                let reason = monitor(
                    &mut settings,
                    &mut live,
                    &tx,
                    &mut crx,
                    &mut nev_rx,
                    &mut cmd_rx,
                    started,
                )
                .await;
                say(&tx, Phase::Disconnecting, "disconnecting…");
                let reconnects = match &reason {
                    Exit::Stop => false,
                    Exit::Restart => true,
                    Exit::Reconnect(_) => settings.auto_reconnect,
                };
                live.teardown(reconnects.then_some(&mut keep)).await;
                match reason {
                    Exit::Stop => break,
                    Exit::Restart => {
                        log::info(TAG, "mode changed: reconnecting in the new mode");
                    }
                    Exit::Reconnect(why) => {
                        if !settings.auto_reconnect {
                            publish(&tx, |s| {
                                s.phase = Phase::Error;
                                s.message = why.clone();
                            });
                            release(
                                &mut keep,
                                #[cfg(target_os = "android")]
                                android_tun.as_ref(),
                            )
                            .await;
                            return finish(nw, &tx).await;
                        }
                        log::warn(TAG, &format!("reconnecting: {why}"));
                    }
                }
            }
            Err(e) => {
                if *crx.borrow() {
                    break;
                }
                let msg = format!("{e:#}");
                log::error(TAG, &msg);
                if !settings.auto_reconnect {
                    publish(&tx, |s| {
                        s.phase = Phase::Error;
                        s.message = msg.clone();
                    });
                    release(
                        &mut keep,
                        #[cfg(target_os = "android")]
                        android_tun.as_ref(),
                    )
                    .await;
                    return finish(nw, &tx).await;
                }
                // Stay in Reconnecting while auto-reconnect backoff runs so UI & Quick Settings
                // Tile do not treat an actively retrying session as stopped.
                keep.failures = keep.failures.saturating_add(1);
                let held = if keep.holding {
                    ", traffic stays blocked"
                } else {
                    ""
                };
                publish(&tx, |s| {
                    s.phase = Phase::Reconnecting;
                    s.message = format!("{msg} (retrying in {backoff}s{held})");
                });
                tokio::select! {
                    _ = cancelled(&mut crx) => break,
                    _ = tokio::time::sleep(Duration::from_secs(backoff)) => {
                        backoff = (backoff * 2).min(60);
                    }
                    // the network came back or the device woke up: try right away
                    Some(_) = nev_rx.recv() => {
                        // one retry per burst of events
                        while nev_rx.try_recv().is_ok() {}
                        crate::windscribe::reset_reachability_cache();
                        backoff = 3;
                    }
                }
            }
        }
    }
    release(
        &mut keep,
        #[cfg(target_os = "android")]
        android_tun.as_ref(),
    )
    .await;
    finish(nw, &tx).await;
}

fn reset_status(s: &mut Status, phase: Phase, message: &str) {
    let mode = s.mode;
    let routing = s.routing;
    let region_selected = std::mem::take(&mut s.region_selected);
    let notice = std::mem::take(&mut s.notice);
    let notice_seq = s.notice_seq;
    let pid = s.pid;
    *s = Status {
        phase,
        message: message.into(),
        mode,
        routing,
        region_selected,
        notice,
        notice_seq,
        pid,
        ..Default::default()
    };
}

async fn finish(nw: tokio::task::JoinHandle<()>, tx: &watch::Sender<Status>) {
    nw.abort();
    // a connect cancelled half-way never reaches `teardown`
    #[cfg(windows)]
    crate::winnet::set_physical_if_index(0);
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    sysproxy::recover(false);
    publish(tx, |s| {
        if s.phase == Phase::Error {
            let msg = s.message.clone();
            reset_status(s, Phase::Error, &msg);
        } else {
            reset_status(s, Phase::Idle, "disconnected");
        }
    });
}

enum Exit {
    Stop,
    Reconnect(String),
    /// A deliberate mode change that cannot be done live: reconnect even when
    /// auto-reconnect is off.
    Restart,
}

async fn next_cmd(rx: &mut mpsc::UnboundedReceiver<Command>) -> Command {
    match rx.recv().await {
        Some(c) => c,
        None => std::future::pending().await, // no sender left: never fire
    }
}

fn notice(tx: &watch::Sender<Status>, msg: String) {
    log::warn(TAG, &msg);
    publish(tx, |s| {
        s.notice = msg;
        s.notice_seq += 1;
    });
}

/// Pure verdict for mid-session account failover (`quota`, `status = 2`, `1700`, `701`).
pub(crate) fn session_check_needs_switch(
    res: &std::result::Result<crate::windscribe::Stored, crate::windscribe::WsError>,
    vault: &crate::wsaccounts::Vault,
) -> bool {
    use crate::windscribe::WsError;
    match res {
        Ok(st) => {
            let id = crate::wsaccounts::id_for(&st.auth_hash);
            st.info.unusable() && vault.next_usable(&id).is_some()
        }
        Err(WsError::SessionInvalid | WsError::Disabled(_)) => {
            vault.next_usable(&vault.active).is_some()
        }
        Err(_) => false,
    }
}

/// Is the active Windscribe account out of data or disabled while another saved account is usable?
/// One API request; any failure answers `false` (never reconnect on a guess).
async fn wsaccounts_need_switch(api_proxy: Option<SocketAddr>, direct_only: bool) -> bool {
    let api = if direct_only {
        crate::windscribe::Api {
            route: crate::windscribe::Route::Direct,
            ..Default::default()
        }
    } else {
        crate::windscribe::Api::for_bridge(false, api_proxy)
    };
    let v = crate::wsaccounts::Vault::load();
    if v.accounts.len() < 2 {
        return false;
    }
    match tokio::time::timeout(Duration::from_secs(15), api.status()).await {
        Ok(res) => {
            let v = crate::wsaccounts::Vault::load();
            session_check_needs_switch(&res, &v)
        }
        Err(_) => false,
    }
}

/// Pure decision used by the TUN health check (unit-tested).
pub fn tun_health_verdict(data: Option<&serde_json::Value>) -> Result<(), &'static str> {
    let d = data.ok_or("sepehr-helper sent no status")?;
    if d["tun"].as_bool() != Some(true) {
        return Err("the TUN interface was torn down");
    }
    if d["relay_alive"].as_bool() != Some(true) {
        return Err("the TUN relay (hev-socks5-tunnel / tunnel interface) stopped unexpectedly");
    }
    Ok(())
}

/// How many status rounds in a row may report a dead IKE SA before the session reconnects (a rekey
/// can show the SA as not established for a moment).
pub const IKE_DOWN_LIMIT: u8 = 2;

/// The IKE SA verdict of the helper's status (v0.5.5): `Some(true)` = the SA of the `sepehrike*`
/// interface is gone, `Some(false)` = it is established, `None` = not an IKEv2 tunnel or no answer
/// (old helper, `swanctl` missing).
pub fn ike_sa_down(data: Option<&serde_json::Value>) -> Option<bool> {
    let d = data?;
    if d["ike"].as_bool() != Some(true) {
        return None;
    }
    match d["ike_sa"].as_str()? {
        "established" => Some(false),
        "down" => Some(true),
        _ => None,
    }
}

/// Replace only stage 2 and point the egress at the new port.
async fn rotate_stage2(live: &mut Live, tx: &watch::Sender<Status>) -> Result<()> {
    let bridge_addr = live.bridges[0].addr;
    let p = live
        .psiphon
        .as_mut()
        .ok_or_else(|| anyhow!("Psiphon is not running"))?;
    let port = p.rotate().await?;
    *live.egress.write().unwrap_or_else(|e| e.into_inner()) =
        SocketAddr::from(([127, 0, 0, 1], port));
    log::info(TAG, "stage 2 rotated");
    if let Ok(i) = engine::connection_gate(bridge_addr, Duration::from_secs(20)).await {
        publish(tx, |s| {
            s.exit_ip = i.ip.clone();
            s.exit_country = i.loc.clone();
            s.colo = i.colo.clone();
        });
    }
    Ok(())
}

/// Aether-only -> Aether + Psiphon, live. Aether (stage 1) is never touched:
/// stage 2 comes up on its own port, passes the connection gate, and only then
/// does the egress move. Any failure rolls back to Aether-only.
async fn hot_add_psiphon(
    settings: &mut Settings,
    live: &mut Live,
    tx: &watch::Sender<Status>,
) -> Result<()> {
    let bin = locate(psiphon::EXE_NAME, "Psiphon")?;
    let bridge_addr = live.bridges[0].addr;
    live.health.reset();
    let mut p = Psiphon::new(PsiphonSpec {
        bin,
        upstream: format!("socks5://{}", live.stage1),
        local_port: PSIPHON_LOCAL_PORT,
    })
    .with_health(live.health.clone());
    let port = match p.start(&settings.region).await {
        Ok(port) => port,
        Err(e) => {
            p.stop().await;
            return Err(e);
        }
    };
    let new_eg: SocketAddr = ([127, 0, 0, 1], port).into();
    let old_eg = *live.egress.read().unwrap_or_else(|e| e.into_inner());
    *live.egress.write().unwrap_or_else(|e| e.into_inner()) = new_eg;
    // the connection gate must pass through stage 2 before we call it done
    let info = match engine::connection_gate(bridge_addr, Duration::from_secs(20)).await {
        Ok(i) => i,
        Err(e) => {
            *live.egress.write().unwrap_or_else(|e| e.into_inner()) = old_eg;
            p.stop().await;
            return Err(anyhow!("Psiphon did not pass the connection gate: {e:#}"));
        }
    };
    if let Some(sh) = &live.shim {
        sh.set_udp_upstream(shim_udp_upstream(true, live.stage1)); // Psiphon has no UDP
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if live.tun {
        if let Some(h) = live.helper.as_mut() {
            if let Err(e) = h.call(&Request::SetChain { chain: true }).await {
                *live.egress.write().unwrap_or_else(|e| e.into_inner()) = old_eg;
                if let Some(sh) = &live.shim {
                    sh.set_udp_upstream(shim_udp_upstream(false, live.stage1));
                }
                p.stop().await;
                return Err(anyhow!("helper refused the QUIC rule: {e}"));
            }
            if let Some(params) = live.tun_params.as_mut() {
                params.chain = true;
            }
        }
    }
    let _ = old_eg;
    let region = p.selected_region().to_string();
    live.psiphon = Some(p);
    live.chain = true;
    settings.mode = Mode::Chain;
    publish(tx, |s| {
        s.mode = Mode::Chain;
        s.stage2 = true;
        s.region_selected = region.clone();
        s.exit_ip = info.ip.clone();
        s.exit_country = info.loc.clone();
        s.colo = info.colo.clone();
    });
    log::info(TAG, "hot-switch: Psiphon added, Aether untouched");
    Ok(())
}

/// Aether + Psiphon -> Aether-only, live: only stage 2 stops.
async fn hot_remove_psiphon(
    settings: &mut Settings,
    live: &mut Live,
    tx: &watch::Sender<Status>,
) -> Result<()> {
    let bridge_addr = live.bridges[0].addr;
    *live.egress.write().unwrap_or_else(|e| e.into_inner()) = live.stage1;
    if let Some(sh) = &live.shim {
        sh.set_udp_upstream(shim_udp_upstream(false, live.stage1));
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if live.tun {
        if let Some(h) = live.helper.as_mut() {
            if let Err(e) = h.call(&Request::SetChain { chain: false }).await {
                log::warn(TAG, &format!("helper could not lift the QUIC rule: {e}"));
            } else if let Some(params) = live.tun_params.as_mut() {
                params.chain = false;
            }
        }
    }
    if let Some(mut p) = live.psiphon.take() {
        p.stop().await;
    }
    live.chain = false;
    settings.mode = Mode::Aether;
    publish(tx, |s| {
        s.mode = Mode::Aether;
        s.stage2 = false;
        s.region_connected.clear();
    });
    if let Ok(i) = engine::connection_gate(bridge_addr, Duration::from_secs(15)).await {
        publish(tx, |s| {
            s.exit_ip = i.ip.clone();
            s.exit_country = i.loc.clone();
            s.colo = i.colo.clone();
        });
    }
    log::info(TAG, "hot-switch: back to Aether only, Aether untouched");
    Ok(())
}

/// How a requested mode change is carried out on a running session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchKind {
    Same,
    /// Live, with Aether (stage 1) untouched; the label is the `Status.switching` value.
    Hot(&'static str),
    /// Needs a different stage 1: reconnect.
    Restart,
}

pub fn switch_kind(from: Mode, to: Mode) -> SwitchKind {
    match (from, to) {
        (a, b) if a == b => SwitchKind::Same,
        (Mode::Aether, Mode::Chain) => SwitchKind::Hot("to_chain"),
        (Mode::Aether, Mode::AetherWindscribe) => SwitchKind::Hot("to_windscribe"),
        (Mode::Chain, Mode::Aether) | (Mode::AetherWindscribe, Mode::Aether) => {
            SwitchKind::Hot("to_aether")
        }
        _ => SwitchKind::Restart,
    }
}

/// A failed live switch: `restart` = the TUN could not be restored, reconnect.
struct SwitchFail {
    err: anyhow::Error,
    restart: bool,
}

impl From<anyhow::Error> for SwitchFail {
    fn from(err: anyhow::Error) -> Self {
        SwitchFail {
            err,
            restart: false,
        }
    }
}

fn publish_ws(tx: &watch::Sender<Status>, ws: Option<&WsLive>) {
    publish(tx, |s| match ws {
        Some(w) => {
            s.stage2 = true;
            s.ws_engine = if w.ike {
                "ikev2"
            } else if w.kernel {
                "kernel"
            } else {
                "userspace"
            }
            .into();
            s.ws_proto = w.protocol().into();
            s.ws_via_aether = w.relay.is_some();
            s.ws_port = w.port;
            s.ws_location = w.location.clone();
        }
        None => {
            s.ws_engine.clear();
            s.ws_proto.clear();
            s.ws_via_aether = false;
            s.ws_port = 0;
            s.ws_location.clear();
        }
    });
}

/// Put the hev-socks5-tunnel (Linux) or Wintun (Windows) TUN back.
#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn restore_hev_tun(live: &mut Live) -> Result<()> {
    let params = live
        .tun_params
        .clone()
        .ok_or_else(|| anyhow!("no TUN parameters to restore"))?;
    let h = live
        .helper
        .as_mut()
        .ok_or_else(|| anyhow!("the helper is gone"))?;
    let data = h
        .call(&Request::Up(params))
        .await
        .map_err(|e| anyhow!("could not restore the TUN: {e}"))?;
    #[cfg(windows)]
    if let Some(idx) = data
        .as_ref()
        .and_then(|d| d.get("phys_if_index"))
        .and_then(|v| v.as_u64())
    {
        crate::winnet::set_physical_if_index(idx as u32);
    }
    #[cfg(not(windows))]
    let _ = data;
    Ok(())
}

/// Addresses that must never enter `sepehr0` (v0.6.1): when the userspace WireGuard engine
/// connects directly (not through Aether's `fwmark`-protected socket), its endpoint IP must be
/// kept direct so its own UDP packets do not loop back into `sepehr0`.
pub fn keep_direct_for_ws(
    endpoint_ip: Ipv4Addr,
    ws_userspace: bool,
    ws_via_aether: bool,
) -> Vec<String> {
    if ws_userspace && !ws_via_aether {
        vec![format!("{endpoint_ip}/32")]
    } else {
        vec![]
    }
}

/// Aether-only -> Aether + Windscribe, live. Aether (stage 1) is never touched. In TUN
/// mode, when smart three-lane routing is off, Kernel WireGuard (`sepehrwg0`) replaces the hev TUN
/// (WireGuard UDP rides Aether's SOCKS5 UDP ASSOCIATE, MTU 1280); otherwise (proxy mode, three-lane
/// routing, or no kernel module) the userspace engine becomes the bridge's egress. Any failure
/// rolls back to Aether-only.
async fn hot_add_windscribe(
    settings: &mut Settings,
    live: &mut Live,
    tx: &watch::Sender<Status>,
) -> Result<(), SwitchFail> {
    let stage1 = live.stage1;
    let bridge_addr = live.bridges[0].addr;
    let mut want_via_aether = wsmode::windscribe_via_aether(settings, Mode::AetherWindscribe);
    let mut cfg = wsmode::fetch_config(settings, Some(stage1)).await?;
    #[cfg(target_os = "linux")]
    if live.tun && wsmode::kernel_possible() && wsmode::kernel_allowed(settings, true) {
        let relay = Relay::start(Upstream::Socks5(stage1), cfg.endpoint_ip, cfg.port).await?;
        let started = {
            let h = live
                .helper
                .as_mut()
                .ok_or_else(|| anyhow!("TUN mode needs the helper"))?;
            wsmode::start_kernel(h, settings, &cfg, Some(&relay)).await
        };
        match started {
            Ok((port, (local_dns_stop, local_dns_stats))) => {
                match engine::connection_gate_direct(Duration::from_secs(20)).await {
                    Ok(info) => {
                        let ws = WsLive {
                            cfg: cfg.with_port(port),
                            kernel: true,
                            relay: Some(relay),
                            user: None,
                            port,
                            location: cfg.host.clone(),
                            ike: false,
                            notice: None,
                            local_dns_stop,
                            local_dns_stats,
                        };
                        settings.mode = Mode::AetherWindscribe;
                        publish_ws(tx, Some(&ws));
                        publish(tx, |s| {
                            s.mode = Mode::AetherWindscribe;
                            s.exit_ip = info.ip.clone();
                            s.exit_country = info.loc.clone();
                            s.colo = info.colo.clone();
                        });
                        live.ws = Some(ws);
                        log::info(
                            TAG,
                            "hot-switch: Windscribe (Kernel WireGuard) added, Aether untouched",
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        if let Some(tx) = local_dns_stop {
                            let _ = tx.send(true);
                        }
                        relay.stop();
                        let restored = restore_hev_tun(live).await;
                        return Err(SwitchFail {
                            err: anyhow!("Windscribe did not pass the connection gate: {e:#}"),
                            restart: restored.is_err(),
                        });
                    }
                }
            }
            Err(e) => {
                relay.stop();
                let restored = restore_hev_tun(live).await;
                if !wsmode::kernel_unavailable(&format!("{e:#}")) || restored.is_err() {
                    return Err(SwitchFail {
                        err: e,
                        restart: restored.is_err(),
                    });
                }
                log::warn(
                    TAG,
                    "Kernel WireGuard unavailable: using the userspace engine",
                );
            }
        }
    }
    // userspace engine as stage 2 behind the bridge
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let mut tun_reloaded = false;
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let prev_keep_direct = live
        .tun_params
        .as_ref()
        .map(|p| p.keep_direct.clone())
        .unwrap_or_default();
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if live.tun && !want_via_aether {
        if let (Some(params), Some(h)) = (live.tun_params.as_mut(), live.helper.as_mut()) {
            let ws_cidr = format!("{}/32", cfg.endpoint_ip);
            if cfg!(windows) {
                if !params.keep_direct.contains(&ws_cidr) {
                    params.keep_direct.push(ws_cidr);
                }
            } else {
                params.keep_direct = vec![ws_cidr];
            }
            params.chain = true;
            let data = h
                .call(&Request::Up(params.clone()))
                .await
                .map_err(|e| anyhow!("TUN setup failed for direct Windscribe: {e}"))?;
            #[cfg(windows)]
            if let Some(idx) = data
                .as_ref()
                .and_then(|d| d.get("phys_if_index"))
                .and_then(|v| v.as_u64())
            {
                crate::winnet::set_physical_if_index(idx as u32);
            }
            #[cfg(not(windows))]
            let _ = data;
            tun_reloaded = true;
        }
    }
    let mut fallback_notice: Option<String> = None;
    let probed = if !want_via_aether {
        // Probe only AFTER `keep_direct` is active in TUN mode so probes travel physically, not through `sepehr0`.
        let (probed_cfg, hit) = wsmode::fast_probe_direct_port(settings, &cfg).await;
        cfg = probed_cfg;
        hit
    } else {
        None
    };
    let started = match wsmode::start_userspace_preferred(
        settings,
        &cfg,
        want_via_aether.then_some(stage1),
        probed,
    )
    .await
    {
        Ok(v) => Ok(v),
        Err(e) if !want_via_aether && wsmode::should_fallback_to_aether(&e) => {
            log::warn(
                TAG,
                &format!(
                    "direct Windscribe failed ({e:#}); falling back to Windscribe through Aether"
                ),
            );
            want_via_aether = true;
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if tun_reloaded {
                if let (Some(params), Some(h)) = (live.tun_params.as_mut(), live.helper.as_mut()) {
                    params.keep_direct = prev_keep_direct.clone();
                    params.chain = true;
                    let _ = h.call(&Request::Up(params.clone())).await;
                }
            }
            fallback_notice =
                Some("Direct Windscribe was unreachable; connected through Aether instead".into());
            wsmode::start_userspace(settings, &cfg, Some(stage1)).await
        }
        Err(e) => Err(e),
    };
    let (user, relay, port) = match started {
        Ok(v) => v,
        Err(e) => {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            let mut restart = false;
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            let restart = false;
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if tun_reloaded {
                if let Some(params) = live.tun_params.as_mut() {
                    params.keep_direct = prev_keep_direct.clone();
                    params.chain = false;
                }
                restart = restore_hev_tun(live).await.is_err();
            }
            return Err(SwitchFail { err: e, restart });
        }
    };
    let new_eg = user.socks;
    let old_eg = *live.egress.read().unwrap_or_else(|e| e.into_inner());
    *live.egress.write().unwrap_or_else(|e| e.into_inner()) = new_eg;
    let info = match engine::connection_gate(bridge_addr, Duration::from_secs(20)).await {
        Ok(i) => i,
        Err(e) => {
            *live.egress.write().unwrap_or_else(|e| e.into_inner()) = old_eg;
            user.stop();
            if let Some(r) = relay {
                r.stop();
            }
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            let mut restart = false;
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            let restart = false;
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if tun_reloaded {
                if let Some(params) = live.tun_params.as_mut() {
                    params.keep_direct = prev_keep_direct.clone();
                    params.chain = false;
                }
                restart = restore_hev_tun(live).await.is_err();
            }
            return Err(SwitchFail {
                err: anyhow!("Windscribe did not pass the connection gate: {e:#}"),
                restart,
            });
        }
    };
    if let Some(sh) = &live.shim {
        sh.set_udp_upstream(shim_udp_upstream(true, stage1)); // no UDP inside the userspace tunnel
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if live.tun && !tun_reloaded {
        if let Some(h) = live.helper.as_mut() {
            if let Err(e) = h.call(&Request::SetChain { chain: true }).await {
                *live.egress.write().unwrap_or_else(|e| e.into_inner()) = old_eg;
                if let Some(sh) = &live.shim {
                    sh.set_udp_upstream(shim_udp_upstream(false, stage1));
                }
                user.stop();
                if let Some(r) = relay {
                    r.stop();
                }
                return Err(anyhow!("helper refused the QUIC rule: {e}").into());
            }
            if let Some(params) = live.tun_params.as_mut() {
                params.chain = true;
            }
        }
    }
    let ws = WsLive {
        cfg: cfg.with_port(port),
        kernel: false,
        relay,
        user: Some(user.into_inner()),
        port,
        location: cfg.host.clone(),
        ike: false,
        notice: fallback_notice.clone(),
        #[cfg(target_os = "linux")]
        local_dns_stop: None,
        #[cfg(target_os = "linux")]
        local_dns_stats: None,
    };
    settings.mode = Mode::AetherWindscribe;
    publish_ws(tx, Some(&ws));
    if let Some(n) = fallback_notice {
        notice(tx, n);
    }
    publish(tx, |s| {
        s.mode = Mode::AetherWindscribe;
        s.exit_ip = info.ip.clone();
        s.exit_country = info.loc.clone();
        s.colo = info.colo.clone();
    });
    live.ws = Some(ws);
    log::info(
        TAG,
        if want_via_aether {
            "hot-switch: Windscribe (userspace via Aether) added, Aether untouched"
        } else {
            "hot-switch: Windscribe (direct userspace) added, Aether untouched"
        },
    );
    Ok(())
}

/// Aether + Windscribe -> Aether-only, live: only stage 2 stops.
async fn hot_remove_windscribe(
    settings: &mut Settings,
    live: &mut Live,
    tx: &watch::Sender<Status>,
) -> Result<(), SwitchFail> {
    let bridge_addr = live.bridges[0].addr;
    #[cfg(target_os = "linux")]
    let kernel = live.ws.as_ref().map(|w| w.kernel).unwrap_or(false);
    #[cfg(not(target_os = "linux"))]
    let kernel = false;
    #[cfg(target_os = "linux")]
    if kernel {
        // Kernel WireGuard -> the hev TUN through Aether again
        if let Err(e) = restore_hev_tun(live).await {
            return Err(SwitchFail {
                err: e,
                restart: true,
            });
        }
    }
    if !kernel {
        *live.egress.write().unwrap_or_else(|e| e.into_inner()) = live.stage1;
        if let Some(sh) = &live.shim {
            sh.set_udp_upstream(shim_udp_upstream(false, live.stage1));
        }
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if live.tun {
            let ws_cidr = live
                .ws
                .as_ref()
                .map(|w| format!("{}/32", w.cfg.endpoint_ip));
            let had_ws_keep_direct = live.tun_params.as_ref().is_some_and(|p| {
                if cfg!(windows) {
                    ws_cidr.as_ref().is_some_and(|c| p.keep_direct.contains(c))
                } else {
                    !p.keep_direct.is_empty()
                }
            });
            if had_ws_keep_direct {
                if let Some(params) = live.tun_params.as_mut() {
                    if cfg!(windows) {
                        if let Some(c) = &ws_cidr {
                            params.keep_direct.retain(|x| x != c);
                        }
                    } else {
                        params.keep_direct.clear();
                    }
                    params.chain = false;
                }
                if let Err(e) = restore_hev_tun(live).await {
                    return Err(SwitchFail {
                        err: e,
                        restart: true,
                    });
                }
            } else if let Some(h) = live.helper.as_mut() {
                if let Err(e) = h.call(&Request::SetChain { chain: false }).await {
                    log::warn(TAG, &format!("helper could not lift the QUIC rule: {e}"));
                } else if let Some(params) = live.tun_params.as_mut() {
                    params.chain = false;
                }
            }
        }
    }
    if let Some(mut w) = live.ws.take() {
        w.stop();
    }
    settings.mode = Mode::Aether;
    publish_ws(tx, None);
    publish(tx, |s| {
        s.mode = Mode::Aether;
        s.stage2 = false;
        s.region_connected.clear();
    });
    if let Ok(i) = engine::connection_gate(bridge_addr, Duration::from_secs(15)).await {
        publish(tx, |s| {
            s.exit_ip = i.ip.clone();
            s.exit_country = i.loc.clone();
            s.colo = i.colo.clone();
        });
    }
    log::info(TAG, "hot-switch: back to Aether only, Aether untouched");
    Ok(())
}

async fn handle_command(
    cmd: Command,
    settings: &mut Settings,
    live: &mut Live,
    tx: &watch::Sender<Status>,
) -> Option<Exit> {
    match cmd {
        Command::SetMode(m) => {
            let from = live_mode(live);
            if m == from {
                settings.mode = m;
                return None;
            }
            // both switches change how every stage is built: no hot swap
            if settings.emergency || settings.bridge_active() {
                settings.mode = m;
                return Some(Exit::Restart);
            }
            let label = match switch_kind(from, m) {
                SwitchKind::Same => return None,
                SwitchKind::Hot(label) => label,
                // everything else needs another stage 1 / stage 2 combination
                SwitchKind::Restart => {
                    settings.mode = m;
                    return Some(Exit::Restart);
                }
            };
            publish(tx, |s| s.switching = label.into());
            let r = match (from, m) {
                (Mode::Aether, Mode::Chain) => hot_add_psiphon(settings, live, tx)
                    .await
                    .map_err(SwitchFail::from),
                (Mode::Chain, Mode::Aether) => hot_remove_psiphon(settings, live, tx)
                    .await
                    .map_err(SwitchFail::from),
                (Mode::Aether, Mode::AetherWindscribe) => {
                    hot_add_windscribe(settings, live, tx).await
                }
                _ => hot_remove_windscribe(settings, live, tx).await,
            };
            publish(tx, |s| s.switching.clear());
            if r.is_ok() {
                let smart = sync_aether_lane(live, settings);
                publish(tx, |s| s.smart = smart.into());
            }
            if let Err(f) = r {
                if f.restart {
                    settings.mode = Mode::Aether;
                    notice(tx, format!("live switch failed, reconnecting: {:#}", f.err));
                    return Some(Exit::Restart);
                }
                notice(
                    tx,
                    format!(
                        "live switch failed, staying in the previous mode: {:#}",
                        f.err
                    ),
                );
            }
            None
        }
        Command::Rotate => {
            if live.psiphon.is_none() {
                notice(tx, "no Psiphon stage is running".into());
                return None;
            }
            publish(tx, |s| s.switching = "rotating".into());
            let r = rotate_stage2(live, tx).await;
            publish(tx, |s| s.switching.clear());
            match r {
                Ok(()) => None,
                Err(e) => Some(Exit::Reconnect(format!("Psiphon rotation failed: {e}"))),
            }
        }
    }
}

async fn monitor(
    settings: &mut Settings,
    live: &mut Live,
    tx: &watch::Sender<Status>,
    crx: &mut watch::Receiver<bool>,
    nev: &mut tokio::sync::mpsc::Receiver<netwatch::Event>,
    cmds: &mut mpsc::UnboundedReceiver<Command>,
    started: Instant,
) -> Exit {
    let t0 = Instant::now();
    let (mut last_rx, mut last_tx) = (0u64, 0u64);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut n = 0u64;
    let mut jitter = 0.0f64;
    let mut prev_ping = f64::NAN;
    #[cfg_attr(target_os = "android", allow(unused_mut, unused_variables))]
    let mut ike_down = 0u8;
    let _ = started;
    loop {
        tokio::select! {
            _ = cancelled(crx) => return Exit::Stop,
            c = next_cmd(cmds) => {
                // a live switch can take a minute: "disconnect" must not wait for it
                let exit = tokio::select! {
                    _ = cancelled(crx) => return Exit::Stop,
                    exit = handle_command(c, settings, live, tx) => exit,
                };
                if let Some(exit) = exit {
                    return exit;
                }
            }
            ev = nev.recv() => {
                match ev {
                    Some(netwatch::Event::NetworkChanged) => {
                        crate::windscribe::reset_reachability_cache();
                        return Exit::Reconnect("network changed".into());
                    }
                    Some(netwatch::Event::Resumed) => {
                        crate::windscribe::reset_reachability_cache();
                        return Exit::Reconnect("woke from sleep".into());
                    }
                    None => {}
                }
            }
            _ = tick.tick() => {
                n += 1;
                // Kernel WireGuard: the live counters come straight from the interface
                #[cfg(target_os = "linux")]
                let kernel = live.ws.as_ref().map(|w| w.kernel).unwrap_or(false);
                #[cfg(not(target_os = "linux"))]
                let kernel = false;
                #[cfg(target_os = "linux")]
                let (rx, txb) = if kernel {
                    wsmode::iface_bytes().unwrap_or((last_rx, last_tx))
                } else {
                    (live.stats.rx.load(Ordering::Relaxed), live.stats.tx.load(Ordering::Relaxed))
                };
                #[cfg(not(target_os = "linux"))]
                let (rx, txb) = (
                    live.stats.rx.load(Ordering::Relaxed),
                    live.stats.tx.load(Ordering::Relaxed),
                );
                let (d, u) = (rx.saturating_sub(last_rx) as f64, txb.saturating_sub(last_tx) as f64);
                last_rx = rx; last_tx = txb;
                if let Some(e) = live.engine.as_mut() {
                    if !e.is_alive() {
                        return Exit::Reconnect("Aether stopped unexpectedly".into());
                    }
                }
                if let Some(ws) = live.ws.as_ref() {
                    if let Some(u) = ws.user.as_ref() {
                        let eng = if ws.ike { "IKEv2" } else { "WireGuard" };
                        if !u.is_alive() {
                            return Exit::Reconnect(format!("the {eng} engine stopped unexpectedly"));
                        }
                        if u.handshake_age().map(|a| a.as_secs() > wsmode::STALE_SECS).unwrap_or(false) {
                            return Exit::Reconnect(format!("Windscribe stopped answering (stale {eng} handshake)"));
                        }
                    }
                }
                if let Some(p) = live.psiphon.as_mut() {
                    if !p.is_alive() {
                        return Exit::Reconnect("Psiphon stopped unexpectedly".into());
                    }
                    if live.health.should_rotate() {
                        // stage 2 only; stage 1 stays up
                        let rotated = tokio::select! {
                            _ = cancelled(crx) => return Exit::Stop,
                            r = rotate_stage2(live, tx) => r,
                        };
                        if let Err(e) = rotated {
                            return Exit::Reconnect(format!("Psiphon rotation failed: {e}"));
                        }
                    }
                }
                // several accounts: when the active one runs out of data, reconnect on the next one
                let ws_api_proxy = live
                    .engine
                    .as_ref()
                    .map(|_| live.stage1)
                    .or_else(|| live.bridges.first().map(|b| b.addr));
                let ws_direct_only = kernel && live.engine.is_none();
                if live.ws.is_some()
                    && settings.windscribe_auto_switch
                    && n % 300 == 150
                    && wsaccounts_need_switch(ws_api_proxy, ws_direct_only).await
                {
                    return Exit::Reconnect(
                        "the Windscribe account is out of data or disabled: switching account"
                            .into(),
                    );
                }
                // TUN: hev-socks5-tunnel or the helper lease died -> do not claim "connected"
                // IKEv2 is asked more often: a server that drops the SA quietly carries nothing
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                {
                    let ike_live = live.ws.as_ref().map(|w| w.ike).unwrap_or(false);
                    if live.tun && n.is_multiple_of(if ike_live { 2 } else { 3 }) {
                        if let Some(h) = live.helper.as_mut() {
                            match tokio::time::timeout(Duration::from_secs(4), h.call(&Request::Status)).await {
                                Ok(Ok(data)) => {
                                    if let Err(why) = tun_health_verdict(data.as_ref()) {
                                        return Exit::Reconnect(why.into());
                                    }
                                    match ike_sa_down(data.as_ref()) {
                                        Some(true) => {
                                            ike_down = ike_down.saturating_add(1);
                                            if ike_down >= IKE_DOWN_LIMIT {
                                                return Exit::Reconnect("Windscribe stopped answering (the IKEv2 SA is gone)".into());
                                            }
                                        }
                                        Some(false) => ike_down = 0,
                                        None => {
                                            if kernel && wsmode::stale(wsmode::handshake_age_of(data.as_ref())) {
                                                return Exit::Reconnect("Windscribe stopped answering (stale WireGuard handshake)".into());
                                            }
                                        }
                                    }
                                }
                                Ok(Err(e)) => return Exit::Reconnect(format!("lost sepehr-helper: {e}")),
                                Err(_) => return Exit::Reconnect("sepehr-helper did not answer".into()),
                            }
                        }
                    }
                }
                #[cfg(target_os = "android")]
                {
                    let _ = &mut ike_down;
                    if live.tun && n.is_multiple_of(3) {
                        if let Some(t) = &live.android_tun {
                            if !t.is_alive() {
                                return Exit::Reconnect("the TUN relay (hev-socks5-tunnel / tunnel interface) stopped unexpectedly".into());
                            }
                        }
                    }
                }
                let mut ping = None;
                if n % probe_period(d + u) == 1 {
                    let eg = *live.egress.read().unwrap_or_else(|e| e.into_inner());
                    ping = if kernel { engine::ping_direct().await } else { engine::ping_ms(eg).await };
                    if let Some(p) = ping {
                        if prev_ping.is_finite() { jitter = jitter * 0.8 + (p - prev_ping).abs() * 0.2; }
                        prev_ping = p;
                    }
                }
                let region = live.psiphon.as_ref().map(|p| p.connected_region()).unwrap_or_default();
                publish(tx, |s| {
                    s.down_bps = d; s.up_bps = u; s.rx_total = rx; s.tx_total = txb;
                    s.uptime_s = t0.elapsed().as_secs();
                    if let Some(p) = ping { s.ping_ms = p; s.jitter_ms = jitter; }
                    if !region.is_empty() { s.region_connected = region.clone(); }
                    if let Some(sh) = &live.shim {
                        s.dns_answered = sh.stats.dns_answered.load(Ordering::Relaxed);
                        s.ads_blocked = sh.stats.ads_blocked.load(Ordering::Relaxed);
                        s.quic_rejected = sh.stats.quic_rejected.load(Ordering::Relaxed);
                        s.udp_dropped = sh.stats.udp_dropped.load(Ordering::Relaxed);
                    }
                    #[cfg(target_os = "linux")]
                    if live.shim.is_none() {
                        if let Some(ls) = live.ws.as_ref().and_then(|w| w.local_dns_stats.as_ref()) {
                            s.dns_answered = ls.dns_answered.load(Ordering::Relaxed);
                            s.ads_blocked = ls.ads_blocked.load(Ordering::Relaxed);
                        }
                    }
                    s.lane_direct = live.stats.direct.load(Ordering::Relaxed);
                    s.lane_aether = live.stats.via_aether.load(Ordering::Relaxed);
                    s.lane_clean = live.stats.via_clean.load(Ordering::Relaxed);
                    s.stage1 = live.engine.is_some();
                    s.stage1_addr = if live.engine.is_some() {
                        live.stage1.to_string()
                    } else {
                        String::new()
                    };
                });
            }
        }
    }
}

// -------------------------------------------------------------- establish --

fn locate(name: &str, what: &str) -> Result<std::path::PathBuf> {
    paths::find_binary(name).ok_or_else(|| anyhow!("{what} binary '{name}' was not found (looked next to the app, in /usr/libexec/sepehr and in PATH)"))
}

async fn establish(
    settings: &Settings,
    tx: &watch::Sender<Status>,
    #[cfg(target_os = "android")] mut android_tun: Option<Arc<dyn AndroidTun>>,
    keep: &mut Keep,
) -> Result<Live> {
    paths::ensure_dir(&paths::data_dir())?;
    // the previous session's tunnel is gone: API calls may not count on it
    crate::windscribe::set_tunnel_proxy(None);
    let effective = settings.effective();
    let settings = &effective;
    let tun = settings.routing == Routing::Tun;
    let mode = settings.mode;
    let use_aether = mode.uses_aether();
    let use_ws = mode.uses_windscribe();
    let chain = mode == Mode::Chain;
    #[cfg(target_os = "linux")]
    let mut aether_bin = if use_aether {
        Some(locate(engine::EXE_NAME, "Aether")?)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let aether_bin = if use_aether {
        Some(locate(engine::EXE_NAME, "Aether")?)
    } else {
        None
    };
    let psiphon_bin = if chain {
        Some(locate(psiphon::EXE_NAME, "Psiphon")?)
    } else {
        None
    };

    // stale listeners of ours from a crashed run
    if use_aether {
        procguard::reclaim_port(STAGE1_PORT, &[engine::EXE_NAME]);
    }
    procguard::reclaim_port(settings.bridge_port, &["sepehr", "sepehr-desktop"]);
    procguard::reclaim_port(SHIM_PORT, &["sepehr", "sepehr-desktop"]);

    // TUN: get the privileged helper first on Linux / Windows (so Polkit/UAC is not at the end)
    // a helper kept from the previous attempt is reused: its rules and authorisation live with it
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        let alive = match keep.helper.as_mut() {
            Some(h) => {
                let ping = tokio::time::timeout(Duration::from_secs(4), h.call(&Request::Ping));
                matches!(ping.await, Ok(Ok(_)))
            }
            None => false,
        };
        if !alive {
            // the helper lifts everything when its client goes away
            keep.helper = None;
            keep.holding = false;
        }
        if tun && settings.kill_switch && !keep.holding {
            (keep.permits, keep.needs_dns) = resolve_permits(settings).await;
        }
    }
    let holding = keep.holding;
    let failures = keep.failures;
    let needs_dns = keep.needs_dns;
    let permits = &mut keep.permits;
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let helper = &mut keep.helper;
    #[cfg(target_os = "linux")]
    {
        if tun {
            if helper.is_none() {
                say(tx, Phase::Connecting, "requesting the privileged helper…");
                let mut c = ipc::Client::connect_or_launch().await?;
                c.call(&Request::Ping).await?;
                *helper = Some(c);
            }
            if let (Some(b), Some(c)) = (aether_bin.take(), helper.as_mut()) {
                aether_bin = Some(ensure_mark_capability(c, b).await?);
            }
        } else if settings.anti_webrtc && !use_ws {
            // (not with Windscribe: the userspace WireGuard engine itself needs UDP)
            if let Ok(mut c) = ipc::Client::connect_or_launch().await {
                // SAFETY: getuid has no preconditions.
                let uid = unsafe { libc::getuid() };
                if c.call(&Request::BlockUdp { uid }).await.is_ok() {
                    *helper = Some(c);
                }
            }
        }
    }
    #[cfg(windows)]
    if tun && helper.is_none() {
        say(tx, Phase::Connecting, "requesting the privileged helper…");
        let mut c = ipc::Client::connect_or_launch().await?;
        c.call(&Request::Ping).await?;
        *helper = Some(c);
    }

    // ---- upstream bridge (opened before any TUN exists) --------------------
    let bridge_server = if settings.bridge_active() {
        say(tx, Phase::Connecting, "connecting to your bridge server…");
        Some(crate::upstream::start(&settings.bridges).await?)
    } else {
        None
    };

    // ---- stage 1 -----------------------------------------------------------
    // the address of Aether's SOCKS5: 1819, or (v0.5.4) the race port of the winning instance
    let mut stage1: SocketAddr = ([127, 0, 0, 1], STAGE1_PORT).into();
    let mut engine: Option<Engine> = None;
    let mut stage1_gate: Option<engine::GateInfo> = None;
    if let Some(bin) = aether_bin.as_ref() {
        say(tx, Phase::Connecting, "stage 1: Aether (anti-DPI)…");
        let (e, tactic, gate_info) = if settings.emergency || bridge_server.is_some() {
            let via = bridge_server.as_ref().map(|b| b.url());
            bring_up_special(settings, bin, tun, via, tx).await?
        } else {
            // a held kill switch swallows the probes: do not mistake that for a filtered network
            bring_up_stage1(settings, bin, tun, holding, tx).await?
        };
        stage1 = e.addr();
        stage1_gate = Some(gate_info);
        publish(tx, |s| {
            s.tactic = tactic.id.to_string();
            s.stage1 = true;
            s.stage1_addr = stage1.to_string();
        });
        engine = Some(e);
    }
    // on any later failure: tear down what exists
    async fn abort(
        engine: &mut Option<Engine>,
        #[cfg(any(target_os = "linux", target_os = "windows"))] helper: &mut Option<ipc::Client>,
        #[cfg(target_os = "android")] android_tun: &mut Option<Arc<dyn AndroidTun>>,
        // `Some((permits, needs_dns, failures))` while traffic is held back
        hold: Option<(&[String], bool, u32)>,
        psi: &mut Option<Psiphon>,
        ws: &mut Option<WsLive>,
    ) {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let held = match (hold, helper.as_mut()) {
                (Some((permits, needs_dns, failures)), Some(h)) => {
                    hold_traffic(h, permits, needs_dns, failures).await
                }
                _ => false,
            };
            if !held {
                // Windows keeps the (idle) helper: every new one means a new UAC prompt.
                #[cfg(windows)]
                if let Some(h) = helper.as_mut() {
                    let _ = h.request(&Request::Down).await;
                }
                #[cfg(not(windows))]
                if let Some(mut h) = helper.take() {
                    let _ = h.request(&Request::Down).await;
                }
            }
            let _ = sysproxy::restore();
        }
        #[cfg(windows)]
        crate::winnet::set_physical_if_index(0);
        #[cfg(target_os = "android")]
        if let Some(t) = android_tun.take() {
            if hold.is_some() {
                t.hold();
            } else {
                t.stop();
            }
        }
        if let Some(mut p) = psi.take() {
            p.stop().await;
        }
        if let Some(mut w) = ws.take() {
            w.stop();
        }
        if let Some(mut e) = engine.take() {
            e.stop().await;
        }
    }

    // ---- stage 2 -----------------------------------------------------------
    let mut psi = None;
    let mut ws: Option<WsLive> = None;
    let mut egress_addr = stage1;
    // one Health shared by the bridges and (now or later) stage 2
    let health = Arc::new(psiphon::Health::default());
    if let Some(bin) = psiphon_bin {
        say(
            tx,
            Phase::Connecting,
            // the country code, not its English name: the UIs translate it (IL in particular)
            &format!(
                "stage 2: Psiphon (exit {})…",
                if settings.region.is_empty() {
                    "Automatic"
                } else {
                    &settings.region
                }
            ),
        );
        let mut p = Psiphon::new(PsiphonSpec {
            bin,
            upstream: format!("socks5://{stage1}"),
            local_port: PSIPHON_LOCAL_PORT,
        })
        .with_health(health.clone())
        .with_emergency(settings.emergency);
        let port = match p.start(&settings.region).await {
            Ok(port) => port,
            Err(e) => {
                p.stop().await;
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                abort(
                    &mut engine,
                    &mut *helper,
                    holding.then_some((permits.as_slice(), needs_dns, failures)),
                    &mut psi,
                    &mut ws,
                )
                .await;
                #[cfg(target_os = "android")]
                abort(
                    &mut engine,
                    &mut android_tun,
                    holding.then_some((permits.as_slice(), needs_dns, failures)),
                    &mut psi,
                    &mut ws,
                )
                .await;
                return Err(e);
            }
        };
        egress_addr = ([127, 0, 0, 1], port).into();
        publish(tx, |s| {
            s.stage2 = true;
            s.region_selected = p.selected_region().to_string();
        });
        psi = Some(p);
    }
    let mut ws_via_aether = wsmode::windscribe_via_aether(settings, mode);
    let ws_api_aether = engine.is_some().then_some(stage1);
    if use_ws {
        let proto_label = if mode == Mode::AetherWindscribe {
            "wireguard"
        } else {
            settings.windscribe_protocol.as_str()
        };
        say(
            tx,
            Phase::Connecting,
            &windscribe_stage_text(mode, proto_label, ws_via_aether),
        );
        #[cfg(target_os = "linux")]
        let mut helper_arg = helper.as_mut();
        #[cfg(not(target_os = "linux"))]
        let mut helper_arg: Option<&mut ()> = None;
        let res = match wsmode::connect_with_api_aether(
            settings,
            ws_via_aether.then_some(stage1),
            ws_api_aether,
            helper_arg.as_deref_mut(),
            tun,
        )
        .await
        {
            Ok(w) => Ok(w),
            Err(e) if use_aether && !ws_via_aether && wsmode::should_fallback_to_aether(&e) => {
                log::warn(
                    TAG,
                    &format!(
                        "direct Windscribe failed ({e:#}); falling back to Windscribe through Aether"
                    ),
                );
                ws_via_aether = true;
                say(
                    tx,
                    Phase::Connecting,
                    &windscribe_stage_text(mode, proto_label, true),
                );
                wsmode::connect_with_api_aether(
                    settings,
                    Some(stage1),
                    ws_api_aether,
                    helper_arg,
                    tun,
                )
                .await
                .map(|mut w| {
                    let msg = "Direct Windscribe was unreachable; connected through Aether instead"
                        .to_string();
                    w.notice = Some(match w.notice.take() {
                        Some(prev) => format!("{prev}; {msg}"),
                        None => msg,
                    });
                    w
                })
            }
            Err(e) => Err(e),
        };
        match res {
            Ok(w) => {
                if let Some(a) = w.egress() {
                    egress_addr = a;
                } else if !use_aether {
                    egress_addr = ([127, 0, 0, 1], 1).into(); // Kernel WireGuard: no proxy at all
                }
                publish_ws(tx, Some(&w));
                if let Some(n) = w.notice.clone() {
                    notice(tx, n);
                }
                ws = Some(w);
            }
            Err(e) => {
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                abort(
                    &mut engine,
                    &mut *helper,
                    holding.then_some((permits.as_slice(), needs_dns, failures)),
                    &mut psi,
                    &mut ws,
                )
                .await;
                #[cfg(target_os = "android")]
                abort(
                    &mut engine,
                    &mut android_tun,
                    holding.then_some((permits.as_slice(), needs_dns, failures)),
                    &mut psi,
                    &mut ws,
                )
                .await;
                return Err(e);
            }
        }
    }

    // build the rest; on any failure tear down what exists
    let kernel = ws.as_ref().map(|w| w.kernel).unwrap_or(false);
    let ws_userspace = use_ws && !kernel;
    // On Linux, `wsmode::start_kernel`/`start_ike` already started `localdns` before `Request::Up`.
    #[cfg(target_os = "linux")]
    let local_dns_already_up = ws.as_ref().is_some_and(|w| w.local_dns_stop.is_some());
    let ws_tunnel_dns: Option<Ipv4Addr> = ws
        .as_ref()
        .and_then(|w| wsmode::dns_for(settings, &w.cfg.dns).parse().ok());
    // the helper redirects the virtual resolver to our DNS-only resolver exactly when
    // `wsmode::local_dns_port` says so (the same call builds its parameters)
    #[cfg(target_os = "linux")]
    let local_dns = if local_dns_already_up {
        None
    } else {
        match &ws {
            Some(w) if w.kernel => {
                let dns = wsmode::dns_for(settings, &w.cfg.dns);
                wsmode::local_dns_port(settings, &dns, ws_via_aether).and_then(|_| dns.parse().ok())
            }
            _ => None,
        }
    };
    #[cfg(not(target_os = "linux"))]
    let local_dns: Option<Ipv4Addr> = None;
    #[cfg(target_os = "linux")]
    let local_dns_active = local_dns_already_up || local_dns.is_some();
    #[cfg(not(target_os = "linux"))]
    let local_dns_active = false;
    let aether_lane = Arc::new(RwLock::new(routes::aether_lane_for(mode, stage1)));
    publish(tx, |s| {
        s.smart = routes::smart_state(settings, mode).id().into();
    });
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut keep_direct = ws
        .as_ref()
        .map(|w| keep_direct_for_ws(w.cfg.endpoint_ip, ws_userspace, ws_via_aether))
        .unwrap_or_default();
    // the app's own connection to the bridge server must stay outside the TUN
    if tun {
        for ip in bridge_server.iter().flat_map(|b| b.ips.iter()) {
            if ip.is_ipv4() && !ip.is_loopback() {
                keep_direct.push(format!("{ip}/32"));
            }
        }
    }
    #[cfg(windows)]
    if use_aether && tun && bridge_server.is_none() {
        // Bypass Aether's winning peer IP(s) via the physical gateway so Aether never loops into Wintun.
        for ip in engine::extract_peer_ips_from_dir(&paths::aether_dir(), "aether") {
            let cidr = format!("{ip}/32");
            if !keep_direct.contains(&cidr) {
                keep_direct.push(cidr);
            }
        }
    }
    let plan = Plan {
        kernel,
        use_aether,
        stage1,
        local_dns,
        local_dns_active,
        aether_lane: aether_lane.clone(),
        // When the userspace engine connects directly (without Aether), its UDP socket to the
        // node has no fwmark and must never be routed into `sepehr0`.
        keep_direct,
        // Skip duplicate connection gate when stage 1 Aether already passed it and is final egress.
        stage1_gate: if !chain && !use_ws { stage1_gate } else { None },
        ws_tunnel_dns,
    };
    let psiphon_only = engine
        .as_ref()
        .is_some_and(|e| e.spec.tactic.id == plan::PSIPHON_DIRECT);
    let no_udp = shim_no_udp(chain, ws_userspace) || psiphon_only;
    let res = finish_establish(
        settings,
        tx,
        egress_addr,
        health.clone(),
        tun,
        no_udp, // the TUN shim rejects IPv6 + QUIC and wgstack/Psiphon carry no UDP (0x07)
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        &mut *helper,
        #[cfg(target_os = "android")]
        android_tun.as_deref(),
        &plan,
    )
    .await;
    match res {
        Ok((bridges, egress, stats, uplink_h, shim, system_proxy, stop_uplink, _tun_params)) => {
            // the new tunnel carries its own kill switch again
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if let Some(w) = ws.as_ref().filter(|w| w.relay.is_none()) {
                // a reconnect to this node must be possible while traffic is held
                let node = w.cfg.endpoint_ip.to_string();
                if !permits.contains(&node) {
                    permits.push(node);
                }
            }
            keep.holding = false;
            keep.failures = 0;
            // From here on the Windscribe API is asked through the tunnel only.
            crate::windscribe::set_tunnel_proxy(bridges.first().map(|b| b.addr));
            // Quietly cache ServerCredentials & Inventory once any tunnel is up so future
            // standalone IKEv2 connects work even when `api.windscribe.com` is filtered.
            if crate::windscribe::Stored::load().is_some() {
                let bg_settings = settings.clone();
                let bg_aether = bridges
                    .first()
                    .map(|b| b.addr)
                    .or_else(|| engine.is_some().then_some(stage1));
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    wsmode::refresh_cache_bg(bg_settings, bg_aether).await;
                });
            }
            Ok(Live {
                _bridge_server: bridge_server,
                engine,
                psiphon: psi,
                bridges,
                egress,
                stats,
                uplink: uplink_h,
                shim,
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                helper: keep.helper.take(),
                #[cfg(target_os = "android")]
                android_tun,
                kill_switch: settings.kill_switch,
                system_proxy,
                tun,
                stop_uplink,
                health,
                chain,
                stage1,
                ws,
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                tun_params: _tun_params,
                aether_lane,
            })
        }
        Err(e) => {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            abort(
                &mut engine,
                &mut *helper,
                holding.then_some((permits.as_slice(), needs_dns, failures)),
                &mut psi,
                &mut ws,
            )
            .await;
            #[cfg(target_os = "android")]
            abort(
                &mut engine,
                &mut android_tun,
                holding.then_some((permits.as_slice(), needs_dns, failures)),
                &mut psi,
                &mut ws,
            )
            .await;
            Err(e)
        }
    }
}

/// What `finish_establish` needs to know about the Windscribe stage.
struct Plan {
    /// Kernel WireGuard already carries the traffic (no hev TUN, no proxy gate).
    kernel: bool,
    use_aether: bool,
    stage1: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    keep_direct: Vec<String>,
    /// Windscribe alone on a kernel tunnel: the DNS-only resolver must run, and this is the
    /// resolver inside the tunnel it forwards to (v0.5.7).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    local_dns: Option<Ipv4Addr>,
    /// True whenever `localdns` is running (either started early before `Up` or during `finish_establish`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    local_dns_active: bool,
    /// v0.6.0: shared Aether lane of every bridge (see [`sync_aether_lane`]).
    aether_lane: Arc<RwLock<Option<SocketAddr>>>,
    /// Pre-verified gate result when stage 1 Aether is the final egress (avoids duplicate gate).
    stage1_gate: Option<engine::GateInfo>,
    /// Preferred tunnel DNS for userspace Windscribe when `settings.dns_servers` is empty.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    ws_tunnel_dns: Option<Ipv4Addr>,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
type TunParamsOut = Option<ipc::UpParams>;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
type TunParamsOut = Option<()>;

type Built = (
    Vec<BridgeHandle>,
    Arc<RwLock<SocketAddr>>,
    Arc<Stats>,
    Arc<Uplink>,
    Option<Arc<Shim>>,
    bool,
    watch::Sender<bool>,
    TunParamsOut,
);

async fn finish_establish(
    settings: &Settings,
    tx: &watch::Sender<Status>,
    egress_addr: SocketAddr,
    health: Arc<psiphon::Health>,
    tun: bool,
    no_udp: bool,
    #[cfg(any(target_os = "linux", target_os = "windows"))] helper: &mut Option<ipc::Client>,
    #[cfg(target_os = "android")] android_tun: Option<&dyn AndroidTun>,
    plan: &Plan,
) -> Result<Built> {
    let kernel = plan.kernel;
    // Windscribe alone on Kernel WireGuard: no bridge, no shim, no proxy on the data path
    let no_bridge = kernel && !plan.use_aether;
    let egress = Arc::new(RwLock::new(egress_addr));
    let stats = Arc::new(Stats::default());
    let uplink_h = Uplink::new();
    // v0.6.0: the built-in lists plus every switch and rule of the settings, the three lanes included
    let routes = Arc::new(RouteIndex::from_settings(settings));
    // always Some: the same Health is used if Psiphon is added live later
    let health_opt = Some(health);

    let mut bridges = vec![];
    if !no_bridge {
        bridges.push(
            bridge::start(BridgeConfig {
                listen: ([127, 0, 0, 1], settings.bridge_port).into(),
                egress: egress.clone(),
                aether: plan.aether_lane.clone(),
                routes: routes.clone(),
                auth: None,
                shim: None,
                uplink: uplink_h.clone(),
                stats: stats.clone(),
                health: health_opt.clone(),
            })
            .await
            .map_err(|e| {
                anyhow!(
                    "cannot open the local bridge on port {}: {e}",
                    settings.bridge_port
                )
            })?,
        );
    }
    let mut lan = String::new();
    if settings.lan_share {
        let port = settings.bridge_port.saturating_add(1);
        let cfg = BridgeConfig {
            listen: ([0, 0, 0, 0], port).into(),
            egress: egress.clone(),
            aether: plan.aether_lane.clone(),
            routes: routes.clone(),
            auth: Some(("sepehr".into(), settings.lan_password.clone())),
            shim: None,
            uplink: uplink_h.clone(),
            stats: stats.clone(),
            health: health_opt.clone(),
        };
        // v0.5.5: Windscribe alone on the kernel tunnel has no bridge on the data path; the LAN
        // share is then a light proxy without an upstream whose connections leave through the
        // kernel tunnel itself (it used to stay off silently in this one mode)
        let b = if no_bridge {
            bridge::start_direct(cfg).await?
        } else {
            bridge::start(cfg).await?
        };
        lan = format!("0.0.0.0:{} (user: sepehr)", b.addr.port());
        bridges.push(b);
    }
    let mut shim = None;
    if tun && !no_bridge {
        // The shim answers the virtual resolver (198.18.0.2) in BOTH modes.
        // v0.1.0 skipped it for Aether-only, so DNS went to an unreachable
        // address and the whole system lost name resolution.
        let upstream = shim_udp_upstream(no_udp, plan.stage1);
        #[cfg(target_os = "linux")]
        let bypass_tx = make_bypass_tx(settings);
        #[cfg(not(target_os = "linux"))]
        let bypass_tx = None;
        #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
        let mut resolvers: Vec<SocketAddr> = settings
            .dns_servers
            .iter()
            .filter_map(|d| d.parse::<Ipv4Addr>().ok())
            .map(|ip| SocketAddr::from((ip, 53)))
            .collect();
        #[cfg(target_os = "android")]
        if resolvers.is_empty() {
            if let Some(ws_dns) = plan.ws_tunnel_dns {
                resolvers.push(SocketAddr::from((ws_dns, 53)));
            }
        }
        let s = Shim::build_with_resolvers(
            egress.clone(),
            routes.clone(),
            true,
            upstream,
            bypass_tx,
            resolvers,
        );
        s.set_aether_lane(plan.aether_lane.clone());
        bridges.push(
            bridge::start(BridgeConfig {
                listen: ([127, 0, 0, 1], SHIM_PORT).into(),
                egress: egress.clone(),
                aether: plan.aether_lane.clone(),
                routes: routes.clone(),
                auth: None,
                shim: Some(s.clone()),
                uplink: uplink_h.clone(),
                stats: stats.clone(),
                health: health_opt.clone(),
            })
            .await?,
        );
        shim = Some(s);
    }

    let (stop_uplink, srx) = watch::channel(false);

    // v0.5.7: Windscribe alone on the kernel tunnel keeps its data path in the kernel, but its DNS
    // goes through a very light local resolver (ads / blocked names, dynamic direct set)
    #[cfg(target_os = "linux")]
    if let (true, Some(upstream)) = (no_bridge, plan.local_dns) {
        procguard::reclaim_port(LOCAL_DNS_PORT, &["sepehr", "sepehr-desktop"]);
        let resolver = LocalResolver::new(
            routes.clone(),
            SocketAddr::from((upstream, 53)),
            make_bypass_tx(settings),
        );
        localdns::serve(
            resolver,
            SocketAddr::from(([127, 0, 0, 1], LOCAL_DNS_PORT)),
            srx.clone(),
        )
        .await
        .map_err(|e| {
            anyhow!("cannot open the local DNS resolver on 127.0.0.1:{LOCAL_DNS_PORT}: {e}")
        })?;
        log::info(
            TAG,
            &format!("kernel tunnel: DNS-only resolver on 127.0.0.1:{LOCAL_DNS_PORT} -> {upstream} (data stays in the kernel)"),
        );
    }

    // adaptive uplink controller
    if !no_bridge {
        let eg = egress.clone();
        let up = uplink_h.clone();
        tokio::spawn(async move {
            let probe = move || {
                let a = *eg.read().unwrap_or_else(|e| e.into_inner());
                async move { engine::ping_ms(a).await }
            };
            uplink::run_controller(up, probe, srx).await;
        });
    }

    // ---- Smart Connection Gate ---------------------------------------------
    let bridge_addr: SocketAddr = bridges
        .first()
        .map(|b| b.addr)
        .unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
    let info = if let Some(i) = plan.stage1_gate.clone() {
        log::info(TAG, "reusing verified stage-1 connection gate");
        i
    } else {
        say(
            tx,
            Phase::Connecting,
            "checking the connection with a real request…",
        );
        if kernel {
            // Wait quietly for a freshly brought-up kernel tunnel (especially strongSwan XFRM)
            // to start forwarding packets, and warm localdns before `getaddrinfo` runs.
            let _ = engine::wait_kernel_dataplane(Duration::from_secs(8)).await;
            #[cfg(target_os = "linux")]
            if plan.local_dns_active {
                let _ = tokio::join!(
                    engine::warm_local_dns(LOCAL_DNS_PORT, "cp.cloudflare.com"),
                    engine::warm_local_dns(LOCAL_DNS_PORT, "www.cloudflare.com"),
                );
            }
        }
        let mut info = None;
        let mut last_err = String::new();
        for attempt in 0..3 {
            let gate = if kernel {
                // Kernel WireGuard / IKEv2 is already the system route: no proxy in between
                engine::connection_gate_direct(Duration::from_secs(20)).await
            } else {
                engine::connection_gate(bridge_addr, Duration::from_secs(20)).await
            };
            match gate {
                Ok(i) => {
                    info = Some(i);
                    break;
                }
                Err(e) => {
                    last_err = format!("{e:#}");
                    log::warn(
                        TAG,
                        &format!("gate attempt {} failed: {last_err}", attempt + 1),
                    );
                    let pause = if kernel && attempt == 0 {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_secs(2)
                    };
                    tokio::time::sleep(pause).await;
                }
            }
        }
        info.ok_or_else(|| {
            anyhow!(
                "the tunnel is up but no real HTTP(S) response came back through it: {last_err}"
            )
        })?
    };

    // ---- routing ------------------------------------------------------------
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "windows")),
        allow(unused_mut)
    )]
    let mut system_proxy = false;
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let mut tun_params = None;
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let tun_params: TunParamsOut = None;
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if tun && !no_bridge {
        if !kernel {
            say(tx, Phase::Connecting, "bringing up the TUN interface…");
        }
        // hev (Linux) / Wintun (Windows) always talks to the shim: DNS, ad block and UDP relay live there
        let relay = tun_relay();
        let mut bypass: Vec<String> = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if settings.bypass_iran {
            bypass.extend(RouteIndex::builtin_iran_cidrs());
        }
        bypass.extend(settings.split_bypass_cidrs.iter().cloned());
        let params = ipc::UpParams {
            relay_socks: relay,
            mark: FWMARK,
            mtu: TUN_MTU,
            tun_name: TUN_NAME.into(),
            dns_virtual: tunshim::VIRTUAL_DNS.to_string(),
            chain: no_udp,
            kill_switch: settings.kill_switch,
            bypass_cidrs: bypass,
            bypass_uids: settings.split_bypass_uids.clone(),
            hev_bin: if cfg!(target_os = "linux") {
                paths::find_binary("hev-socks5-tunnel").map(|p| p.display().to_string())
            } else {
                None
            },
            keep_direct: plan.keep_direct.clone(),
            wg: None,
            ike: None,
            dns_local: None,
        };
        if !kernel {
            let h = helper
                .as_mut()
                .ok_or_else(|| anyhow!("TUN mode needs the helper"))?;
            let data = h
                .call(&Request::Up(params.clone()))
                .await
                .map_err(|e| anyhow!("TUN setup failed: {e}"))?;
            #[cfg(windows)]
            if let Some(idx) = data
                .as_ref()
                .and_then(|d| d.get("phys_if_index"))
                .and_then(|v| v.as_u64())
            {
                crate::winnet::set_physical_if_index(idx as u32);
            }
            #[cfg(not(windows))]
            let _ = data;
        }
        tun_params = Some(params);
    } else if tun {
        // Windscribe on Kernel WireGuard: already up
    } else if settings.set_system_proxy {
        match sysproxy::apply("127.0.0.1", settings.bridge_port, settings.bridge_port) {
            Ok(how) => {
                system_proxy = true;
                log::info(TAG, &format!("system proxy enabled ({how})"));
            }
            Err(e) => log::warn(
                TAG,
                &format!("system proxy not set: {e}. Use `sepehr env`."),
            ),
        }
    }
    #[cfg(target_os = "android")]
    if tun {
        say(tx, Phase::Connecting, "bringing up the TUN interface…");
        let drv =
            android_tun.ok_or_else(|| anyhow!("Android VpnService TUN adapter is not attached"))?;
        drv.start(TUN_MTU)?;
    }

    publish(tx, |s| {
        s.phase = Phase::Connected;
        s.message = "connected".into();
        s.exit_ip = info.ip.clone();
        s.exit_country = info.loc.clone();
        s.colo = info.colo.clone();
        s.ping_ms = info.rtt_ms as f64;
        // the local bridge only (the LAN share of a bridge-less mode is not it)
        s.bridge = bridges
            .first()
            .filter(|_| !no_bridge)
            .map(|b| b.addr.to_string())
            .unwrap_or_default();
        s.lan_share = lan.clone();
        s.tun = tun;
        s.system_proxy = system_proxy;
    });
    log::info(TAG, &format!("connected: exit {} ({})", info.ip, info.loc));
    Ok((
        bridges,
        egress,
        stats,
        uplink_h,
        shim,
        system_proxy,
        stop_uplink,
        tun_params,
    ))
}

/// The SOCKS5 endpoint hev-socks5-tunnel talks to: always the shim.
pub fn tun_relay() -> String {
    format!("127.0.0.1:{SHIM_PORT}")
}

/// Whether the TUN shim and helper nftables must reject QUIC / disable UDP relay
/// (`Mode::Chain` Psiphon and userspace WireGuard `wgstack` both lack UDP ASSOCIATE).
pub fn shim_no_udp(chain: bool, ws_userspace: bool) -> bool {
    chain || ws_userspace
}

/// Where the shim relays non-DNS UDP: Aether itself in Aether-only mode
/// (Psiphon and wgstack cannot carry UDP, so `no_udp` drops it).
pub fn shim_udp_upstream(no_udp: bool, stage1: SocketAddr) -> Option<SocketAddr> {
    (!no_udp).then_some(stage1)
}

// ------------------------------------------------- DNS-aware bypass pump --

/// Does this session need the dynamic direct set (`@dyn_bypass4`)? The Iranian bypass needs it
/// for Iranian names behind a CDN, and so does a user's own `split_direct_domains` list **even
/// when the Iranian bypass is off** (v0.5.7: it used to depend on `bypass_iran` alone).
pub fn bypass_tx_wanted(settings: &Settings) -> bool {
    settings.bypass_iran || !settings.split_direct_domains.is_empty()
}

/// The channel (and its pump task) that injects direct addresses into the kernel set, or `None`
/// when nothing in the settings can produce a direct address.
#[cfg(target_os = "linux")]
pub fn make_bypass_tx(settings: &Settings) -> Option<mpsc::UnboundedSender<BypassMsg>> {
    if !bypass_tx_wanted(settings) {
        return None;
    }
    let (btx, brx) = mpsc::unbounded_channel::<BypassMsg>();
    tokio::spawn(bypass_pump(brx));
    Some(btx)
}

/// Forwards the addresses of Iranian domains (seen by the shim) to the helper's
/// nftables set. Uses its own helper connection; addresses are re-sent only
/// when their 15-minute kernel timeout is about to run out.
#[cfg(target_os = "linux")]
async fn bypass_pump(mut rx: tokio::sync::mpsc::UnboundedReceiver<BypassMsg>) {
    let mut client: Option<ipc::Client> = None;
    let mut seen: HashMap<Ipv4Addr, Instant> = HashMap::new();
    while let Some((ips, ack)) = rx.recv().await {
        let now = Instant::now();
        if seen.len() > 20_000 {
            seen.clear();
        }
        let fresh: Vec<Ipv4Addr> = ips
            .into_iter()
            .filter(|ip| {
                seen.get(ip)
                    .map(|t| now.duration_since(*t) > Duration::from_secs(600))
                    .unwrap_or(true)
            })
            .collect();
        if !fresh.is_empty() {
            if client.is_none() {
                client = ipc::Client::connect_to(std::path::Path::new(ipc::HELPER_SOCKET))
                    .await
                    .ok();
            }
            if let Some(c) = client.as_mut() {
                let list: Vec<String> = fresh.iter().map(|ip| ip.to_string()).collect();
                if c.call(&Request::BypassAdd { ips: list }).await.is_ok() {
                    for ip in fresh {
                        seen.insert(ip, now);
                    }
                } else {
                    client = None;
                }
            }
        }
        let _ = ack.send(());
    }
}

// ----------------------------------------------------- mark capability -----

/// `--mark` needs CAP_NET_ADMIN. Make sure the Aether binary we run has it,
/// asking the helper to `setcap` a user-owned copy if needed.
#[cfg(target_os = "linux")]
async fn ensure_mark_capability(
    helper: &mut ipc::Client,
    bin: std::path::PathBuf,
) -> Result<std::path::PathBuf> {
    if has_net_admin_cap(&bin) {
        return Ok(bin);
    }
    let dir = paths::data_dir().join("bin");
    paths::ensure_dir(&dir)?;
    let copy = dir.join(engine::EXE_NAME);
    // by content: an update can ship a different engine of exactly the same size
    if !same_file_content(&copy, &bin) {
        // a new inode: an engine still running from the old copy would make `copy` fail
        let _ = std::fs::remove_file(&copy);
        std::fs::copy(&bin, &copy)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755))?;
    }
    if !has_net_admin_cap(&copy) {
        helper
            .call(&Request::GrantMarkCap {
                path: copy.display().to_string(),
            })
            .await
            .map_err(|e| anyhow!("could not grant CAP_NET_ADMIN to Aether for --mark: {e}"))?;
    }
    Ok(copy)
}

#[cfg(target_os = "linux")]
fn same_file_content(a: &std::path::Path, b: &std::path::Path) -> bool {
    let len = |p| {
        std::fs::metadata(p)
            .map(|m: std::fs::Metadata| m.len())
            .ok()
    };
    len(a).is_some() && len(a) == len(b) && std::fs::read(a).ok() == std::fs::read(b).ok()
}

/// Read the file capability itself: `getcap` lives in `/usr/sbin`, which is not in a normal
/// user's `PATH` on Debian, so the packaged (already capable) Aether looked incapable.
#[cfg(target_os = "linux")]
fn has_net_admin_cap(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut data = [0u8; 64];
    // SAFETY: NUL-terminated strings and a buffer of the stated length.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"security.capability".as_ptr(),
            data.as_mut_ptr().cast(),
            data.len(),
        )
    };
    n > 0 && cap_data_has_net_admin(&data[..(n as usize).min(data.len())])
}

/// `struct vfs_cap_data`: magic/flags, then the low permitted set (bit 12 = CAP_NET_ADMIN).
#[cfg(target_os = "linux")]
fn cap_data_has_net_admin(data: &[u8]) -> bool {
    let word = |i: usize| {
        data.get(i..i + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    matches!((word(0), word(4)), (Some(flags), Some(permitted))
        if flags & 1 == 1 && permitted & (1 << 12) != 0)
}

// ------------------------------------------------------------ stage 1 -----

fn udp_probe() -> bool {
    use std::net::UdpSocket;
    let Ok(s) = UdpSocket::bind("0.0.0.0:0") else {
        return true;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(1200)));
    let q = crate::dns::build_query(0x5E0A, "cloudflare.com", crate::dns::TYPE_A);
    if s.send_to(&q, "1.1.1.1:53").is_err() {
        return false;
    }
    let mut b = [0u8; 512];
    s.recv_from(&mut b).is_ok()
}

/// Probes whether UDP/443 (QUIC) receives any response (RFC 9000 Version Negotiation
/// from Cloudflare edge when an unsupported version `0x0a0a0a0a` is sent).
fn quic_probe() -> Option<bool> {
    use std::net::UdpSocket;
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(1200)));
    // Minimal 1200-byte QUIC Initial long header with reserved version (triggers Version Negotiation).
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xc0; // Long header, fixed bit set
    pkt[1..5].copy_from_slice(&[0x0a, 0x0a, 0x0a, 0x0a]);
    pkt[5] = 8; // DCID len
    pkt[6..14].copy_from_slice(&[0x5e, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    pkt[14] = 0; // SCID len
    if s.send_to(&pkt, "162.159.192.1:443").is_err() {
        return Some(false);
    }
    let mut b = [0u8; 256];
    match s.recv_from(&mut b) {
        Ok((n, _)) if n >= 7 && (b[0] & 0x80) != 0 => Some(true),
        _ => Some(false),
    }
}

fn free_loopback_port(preferred: u16) -> u16 {
    if std::net::TcpListener::bind(("127.0.0.1", preferred)).is_ok() {
        return preferred;
    }
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(preferred)
}

/// Mode-aware connect line for the Windscribe stage: distinguishes Stage 2 direct
/// (`stage 2: Windscribe (direct, WireGuard)…`) from Stage 2 through Aether
/// (`stage 2: Windscribe (WireGuard through Aether)…`) and single-engine Windscribe.
pub fn windscribe_stage_text(mode: Mode, protocol: &str, through_aether: bool) -> String {
    let name = match crate::wsproto::Protocol::parse(protocol) {
        crate::wsproto::Protocol::WireGuard => "WireGuard",
        crate::wsproto::Protocol::Ikev2 => "IKEv2",
        crate::wsproto::Protocol::Auto => "Auto",
    };
    if mode == Mode::AetherWindscribe {
        if through_aether {
            "stage 2: Windscribe (WireGuard through Aether)…".into()
        } else {
            format!("stage 2: Windscribe (direct, {name})…")
        }
    } else if through_aether {
        "stage 2: Windscribe (WireGuard through Aether)…".into()
    } else {
        format!("connecting to Windscribe ({name})…")
    }
}

/// Kept for compatibility with callers without [`Mode`].
pub fn windscribe_connect_text(protocol: &str, through_aether: bool) -> String {
    windscribe_stage_text(
        if through_aether {
            Mode::AetherWindscribe
        } else {
            Mode::Windscribe
        },
        protocol,
        through_aether,
    )
}

fn race_ports(i: usize) -> u16 {
    RACE_BASE_PORT + i as u16
}

/// Race lanes share the base `aether-race.toml`; the engine derives a separate
/// identity file per protocol from it (`aether-race.toml` for WireGuard,
/// `aether-race-masque.toml` for MASQUE), none of which is the session's
/// `aether.toml`. A raced lane can therefore never collide with the session
/// (the `connect-ip status 400` trap of reusing one identity too fast).
fn identity_for(_t: &Tactic, race: bool) -> String {
    if race {
        "aether-race.toml".into()
    } else {
        "aether.toml".into()
    }
}

fn spec_for(
    t: &Tactic,
    bin: &std::path::Path,
    port: u16,
    race: bool,
    mark: Option<u32>,
    settings: &Settings,
) -> EngineSpec {
    EngineSpec {
        bin: bin.to_path_buf(),
        tactic: t.clone(),
        port,
        identity: identity_for(t, race),
        mark,
        manual_ech: settings.ech.clone(),
        scan: if race { "turbo" } else { "balanced" },
        extra_args: vec![],
        extra_env: vec![],
    }
}

/// Run one candidate to readiness. Learns from its failure.
async fn try_engine(
    spec: EngineSpec,
    knowledge: &mut Knowledge,
    mem: &mut Memory,
    net: &str,
    tx: &watch::Sender<Status>,
) -> Result<Engine, Failure> {
    let t = spec.tactic.clone();
    say(tx, Phase::Connecting, &format!("stage 1: trying {}", t.id));
    let mut e = Engine::spawn(spec).await.map_err(|er| Failure {
        reason: er.to_string(),
        died: true,
        alive_ms: 0,
        signals: 0,
        has_fatal: true,
        abandoned: false,
    })?;
    let k = *knowledge;
    let t2 = t.clone();
    let r = e
        .wait_ready(Duration::from_millis(t.budget_ms), move |ms, serving| {
            plan::should_abandon(&t2, &k, ms, serving)
        })
        .await;
    match r {
        Ok(()) => Ok(e),
        Err(f) => {
            let verdict = plan::diagnose(
                f.signals,
                f.died,
                f.alive_ms,
                plan::rides_udp(&t),
                f.has_fatal,
            );
            log::warn(
                TAG,
                &format!(
                    "{} failed: {} → {:?} [{}]",
                    t.id,
                    f.reason,
                    verdict,
                    crate::signals::names(f.signals).join(",")
                ),
            );
            *knowledge = knowledge.learn(verdict);
            mem.record_failure(net, &plan::memory_key(&t));
            e.stop().await;
            Err(f)
        }
    }
}

async fn bring_up_stage1(
    settings: &Settings,
    bin: &std::path::Path,
    tun: bool,
    held: bool,
    tx: &watch::Sender<Status>,
) -> Result<(Engine, Tactic, engine::GateInfo)> {
    let deadline = Instant::now() + STAGE1_DEADLINE;
    let quarantined = engine::quarantine_damaged_identities(&paths::aether_dir());
    if !quarantined.is_empty() {
        log::warn(
            TAG,
            &format!(
                "quarantined {} damaged Aether identity file(s)",
                quarantined.len()
            ),
        );
    }
    let mut mem = Memory::load();
    let net = memory::network_key();
    let (udp_res, quic_res) = tokio::join!(
        tokio::task::spawn_blocking(move || held || udp_probe()),
        tokio::task::spawn_blocking(move || if held { None } else { quic_probe() })
    );
    let udp_ok = udp_res.unwrap_or(true);
    let quic_ok = quic_res.ok().flatten();
    let mut knowledge = Knowledge::initial(udp_ok, quic_ok);
    if settings.fragment {
        knowledge.tls_strikes = 1;
    }
    let dpi = if udp_ok && quic_ok != Some(false) {
        Dpi::Open
    } else {
        Dpi::UdpThrottled
    };
    let ctx = Context {
        dpi,
        quic: quic_ok,
        prefer_tcp: !udp_ok || quic_ok == Some(false),
    };
    let lanes = plan::plan(ctx, mem.entry(&net), memory::now_secs());
    log::info(
        TAG,
        &format!(
            "network {net}: udp {} quic {} — {}",
            if udp_ok { "ok" } else { "silent" },
            match quic_ok {
                Some(true) => "ok",
                Some(false) => "silent",
                None => "unknown",
            },
            knowledge.describe()
        ),
    );
    let mut queues: Vec<VecDeque<Tactic>> = lanes.into_iter().map(|l| l.tactics.into()).collect();
    #[cfg(target_os = "linux")]
    let mark = if tun { Some(FWMARK) } else { None };
    #[cfg(not(target_os = "linux"))]
    let mark = {
        let _ = tun;
        None
    };
    let mut last_err = String::from("no tactic worked");

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        for q in queues.iter_mut() {
            let v = plan::adapt(q.drain(..).collect(), &knowledge);
            *q = v.into();
        }
        // remember which queue each candidate came from: a race that was cut short gives the
        // unfinished ones back
        let mut from_queue: Vec<usize> = vec![];
        let mut cands: Vec<Tactic> = vec![];
        for (i, q) in queues.iter_mut().enumerate() {
            if let Some(t) = q.pop_front() {
                from_queue.push(i);
                cands.push(t);
                if !settings.race {
                    break;
                }
            }
        }
        if cands.is_empty() {
            break;
        }

        let raced = cands.len() > 1;
        let proven = mem
            .entry(&net)
            .filter(|e| e.proven(memory::now_secs()))
            .and_then(|e| e.tactic_id.clone());
        let mut cut_short = false;
        let mut unmeasured = false;
        let candidates: Vec<(Tactic, Option<Engine>)> = if raced {
            let outcome = race(
                &cands,
                proven.as_deref(),
                bin,
                mark,
                settings,
                &mut knowledge,
                &mut mem,
                &net,
                tx,
                remaining,
            )
            .await;
            cut_short = outcome.cut_short;
            unmeasured = outcome.unmeasured;
            let winners = outcome.winners;
            if winners.is_empty() {
                last_err = "every raced lane failed".into();
                mem.save();
                continue;
            }
            winners.into_iter().map(|(t, e)| (t, Some(e))).collect()
        } else {
            vec![(cands[0].clone(), None)]
        };

        // Try ranked candidates in order, keeping runner-ups alive until one passes `connection_gate()`.
        let mut chosen: Option<(Engine, Tactic, engine::GateInfo)> = None;
        let mut iter = candidates.into_iter();
        for (cand, kept) in iter.by_ref() {
            let ready = match kept {
                Some(e) => Ok(e),
                None => {
                    let port = free_loopback_port(STAGE1_PORT);
                    let spec = spec_for(&cand, bin, port, false, mark, settings);
                    try_engine(spec, &mut knowledge, &mut mem, &net, tx)
                        .await
                        .map_err(|f| f.reason)
                }
            };
            match ready {
                Ok(mut e) => match engine::connection_gate(e.addr(), gate_budget(unmeasured)).await
                {
                    Ok(info) => {
                        log::info(
                            TAG,
                            &format!("stage 1 up via {} (exit {})", cand.id, info.loc),
                        );
                        mem.record_success(&net, &plan::memory_key(&cand));
                        mem.save();
                        publish(tx, |s| s.knowledge = knowledge.describe());
                        chosen = Some((e, cand, info));
                        break;
                    }
                    Err(er) => {
                        last_err = format!("{} served but carried no traffic: {er:#}", cand.id);
                        log::warn(TAG, &last_err);
                        mem.record_failure(&net, &plan::memory_key(&cand));
                        e.stop().await;
                    }
                },
                Err(reason) => last_err = reason,
            }
        }
        // Stop any remaining runner-up engines now that a winner passed (or all failed).
        for (_, kept) in iter {
            if let Some(mut e) = kept {
                e.stop().await;
            }
        }
        if let Some(hit) = chosen {
            if raced {
                engine::adopt_race_gateways(&paths::aether_dir());
            }
            return Ok(hit);
        }
        // the proven lane let us down: its rival was stopped early, not beaten, so it
        // still gets its turn
        if cut_short {
            let now = memory::now_secs();
            for (t, q) in cands.iter().zip(&from_queue) {
                let failed = mem
                    .entry(&net)
                    .is_some_and(|e| e.failed(&plan::memory_key(t), now));
                if !failed {
                    queues[*q].push_front(t.clone());
                }
            }
        }
        mem.save();
    }
    mem.save();
    bail!("Aether could not establish a tunnel: {last_err}")
}

/// Tactic that last worked in [`bring_up_special`], tried first on reconnect.
static LAST_SPECIAL: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

/// Longer than the 300 s Aether gives its `--thorough` sweep.
const DEEP_SCAN_BUDGET: Duration = Duration::from_secs(330);

/// Exit country of the handshake helper when the user picked none.
const HANDSHAKE_REGION: &str = "DE";

/// Stage 1 of the emergency switch and of a bridge server: one candidate at a
/// time, never abandoned early, with patient budgets.
/// Send the engine through the bridge server's loopback port. Through the environment, not
/// `--upstream`: the port's login must stay off the command line.
fn via_bridge(spec: &mut EngineSpec, url: Option<&str>) {
    if let Some(url) = url {
        spec.extra_env.push(("AETHER_UPSTREAM", url.to_string()));
    }
}

async fn bring_up_special(
    settings: &Settings,
    bin: &std::path::Path,
    tun: bool,
    upstream: Option<String>,
    tx: &watch::Sender<Status>,
) -> Result<(Engine, Tactic, engine::GateInfo)> {
    let emergency = settings.emergency;
    let _ = engine::quarantine_damaged_identities(&paths::aether_dir());
    let psiphon = emergency
        .then(|| paths::find_binary(psiphon::EXE_NAME))
        .flatten();
    // Psiphon's own sockets carry no fwmark: alone it may not sit under a
    // desktop TUN, and with a Windscribe or Psiphon stage on top it is useless.
    let psiphon_alone = settings.mode == Mode::Aether && (!tun || cfg!(target_os = "android"));
    let mut list = plan::special_tactics(emergency, upstream.is_some(), psiphon.is_some());
    list.retain(|t| t.id != plan::PSIPHON_DIRECT || psiphon_alone);
    let last = *LAST_SPECIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(i) = list.iter().position(|t| Some(t.id) == last) {
        let t = list.remove(i);
        list.insert(0, t);
    }
    let mut env: Vec<(&'static str, String)> = Vec::new();
    if let Some(p) = &psiphon {
        paths::ensure_dir(&paths::aether_dir())?;
        let cfg = paths::aether_dir().join("psiphon-emergency.json");
        paths::write_private(&cfg, br#"{"QUICNoiseProfile":"gfw"}"#)?;
        env.push(("AETHER_PSIPHON_BIN", p.display().to_string()));
        env.push(("AETHER_PSIPHON_CONFIG", cfg.display().to_string()));
    }
    let region = if settings.region.is_empty() {
        HANDSHAKE_REGION.to_string()
    } else {
        settings.region.clone()
    };
    #[cfg(target_os = "linux")]
    let mark = tun.then_some(FWMARK);
    #[cfg(not(target_os = "linux"))]
    let mark = None;
    let mut mem = Memory::load();
    let net = memory::network_key();
    let mut knowledge = Knowledge::initial(upstream.is_none(), None);
    let mut last_err = String::from("no tactic worked");
    // Emergency only: when the whole chain failed, the TCP carriers get one more
    // turn with a full sweep of the gateway ranges (Aether allows it 300 s).
    let deep: Vec<(Tactic, bool)> = list
        .iter()
        .filter(|t| {
            emergency && t.h2 && t.protocol != plan::Proto::Mim && t.id != plan::PSIPHON_DIRECT
        })
        .map(|t| (t.clone(), true))
        .collect();
    for (cand, sweep) in list.into_iter().map(|t| (t, false)).chain(deep) {
        let port = free_loopback_port(STAGE1_PORT);
        let mut spec = spec_for(&cand, bin, port, false, mark, settings);
        if sweep {
            spec.scan = "thorough";
        }
        if cand.id == plan::MASQUE_VIA {
            spec.extra_args
                .extend(["--handshake-via".into(), region.clone()]);
        }
        spec.extra_env = env.clone();
        via_bridge(&mut spec, upstream.as_deref());
        say(
            tx,
            Phase::Connecting,
            &format!("stage 1: trying {}", cand.id),
        );
        let mut e = match Engine::spawn(spec).await {
            Ok(e) => e,
            Err(er) => {
                last_err = er.to_string();
                continue;
            }
        };
        let budget = if sweep {
            DEEP_SCAN_BUDGET
        } else {
            Duration::from_millis(cand.budget_ms)
        };
        if let Err(f) = e.wait_ready(budget, |_, _| false).await {
            last_err = f.reason;
            log::warn(TAG, &format!("{} failed: {last_err}", cand.id));
            e.stop().await;
            continue;
        }
        match engine::connection_gate(e.addr(), Duration::from_secs(30)).await {
            Ok(info) => {
                log::info(
                    TAG,
                    &format!("stage 1 up via {} (exit {})", cand.id, info.loc),
                );
                *LAST_SPECIAL.lock().unwrap_or_else(|e| e.into_inner()) = Some(cand.id);
                mem.record_success(&net, &plan::memory_key(&cand));
                mem.save();
                knowledge.tls_strikes = 0;
                publish(tx, |s| s.knowledge = knowledge.describe());
                return Ok((e, cand, info));
            }
            Err(er) => {
                last_err = format!("{} served but carried no traffic: {er:#}", cand.id);
                log::warn(TAG, &last_err);
                e.stop().await;
            }
        }
    }
    bail!("Aether could not establish a tunnel: {last_err}")
}

/// Gate budget of a raced lane. One that was not measured first has not proven that it carries
/// anything, so a dead one must not cost the full 20 s.
fn gate_budget(unmeasured: bool) -> Duration {
    Duration::from_secs(if unmeasured { 10 } else { 20 })
}

/// How long the race still waits for rivals once a lane is ready: not at all when that lane is
/// the one this network already proved, else 2.5–3.5 s.
fn rival_window(ready: &Tactic, proven: Option<&str>, elapsed_ms: u64) -> Duration {
    if proven == Some(plan::memory_key(ready).as_str()) {
        Duration::ZERO
    } else {
        Duration::from_millis(
            (elapsed_ms / 4).clamp(plan::QUALITY_WINDOW_MIN_MS, plan::QUALITY_WINDOW_MAX_MS),
        )
    }
}

struct RaceOutcome {
    /// Working lanes, best first.
    winners: Vec<(Tactic, Engine)>,
    /// The proven lane was ready and the others were stopped without waiting for them.
    cut_short: bool,
    /// There was only one ready lane, so no quality measurement ran.
    unmeasured: bool,
}

/// Fair parallel race: all candidates start together on identities of their
/// own; after the first is ready the others get a [`rival_window`]; returns
/// all working lanes ranked best-first so the caller can keep runner-ups alive
/// until one passes `connection_gate()`.
async fn race(
    cands: &[Tactic],
    proven: Option<&str>,
    bin: &std::path::Path,
    mark: Option<u32>,
    settings: &Settings,
    knowledge: &mut Knowledge,
    mem: &mut Memory,
    net: &str,
    tx: &watch::Sender<Status>,
    max_wait: Duration,
) -> RaceOutcome {
    say(
        tx,
        Phase::Connecting,
        &format!(
            "stage 1: racing {}",
            cands.iter().map(|c| c.id).collect::<Vec<_>>().join(" vs ")
        ),
    );
    struct Lane {
        t: Tactic,
        e: Option<Engine>,
        ready_at: Option<Instant>,
        failed: Option<Failure>,
    }
    let start = Instant::now();
    let mut lanes: Vec<Lane> = vec![];
    for (i, t) in cands.iter().enumerate() {
        procguard::reclaim_port(race_ports(i), &[engine::EXE_NAME]);
        let port = free_loopback_port(race_ports(i));
        let spec = spec_for(t, bin, port, true, mark, settings);
        match Engine::spawn(spec).await {
            Ok(e) => lanes.push(Lane {
                t: t.clone(),
                e: Some(e),
                ready_at: None,
                failed: None,
            }),
            Err(er) => lanes.push(Lane {
                t: t.clone(),
                e: None,
                ready_at: None,
                failed: Some(Failure {
                    reason: er.to_string(),
                    died: true,
                    alive_ms: 0,
                    signals: 0,
                    has_fatal: true,
                    abandoned: false,
                }),
            }),
        }
    }
    let raw_budget = cands.iter().map(|c| c.budget_ms).max().unwrap_or(20_000);
    let budget = Duration::from_millis(raw_budget + 2_000).min(max_wait);
    let mut window_end: Option<Instant> = None;
    let mut cut_short = false;
    loop {
        let mut pending = false;
        let mut probe_set = tokio::task::JoinSet::new();
        for (i, l) in lanes.iter_mut().enumerate() {
            if l.ready_at.is_some() || l.failed.is_some() {
                continue;
            }
            let Some(e) = l.e.as_mut() else { continue };
            let elapsed = e.alive_ms();
            if !e.is_alive() {
                // Brief wait for stderr drain thread to deliver fatal line & signals.
                for _ in 0..4 {
                    if e.ready.fatal_line().is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                let fatal = e.ready.fatal_line();
                l.failed = Some(Failure {
                    reason: fatal.clone().unwrap_or_else(|| "exited".into()),
                    died: true,
                    alive_ms: elapsed,
                    signals: e.ready.signals(),
                    has_fatal: fatal.is_some(),
                    abandoned: false,
                });
                continue;
            }
            if e.ready.is_serving() {
                let addr = e.addr();
                probe_set.spawn(async move {
                    (
                        i,
                        elapsed,
                        crate::socks::greeting_ok(addr, Duration::from_millis(800)).await,
                    )
                });
                pending = true;
                continue;
            }
            if plan::should_abandon(&l.t, knowledge, elapsed, e.ready.is_serving())
                || elapsed > l.t.budget_ms
            {
                l.failed = Some(Failure {
                    reason: "abandoned".into(),
                    died: false,
                    alive_ms: elapsed,
                    signals: e.ready.signals(),
                    has_fatal: false,
                    abandoned: true,
                });
                continue;
            }
            pending = true;
        }
        while let Some(res) = probe_set.join_next().await {
            if let Ok((i, elapsed, true)) = res {
                lanes[i].ready_at = Some(Instant::now());
                let w = rival_window(&lanes[i].t, proven, elapsed);
                if w.is_zero() {
                    cut_short = true;
                }
                let end = Instant::now() + w;
                window_end = Some(window_end.map_or(end, |old| old.min(end)));
            }
        }
        let still_pending = lanes
            .iter()
            .any(|l| l.ready_at.is_none() && l.failed.is_none() && l.e.is_some());
        let all_done = !pending || !still_pending;
        let window_over = window_end.map(|w| Instant::now() >= w).unwrap_or(false);
        if all_done || window_over || start.elapsed() > budget {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // learn from the losers/failures
    for l in lanes.iter_mut() {
        if l.ready_at.is_none() && l.failed.is_none() {
            log::info(
                TAG,
                &format!("race: {} was still scanning when the window closed", l.t.id),
            );
            continue;
        }
        if l.ready_at.is_none() {
            let (sig, died, alive, fatal) = match (&l.failed, l.e.as_ref()) {
                (Some(f), _) => (f.signals, f.died, f.alive_ms, f.has_fatal),
                (None, Some(e)) => (e.ready.signals(), false, e.alive_ms(), false),
                _ => (0, true, 0, false),
            };
            let v = plan::diagnose(sig, died, alive, plan::rides_udp(&l.t), fatal);
            *knowledge = knowledge.learn(v);
            mem.record_failure(net, &plan::memory_key(&l.t));
            log::info(TAG, &format!("race: {} did not make it ({:?})", l.t.id, v));
        }
    }

    // Measuring only serves to order two or more lanes: a single ready one goes straight to the
    // connection gate (which proves it carries traffic), saving the probes and the test download.
    let ready = lanes.iter().filter(|l| l.ready_at.is_some()).count();
    if ready == 1 {
        let mut winners = vec![];
        for l in lanes {
            let Some(mut e) = l.e else { continue };
            if l.ready_at.is_some() {
                winners.push((l.t, e));
            } else {
                e.stop().await;
            }
        }
        return RaceOutcome {
            winners,
            cut_short,
            unmeasured: true,
        };
    }

    // measure the ready lanes at the same time
    let mut set = tokio::task::JoinSet::new();
    for (i, l) in lanes.iter().enumerate() {
        if l.ready_at.is_some() {
            if let Some(e) = &l.e {
                let addr = e.addr();
                set.spawn(async move {
                    (
                        i,
                        engine::measure_quality(
                            addr,
                            Duration::from_millis(plan::QUALITY_WINDOW_MS),
                        )
                        .await,
                    )
                });
            }
        }
    }
    let mut measured: Vec<(Tactic, Option<Quality>)> = vec![];
    let mut qs: Vec<(usize, Option<Quality>)> = vec![];
    while let Some(r) = set.join_next().await {
        if let Ok(x) = r {
            qs.push(x);
        }
    }
    for (i, q) in qs {
        log::info(TAG, &format!("race: {} → {:?}", lanes[i].t.id, q));
        measured.push((lanes[i].t.clone(), q));
    }
    let ranked = plan::rank(measured.into_iter().filter(|(_, q)| q.is_some()).collect());
    // Stop lanes that didn't rank; return all ranked engines in priority order.
    let mut out: Vec<(Tactic, Engine)> = Vec::new();
    let mut slots: Vec<Option<(Tactic, Engine)>> = lanes
        .into_iter()
        .filter_map(|l| l.e.map(|e| (l.t, e)))
        .map(Some)
        .collect();
    for w in ranked {
        if let Some(slot) = slots
            .iter_mut()
            .find(|s| s.as_ref().is_some_and(|(t, _)| t.id == w.id))
        {
            if let Some(pair) = slot.take() {
                out.push(pair);
            }
        }
    }
    for leftover in slots.into_iter().flatten() {
        let mut e = leftover.1;
        e.stop().await;
    }
    RaceOutcome {
        winners: out,
        cut_short,
        unmeasured: false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_bridge_login_reaches_the_engine_through_the_environment_only() {
        let t = plan::special_tactics(false, true, false).remove(0);
        let mut spec = spec_for(
            &t,
            std::path::Path::new("aether"),
            1819,
            false,
            None,
            &Settings::default(),
        );
        via_bridge(&mut spec, Some("socks5://sepehr:s3cret@127.0.0.1:9"));
        assert!(spec.args().iter().all(|a| !a.contains("s3cret")));
        assert!(spec
            .extra_env
            .iter()
            .any(|(k, v)| *k == "AETHER_UPSTREAM" && v.contains("s3cret")));
    }

    #[test]
    fn a_proven_lane_ends_the_race_and_others_keep_the_quality_window() {
        let t = plan::tactics(
            plan::Family::Masque,
            plan::Context {
                dpi: plan::Dpi::Open,
                quic: Some(true),
                prefer_tcp: false,
            },
        )
        .remove(0);
        let key = plan::memory_key(&t);
        assert!(rival_window(&t, Some(&key), 8_000).is_zero());
        for proven in [None, Some("something-else:off")] {
            let w = rival_window(&t, proven, 8_000);
            assert!(w.as_millis() >= u128::from(plan::QUALITY_WINDOW_MIN_MS));
            assert!(w.as_millis() <= u128::from(plan::QUALITY_WINDOW_MAX_MS));
        }
        assert!(gate_budget(true) < gate_budget(false));
    }

    #[test]
    fn dns_passes_a_hold_only_when_needed_or_after_repeated_failures() {
        assert!(!hold_allows_dns(false, 0));
        assert!(!hold_allows_dns(false, 1));
        assert!(hold_allows_dns(false, HOLD_DNS_AFTER));
        assert!(hold_allows_dns(true, 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn file_capability_and_engine_copy_checks() {
        let cap = |flags: u32, permitted: u32| {
            let mut d = [0u8; 20];
            d[..4].copy_from_slice(&flags.to_le_bytes());
            d[4..8].copy_from_slice(&permitted.to_le_bytes());
            d
        };
        assert!(super::cap_data_has_net_admin(&cap(0x0200_0001, 1 << 12)));
        assert!(!super::cap_data_has_net_admin(&cap(0x0200_0001, 1 << 13)));
        assert!(!super::cap_data_has_net_admin(&cap(0x0200_0000, 1 << 12)));
        assert!(!super::cap_data_has_net_admin(&[1, 0, 0]));
        let dir = std::env::temp_dir().join(format!("sepehr-same-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::write(&a, b"v1").unwrap();
        std::fs::write(&b, b"v2").unwrap();
        assert!(!super::same_file_content(&a, &b), "same size, other engine");
        std::fs::write(&b, b"v1").unwrap();
        assert!(super::same_file_content(&a, &b));
        assert!(!super::same_file_content(&dir.join("x"), &dir.join("y")));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_windscribe_log_line_names_the_chosen_protocol() {
        assert_eq!(
            super::windscribe_connect_text("wireguard", false),
            "connecting to Windscribe (WireGuard)…"
        );
        assert_eq!(
            super::windscribe_connect_text("ikev2", false),
            "connecting to Windscribe (IKEv2)…"
        );
        assert_eq!(
            super::windscribe_connect_text("auto", false),
            "connecting to Windscribe (Auto)…"
        );
        assert_eq!(
            super::windscribe_connect_text("ikev2", true),
            "stage 2: Windscribe (WireGuard through Aether)…"
        );
        assert_eq!(
            super::windscribe_stage_text(crate::config::Mode::AetherWindscribe, "wireguard", false),
            "stage 2: Windscribe (direct, WireGuard)…"
        );
        assert_eq!(
            super::windscribe_stage_text(crate::config::Mode::AetherWindscribe, "ikev2", true),
            "stage 2: Windscribe (WireGuard through Aether)…"
        );
        assert!(super::shim_no_udp(false, true));
        assert!(super::shim_no_udp(true, false));
        assert!(!super::shim_no_udp(false, false));
    }

    #[test]
    fn tun_health_detects_a_dead_relay_or_lost_tun() {
        use serde_json::json;
        assert!(
            super::tun_health_verdict(Some(&json!({"tun": true, "relay_alive": true}))).is_ok()
        );
        assert!(
            super::tun_health_verdict(Some(&json!({"tun": true, "relay_alive": false}))).is_err()
        );
        assert!(
            super::tun_health_verdict(Some(&json!({"tun": false, "relay_alive": false}))).is_err()
        );
        assert!(super::tun_health_verdict(None).is_err());
    }

    #[test]
    fn the_ike_sa_verdict_comes_from_the_helper_status() {
        use super::ike_sa_down;
        use serde_json::json;
        let st = |sa: serde_json::Value| json!({"tun": true, "relay_alive": true, "wg": true, "wg_handshake_age": 0, "ike": true, "ike_sa": sa});
        assert_eq!(ike_sa_down(Some(&st(json!("established")))), Some(false));
        assert_eq!(ike_sa_down(Some(&st(json!("down")))), Some(true));
        // no verdict: swanctl missing, a word we do not know, no field
        assert_eq!(ike_sa_down(Some(&st(json!("unknown")))), None);
        assert_eq!(ike_sa_down(Some(&st(json!("weird")))), None);
        assert_eq!(ike_sa_down(Some(&st(json!(null)))), None);
        // WireGuard / hev (`ike: false`) and an old helper (no field) are judged by the handshake
        assert_eq!(
            ike_sa_down(Some(&json!({"tun": true, "ike": false, "ike_sa": null}))),
            None
        );
        assert_eq!(
            ike_sa_down(Some(&json!({"tun": true, "relay_alive": true}))),
            None
        );
        assert_eq!(ike_sa_down(None), None);
        // one dead report may be a rekey; the second in a row reconnects
        const { assert!(super::IKE_DOWN_LIMIT >= 2) };
    }

    #[test]
    fn hot_switch_moves_the_udp_relay_with_the_mode() {
        let s1: std::net::SocketAddr = "127.0.0.1:1819".parse().unwrap();
        // chain: Psiphon has no UDP -> relay off; Aether-only: relay on (QUIC passes)
        assert_eq!(super::shim_udp_upstream(true, s1), None);
        assert_eq!(super::shim_udp_upstream(false, s1), Some(s1));
        let eg = std::sync::Arc::new(std::sync::RwLock::new(s1));
        let shim = crate::tunshim::Shim::build(
            eg,
            std::sync::Arc::new(crate::routes::RouteIndex::load(false, false)),
            true,
            Some(s1),
            None,
        );
        assert_eq!(shim.udp_upstream(), Some(s1));
        shim.set_udp_upstream(None);
        assert_eq!(shim.udp_upstream(), None);
        shim.set_udp_upstream(Some(s1));
        assert_eq!(shim.udp_upstream(), Some(s1));
    }

    use super::*;

    #[test]
    fn race_identity_is_never_the_session_identity() {
        let w = &plan::tactics(plan::Family::Warp, Context::new(Dpi::Open))[0];
        let m = &plan::tactics(plan::Family::Masque, Context::new(Dpi::Open))[0];
        assert_eq!(
            identity_for(w, true),
            identity_for(m, true),
            "same base, the engine derives per-protocol files"
        );
        assert!(identity_for(w, true).starts_with("aether-race"));
        assert_ne!(identity_for(w, true), identity_for(w, false));
        assert_eq!(identity_for(w, false), "aether.toml");
        assert_ne!(race_ports(0), race_ports(1));
    }

    #[test]
    fn race_never_uses_the_main_port() {
        for i in 0..4 {
            assert_ne!(race_ports(i), STAGE1_PORT);
        }
    }

    #[test]
    fn aether_only_tun_goes_through_the_shim_so_dns_cannot_black_hole() {
        // regression for v0.1.0: relay was STAGE1_PORT, so 198.18.0.2:53 never got an answer
        assert_eq!(tun_relay(), format!("127.0.0.1:{SHIM_PORT}"));
        let stage1: SocketAddr = ([127, 0, 0, 1], STAGE1_PORT).into();
        assert_eq!(shim_udp_upstream(false, stage1), Some(stage1));
        assert_eq!(shim_udp_upstream(true, stage1), None);
    }

    #[test]
    fn status_from_an_older_session_still_parses() {
        let s: Status = serde_json::from_str(r#"{"phase":"connected","message":"x"}"#).unwrap();
        assert_eq!(s.phase, Phase::Connected);
        assert!(!s.attached && s.dns_answered == 0);
    }

    #[test]
    fn status_serializes_lowercase_phase() {
        let s = Status {
            phase: Phase::Connected,
            ..Default::default()
        };
        assert!(serde_json::to_string(&s)
            .unwrap()
            .contains("\"phase\":\"connected\""));
    }

    #[test]
    fn live_switch_between_aether_and_aether_windscribe_never_restarts_stage_1() {
        use SwitchKind::*;
        assert_eq!(
            switch_kind(Mode::Aether, Mode::AetherWindscribe),
            Hot("to_windscribe")
        );
        assert_eq!(
            switch_kind(Mode::AetherWindscribe, Mode::Aether),
            Hot("to_aether")
        );
        assert_eq!(switch_kind(Mode::Aether, Mode::Chain), Hot("to_chain"));
        assert_eq!(switch_kind(Mode::Chain, Mode::Aether), Hot("to_aether"));
        assert_eq!(switch_kind(Mode::Chain, Mode::Chain), Same);
        // Windscribe alone has no Aether, and chain <-> windscribe changes stage 2 kind: reconnect
        for (a, b) in [
            (Mode::Aether, Mode::Windscribe),
            (Mode::Windscribe, Mode::Aether),
            (Mode::Windscribe, Mode::AetherWindscribe),
            (Mode::AetherWindscribe, Mode::Windscribe),
            (Mode::Chain, Mode::AetherWindscribe),
            (Mode::AetherWindscribe, Mode::Chain),
        ] {
            assert_eq!(switch_kind(a, b), Restart, "{a:?} -> {b:?}");
        }
    }

    #[test]
    fn a_failed_switch_keeps_aether_unless_the_tun_could_not_be_restored() {
        let soft: SwitchFail = anyhow!("gate failed").into();
        assert!(!soft.restart, "rollback leaves the previous mode running");
        let hard = SwitchFail {
            err: anyhow!("no TUN"),
            restart: true,
        };
        assert!(hard.restart);
    }

    fn settings(iran: bool, direct: &[&str]) -> Settings {
        Settings {
            bypass_iran: iran,
            split_direct_domains: direct.iter().map(|d| d.to_string()).collect(),
            ..Settings::default()
        }
    }

    #[test]
    fn bypass_tx_is_wanted_by_iran_bypass_or_by_own_direct_domains() {
        assert!(bypass_tx_wanted(&settings(true, &[])));
        assert!(bypass_tx_wanted(&settings(true, &["a.example.net"])));
        // v0.5.7: Iran bypass OFF but the user's own direct domains present -> still on
        assert!(bypass_tx_wanted(&settings(false, &["office.example.net"])));
        // nothing to send direct -> no channel
        assert!(!bypass_tx_wanted(&settings(false, &[])));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bypass_channel_exists_exactly_when_wanted() {
        assert!(make_bypass_tx(&settings(true, &[])).is_some());
        assert!(make_bypass_tx(&settings(false, &["office.example.net"])).is_some());
        assert!(make_bypass_tx(&settings(false, &[])).is_none());
    }

    #[test]
    fn v061_keep_direct_adds_endpoint_ip_when_userspace_windscribe_is_direct() {
        let ip = Ipv4Addr::new(185, 1, 2, 3);
        assert_eq!(keep_direct_for_ws(ip, true, false), vec!["185.1.2.3/32"]);
        assert!(keep_direct_for_ws(ip, true, true).is_empty());
        assert!(keep_direct_for_ws(ip, false, false).is_empty());
        assert!(keep_direct_for_ws(ip, false, true).is_empty());
    }

    #[test]
    fn session_switch_triggers_on_quota_status2_and_error_1700() {
        use crate::windscribe::{SessionInfo, Stored, WsError};
        use crate::wsaccounts::{id_for, Account, Kind, Vault};

        let make_acc = |hash: &str, status: i64, used: i64, max: i64| Account {
            id: id_for(hash),
            kind: Kind::Hashed,
            stored: Stored {
                auth_hash: hash.into(),
                username: "u".into(),
                info: SessionInfo {
                    status,
                    traffic_used: used,
                    traffic_max: max,
                    ..Default::default()
                },
                ..Default::default()
            },
            invalid: false,
            exhausted_at: 0,
        };

        let active = make_acc("aaaaaaaaaaaaaaaaaaaa", 1, 0, 10 << 30);
        let backup = make_acc("bbbbbbbbbbbbbbbbbbbb", 1, 0, 10 << 30);
        let vault = Vault {
            active: active.id.clone(),
            accounts: vec![active.clone(), backup],
        };

        // status = 2 (expired/banned) triggers switch
        let mut st2 = active.stored.clone();
        st2.info.status = 2;
        assert!(session_check_needs_switch(&Ok(st2), &vault));

        // errorCode 1700 / Disabled triggers switch
        assert!(session_check_needs_switch(
            &Err(WsError::Disabled("1700".into())),
            &vault
        ));

        // network hiccup must never trigger switch
        assert!(!session_check_needs_switch(
            &Err(WsError::Network("timeout".into())),
            &vault
        ));

        // active status=1 with quota remaining does not switch
        assert!(!session_check_needs_switch(
            &Ok(active.stored.clone()),
            &vault
        ));
    }
}

//! Windscribe stage of a session (modes `windscribe` and `aether_windscribe`).
//!
//! ```text
//!  windscribe          you ──WireGuard (kernel, sepehrwg0, MTU 1420)──────────────▶ Windscribe ▶ web
//!  aether_windscribe   you ──WireGuard──▶ 127.0.0.1 relay ─SOCKS5 UDP ASSOCIATE─▶ Aether ▶ Windscribe ▶ web
//!                                  (MTU 1280, no TCP-over-TCP)
//! ```
//!
//! * TUN: **Kernel WireGuard** through `sepehr-helper` (the data path never touches a
//!   proxy or the local bridge). If the module / `wg` is missing the session falls back
//!   to the **userspace** engine ([`crate::wgstack`]) automatically.
//! * System proxy: the userspace engine; its SOCKS5 port is the bridge's egress.
//! * Port fallback: the chosen port first, then the other WireGuard ports of Windscribe.
use crate::config::{Mode, Settings};
#[cfg(target_os = "linux")]
use crate::ipc::{self, Request, UpParams, WgParams};
use crate::log;
use crate::netstack::TunnelUser;
use crate::routes::RouteIndex;
use crate::wgstack::WgUser;
use crate::wgudp::{Relay, Upstream};
use crate::windscribe::{Api, IkeConfig, Route, WgConfig, WG_PORTS};
use crate::wsproto::{self, Decision, Protocol};
#[cfg(target_os = "linux")]
use crate::FWMARK;
use anyhow::{anyhow, bail, Result};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
pub type HelperRef<'a> = Option<&'a mut ipc::Client>;
#[cfg(not(target_os = "linux"))]
pub type HelperRef<'a> = Option<&'a mut ()>;

const TAG: &str = "windscribe";
/// Interface name of the Kernel WireGuard device.
pub const WG_IFACE: &str = "sepehrwg0";
/// Interface name of the IKEv2 (XFRM) device.
pub const IKE_IFACE: &str = "sepehrike0";
/// Inner MTU of the IKEv2 tunnel (ESP + UDP encapsulation overhead).
pub const MTU_IKE: u32 = 1400;
/// Inner MTU when WireGuard travels directly / inside Aether's UDP carrier.
pub const MTU_DIRECT: u32 = 1420;
pub const MTU_VIA_AETHER: u32 = 1280;
/// How long one port gets to complete a handshake before the next one is tried.
pub const PORT_PATIENCE: Duration = Duration::from_secs(7);
/// A handshake older than this (keepalive re-handshakes every ~2 min) means a dead tunnel.
pub const STALE_SECS: u64 = 200;
/// Windscribe's resolver inside the tunnel.
pub const WS_DNS: &str = "10.255.255.1";

/// What a running Windscribe stage consists of.
pub struct WsLive {
    pub cfg: WgConfig,
    /// `true`: Kernel WireGuard (`sepehrwg0`); `false`: the userspace engine.
    pub kernel: bool,
    /// The local UDP relay in front of Aether (`aether_windscribe` only).
    pub relay: Option<Relay>,
    /// Userspace engine (WireGuard or IKEv2).
    pub user: Option<TunnelUser>,
    pub port: u16,
    pub location: String,
    /// `true`: IKEv2 (strongSwan, `sepehrike0`) carries the traffic; `kernel` is `true` too (the
    /// system route is the tunnel, no proxy involved).
    pub ike: bool,
    /// One-shot message for the UI: why the protocol or the account differs from the request.
    pub notice: Option<String>,
}

impl WsLive {
    /// The protocol name shown in the UI.
    pub fn protocol(&self) -> &'static str {
        if self.ike {
            "ikev2"
        } else {
            "wireguard"
        }
    }

    pub fn stop(&mut self) {
        if let Some(u) = self.user.take() {
            u.stop();
        }
        if let Some(r) = self.relay.take() {
            r.stop();
        }
    }

    /// SOCKS5 egress of the userspace engine.
    pub fn egress(&self) -> Option<SocketAddr> {
        self.user.as_ref().map(|u| u.socks)
    }
}

/// The inner MTU for a path.
pub fn mtu_for(via_aether: bool) -> u32 {
    if via_aether {
        MTU_VIA_AETHER
    } else {
        MTU_DIRECT
    }
}

/// The resolver inside the tunnel: the user's choice, else the one the Windscribe API gave for this
/// server (`cfg.dns`, e.g. `10.255.255.3`), else Windscribe's well-known `10.255.255.1`.
/// (v0.5.0: 0.4.3 ignored `cfg.dns` and always used the constant.)
pub fn dns_for(settings: &Settings, api_dns: &str) -> String {
    if settings.windscribe_dns.parse::<Ipv4Addr>().is_ok() {
        settings.windscribe_dns.clone()
    } else if api_dns.trim().parse::<Ipv4Addr>().is_ok() {
        api_dns.trim().to_string()
    } else {
        WS_DNS.to_string()
    }
}

/// Ports to try, in order (the user's port first).
pub fn ports(settings: &Settings) -> Vec<u16> {
    WgConfig::port_order(settings.windscribe_port)
}

/// File (next to the other state files, mode `0600`) with the last WireGuard port that worked.
const PORT_CACHE_FILE: &str = "windscribe-wg-port";

pub fn port_cache_file() -> std::path::PathBuf {
    crate::paths::data_dir().join(PORT_CACHE_FILE)
}

/// The cached port, only if it is one of Windscribe's WireGuard ports (a damaged or edited file
/// can never inject anything else).
pub fn load_cached_port_from(path: &std::path::Path) -> Option<u16> {
    let p: u16 = std::fs::read_to_string(path).ok()?.trim().parse().ok()?;
    WG_PORTS.contains(&p).then_some(p)
}

/// Remember `port` (atomically, `0600`). Unknown ports are refused; an unchanged value is not rewritten.
pub fn save_cached_port_to(path: &std::path::Path, port: u16) -> std::io::Result<()> {
    if !WG_PORTS.contains(&port) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a WireGuard port of Windscribe",
        ));
    }
    if load_cached_port_from(path) == Some(port) {
        return Ok(());
    }
    crate::windscribe::write_private(path, port.to_string().as_bytes())
}

pub fn cached_port() -> Option<u16> {
    load_cached_port_from(&port_cache_file())
}

/// Called after a WireGuard port proved itself. A failure to write is never an error.
pub fn remember_port(port: u16) {
    let _ = save_cached_port_to(&port_cache_file(), port);
}

/// The port order with the cache: while the user keeps the default port (443), the last port that
/// worked comes first; an explicit choice of another port is respected.
pub fn ports_with_cache(chosen: u16, cached: Option<u16>) -> Vec<u16> {
    match cached {
        Some(c) if chosen == WG_PORTS[0] => WgConfig::port_order(c),
        _ => WgConfig::port_order(chosen),
    }
}

/// [`ports`], led by the cached port ([`ports_with_cache`]).
pub fn ordered_ports(settings: &Settings) -> Vec<u16> {
    ports_with_cache(settings.windscribe_port, cached_port())
}

/// Ports the Auto probe measures at once: the first port of the search order, the cached port,
/// 443 and the key alternative 80 (at most three, no duplicates).
pub fn probe_ports(first: u16, cached: Option<u16>) -> Vec<u16> {
    let mut v: Vec<u16> = Vec::new();
    for p in cached.into_iter().chain([first, 443, 80]) {
        if !v.contains(&p) {
            v.push(p);
        }
    }
    v.truncate(3);
    v
}

/// Is the Kernel WireGuard path worth trying at all? (`wg` installed and the module
/// present or loadable on Linux; always false on Android).
pub fn kernel_possible() -> bool {
    #[cfg(target_os = "android")]
    {
        false
    }
    #[cfg(not(target_os = "android"))]
    {
        if crate::paths::find_binary("wg").is_none() {
            return false;
        }
        if std::path::Path::new("/sys/module/wireguard").exists() {
            return true;
        }
        std::process::Command::new("modinfo")
            .arg("wireguard")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Did the helper's error mean "no Kernel WireGuard here" (so the userspace engine may take over)?
pub fn kernel_unavailable(err: &str) -> bool {
    err.contains("kernel WireGuard is unavailable")
        || err.contains("Kernel WireGuard is unavailable")
}

/// The destinations that never enter the tunnel (LAN, Iran, user split rules).
pub fn bypass_list(settings: &Settings) -> Vec<String> {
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
    bypass
}

/// Does this session need the DNS-only resolver on a kernel tunnel? Whenever a rule can act on a
/// DNS *name*: Iranian bypass, ad blocking, or the user's own direct / block domains.
pub fn local_dns_wanted(settings: &Settings) -> bool {
    settings.bypass_iran
        || settings.block_ads
        || !settings.split_direct_domains.is_empty()
        || !settings.split_block_domains.is_empty()
}

/// The loopback port of the DNS-only resolver for a kernel tunnel without a bridge (Windscribe
/// alone, `via_aether == false`), or `None` when it is not needed or cannot work: the tunnel's own
/// resolver must differ from the virtual address the helper redirects (that would be a loop).
/// `session` and the helper parameters both call this, so they always agree.
pub fn local_dns_port(settings: &Settings, tunnel_dns: &str, via_aether: bool) -> Option<u16> {
    let dns: Ipv4Addr = tunnel_dns.parse().ok()?;
    (!via_aether && local_dns_wanted(settings) && dns != crate::tunshim::VIRTUAL_DNS)
        .then_some(crate::LOCAL_DNS_PORT)
}

/// Parameters for the helper's Kernel WireGuard backend. `endpoint` is the node itself
/// (direct) or the local relay (through Aether).
#[cfg(target_os = "linux")]
pub fn kernel_params(
    settings: &Settings,
    cfg: &WgConfig,
    endpoint: SocketAddr,
    via_aether: bool,
) -> UpParams {
    UpParams {
        relay_socks: String::new(),
        mark: FWMARK,
        mtu: mtu_for(via_aether),
        tun_name: WG_IFACE.into(),
        dns_virtual: crate::tunshim::VIRTUAL_DNS.to_string(),
        chain: false,
        kill_switch: settings.kill_switch,
        bypass_cidrs: bypass_list(settings),
        bypass_uids: settings.split_bypass_uids.clone(),
        hev_bin: None,
        keep_direct: vec![],
        dns_local: local_dns_port(settings, &dns_for(settings, &cfg.dns), via_aether),
        wg: Some(WgParams {
            private_key: cfg.private_key.clone(),
            preshared_key: cfg.preshared_key.clone(),
            peer_public_key: cfg.peer_public_key.clone(),
            endpoint: endpoint.to_string(),
            address: cfg.address.clone(),
            dns: dns_for(settings, &cfg.dns),
            keepalive: 25,
        }),
        ike: None,
    }
}

/// Parameters for the helper's IKEv2 backend (`sepehrike0`). Windscribe alone, TUN only.
#[cfg(target_os = "linux")]
pub fn ike_params(settings: &Settings, cfg: &IkeConfig) -> UpParams {
    UpParams {
        relay_socks: String::new(),
        mark: FWMARK,
        mtu: MTU_IKE,
        tun_name: IKE_IFACE.into(),
        dns_virtual: crate::tunshim::VIRTUAL_DNS.to_string(),
        chain: false,
        kill_switch: settings.kill_switch,
        bypass_cidrs: bypass_list(settings),
        bypass_uids: settings.split_bypass_uids.clone(),
        hev_bin: None,
        keep_direct: vec![],
        dns_local: local_dns_port(settings, &dns_for(settings, &cfg.dns), false),
        wg: None,
        ike: Some(ipc::IkeParams {
            server: cfg.server.to_string(),
            remote_id: cfg.remote_id.clone(),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            dns: dns_for(settings, &cfg.dns),
        }),
    }
}

/// Windscribe credentials/parameters for the chosen location. When Aether is up it is
/// the fallback route to the (possibly filtered) API.
pub async fn fetch_config(settings: &Settings, aether: Option<SocketAddr>) -> Result<WgConfig> {
    let loc = settings.windscribe_location;
    let cfg = with_account_failover(
        settings,
        aether,
        |api| async move { api.wg_config(loc).await },
    )
    .await?;
    Ok(cfg.with_port(ordered_ports(settings)[0]))
}

/// IKEv2 credentials + node for the chosen location (same account failover as WireGuard).
pub async fn fetch_ike_config(
    settings: &Settings,
    aether: Option<SocketAddr>,
) -> Result<IkeConfig> {
    let loc = settings.windscribe_location;
    with_account_failover(
        settings,
        aether,
        |api| async move { api.ike_config(loc).await },
    )
    .await
}

fn api_for(aether: Option<SocketAddr>) -> Api {
    Api {
        route: Route::Auto,
        aether: aether.unwrap_or_else(|| ([127, 0, 0, 1], crate::STAGE1_PORT).into()),
        ..Api::default()
    }
}

/// Run `f` with the active account; if that account is out of data (or its session is gone) and
/// auto-switch is on, move to the next account that has data and try again (v0.5.0).
pub async fn with_account_failover<T, F, Fut>(
    settings: &Settings,
    aether: Option<SocketAddr>,
    f: F,
) -> Result<T>
where
    F: Fn(Api) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    use crate::windscribe::WsError;
    let api = api_for(aether);
    let multi = crate::wsaccounts::Vault::load().accounts.len() > 1;
    let mut switched = 0usize;
    let mut initial_limit: Option<anyhow::Error> = if settings.windscribe_auto_switch && multi {
        // Fresh status check before touching server endpoints (catches status=2, 1700, 701 early)
        match api.status().await {
            Ok(st) => st.info.check_usable().err().map(Into::into),
            Err(e @ (WsError::SessionInvalid | WsError::Disabled(_) | WsError::QuotaExceeded)) => {
                Some(e.into())
            }
            Err(_) => None,
        }
    } else {
        None
    };
    loop {
        let res = match initial_limit.take() {
            Some(e) => Err(e),
            None => f(api.clone()).await,
        };
        match res {
            Ok(v) => return Ok(v),
            Err(e) => {
                let gone =
                    matches!(e.downcast_ref::<WsError>(), Some(WsError::NotLoggedIn)) && multi;
                if !(settings.windscribe_auto_switch
                    && (crate::wsaccounts::is_account_limit(&e) || gone)
                    && switched < crate::wsaccounts::MAX_ACCOUNTS)
                {
                    return Err(e);
                }
                if matches!(
                    e.downcast_ref::<WsError>(),
                    Some(WsError::SessionInvalid | WsError::Disabled(_))
                ) {
                    crate::wsaccounts::mark_invalid_active();
                }
                switched += 1;
                log::warn(
                    TAG,
                    &format!("account cannot connect ({e:#}); trying the next one"),
                );
                match crate::wsaccounts::switch_to_next(&api).await {
                    Ok(name) => {
                        crate::wsaccounts::note_switch(&name);
                        log::info(TAG, &format!("switched to the Windscribe account {name}"));
                    }
                    Err(why) => return Err(anyhow!("{e:#} ({why})")),
                }
            }
        }
    }
}

/// Read the interface byte counters of `sepehrwg0` (rx = downloaded, tx = uploaded).
pub fn iface_bytes() -> Option<(u64, u64)> {
    let root = std::path::Path::new("/sys/class/net");
    iface_bytes_of(root, WG_IFACE).or_else(|| iface_bytes_of(root, IKE_IFACE))
}

pub fn iface_bytes_of(root: &std::path::Path, name: &str) -> Option<(u64, u64)> {
    let rd = |f: &str| -> Option<u64> {
        std::fs::read_to_string(root.join(name).join("statistics").join(f))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((rd("rx_bytes")?, rd("tx_bytes")?))
}

/// Seconds since the last handshake of the kernel peer, from the helper's status.
pub fn handshake_age_of(status: Option<&serde_json::Value>) -> Option<u64> {
    status?.get("wg_handshake_age")?.as_u64()
}

/// Is a handshake that old a dead tunnel?
pub fn stale(age_secs: Option<u64>) -> bool {
    age_secs.map(|a| a > STALE_SECS).unwrap_or(false)
}

/// Try the ports in order until the handshake completes. `try_port` switches the
/// endpoint to the port; `handshaken` says whether the peer answered.
pub async fn search_ports<S, SF, H, HF>(
    ports: &[u16],
    patience: Duration,
    mut try_port: S,
    mut handshaken: H,
) -> Result<u16>
where
    S: FnMut(u16) -> SF,
    SF: std::future::Future<Output = Result<()>>,
    H: FnMut() -> HF,
    HF: std::future::Future<Output = bool>,
{
    let mut last = String::from("no port answered");
    for (i, p) in ports.iter().enumerate() {
        if let Err(e) = try_port(*p).await {
            last = format!("{e:#}");
            continue;
        }
        let end = Instant::now() + patience;
        while Instant::now() < end {
            if handshaken().await {
                if i > 0 {
                    log::info(
                        TAG,
                        &format!("WireGuard answered on the alternative port {p}"),
                    );
                }
                return Ok(*p);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        log::warn(TAG, &format!("no WireGuard handshake on port {p}"));
    }
    bail!("Windscribe did not answer on any WireGuard port (443, 80, 53, 123, 1194, 65142): {last}")
}

/// Fast parallel WireGuard handshake probe for direct connections (`aether == None`): tests
/// the search order's lead port, any cached port, `443`, and `80` simultaneously so a blackholed
/// `443` fails over to `80` in milliseconds instead of stalling for `PORT_PATIENCE`.
pub async fn fast_probe_direct_port(
    settings: &Settings,
    cfg: &WgConfig,
) -> (WgConfig, Option<u16>) {
    if settings.windscribe_port != WG_PORTS[0] {
        return (cfg.with_port(settings.windscribe_port), None);
    }
    let ports = ordered_ports(settings);
    let plist = probe_ports(ports[0], cached_port());
    if plist.len() <= 1 {
        return (cfg.with_port(ports[0]), None);
    }
    let dns: Ipv4Addr = dns_for(settings, &cfg.dns)
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 255, 255, 1));
    if let Some((port, ms)) =
        wsproto::probe_wireguard_ports(cfg, &plist, dns, Duration::from_millis(2500)).await
    {
        log::info(
            TAG,
            &format!("fast direct probe: WireGuard answered on port {port} in {ms} ms"),
        );
        remember_port(port);
        return (cfg.with_port(port), Some(port));
    }
    (cfg.with_port(ports[0]), None)
}

fn ports_with_preferred(ordered: Vec<u16>, preferred: Option<u16>) -> Vec<u16> {
    match preferred {
        Some(p) if WG_PORTS.contains(&p) => {
            let mut v = Vec::with_capacity(ordered.len());
            v.push(p);
            for x in ordered {
                if x != p {
                    v.push(x);
                }
            }
            v
        }
        _ => ordered,
    }
}

/// Userspace engine on the first port that completes a handshake.
pub async fn start_userspace(
    settings: &Settings,
    cfg: &WgConfig,
    aether: Option<SocketAddr>,
) -> Result<(WgUser, Option<Relay>, u16)> {
    start_userspace_ports(settings, cfg, aether, &ordered_ports(settings)).await
}

/// Like [`start_userspace`], putting an already-probed port at index 0 even if disk caching
/// could not persist it.
pub async fn start_userspace_preferred(
    settings: &Settings,
    cfg: &WgConfig,
    aether: Option<SocketAddr>,
    preferred: Option<u16>,
) -> Result<(WgUser, Option<Relay>, u16)> {
    let ports = ports_with_preferred(ordered_ports(settings), preferred);
    start_userspace_ports(settings, cfg, aether, &ports).await
}

async fn start_userspace_ports(
    settings: &Settings,
    cfg: &WgConfig,
    aether: Option<SocketAddr>,
    ports: &[u16],
) -> Result<(WgUser, Option<Relay>, u16)> {
    let via = aether.is_some();
    let dns: Ipv4Addr = dns_for(settings, &cfg.dns)
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 255, 255, 1));
    let mtu = mtu_for(via) as usize;
    let relay = match aether {
        Some(a) => Some(Relay::start(Upstream::Socks5(a), cfg.endpoint_ip, cfg.port).await?),
        None => None,
    };
    let current: std::sync::Arc<std::sync::Mutex<Option<WgUser>>> = Default::default();
    let relay_ref = relay.as_ref();
    let ip = cfg.endpoint_ip;
    let res = search_ports(
        ports,
        PORT_PATIENCE + Duration::from_secs(1),
        |p| {
            let cell = current.clone();
            async move {
                if let Some(old) = cell.lock().map_err(|_| anyhow!("poisoned"))?.take() {
                    old.stop();
                }
                let ep: SocketAddr = match relay_ref {
                    Some(r) => {
                        r.set_port(p);
                        r.local
                    }
                    None => SocketAddr::from((ip, p)),
                };
                let u = WgUser::start(cfg, ep, dns, mtu).await?;
                *cell.lock().map_err(|_| anyhow!("poisoned"))? = Some(u);
                Ok(())
            }
        },
        || {
            let cell = current.clone();
            async move {
                cell.lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|u| u.handshaken()))
                    .unwrap_or(false)
            }
        },
    )
    .await;
    let taken = current.lock().ok().and_then(|mut g| g.take());
    match res {
        Ok(port) => match taken {
            Some(u) => Ok((u, relay, port)),
            None => bail!("WireGuard engine vanished"),
        },
        Err(e) => {
            if let Some(u) = taken {
                u.stop();
            }
            if let Some(r) = relay {
                r.stop();
            }
            Err(e)
        }
    }
}

/// Bring `sepehrwg0` up through the helper and wait for the handshake, trying the
/// alternative ports. Returns the working port. On any failure the interface is removed.
#[cfg(target_os = "linux")]
pub async fn start_kernel(
    helper: &mut ipc::Client,
    settings: &Settings,
    cfg: &WgConfig,
    relay: Option<&Relay>,
) -> Result<u16> {
    start_kernel_ports(helper, settings, cfg, relay, &ordered_ports(settings)).await
}

#[cfg(target_os = "linux")]
async fn start_kernel_ports(
    helper: &mut ipc::Client,
    settings: &Settings,
    cfg: &WgConfig,
    relay: Option<&Relay>,
    ports: &[u16],
) -> Result<u16> {
    let endpoint = relay.map(|r| r.local).unwrap_or_else(|| cfg.endpoint());
    let params = kernel_params(settings, cfg, endpoint, relay.is_some());
    helper
        .call(&Request::Up(params))
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let h = tokio::sync::Mutex::new(helper);
    let ip = cfg.endpoint_ip;
    let res = search_ports(
        ports,
        PORT_PATIENCE,
        |p| {
            let h = &h;
            async move {
                match relay {
                    Some(r) => {
                        r.set_port(p);
                        Ok(())
                    }
                    None => {
                        // the first port is already configured by `Up`
                        if p == cfg.port {
                            return Ok(());
                        }
                        let mut g = h.lock().await;
                        g.call(&Request::WgEndpoint {
                            endpoint: SocketAddr::from((ip, p)).to_string(),
                        })
                        .await
                        .map(|_| ())
                        .map_err(|e| anyhow!("{e}"))
                    }
                }
            }
        },
        || {
            let h = &h;
            async move {
                let mut g = h.lock().await;
                matches!(
                    tokio::time::timeout(Duration::from_secs(4), g.call(&Request::Status)).await,
                    Ok(Ok(d)) if handshake_age_of(d.as_ref()).is_some()
                )
            }
        },
    )
    .await;
    match res {
        Ok(p) => Ok(p),
        Err(e) => {
            let _ = h.lock().await.request(&Request::Down).await;
            Err(e)
        }
    }
}

/// In `Mode::AetherWindscribe`, should Windscribe itself tunnel through Aether (v0.6.1)?
///
/// * Without three-lane routing (`SmartState::Off`): `true` (classic Aether → Windscribe chain).
/// * With three-lane routing (`SmartState::ThreeLane`, e.g. AI Mode): `!settings.windscribe_direct_clean` —
///   by default (`true`) Windscribe connects directly for lower latency on Clean-IP / AI traffic
///   while Aether runs alongside for everyday traffic; set `false` when the ISP blocks direct
///   WireGuard.
pub fn windscribe_via_aether(settings: &Settings, mode: Mode) -> bool {
    match mode {
        Mode::AetherWindscribe => {
            if crate::routes::smart_state(settings, mode) == crate::routes::SmartState::ThreeLane {
                !settings.windscribe_direct_clean
            } else {
                true
            }
        }
        _ => false,
    }
}

/// Should a failed direct Windscribe connect in `Aether + Windscribe` retry through Aether?
/// True for network/DPI/port failures; false for account/credential/quota errors that Aether
/// cannot fix.
pub fn should_fallback_to_aether(err: &anyhow::Error) -> bool {
    use crate::windscribe::WsError;
    if crate::wsaccounts::is_account_limit(err) {
        return false;
    }
    !matches!(
        err.downcast_ref::<WsError>(),
        Some(
            WsError::BadCredentials
                | WsError::Need2fa
                | WsError::Bad2fa
                | WsError::Disabled(_)
                | WsError::SessionInvalid
                | WsError::NotLoggedIn
                | WsError::QuotaExceeded
                | WsError::KeyLimit
        )
    )
}

/// May Kernel WireGuard carry this session (v0.6.0 / v0.6.1)? Not when the three lanes are wanted
/// next to Aether (whether Windscribe itself rides Aether or connects directly): the kernel
/// interface would send **everything** to Windscribe and no bridge would sit on the data path, so
/// neither the Aether lane nor the Clean-IP split could work in TUN. Then the userspace engine
/// (behind the bridge, with the hev TUN) is used, exactly like the proxy mode.
/// Without any smart option (every v0.5.x setup) nothing changes.
pub fn kernel_allowed(settings: &Settings, via_aether: bool) -> bool {
    !((via_aether || settings.mode == Mode::AetherWindscribe)
        && crate::routes::smart_state(settings, Mode::AetherWindscribe)
            == crate::routes::SmartState::ThreeLane)
}

/// The WireGuard path: Kernel WireGuard in TUN mode on Linux, the userspace engine otherwise or as fallback.
#[allow(unused_variables)]
async fn connect_wg(
    settings: &Settings,
    cfg: WgConfig,
    aether: Option<SocketAddr>,
    helper: HelperRef<'_>,
    tun: bool,
    probed_port: Option<u16>,
) -> Result<WsLive> {
    let location = cfg.host.clone();
    let (cfg, probed_port) = if aether.is_none() && probed_port.is_none() {
        fast_probe_direct_port(settings, &cfg).await
    } else {
        (cfg, probed_port)
    };
    let ports = ports_with_preferred(ordered_ports(settings), probed_port);
    #[cfg(target_os = "linux")]
    {
        let kernel_ok = kernel_allowed(settings, aether.is_some());
        if tun && !kernel_ok {
            log::info(
                TAG,
                "smart lanes (AI Mode / Aether / Clean-IP rules): using the userspace WireGuard engine behind the bridge so every lane works in TUN",
            );
        }
        if tun && kernel_ok {
            if let Some(h) = helper {
                if kernel_possible() {
                    let relay = match aether {
                        Some(a) => Some(
                            Relay::start(Upstream::Socks5(a), cfg.endpoint_ip, cfg.port).await?,
                        ),
                        None => None,
                    };
                    match start_kernel_ports(h, settings, &cfg, relay.as_ref(), &ports).await {
                        Ok(port) => {
                            return Ok(WsLive {
                                cfg: cfg.with_port(port),
                                kernel: true,
                                relay,
                                user: None,
                                port,
                                location,
                                ike: false,
                                notice: None,
                            })
                        }
                        Err(e) if kernel_unavailable(&format!("{e:#}")) => {
                            log::warn(
                                TAG,
                                "Kernel WireGuard is unavailable; falling back to the userspace engine",
                            );
                            if let Some(r) = relay {
                                r.stop();
                            }
                        }
                        Err(e) => {
                            if let Some(r) = relay {
                                r.stop();
                            }
                            return Err(e);
                        }
                    }
                } else {
                    log::warn(
                        TAG,
                        "Kernel WireGuard is not available here (no `wg` or module); using the userspace engine",
                    );
                }
            }
        }
    }
    let (user, relay, port) = start_userspace_ports(settings, &cfg, aether, &ports).await?;
    Ok(WsLive {
        cfg: cfg.with_port(port),
        kernel: false,
        relay,
        user: Some(user.into_inner()),
        port,
        location,
        ike: false,
        notice: None,
    })
}

/// Bring `sepehrike0` up through the helper (strongSwan). On failure the interface is removed.
#[cfg(target_os = "linux")]
pub async fn start_ike(
    helper: &mut ipc::Client,
    settings: &Settings,
    cfg: &IkeConfig,
) -> Result<()> {
    helper
        .call(&Request::Up(ike_params(settings, cfg)))
        .await
        .map(|_| ())
        .map_err(|e| anyhow!("{e}"))
}

fn ike_wg_stub(cfg: &IkeConfig, dns: String, port: u16) -> WgConfig {
    WgConfig {
        private_key: String::new(),
        preshared_key: String::new(),
        peer_public_key: String::new(),
        address: String::new(),
        dns,
        endpoint_ip: cfg.server,
        port,
        allowed_ips: "0.0.0.0/0".into(),
        host: cfg.remote_id.clone(),
    }
}

/// Everything the IKEv2 stage has to offer to the session: no WireGuard keys, so `cfg` only
/// carries the node (for the status line and the tunnel DNS).
#[cfg(target_os = "linux")]
fn ike_live(cfg: &IkeConfig) -> WsLive {
    WsLive {
        cfg: ike_wg_stub(cfg, cfg.dns.clone(), wsproto::IKE_PORT),
        kernel: true,
        relay: None,
        user: None,
        port: wsproto::IKE_PORT,
        location: cfg.remote_id.clone(),
        ike: true,
        notice: None,
    }
}

#[cfg(not(target_os = "linux"))]
async fn start_userspace_ike(settings: &Settings, cfg: &IkeConfig) -> Result<WsLive> {
    let dns_s = dns_for(settings, &cfg.dns);
    let dns: Ipv4Addr = dns_s.parse().unwrap_or(Ipv4Addr::new(10, 255, 255, 1));
    let u = crate::ikestack::IkeUser::start(cfg, dns, MTU_IKE as usize).await?;
    Ok(WsLive {
        cfg: ike_wg_stub(cfg, dns_s, 4500),
        kernel: false,
        relay: None,
        user: Some(u.into_inner()),
        port: 4500,
        location: cfg.remote_id.clone(),
        ike: true,
        notice: None,
    })
}

/// The protocols to try, in order, from the user's choice and (Auto) the probes.
pub fn attempt_order(first: Protocol, ike_possible: bool) -> Vec<Protocol> {
    match (first, ike_possible) {
        (Protocol::Ikev2, true) => vec![Protocol::Ikev2, Protocol::WireGuard],
        (Protocol::Ikev2, false) | (Protocol::WireGuard, _) | (Protocol::Auto, _) => {
            vec![Protocol::WireGuard]
        }
    }
}

/// Everything `session::establish` needs from the Windscribe stage: choose WireGuard or IKEv2
/// (see [`wsproto`]), connect, and fall back to the other one if the first fails.
pub async fn connect(
    settings: &Settings,
    aether: Option<SocketAddr>,
    helper: HelperRef<'_>,
    tun: bool,
) -> Result<WsLive> {
    let mut helper = helper;
    let pref = Protocol::parse(&settings.windscribe_protocol);
    let kernel_ok = kernel_allowed(settings, aether.is_some());
    let ctx = wsproto::Context {
        tun: if cfg!(target_os = "linux") {
            tun && helper.is_some()
        } else {
            tun
        },
        use_aether: aether.is_some() || (cfg!(target_os = "linux") && !kernel_ok),
        strongswan: wsproto::ike_engine_available(),
    };
    let resolved = wsproto::resolve(pref, &ctx);
    let mut notice = resolved.notice.clone();
    if let Some(n) = &notice {
        log::warn(TAG, n);
    }
    // v0.5.4: an explicit IKEv2 choice goes straight to IKEv2; the WireGuard config (a separate
    // API call) is only fetched if IKEv2 cannot be prepared or fails.
    let ike_only = pref == Protocol::Ikev2 && resolved.decision == Decision::Ikev2;
    let mut wg_cfg: Option<WgConfig> = if ike_only {
        None
    } else {
        Some(fetch_config(settings, aether).await?)
    };
    let mut first = match resolved.decision {
        Decision::Ikev2 => Protocol::Ikev2,
        _ => Protocol::WireGuard,
    };
    let mut ike_cfg: Option<IkeConfig> = None;
    if resolved.decision != Decision::WireGuard {
        match fetch_ike_config(settings, aether).await {
            Ok(c) => ike_cfg = Some(c),
            Err(e) => {
                log::warn(
                    TAG,
                    &format!("IKEv2 is not possible for this server: {e:#}"),
                );
                first = Protocol::WireGuard;
                if pref == Protocol::Ikev2 {
                    notice = Some(format!(
                        "IKEv2 could not be prepared ({e:#}): using WireGuard"
                    ));
                }
            }
        }
    }
    if wg_cfg.is_none() && first == Protocol::WireGuard {
        wg_cfg = Some(fetch_config(settings, aether).await?);
    }
    let mut probed_wg_port: Option<u16> = None;
    if resolved.decision == Decision::Probe {
        match (&ike_cfg, wg_cfg.take()) {
            (Some(ike), Some(wg)) => {
                // Auto: which protocol gets through on this network, and how fast? WireGuard is
                // probed on 443, the cached port and the key alternative 80 at once.
                let dns: Ipv4Addr = dns_for(settings, &wg.dns)
                    .parse()
                    .unwrap_or(Ipv4Addr::new(10, 255, 255, 1));
                let plist = probe_ports(wg.port, cached_port());
                let (wg_hit, ike_ms) = tokio::join!(
                    wsproto::probe_wireguard_ports(&wg, &plist, dns, Duration::from_secs(4)),
                    wsproto::probe_ike(ike.server, Duration::from_millis(2500))
                );
                let wg_ms = wg_hit.map(|(_, ms)| ms);
                let mut wg = wg;
                if let Some((port, _)) = wg_hit {
                    remember_port(port);
                    probed_wg_port = Some(port);
                    wg = wg.with_port(port);
                }
                first = wsproto::pick(wg_ms, ike_ms);
                log::info(
                    TAG,
                    &format!(
                        "Auto: WireGuard {} · IKEv2 {} → {}",
                        wg_hit
                            .map(|(p, m)| format!("{m} ms (port {p})"))
                            .unwrap_or_else(|| "no answer".into()),
                        ike_ms
                            .map(|m| format!("{m} ms"))
                            .unwrap_or_else(|| "no answer".into()),
                        first.id()
                    ),
                );
                wg_cfg = Some(wg);
            }
            (_, wg) => {
                first = Protocol::WireGuard;
                wg_cfg = wg;
            }
        }
    }
    let mut order = attempt_order(first, ike_cfg.is_some());
    if first == Protocol::WireGuard && resolved.decision == Decision::Probe && ike_cfg.is_some() {
        order.push(Protocol::Ikev2); // Auto: IKEv2 is the second chance if WireGuard fails
    }
    if first == Protocol::Ikev2 && !order.contains(&Protocol::WireGuard) {
        order.push(Protocol::WireGuard);
    }
    let mut last_err = anyhow!("no protocol could be tried");
    for (i, proto) in order.iter().enumerate() {
        let attempt = match proto {
            Protocol::Ikev2 => {
                #[cfg(target_os = "linux")]
                {
                    let (Some(h), Some(ike)) = (helper.as_deref_mut(), ike_cfg.as_ref()) else {
                        continue;
                    };
                    start_ike(h, settings, ike).await.map(|_| ike_live(ike))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let Some(ike) = ike_cfg.as_ref() else {
                        continue;
                    };
                    start_userspace_ike(settings, ike).await
                }
            }
            _ => {
                if wg_cfg.is_none() {
                    match fetch_config(settings, aether).await {
                        Ok(c) => wg_cfg = Some(c),
                        Err(e) => {
                            log::warn(TAG, &format!("WireGuard config failed: {e:#}"));
                            last_err = e;
                            continue;
                        }
                    }
                }
                match wg_cfg.clone() {
                    Some(c) => {
                        connect_wg(
                            settings,
                            c,
                            aether,
                            helper.as_deref_mut(),
                            tun,
                            probed_wg_port,
                        )
                        .await
                    }
                    None => continue,
                }
            }
        };
        match attempt {
            Ok(mut live) => {
                if i > 0 {
                    notice = Some(format!(
                        "{} failed ({}): connected with {}",
                        order[0].id(),
                        format!("{last_err:#}").lines().next().unwrap_or(""),
                        proto.id()
                    ));
                }
                if !live.ike {
                    remember_port(live.port);
                }
                live.notice = notice.or(crate::wsaccounts::take_switch_notice());
                return Ok(live);
            }
            Err(e) => {
                log::warn(TAG, &format!("{} failed: {e:#}", proto.id()));
                last_err = e;
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn cfg() -> WgConfig {
        let (private_key, public) = crate::windscribe::generate_keypair().unwrap();
        WgConfig {
            private_key,
            preshared_key: String::new(),
            peer_public_key: public,
            address: "100.64.3.9/32".into(),
            dns: "10.255.255.1".into(),
            endpoint_ip: Ipv4Addr::new(185, 1, 2, 3),
            port: 443,
            allowed_ips: "0.0.0.0/0".into(),
            host: "fra-1.whiskergalaxy.com".into(),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_params_use_sepehrwg0_mtu_1420_and_the_fwmark() {
        let s = Settings::default();
        let c = cfg();
        let p = kernel_params(&s, &c, c.endpoint(), false);
        assert_eq!(p.tun_name, "sepehrwg0");
        assert_eq!(p.mtu, 1420);
        assert_eq!(p.mark, FWMARK);
        assert!(
            !p.chain,
            "no shim, no QUIC rule: the kernel carries everything"
        );
        let w = p.wg.as_ref().unwrap();
        assert_eq!(w.endpoint, "185.1.2.3:443");
        assert_eq!(w.dns, "10.255.255.1");
        assert_eq!(w.address, "100.64.3.9/32");
        // Iran + LAN stay out of the tunnel
        assert!(p.bypass_cidrs.iter().any(|c| c == "192.168.0.0/16"));
        assert!(p.bypass_cidrs.len() > 10, "Iran CIDRs are bypassed");
        // the key never shows up in Debug
        let dbg = format!("{p:?}");
        assert!(!dbg.contains(&c.private_key));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn through_aether_the_endpoint_is_the_local_relay_and_mtu_1280() {
        let s = Settings {
            windscribe_dns: "9.9.9.9".into(),
            kill_switch: true,
            bypass_iran: false,
            ..Default::default()
        }
        .sanitize();
        let c = cfg();
        let relay: SocketAddr = "127.0.0.1:40123".parse().unwrap();
        let p = kernel_params(&s, &c, relay, true);
        assert_eq!(p.mtu, 1280);
        assert_eq!(p.wg.as_ref().unwrap().endpoint, "127.0.0.1:40123");
        assert_eq!(p.wg.as_ref().unwrap().dns, "9.9.9.9");
        assert!(p.kill_switch);
        assert_eq!(p.bypass_cidrs.len(), 4, "only LAN when Iran bypass is off");
    }

    #[test]
    fn mtu_and_dns_choices() {
        assert_eq!(mtu_for(false), 1420);
        assert_eq!(mtu_for(true), 1280);
        assert_eq!(dns_for(&Settings::default(), ""), WS_DNS);
        // v0.5.0: the server's own resolver wins over the constant, the user's choice over both
        assert_eq!(
            dns_for(&Settings::default(), "10.255.255.3"),
            "10.255.255.3"
        );
        assert_eq!(dns_for(&Settings::default(), "not an ip"), WS_DNS);
        let s = Settings {
            windscribe_dns: "9.9.9.9".into(),
            ..Default::default()
        };
        assert_eq!(dns_for(&s, "10.255.255.3"), "9.9.9.9");
    }

    #[test]
    fn port_order_starts_with_the_chosen_port_then_all_alternatives() {
        let s = Settings {
            windscribe_port: 123,
            ..Default::default()
        };
        assert_eq!(ports(&s), vec![123, 443, 80, 53, 1194, 65142]);
        let d = ports(&Settings::default());
        assert_eq!(d, vec![443, 80, 53, 123, 1194, 65142]);
    }

    fn temp_cache(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir()
            .join(format!("sepehr-wgport-{tag}-{}", std::process::id()))
            .join("windscribe-wg-port")
    }

    #[test]
    fn the_cached_port_is_saved_privately_and_read_back() {
        use std::os::unix::fs::PermissionsExt;
        let p = temp_cache("rw");
        let _ = std::fs::remove_file(&p);
        assert_eq!(load_cached_port_from(&p), None);
        save_cached_port_to(&p, 80).unwrap();
        assert_eq!(load_cached_port_from(&p), Some(80));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        save_cached_port_to(&p, 53).unwrap();
        assert_eq!(load_cached_port_from(&p), Some(53));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn a_foreign_port_is_never_cached_or_trusted() {
        let p = temp_cache("bad");
        assert!(save_cached_port_to(&p, 8080).is_err());
        assert_eq!(load_cached_port_from(&p), None);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "8080").unwrap();
        assert_eq!(load_cached_port_from(&p), None);
        std::fs::write(&p, "not a number").unwrap();
        assert_eq!(load_cached_port_from(&p), None);
        std::fs::write(&p, " 123\n").unwrap();
        assert_eq!(load_cached_port_from(&p), Some(123));
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn the_cached_port_leads_the_search_unless_the_user_chose_another_port() {
        assert_eq!(
            ports_with_cache(443, Some(80)),
            vec![80, 443, 53, 123, 1194, 65142]
        );
        assert_eq!(
            ports_with_cache(443, None),
            vec![443, 80, 53, 123, 1194, 65142]
        );
        assert_eq!(
            ports_with_cache(123, Some(80)),
            vec![123, 443, 80, 53, 1194, 65142]
        );
        assert_eq!(ports_with_cache(443, Some(443))[0], 443);
    }

    #[test]
    fn the_auto_probe_covers_443_the_cached_port_and_80_without_duplicates() {
        assert_eq!(probe_ports(443, None), vec![443, 80]);
        assert_eq!(probe_ports(443, Some(53)), vec![53, 443, 80]);
        assert_eq!(probe_ports(80, Some(80)), vec![80, 443]);
        assert_eq!(probe_ports(1194, Some(53)), vec![53, 1194, 443]);
    }

    #[test]
    fn kernel_fallback_is_triggered_only_by_the_unavailable_error() {
        assert!(kernel_unavailable(
            "TUN setup failed: kernel WireGuard is unavailable: ip link add failed"
        ));
        assert!(!kernel_unavailable("invalid WireGuard key"));
    }

    #[test]
    fn handshake_staleness_and_interface_counters() {
        let d = serde_json::json!({"wg": true, "wg_handshake_age": 30});
        assert_eq!(handshake_age_of(Some(&d)), Some(30));
        assert!(!stale(Some(30)));
        assert!(stale(Some(STALE_SECS + 1)));
        assert!(!stale(None));
        let dir = std::env::temp_dir().join(format!("sepehr-wgstat-{}", std::process::id()));
        let st = dir.join(WG_IFACE).join("statistics");
        std::fs::create_dir_all(&st).unwrap();
        std::fs::write(st.join("rx_bytes"), "12345\n").unwrap();
        std::fs::write(st.join("tx_bytes"), "678\n").unwrap();
        assert_eq!(iface_bytes_of(&dir, WG_IFACE), Some((12345, 678)));
        assert_eq!(iface_bytes_of(&dir, "nope0"), None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn port_search_falls_back_to_the_next_port_when_one_is_silent() {
        let tried = Arc::new(Mutex::new(Vec::<u16>::new()));
        let current = Arc::new(AtomicUsize::new(0));
        let (t2, c2, c3) = (tried.clone(), current.clone(), current.clone());
        // only port 123 answers
        let p = search_ports(
            &[443, 80, 53, 123, 1194],
            Duration::from_millis(250),
            move |p| {
                let (t, c) = (t2.clone(), c2.clone());
                async move {
                    t.lock().unwrap().push(p);
                    c.store(p as usize, Ordering::Relaxed);
                    Ok(())
                }
            },
            move || {
                let c = c3.clone();
                async move { c.load(Ordering::Relaxed) == 123 }
            },
        )
        .await
        .unwrap();
        assert_eq!(p, 123);
        assert_eq!(*tried.lock().unwrap(), vec![443, 80, 53, 123]);
    }

    #[tokio::test]
    async fn port_search_reports_when_nothing_answers() {
        let e = search_ports(
            &[443, 80],
            Duration::from_millis(100),
            |_| async { Ok(()) },
            || async { false },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("did not answer on any WireGuard port"), "{e}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_tunnel_resolver_comes_from_the_server_answer_and_cannot_be_a_bypassed_lan_address() {
        // REGRESSION (v0.4.3): the API's resolver (10.255.255.3 here) was ignored for the constant 10.255.255.1
        let mut c = cfg();
        c.dns = "10.255.255.3".into();
        let p = kernel_params(&Settings::default(), &c, c.endpoint(), false);
        assert_eq!(p.wg.as_ref().unwrap().dns, "10.255.255.3");
        // 10.0.0.0/8 is a bypass range, so the helper has to carve the resolver out of it; the core
        // always hands over both the range and the resolver
        assert!(p.bypass_cidrs.contains(&"10.0.0.0/8".to_string()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ike_parameters_carry_the_node_credentials_dns_and_no_wireguard() {
        let ike = IkeConfig {
            server: Ipv4Addr::new(185, 1, 2, 3),
            remote_id: "us-east-001.example.com".into(),
            username: "user".into(),
            password: "pass".into(),
            dns: "10.255.255.2".into(),
        };
        let s = Settings {
            kill_switch: true,
            ..Default::default()
        }
        .sanitize();
        let p = ike_params(&s, &ike);
        assert_eq!(p.tun_name, "sepehrike0");
        assert_eq!(p.mtu, MTU_IKE);
        assert!(p.wg.is_none() && p.kill_switch && !p.chain);
        let k = p.ike.as_ref().unwrap();
        assert_eq!(
            (k.server.as_str(), k.remote_id.as_str(), k.dns.as_str()),
            ("185.1.2.3", "us-east-001.example.com", "10.255.255.2")
        );
        assert!(
            p.bypass_cidrs.iter().any(|c| c == "192.168.0.0/16"),
            "LAN / Iran split stays"
        );
        let dbg = format!("{p:?}");
        assert!(
            !dbg.contains("pass\"") && !dbg.contains("\"user\""),
            "{dbg}"
        );
        let live = ike_live(&ike);
        assert!(live.ike && live.kernel && live.protocol() == "ikev2" && live.egress().is_none());
        assert_eq!(live.cfg.endpoint_ip, ike.server);
    }

    #[test]
    fn protocol_attempt_order_falls_back_to_wireguard() {
        assert_eq!(
            attempt_order(Protocol::Ikev2, true),
            vec![Protocol::Ikev2, Protocol::WireGuard]
        );
        assert_eq!(
            attempt_order(Protocol::Ikev2, false),
            vec![Protocol::WireGuard]
        );
        assert_eq!(
            attempt_order(Protocol::WireGuard, true),
            vec![Protocol::WireGuard]
        );
    }

    #[test]
    fn interface_counters_are_read_for_ikev2_too() {
        let dir = std::env::temp_dir().join(format!("sepehr-ikestat-{}", std::process::id()));
        let st = dir.join(IKE_IFACE).join("statistics");
        std::fs::create_dir_all(&st).unwrap();
        std::fs::write(st.join("rx_bytes"), "10\n").unwrap();
        std::fs::write(st.join("tx_bytes"), "20\n").unwrap();
        assert_eq!(iface_bytes_of(&dir, IKE_IFACE), Some((10, 20)));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn local_dns_resolver_only_where_there_is_no_bridge_and_a_name_rule_exists() {
        let all = Settings::default();
        let off = Settings {
            bypass_iran: false,
            block_ads: false,
            split_direct_domains: vec![],
            split_block_domains: vec![],
            ..Settings::default()
        };
        let port = crate::LOCAL_DNS_PORT;
        // Windscribe alone (no Aether): wanted with any name rule
        assert_eq!(
            local_dns_port(
                &Settings {
                    bypass_iran: true,
                    ..off.clone()
                },
                "10.255.255.1",
                false
            ),
            Some(port)
        );
        assert_eq!(
            local_dns_port(
                &Settings {
                    block_ads: true,
                    ..off.clone()
                },
                "10.255.255.1",
                false
            ),
            Some(port)
        );
        assert_eq!(
            local_dns_port(
                &Settings {
                    split_direct_domains: vec!["a.example.net".into()],
                    ..off.clone()
                },
                "10.255.255.1",
                false
            ),
            Some(port)
        );
        assert_eq!(
            local_dns_port(
                &Settings {
                    split_block_domains: vec!["a.example.net".into()],
                    ..off.clone()
                },
                "10.255.255.1",
                false
            ),
            Some(port)
        );
        // no name rule at all: the system keeps the tunnel's resolver
        assert_eq!(local_dns_port(&off, "10.255.255.1", false), None);
        // through Aether the bridge/shim path owns DNS handling
        assert_eq!(local_dns_port(&all, "10.255.255.1", true), None);
        // a resolver equal to the virtual address would loop; garbage is refused
        assert_eq!(local_dns_port(&all, "198.18.0.2", false), None);
        assert_eq!(local_dns_port(&all, "not-an-ip", false), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_and_ike_parameters_carry_the_local_dns_port() {
        let s = Settings::default();
        let c = WgConfig {
            private_key: "k".into(),
            preshared_key: String::new(),
            peer_public_key: "p".into(),
            address: "100.64.0.2/32".into(),
            dns: "10.255.255.1".into(),
            endpoint_ip: "185.1.2.3".parse().unwrap(),
            port: 443,
            allowed_ips: "0.0.0.0/0".into(),
            host: "h".into(),
        };
        let direct = kernel_params(&s, &c, c.endpoint(), false);
        assert_eq!(direct.dns_local, Some(crate::LOCAL_DNS_PORT));
        let relay: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        assert_eq!(kernel_params(&s, &c, relay, true).dns_local, None);
        let ike = IkeConfig {
            server: "185.1.2.3".parse().unwrap(),
            remote_id: "us.example.com".into(),
            username: "u".into(),
            password: "p".into(),
            dns: "10.255.255.2".into(),
        };
        assert_eq!(ike_params(&s, &ike).dns_local, Some(crate::LOCAL_DNS_PORT));
    }

    #[test]
    fn v060_kernel_wireguard_is_skipped_only_when_the_lanes_need_the_bridge() {
        let plain = Settings::default();
        // v0.5.x behaviour: kernel WireGuard stays allowed, with or without Aether
        assert!(kernel_allowed(&plain, true));
        assert!(kernel_allowed(&plain, false));
        // AI Mode / Clean-IP / Aether rules next to Aether need the userspace engine + bridge in TUN
        for s in [
            Settings {
                ai_mode: true,
                ..Default::default()
            },
            Settings {
                route_clean_domains: vec!["bank.example.net".into()],
                ..Default::default()
            },
            Settings {
                route_aether_defaults: true,
                ..Default::default()
            },
            Settings {
                route_aether_domains: vec!["fast.example.net".into()],
                ..Default::default()
            },
        ] {
            assert!(!kernel_allowed(&s, true), "{s:?}");
            // Windscribe alone has one engine only: the kernel path stays (no lane to split)
            assert!(kernel_allowed(&s, false), "{s:?}");
        }
    }

    #[test]
    fn v061_direct_windscribe_in_three_lane_keeps_userspace_and_skips_aether_hop() {
        // Without smart options, Aether + Windscribe still chains through Aether (v0.5.x compatibility)
        let plain = Settings {
            mode: Mode::AetherWindscribe,
            ..Default::default()
        };
        assert!(windscribe_via_aether(&plain, Mode::AetherWindscribe));
        assert!(kernel_allowed(&plain, true));

        // With AI Mode / Clean-IP rules, default (`windscribe_direct_clean: true`) connects directly
        let direct = Settings {
            mode: Mode::AetherWindscribe,
            ai_mode: true,
            ..Default::default()
        };
        assert!(direct.windscribe_direct_clean);
        assert!(!windscribe_via_aether(&direct, Mode::AetherWindscribe));
        // Even with aether = None, kernel_allowed must be false so userspace WireGuard runs behind the bridge
        assert!(!kernel_allowed(&direct, false));

        // Opting into "Through Aether" routes Windscribe through Aether again
        let chained = Settings {
            windscribe_direct_clean: false,
            ..direct
        };
        assert!(windscribe_via_aether(&chained, Mode::AetherWindscribe));
        assert!(!kernel_allowed(&chained, true));

        // Windscribe alone is always direct and keeps Kernel WireGuard
        let solo = Settings {
            mode: Mode::Windscribe,
            ai_mode: true,
            ..Default::default()
        };
        assert!(!windscribe_via_aether(&solo, Mode::Windscribe));
        assert!(kernel_allowed(&solo, false));
    }

    #[test]
    fn v061_fallback_to_aether_skips_account_and_quota_errors() {
        use crate::windscribe::WsError;
        assert!(should_fallback_to_aether(&anyhow!(
            "Windscribe did not answer on any WireGuard port"
        )));
        assert!(!should_fallback_to_aether(&anyhow!(WsError::QuotaExceeded)));
        assert!(!should_fallback_to_aether(&anyhow!(
            WsError::BadCredentials
        )));
        assert!(!should_fallback_to_aether(&anyhow!(WsError::NotLoggedIn)));
    }

    #[test]
    fn ports_with_preferred_places_probed_port_first_without_duplicates() {
        let base = vec![443, 80, 53, 123, 1194, 65142];
        assert_eq!(
            ports_with_preferred(base.clone(), Some(80)),
            vec![80, 443, 53, 123, 1194, 65142]
        );
        assert_eq!(ports_with_preferred(base.clone(), Some(9999)), base);
        assert_eq!(ports_with_preferred(base.clone(), None), base);
    }
}

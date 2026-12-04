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
use crate::config::Settings;
use crate::ipc::{self, Request, UpParams, WgParams};
use crate::routes::RouteIndex;
use crate::wgstack::WgUser;
use crate::wgudp::{Relay, Upstream};
use crate::windscribe::{Api, Route, WgConfig};
use crate::{log, FWMARK};
use anyhow::{anyhow, bail, Result};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const TAG: &str = "windscribe";
/// Interface name of the Kernel WireGuard device.
pub const WG_IFACE: &str = "sepehrwg0";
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
    /// Userspace engine (proxy mode / fallback).
    pub user: Option<WgUser>,
    pub port: u16,
    pub location: String,
}

impl WsLive {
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

/// The resolver inside the tunnel: the user's choice or Windscribe's own.
pub fn dns_for(settings: &Settings) -> String {
    if settings.windscribe_dns.parse::<Ipv4Addr>().is_ok() {
        settings.windscribe_dns.clone()
    } else {
        WS_DNS.to_string()
    }
}

/// Ports to try, in order (the user's port first).
pub fn ports(settings: &Settings) -> Vec<u16> {
    WgConfig::port_order(settings.windscribe_port)
}

/// Is the Kernel WireGuard path worth trying at all? (`wg` installed and the module
/// present or loadable). A `false` skips the helper round trip entirely.
pub fn kernel_possible() -> bool {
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

/// Parameters for the helper's Kernel WireGuard backend. `endpoint` is the node itself
/// (direct) or the local relay (through Aether).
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
        wg: Some(WgParams {
            private_key: cfg.private_key.clone(),
            preshared_key: cfg.preshared_key.clone(),
            peer_public_key: cfg.peer_public_key.clone(),
            endpoint: endpoint.to_string(),
            address: cfg.address.clone(),
            dns: dns_for(settings),
            keepalive: 25,
        }),
    }
}

/// Windscribe credentials/parameters for the chosen location. When Aether is up it is
/// the fallback route to the (possibly filtered) API.
pub async fn fetch_config(settings: &Settings, aether: Option<SocketAddr>) -> Result<WgConfig> {
    let api = Api {
        route: Route::Auto,
        aether: aether.unwrap_or_else(|| ([127, 0, 0, 1], crate::STAGE1_PORT).into()),
        ..Api::default()
    };
    let cfg = api.wg_config(settings.windscribe_location).await?;
    Ok(cfg.with_port(ports(settings)[0]))
}

/// Read the interface byte counters of `sepehrwg0` (rx = downloaded, tx = uploaded).
pub fn iface_bytes() -> Option<(u64, u64)> {
    iface_bytes_of(std::path::Path::new("/sys/class/net"), WG_IFACE)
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

/// Userspace engine on the first port that completes a handshake.
pub async fn start_userspace(
    settings: &Settings,
    cfg: &WgConfig,
    aether: Option<SocketAddr>,
) -> Result<(WgUser, Option<Relay>, u16)> {
    let via = aether.is_some();
    let dns: Ipv4Addr = dns_for(settings)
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
        &ports(settings),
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
pub async fn start_kernel(
    helper: &mut ipc::Client,
    settings: &Settings,
    cfg: &WgConfig,
    relay: Option<&Relay>,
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
        &ports(settings),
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

/// Everything `session::establish` needs from the Windscribe stage.
pub async fn connect(
    settings: &Settings,
    aether: Option<SocketAddr>,
    helper: Option<&mut ipc::Client>,
    tun: bool,
) -> Result<WsLive> {
    let cfg = fetch_config(settings, aether).await?;
    let location = cfg.host.clone();
    if tun {
        if let Some(h) = helper {
            if kernel_possible() {
                let relay = match aether {
                    Some(a) => {
                        Some(Relay::start(Upstream::Socks5(a), cfg.endpoint_ip, cfg.port).await?)
                    }
                    None => None,
                };
                match start_kernel(h, settings, &cfg, relay.as_ref()).await {
                    Ok(port) => {
                        return Ok(WsLive {
                            cfg: cfg.with_port(port),
                            kernel: true,
                            relay,
                            user: None,
                            port,
                            location,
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
    let (user, relay, port) = start_userspace(settings, &cfg, aether).await?;
    Ok(WsLive {
        cfg: cfg.with_port(port),
        kernel: false,
        relay,
        user: Some(user),
        port,
        location,
    })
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
        assert_eq!(dns_for(&Settings::default()), WS_DNS);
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
}

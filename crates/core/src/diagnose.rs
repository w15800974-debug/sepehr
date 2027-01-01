//! Built-in troubleshooting: binaries, helper, identities, DNS, direct-vs-proxy
//! exit IP, WebRTC/STUN exposure and the sanitised log.
use crate::{engine, log, paths};
use serde::Serialize;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    pub checks: Vec<Check>,
    pub log: Vec<String>,
}

impl Report {
    fn add(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.checks.push(Check {
            name: name.into(),
            ok,
            detail: log::redact(&detail.into()),
        });
    }
    pub fn all_ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }
}

/// A STUN binding request, as a browser's WebRTC would send.
#[cfg(any(test, not(target_os = "android")))]
fn stun_binding() -> [u8; 20] {
    let mut m = [0u8; 20];
    m[0] = 0x00;
    m[1] = 0x01; // binding request
    m[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie
    m[8..20].copy_from_slice(&[
        0x5E, 0x9E, 0x70, 0x72, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    ]);
    m
}

#[cfg(not(target_os = "android"))]
fn stun_reachable_directly() -> bool {
    use std::net::{ToSocketAddrs, UdpSocket};
    let Some(addr) = "stun.l.google.com:19302"
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.find(|x| x.is_ipv4()))
    else {
        return false;
    };
    let Ok(s) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if s.send_to(&stun_binding(), addr).is_err() {
        return false;
    }
    let mut b = [0u8; 512];
    matches!(s.recv_from(&mut b), Ok((n, _)) if n >= 20 && b[0] == 0x01 && b[1] == 0x01)
}

async fn direct_trace() -> Option<engine::GateInfo> {
    let c = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    let body = c
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
        .ok()?
        .text()
        .await
        .ok()?;
    let g = engine::parse_trace(&body);
    (!g.ip.is_empty()).then_some(g)
}

/// Real latency through the proxy: (average ms, jitter ms, loss %) over `n` probes.
pub fn summarize_pings(samples: &[Option<f64>]) -> Option<(f64, f64, f64)> {
    if samples.is_empty() {
        return None;
    }
    let ok: Vec<f64> = samples.iter().flatten().copied().collect();
    let loss = 100.0 * (samples.len() - ok.len()) as f64 / samples.len() as f64;
    if ok.is_empty() {
        return Some((0.0, 0.0, loss));
    }
    let avg = ok.iter().sum::<f64>() / ok.len() as f64;
    let jitter = if ok.len() > 1 {
        ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (ok.len() - 1) as f64
    } else {
        0.0
    };
    Some((avg, jitter, loss))
}

/// Is the current user allowed to use `sepehr-helper` (member of `sepehr` or root)?
#[cfg(target_os = "linux")]
fn helper_access() -> (bool, String) {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    if uid == 0 {
        return (true, "running as root".into());
    }
    let name = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|p| {
            p.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_string())
            })
        })
        .unwrap_or_default();
    let member = std::fs::read_to_string("/etc/group")
        .map(|g| {
            g.lines().any(|l| {
                let f: Vec<&str> = l.split(':').collect();
                f.len() > 3 && f[0] == "sepehr" && f[3].split(',').any(|m| m == name)
            })
        })
        .unwrap_or(false);
    if member {
        (true, format!("{name} is in the 'sepehr' group"))
    } else {
        (
            false,
            format!("{name} is not in the 'sepehr' group — TUN mode asks for an administrator password through Polkit (fix: sudo usermod -aG sepehr {name}, then log in again)"),
        )
    }
}

/// Context passed to [`run_with_context`] so diagnostics accurately reflect the active session.
#[derive(Debug, Clone, Default)]
pub struct DiagContext {
    pub bridge: Option<SocketAddr>,
    pub kernel_tun: bool,
    pub tun_mode: bool,
    pub private_dns: Option<String>,
}

fn looks_like_valid_toml(text: &str) -> bool {
    if text.trim().is_empty() || text.contains('\0') {
        return false;
    }
    let mut saw_kv = false;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') && t.len() >= 3 {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            if k.trim().is_empty() || v.trim().is_empty() {
                return false;
            }
            saw_kv = true;
            continue;
        }
        return false;
    }
    saw_kv
}

#[cfg(target_os = "linux")]
fn find_getcap() -> Option<std::path::PathBuf> {
    if let Some(p) = paths::find_binary("getcap") {
        return Some(p);
    }
    for cand in ["/sbin/getcap", "/usr/sbin/getcap"] {
        let p = std::path::PathBuf::from(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(target_os = "linux")]
async fn helper_ping_check() -> (bool, String) {
    let sock = std::path::Path::new(crate::ipc::HELPER_SOCKET);
    if !sock.exists() {
        return (
            false,
            "not active — run: sudo systemctl enable --now sepehr-helper.socket".into(),
        );
    }
    let Ok(mut c) = crate::ipc::Client::connect_to(sock).await else {
        return (false, "socket exists but connection was refused".into());
    };
    match c
        .request_timeout(&crate::ipc::Request::Ping, Duration::from_secs(3))
        .await
    {
        Ok(resp) if resp.ok => match crate::ipc::check_version(resp.data.as_ref()) {
            Some(warn) => (false, warn),
            None => {
                let ver = resp
                    .data
                    .as_ref()
                    .and_then(|d| d.get("version"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(crate::VERSION);
                (true, format!("listening (v{ver})"))
            }
        },
        Ok(resp) => (
            false,
            resp.error.unwrap_or_else(|| "helper rejected Ping".into()),
        ),
        Err(e) => (false, format!("helper did not answer Ping: {e}")),
    }
}

#[cfg(target_os = "linux")]
fn aether_has_cap() -> (bool, String) {
    let Some(getcap) = find_getcap() else {
        return (
            false,
            "getcap not found (install libcap2-bin / libcap)".into(),
        );
    };
    let Some(bin) = paths::find_binary(engine::EXE_NAME) else {
        return (false, "aether not found".into());
    };
    let user_copy = paths::data_dir().join("bin").join(engine::EXE_NAME);
    for p in [bin, user_copy] {
        if let Ok(o) = std::process::Command::new(&getcap).arg(&p).output() {
            if String::from_utf8_lossy(&o.stdout).contains("cap_net_admin") {
                return (true, format!("cap_net_admin on {}", p.display()));
            }
        }
    }
    (
        false,
        "no cap_net_admin yet (granted automatically through the helper on the first TUN connect)"
            .into(),
    )
}

/// Ask the virtual resolver (198.18.0.2) a real question: proves DNS works in TUN mode.
#[cfg(target_os = "linux")]
fn virtual_resolver_answers() -> bool {
    use std::net::UdpSocket;
    let Ok(s) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
    let q = crate::dns::build_query(0x5E0B, "cloudflare.com", crate::dns::TYPE_A);
    if s.send_to(&q, (crate::tunshim::VIRTUAL_DNS, 53)).is_err() {
        return false;
    }
    let mut b = [0u8; 1500];
    matches!(
        s.recv_from(&mut b),
        Ok((n, _)) if crate::dns::reply_matches(&q, &b[..n]) && (b[3] & 0x0F) == 0
    )
}

#[cfg(target_os = "linux")]
fn active_tun_iface() -> Option<&'static str> {
    crate::TUN_IFACES
        .iter()
        .copied()
        .find(|iface| std::path::Path::new(&format!("/sys/class/net/{iface}")).exists())
}

#[cfg(target_os = "linux")]
fn dns_points_at_tunnel(resolv_conf: &str, resolvectl_out: &str) -> bool {
    let virt = crate::tunshim::VIRTUAL_DNS.to_string();
    if resolv_conf
        .lines()
        .any(|l| l.trim() == format!("nameserver {virt}"))
    {
        return true;
    }
    resolvectl_out.contains(&virt) || resolvectl_out.contains("10.255.255.")
}

#[cfg(target_os = "linux")]
fn system_dns_points_at_tunnel(iface: &str) -> (bool, bool) {
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let resolvectl = std::process::Command::new("resolvectl")
        .args(["dns", iface])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let virt = crate::tunshim::VIRTUAL_DNS.to_string();
    let uses_virtual = resolv_conf
        .lines()
        .any(|l| l.trim() == format!("nameserver {virt}"))
        || resolvectl.contains(&virt);
    (
        dns_points_at_tunnel(&resolv_conf, &resolvectl),
        uses_virtual,
    )
}

/// Run every check with caller-provided session context.
pub async fn run_with_context(ctx: &DiagContext) -> Report {
    let bridge = ctx.bridge;
    let mut r = Report::default();
    let data = paths::data_dir();
    r.add(
        "data directory",
        !data.starts_with("/tmp"),
        format!("{}", data.display()),
    );

    #[cfg(target_os = "android")]
    let bins = [
        (engine::EXE_NAME, true),
        (crate::psiphon::EXE_NAME, true),
        ("libhev_socks5_tunnel.so", true),
        ("libc++_shared.so", true),
    ];
    #[cfg(windows)]
    let bins = [
        (engine::EXE_NAME, true),
        (crate::psiphon::EXE_NAME, true),
        (crate::ipc::HELPER_BIN, true),
        ("wintun.dll", true),
    ];
    #[cfg(target_os = "linux")]
    let bins = [
        (engine::EXE_NAME, true),
        (crate::psiphon::EXE_NAME, true),
        ("hev-socks5-tunnel", false),
        (crate::ipc::HELPER_BIN, false),
        ("ip", false),
        ("nft", false),
        ("wg", false),
        ("swanctl", false),
        ("pkexec", false),
    ];
    for (bin, need) in bins {
        let p = paths::find_binary(bin);
        r.add(
            &format!("binary: {bin}"),
            p.is_some() || !need,
            p.map(|p| p.display().to_string()).unwrap_or_else(|| {
                if need {
                    "MISSING".into()
                } else {
                    "not found (optional)".into()
                }
            }),
        );
    }

    // identity files (UTF-8 + basic TOML sanity)
    let mut bad = vec![];
    if let Ok(rd) = std::fs::read_dir(paths::aether_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "toml").unwrap_or(false) {
                let valid = std::fs::read(&p)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .map(|t| looks_like_valid_toml(&t))
                    .unwrap_or(false);
                if !valid {
                    bad.push(
                        p.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
    }
    r.add(
        "WARP identity",
        bad.is_empty(),
        if bad.is_empty() {
            "healthy (damaged files are quarantined automatically)".to_string()
        } else {
            format!("damaged: {}", bad.join(", "))
        },
    );

    // Run independent network/blocking checks concurrently.
    let dns_fut = async {
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host(("cloudflare.com", 443)),
        )
        .await
        .map(|x| x.map(|mut a| a.next().is_some()).unwrap_or(false))
        .unwrap_or(false)
    };
    let direct_fut = direct_trace();
    let gate_fut = async {
        match bridge {
            Some(b) => Some(engine::connection_gate(b, Duration::from_secs(15)).await),
            None => None,
        }
    };
    let ping_fut = async {
        let b = bridge?;
        let mut samples = Vec::with_capacity(8);
        for _ in 0..8 {
            samples.push(engine::ping_ms(b).await);
        }
        summarize_pings(&samples)
    };
    #[cfg(not(target_os = "android"))]
    let stun_fut = tokio::task::spawn_blocking(stun_reachable_directly);
    #[cfg(target_os = "linux")]
    let helper_fut = helper_ping_check();
    #[cfg(target_os = "linux")]
    let cap_fut = tokio::task::spawn_blocking(aether_has_cap);

    #[cfg(target_os = "linux")]
    let (dns_ok, direct, via, ping_summary, stun_res, helper_res, cap_res) =
        tokio::join!(dns_fut, direct_fut, gate_fut, ping_fut, stun_fut, helper_fut, cap_fut);
    #[cfg(all(not(target_os = "linux"), not(target_os = "android")))]
    let (dns_ok, direct, via, ping_summary, stun_res) =
        tokio::join!(dns_fut, direct_fut, gate_fut, ping_fut, stun_fut);
    #[cfg(target_os = "android")]
    let (dns_ok, direct, via, ping_summary) = tokio::join!(dns_fut, direct_fut, gate_fut, ping_fut);

    r.add("system DNS resolves", dns_ok, "cloudflare.com");

    #[cfg(target_os = "linux")]
    let tun_if = active_tun_iface();
    #[cfg(target_os = "linux")]
    let tun_active = ctx.tun_mode || ctx.kernel_tun || tun_if.is_some();
    #[cfg(not(target_os = "linux"))]
    let tun_active = ctx.tun_mode || ctx.kernel_tun;

    // exit IP comparison
    if let Some(via_res) = via {
        match (via_res, &direct) {
            (Ok(v), Some(d)) => {
                let same = v.ip == d.ip;
                let (ok, note) = if same && tun_active {
                    (true, " — identical: TUN/system-wide tunnel is active")
                } else if same {
                    (
                        false,
                        " — identical to direct route while TUN is off; check proxy bypass",
                    )
                } else {
                    (true, "")
                };
                r.add(
                    "traffic is tunnelled",
                    ok,
                    format!(
                        "proxy exit {} ({}), direct route shows {} ({}){note}",
                        v.ip, v.loc, d.ip, d.loc
                    ),
                );
            }
            (Ok(v), None) => r.add(
                "traffic is tunnelled",
                true,
                format!(
                    "proxy exit {} ({}); direct route is unreachable (kill switch or blocked)",
                    v.ip, v.loc
                ),
            ),
            (Err(e), _) => r.add(
                "traffic is tunnelled",
                false,
                format!("proxy test failed: {e:#}"),
            ),
        }
    } else if ctx.kernel_tun {
        match &direct {
            Some(d) => r.add(
                "traffic is tunnelled",
                true,
                format!("kernel TUN active; exit {} ({})", d.ip, d.loc),
            ),
            None => r.add(
                "traffic is tunnelled",
                false,
                "kernel TUN is active but exit probe failed",
            ),
        }
    } else {
        r.add(
            "session",
            false,
            "no active session — connect first to test the tunnel",
        );
    }

    // real latency / jitter / packet loss through the proxy
    if let Some((avg, jitter, loss)) = ping_summary {
        r.add(
            "latency / jitter / loss",
            loss < 50.0,
            format!("{avg:.0} ms average, {jitter:.0} ms jitter, {loss:.0}% loss (8 probes)"),
        );
    }

    // DNS leak test + helper / capability state
    #[cfg(target_os = "linux")]
    {
        if let Some(tun_if) = tun_if {
            let (points, uses_virtual) = system_dns_points_at_tunnel(tun_if);
            if uses_virtual || tun_if == crate::TUN_NAME {
                let answers = tokio::task::spawn_blocking(virtual_resolver_answers)
                    .await
                    .unwrap_or(false);
                r.add(
                    "virtual resolver (198.18.0.2)",
                    answers,
                    if answers {
                        "answers inside the tunnel"
                    } else {
                        "no answer — DNS would be dead system-wide; reconnect"
                    },
                );
            }
            r.add(
                "DNS leak (TUN)",
                points,
                if points {
                    format!("system resolver is routed through tunnel ({tun_if}): queries cannot leave outside")
                } else {
                    format!("system resolver on {tun_if} is NOT pointed at the tunnel: DNS may leak")
                },
            );
        } else if bridge.is_some() {
            r.add(
                "DNS leak (proxy)",
                true,
                "proxy-aware apps send domain names to the proxy; other apps use the system resolver — use TUN mode for full coverage",
            );
        }
        let (acc_ok, acc) = helper_access();
        r.add("helper access (group sepehr)", acc_ok, acc);
        let (socket_ok, socket_detail) = helper_res;
        r.add("sepehr-helper.socket", socket_ok, socket_detail);
        let (cap_ok, cap) = cap_res.unwrap_or_else(|_| (false, "check failed".into()));
        r.add("setcap (aether --mark)", cap_ok, cap);

        let ike = crate::ikesetup::readiness();
        let ike_detail = if ike.ready {
            match ike.md4_provider {
                Some(ref p) => format!("ready (MD4/DES provider: {p})"),
                None => "ready".into(),
            }
        } else {
            format!("missing: {}", ike.missing.join(", "))
        };
        r.add("IKEv2 readiness (strongSwan)", ike.ready, ike_detail);

        let wg_loaded = std::path::Path::new("/sys/module/wireguard").exists();
        let xfrm_loaded = std::path::Path::new("/sys/module/xfrm_interface").exists();
        r.add(
            "kernel modules",
            true,
            format!(
                "wireguard: {}, xfrm_interface: {}",
                if wg_loaded {
                    "loaded"
                } else {
                    "not loaded (loaded on demand)"
                },
                if xfrm_loaded {
                    "loaded"
                } else {
                    "not loaded (loaded on demand)"
                }
            ),
        );

        let aa_enabled = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .map(|s| s.trim() == "Y")
            .unwrap_or(false);
        let aa_wg = std::path::Path::new("/etc/apparmor.d/wg").exists();
        r.add(
            "AppArmor",
            true,
            if aa_enabled {
                format!(
                    "enabled{} (helper uses stdin pipes and safe fallbacks)",
                    if aa_wg { " (wg profile present)" } else { "" }
                )
            } else {
                "disabled".into()
            },
        );

        let stale_state =
            std::path::Path::new("/run/sepehr/state.json").exists() && tun_if.is_none();
        r.add(
            "stale helper state",
            !stale_state,
            if stale_state {
                "stale /run/sepehr/state.json found with no active TUN — run: sudo sepehr-helper cleanup"
            } else {
                "clean"
            },
        );
    }

    #[cfg(target_os = "android")]
    {
        r.add(
            "DNS & TUN protection",
            bridge.is_some(),
            if bridge.is_some() {
                "Android VpnService virtual DNS (198.18.0.2) + IPv6 sinkhole active"
            } else {
                "connect to establish Android VpnService TUN"
            },
        );
        if let Some(pdns) = ctx
            .private_dns
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let lower = pdns.to_ascii_lowercase();
            let off = matches!(lower.as_str(), "off" | "none" | "disabled");
            r.add(
                "Android Private DNS",
                off,
                if off {
                    format!("off ({pdns})")
                } else {
                    format!("set to '{pdns}' — Private DNS (DoT) can bypass Sepehr's virtual DNS filtering and direct-route learning")
                },
            );
        }
    }

    // WebRTC / STUN
    #[cfg(target_os = "android")]
    r.add(
        "WebRTC / STUN exposure",
        true,
        if bridge.is_some() {
            "Android VpnService routes non-bypassed app UDP into the tunnel (Aether relays UDP; Psiphon/Windscribe modes drop non-DNS UDP in tunshim)"
        } else {
            "connect to route app UDP/STUN traffic through Android VpnService TUN"
        },
    );
    #[cfg(not(target_os = "android"))]
    {
        let leaks = stun_res.unwrap_or(false);
        let (ok, msg) = if tun_active {
            (
                true,
                if leaks {
                    "TUN mode is active — STUN UDP is routed through the tunnel (your real IP is not exposed directly)"
                } else {
                    "TUN mode is active and direct UDP STUN got no reply"
                },
            )
        } else if leaks && bridge.is_some() {
            (
                false,
                "UDP to a STUN server leaves outside the proxy — a browser's WebRTC can reveal your real IP. Enable the anti-WebRTC option (blocks STUN/TURN for your user) or use TUN mode.",
            )
        } else if leaks {
            (
                true,
                "no active session — STUN UDP is reachable directly while disconnected",
            )
        } else {
            (
                true,
                "no direct UDP STUN reply (WebRTC cannot learn your real address)",
            )
        };
        r.add("WebRTC / STUN exposure", ok, msg);
    }
    #[cfg(windows)]
    {
        r.add(
            "WebView2 Runtime",
            crate::winnet::webview2_installed(),
            if crate::winnet::webview2_installed() {
                "installed"
            } else {
                "missing — install Microsoft Edge WebView2 Evergreen Runtime"
            },
        );
        r.add(
            "administrator elevation",
            true,
            if crate::winnet::is_admin() {
                "running elevated"
            } else {
                "normal user (System Proxy needs no admin; TUN prompts UAC via sepehr-helper.exe)"
            },
        );
        r.add(
            "IKEv2 engine",
            true,
            "built-in pure-Rust IKEv2 (EAP-MSCHAPv2) ready",
        );
        r.add(
            "system proxy backup",
            true,
            if paths::sysproxy_backup().exists() {
                "present (will be restored on disconnect)"
            } else {
                "none (registry untouched)"
            },
        );
    }
    #[cfg(target_os = "linux")]
    r.add(
        "system proxy backup",
        true,
        if paths::sysproxy_backup().exists() {
            "present (will be restored on disconnect)"
        } else {
            "none (proxy settings untouched)"
        },
    );
    r.log = log::tail(60);
    r
}

/// Run every check. `bridge` is the local proxy address when a session is up.
pub async fn run(bridge: Option<SocketAddr>) -> Report {
    run_with_context(&DiagContext {
        bridge,
        ..Default::default()
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_summary_math() {
        assert!(summarize_pings(&[]).is_none());
        let (avg, jitter, loss) =
            summarize_pings(&[Some(100.0), Some(120.0), None, Some(100.0)]).unwrap();
        assert!((avg - 106.666).abs() < 0.01);
        assert!((jitter - 20.0).abs() < 0.01);
        assert!((loss - 25.0).abs() < 0.01);
        assert_eq!(summarize_pings(&[None, None]).unwrap().2, 100.0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_access_never_panics() {
        let _ = helper_access();
        let _ = aether_has_cap();
    }

    #[test]
    fn stun_packet_is_well_formed() {
        let m = stun_binding();
        assert_eq!(&m[0..2], &[0, 1]);
        assert_eq!(&m[4..8], &[0x21, 0x12, 0xA4, 0x42]);
    }

    #[test]
    fn report_redacts_details() {
        let mut r = Report::default();
        r.add("x", true, "exit 203.0.113.77");
        assert!(!r.checks[0].detail.contains("113.77"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dns_points_at_tunnel_accepts_virtual_and_internal_resolvers() {
        assert!(dns_points_at_tunnel("nameserver 198.18.0.2\n", ""));
        assert!(dns_points_at_tunnel(
            "nameserver 127.0.0.53\n",
            "Link 12 (sepehrwg0): 198.18.0.2"
        ));
        assert!(dns_points_at_tunnel(
            "nameserver 127.0.0.53\n",
            "Link 12 (sepehrwg0): 10.255.255.1"
        ));
        assert!(!dns_points_at_tunnel(
            "nameserver 1.1.1.1\n",
            "Link 3 (wlp3s0): 1.1.1.1"
        ));
    }

    #[test]
    fn toml_sanity_catches_garbage_and_truncation() {
        assert!(looks_like_valid_toml("[wg]\nprivate_key = \"abc\"\n"));
        assert!(!looks_like_valid_toml(""));
        assert!(!looks_like_valid_toml("corrupted garbage without equals"));
        assert!(!looks_like_valid_toml("key = \n"));
    }
}

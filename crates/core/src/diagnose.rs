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
            format!("{name} is not in the 'sepehr' group — TUN mode will ask Polkit each time (fix: sudo usermod -aG sepehr {name}, then log in again)"),
        )
    }
}

#[cfg(target_os = "linux")]
fn aether_has_cap() -> (bool, String) {
    let Some(bin) = paths::find_binary(engine::EXE_NAME) else {
        return (false, "aether not found".into());
    };
    let user_copy = paths::data_dir().join("bin").join(engine::EXE_NAME);
    for p in [bin, user_copy] {
        if let Ok(o) = std::process::Command::new("getcap").arg(&p).output() {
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
    matches!(s.recv_from(&mut b), Ok((n, _)) if n >= 12 && b[3] & 0x0F == 0)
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

/// Run every check. `bridge` is the local proxy address when a session is up.
pub async fn run(bridge: Option<SocketAddr>) -> Report {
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
    #[cfg(not(target_os = "android"))]
    let bins = [
        (engine::EXE_NAME, true),
        (crate::psiphon::EXE_NAME, true),
        ("hev-socks5-tunnel", false),
        (crate::ipc::HELPER_BIN, false),
        ("ip", false),
        ("nft", false),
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
                    "not found (needed for TUN mode only)".into()
                }
            }),
        );
    }

    // identity files
    let mut bad = vec![];
    if let Ok(rd) = std::fs::read_dir(paths::aether_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "toml").unwrap_or(false)
                && std::fs::read(&p)
                    .map(|b| std::str::from_utf8(&b).is_err())
                    .unwrap_or(false)
            {
                bad.push(
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                );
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

    // DNS
    let dns_ok = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host(("cloudflare.com", 443)),
    )
    .await
    .map(|x| x.map(|mut a| a.next().is_some()).unwrap_or(false))
    .unwrap_or(false);
    r.add("system DNS resolves", dns_ok, "cloudflare.com");

    // exit IP comparison
    let direct = direct_trace().await;
    if let Some(b) = bridge {
        let via = engine::connection_gate(b, Duration::from_secs(15)).await;
        match (via, &direct) {
            (Ok(v), Some(d)) => {
                let same = v.ip == d.ip;
                r.add(
                    "traffic is tunnelled",
                    true,
                    format!(
                        "proxy exit {} ({}), direct route shows {} ({}){}",
                        v.ip,
                        v.loc,
                        d.ip,
                        d.loc,
                        if same {
                            " — identical: TUN/system-wide tunnel is active"
                        } else {
                            ""
                        }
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
    } else {
        r.add(
            "session",
            false,
            "no active session — connect first to test the tunnel",
        );
    }

    // real latency / jitter / packet loss through the proxy
    if let Some(b) = bridge {
        let mut samples = Vec::new();
        for _ in 0..8 {
            samples.push(engine::ping_ms(b).await);
        }
        if let Some((avg, jitter, loss)) = summarize_pings(&samples) {
            r.add(
                "latency / jitter / loss",
                loss < 50.0,
                format!("{avg:.0} ms average, {jitter:.0} ms jitter, {loss:.0}% loss (8 probes)"),
            );
        }
    }

    // DNS leak test + helper / capability state
    #[cfg(target_os = "linux")]
    {
        if let Some(tun_if) = active_tun_iface() {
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
        let socket_ok = std::path::Path::new(crate::ipc::HELPER_SOCKET).exists();
        r.add(
            "sepehr-helper.socket",
            socket_ok,
            if socket_ok {
                "listening"
            } else {
                "not active — run: sudo systemctl enable --now sepehr-helper.socket"
            },
        );
        let (cap_ok, cap) = aether_has_cap();
        r.add("setcap (aether --mark)", cap_ok, cap);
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
        let leaks = tokio::task::spawn_blocking(stun_reachable_directly)
            .await
            .unwrap_or(false);
        r.add(
            "WebRTC / STUN exposure",
            !leaks || bridge.is_none(),
            if leaks { "UDP to a STUN server leaves directly — a browser's WebRTC can reveal your real IP. Enable the anti-WebRTC option (blocks STUN/TURN for your user) or use TUN mode." } else { "no direct UDP STUN reply (WebRTC cannot learn your real address)" },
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
}

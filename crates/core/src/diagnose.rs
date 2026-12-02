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

/// Run every check. `bridge` is the local proxy address when a session is up.
pub async fn run(bridge: Option<SocketAddr>) -> Report {
    let mut r = Report::default();
    let data = paths::data_dir();
    r.add(
        "data directory",
        !data.starts_with("/tmp"),
        format!("{}", data.display()),
    );

    for (bin, need) in [
        (engine::EXE_NAME, true),
        (crate::psiphon::EXE_NAME, true),
        ("hev-socks5-tunnel", false),
        (crate::ipc::HELPER_BIN, false),
        ("ip", false),
        ("nft", false),
        ("pkexec", false),
    ] {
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

    r.add(
        "helper socket",
        std::path::Path::new(crate::ipc::HELPER_SOCKET).exists(),
        "sepehr-helper is started on demand through systemd or pkexec",
    );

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

    // WebRTC / STUN
    let leaks = tokio::task::spawn_blocking(stun_reachable_directly)
        .await
        .unwrap_or(false);
    r.add(
        "WebRTC / STUN exposure",
        !leaks || bridge.is_none(),
        if leaks { "UDP to a STUN server leaves directly — a browser's WebRTC can reveal your real IP. Enable the anti-WebRTC option (blocks STUN/TURN for your user) or use TUN mode." } else { "no direct UDP STUN reply (WebRTC cannot learn your real address)" },
    );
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
}

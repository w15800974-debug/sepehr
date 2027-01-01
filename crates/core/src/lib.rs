//! Sepehr core — everything that is not a window or a CLI parser.
//!
//! Data path (see ARCHITECTURE.md):
//!
//! ```text
//!   apps ──► bridge (HTTP+SOCKS5, smart routes, uplink) ──► stage 2 (Psiphon)? ──► stage 1 (Aether) ──► Internet
//!   TUN  ──► hev-socks5-tunnel ──► tunshim (DNS-over-TCP, no AAAA, QUIC reject) ──► same egress
//! ```
//!
//! Cross-platform core supporting desktop Linux and unprivileged Android VPN (`VpnService`).
#![allow(clippy::too_many_arguments)]

pub mod bridge;
pub mod config;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod control;
pub mod diagnose;
pub mod dns;
pub mod dnsup;
pub mod engine;
pub mod ikecrypto;
#[cfg(target_os = "linux")]
pub mod ikesetup;
pub mod ikestack;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod ipc;
pub mod lan;
#[cfg(target_os = "linux")]
pub mod localdns;
pub mod log;
pub mod memory;
pub mod netstack;
pub mod netwatch;
pub mod paths;
pub mod plan;
pub mod procguard;
pub mod psiphon;
pub mod regions;
pub mod routes;
pub mod session;
pub mod signals;
pub mod socks;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod sysproxy;
pub mod tunshim;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod updater;
pub mod uplink;
pub mod upstream;
pub mod wgstack;
pub mod wgudp;
pub mod windscribe;
#[cfg(windows)]
pub mod winnet;
pub mod wsaccounts;
pub mod wsmode;
pub mod wsproto;

/// `false` while the GUI window is closed (tray only). Background probing then
/// slows down: nobody is watching the numbers and an idle link needs no pings.
static UI_VISIBLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub fn set_ui_visible(v: bool) {
    UI_VISIBLE.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Seconds between latency probes: 5 s while someone watches or traffic flows,
/// 25 s when the window is hidden and the link is quiet.
pub fn probe_period(bytes_per_s: f64) -> u64 {
    if UI_VISIBLE.load(std::sync::atomic::Ordering::Relaxed) || bytes_per_s > 8192.0 {
        5
    } else {
        25
    }
}

/// Product version, shared by every binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Firewall mark carried by every socket the engines open while TUN mode is on.
pub const FWMARK: u32 = 0xff;
/// Default Aether (stage 1) SOCKS5 port. Psiphon's `UpstreamProxyUrl` points here.
pub const STAGE1_PORT: u16 = 1819;
/// Default local bridge port (HTTP + SOCKS5 on one socket).
pub const BRIDGE_PORT: u16 = 18180;
/// Local SOCKS5 endpoint hev-socks5-tunnel talks to in TUN mode.
pub const SHIM_PORT: u16 = 18181;
/// Loopback port of the DNS-only resolver of the kernel tunnels (`sepehrwg0` / `sepehrike0`).
/// The helper redirects the virtual resolver `198.18.0.2:53` to it (v0.5.7).
pub const LOCAL_DNS_PORT: u16 = 18185;
/// Name of the TUN interface.
pub const TUN_NAME: &str = "sepehr0";
/// All Linux TUN interface names owned by Sepehr (`sepehr0`, Kernel WireGuard, StrongSwan IKEv2).
pub const TUN_IFACES: [&str; 3] = [TUN_NAME, "sepehrwg0", "sepehrike0"];
/// MTU of the TUN interface.
pub const TUN_MTU: u32 = 1280;

/// Returns true for any Linux TUN interface created by `sepehr-helper`.
pub fn is_tunnel_iface(name: &str) -> bool {
    TUN_IFACES.contains(&name)
}

/// Extract `(iface, gateway_hex)` pairs for non-Sepehr default routes in `/proc/net/route`.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn default_gateway_entries(route_table: &str) -> Vec<(&str, &str)> {
    route_table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() > 2 && f[1] == "00000000" && !is_tunnel_iface(f[0])).then_some((f[0], f[2]))
        })
        .collect()
}

/// The next line of a child's output, invalid UTF-8 replaced. `None` at the end of the stream.
/// A line longer than 64 KiB is returned in pieces, so a broken engine cannot exhaust memory.
pub(crate) async fn next_lossy_line<R: tokio::io::AsyncBufRead + Unpin>(
    r: &mut R,
    raw: &mut Vec<u8>,
) -> Option<String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    raw.clear();
    match r.take(64 * 1024).read_until(b'\n', raw).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(
            String::from_utf8_lossy(raw)
                .trim_end_matches(['\r', '\n'])
                .to_string(),
        ),
    }
}

#[cfg(test)]
mod line_tests {
    #[tokio::test]
    async fn a_broken_byte_does_not_end_the_output_stream() {
        let data: &[u8] = b"ok\r\nbad \xff byte\nlast";
        let mut r = tokio::io::BufReader::new(data);
        let mut raw = Vec::new();
        let mut got = Vec::new();
        while let Some(l) = super::next_lossy_line(&mut r, &mut raw).await {
            got.push(l);
        }
        assert_eq!(got, ["ok", "bad \u{fffd} byte", "last"]);
    }
}

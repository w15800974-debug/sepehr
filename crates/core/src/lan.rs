//! LAN sharing helpers: the machine's real LAN address and an offline QR code.
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

#[derive(Debug, Clone, Serialize, Default)]
pub struct LanInfo {
    pub ip: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// `http://sepehr:<pw>@<ip>:<port>` - what a phone's proxy settings need.
    pub url: String,
    /// Inline SVG of the QR code (generated locally, no network).
    pub qr_svg: String,
}

#[cfg(unix)]
fn iface_rank(name: &str, ip: Ipv4Addr) -> Option<u8> {
    if crate::is_tunnel_iface(name) || ip.is_loopback() || ip.is_unspecified() || ip.is_link_local()
    {
        return None;
    }
    let preferred = ["wlan", "ap", "swlan", "wlp", "eth", "en"]
        .iter()
        .any(|p| name.starts_with(p));
    let is_priv = ip.is_private();
    match (preferred, is_priv) {
        (true, true) => Some(0),
        (false, true) => Some(1),
        (true, false) => Some(2),
        (false, false) => Some(3),
    }
}

#[cfg(unix)]
fn local_ip_via_ifaddrs() -> (Option<Ipv4Addr>, Vec<Ipv4Addr>) {
    use std::ffi::CStr;
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` allocates and populates `ifap` on success (return 0).
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return (None, Vec::new());
    }
    let mut best: Option<(u8, Ipv4Addr)> = None;
    let mut tun_ips = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` walks a valid linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
            let flags = ifa.ifa_flags as i32;
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET
                && (flags & libc::IFF_UP) != 0
                && (flags & libc::IFF_LOOPBACK) == 0
            {
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if crate::is_tunnel_iface(&name) {
                    tun_ips.push(ip);
                } else if let Some(rank) = iface_rank(&name, ip) {
                    if best.is_none_or(|(r, _)| rank < r) {
                        best = Some((rank, ip));
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `ifap` was returned by `getifaddrs`.
    unsafe { libc::freeifaddrs(ifap) };
    (best.map(|(_, ip)| ip), tun_ips)
}

/// The machine's real LAN IPv4 address, skipping Sepehr TUN interfaces.
/// Prefers private IPv4 addresses on `wlan`/`ap`/`swlan`/`wlp`/`eth`/`en`.
pub fn local_ip() -> Option<Ipv4Addr> {
    #[cfg(unix)]
    let tun_ips = {
        let (found, tun_ips) = local_ip_via_ifaddrs();
        if found.is_some() {
            return found;
        }
        tun_ips
    };
    #[cfg(windows)]
    if let Some(ip) = crate::winnet::physical_local_ip() {
        return Some(ip);
    }
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => {
            #[cfg(unix)]
            if tun_ips.contains(&v4) {
                return None;
            }
            Some(v4)
        }
        _ => None,
    }
}

/// QR code as a self-contained SVG string (dark modules on white, quiet zone included).
pub fn qr_svg(text: &str) -> Option<String> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(180, 180)
            .quiet_zone(true)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn proxy_url(ip: &str, port: u16, user: &str, password: &str) -> String {
    format!(
        "http://{}:{}@{ip}:{port}",
        percent_encode(user),
        percent_encode(password)
    )
}

pub fn info(bridge_port: u16, password: &str) -> LanInfo {
    let port = if bridge_port < u16::MAX {
        bridge_port + 1
    } else {
        bridge_port - 1
    };
    let ip = local_ip().map(|i| i.to_string()).unwrap_or_default();
    let url = if ip.is_empty() {
        String::new()
    } else {
        proxy_url(&ip, port, "sepehr", password)
    };
    LanInfo {
        qr_svg: if url.is_empty() {
            String::new()
        } else {
            qr_svg(&url).unwrap_or_default()
        },
        ip,
        port,
        user: "sepehr".into(),
        password: password.to_string(),
        url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_is_a_local_svg() {
        let svg = qr_svg("http://sepehr:secret@192.168.1.5:18181").unwrap();
        assert!(svg.contains("<svg") && svg.contains("</svg>"));
        assert!(!svg.contains("<image"), "no embedded or remote images");
    }

    #[test]
    fn url_shape() {
        assert_eq!(
            proxy_url("192.168.1.5", 18181, "sepehr", "pw"),
            "http://sepehr:pw@192.168.1.5:18181"
        );
        let i = info(18180, "abcdef");
        assert_eq!(i.port, 18181);
        assert_eq!(i.user, "sepehr");
        assert_eq!(
            proxy_url("192.168.1.5", 18181, "sepehr", "p@ss:w/rd?#%"),
            "http://sepehr:p%40ss%3Aw%2Frd%3F%23%25@192.168.1.5:18181"
        );
        assert_eq!(info(u16::MAX, "pw").port, u16::MAX - 1);
    }
}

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

/// The IPv4 address the kernel would use to reach the LAN/Internet. A UDP
/// `connect` sends nothing; it only makes the kernel pick the route.
pub fn local_ip() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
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

pub fn proxy_url(ip: &str, port: u16, user: &str, password: &str) -> String {
    format!("http://{user}:{password}@{ip}:{port}")
}

pub fn info(bridge_port: u16, password: &str) -> LanInfo {
    let port = bridge_port.saturating_add(1);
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
    }
}

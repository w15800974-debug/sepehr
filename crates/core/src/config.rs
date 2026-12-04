//! User settings (`~/.local/share/sepehr/settings.json`).
use crate::{paths, regions};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Aether only.
    #[default]
    Aether,
    /// Aether (anti-DPI hop) → Psiphon (clean exit IP).
    Chain,
    /// Windscribe alone, direct WireGuard (kernel WireGuard in TUN mode): near-zero overhead.
    Windscribe,
    /// Aether (anti-DPI hop) → Windscribe: the WireGuard UDP packets travel through
    /// Aether's SOCKS5 UDP ASSOCIATE.
    #[serde(rename = "aether_windscribe")]
    AetherWindscribe,
}

impl Mode {
    /// Stage 1 (Aether) runs in this mode.
    pub fn uses_aether(self) -> bool {
        !matches!(self, Mode::Windscribe)
    }
    /// Stage 2 is Windscribe (alone or behind Aether).
    pub fn uses_windscribe(self) -> bool {
        matches!(self, Mode::Windscribe | Mode::AetherWindscribe)
    }
    pub fn id(self) -> &'static str {
        match self {
            Mode::Aether => "aether",
            Mode::Chain => "chain",
            Mode::Windscribe => "windscribe",
            Mode::AetherWindscribe => "aether_windscribe",
        }
    }
    /// Accepts the ids above and the CLI spelling `aether-windscribe`.
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "aether" => Some(Mode::Aether),
            "chain" | "aether_psiphon" => Some(Mode::Chain),
            "windscribe" => Some(Mode::Windscribe),
            "aether_windscribe" => Some(Mode::AetherWindscribe),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Routing {
    /// System proxy, no root.
    #[default]
    Proxy,
    /// Full-system layer-3 TUN through the helper.
    Tun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    pub routing: Routing,
    /// Psiphon exit country; `""` = automatic.
    pub region: String,
    pub bridge_port: u16,
    pub lan_share: bool,
    pub lan_password: String,
    pub bypass_iran: bool,
    pub block_ads: bool,
    pub kill_switch: bool,
    /// Block direct UDP for the user (stops WebRTC leaks in proxy mode).
    pub anti_webrtc: bool,
    /// Set the desktop's system proxy automatically in proxy mode.
    pub set_system_proxy: bool,
    /// Manual: force TLS ClientHello fragmentation from the start.
    pub fragment: bool,
    /// Manual ECH: `None` = off; `Some("")`/`Some("auto")` = auto; else base64.
    pub ech: Option<String>,
    pub auto_reconnect: bool,
    /// Fair parallel race of WireGuard and MASQUE lanes.
    pub race: bool,
    /// Split tunnelling (TUN): users whose traffic bypasses the tunnel.
    pub split_bypass_uids: Vec<u32>,
    pub split_bypass_cidrs: Vec<String>,
    /// Domains that always connect directly / are always refused (suffix match).
    pub split_direct_domains: Vec<String>,
    pub split_block_domains: Vec<String>,
    /// Resolvers the TUN shim asks (IPv4). Empty = built-in Cloudflare/Google/Quad9.
    pub dns_servers: Vec<String>,
    pub lang: String,
    /// Pinned Psiphon exit countries (shown first in the picker).
    pub favorites: Vec<String>,
    /// `"dark"` or `"light"`.
    pub theme: String,
    /// Windscribe data centre id (`0` = automatic: the best usable one).
    pub windscribe_location: i64,
    /// Preferred Windscribe WireGuard UDP port (443 by default; the others are fallbacks).
    pub windscribe_port: u16,
    /// Pinned Windscribe data centres (shown first).
    pub windscribe_favorites: Vec<i64>,
    /// Resolver inside the Windscribe tunnel; empty = Windscribe's own (10.255.255.1).
    pub windscribe_dns: String,
    /// Windscribe protocol: `auto` (probe the network, then pick), `wireguard` or `ikev2` (v0.5.0).
    pub windscribe_protocol: String,
    /// Switch to the next saved Windscribe account when the data of this one runs out (v0.5.0).
    pub windscribe_auto_switch: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Aether,
            routing: Routing::Proxy,
            region: String::new(),
            bridge_port: crate::BRIDGE_PORT,
            lan_share: false,
            lan_password: String::new(),
            bypass_iran: true,
            block_ads: false,
            kill_switch: false,
            anti_webrtc: false,
            set_system_proxy: true,
            fragment: false,
            ech: None,
            auto_reconnect: true,
            race: true,
            split_bypass_uids: vec![],
            split_bypass_cidrs: vec![],
            split_direct_domains: vec![],
            split_block_domains: vec![],
            dns_servers: vec![],
            lang: "fa".into(),
            favorites: vec![],
            theme: "dark".into(),
            windscribe_location: 0,
            windscribe_port: 443,
            windscribe_favorites: vec![],
            windscribe_dns: String::new(),
            windscribe_protocol: "auto".into(),
            windscribe_auto_switch: true,
        }
    }
}

impl Settings {
    /// Validate everything that ends up in a command line, JSON or firewall rule.
    pub fn sanitize(mut self) -> Self {
        self.region = regions::normalize(&self.region);
        if self.bridge_port < 1024 {
            self.bridge_port = crate::BRIDGE_PORT;
        }
        if self.lan_share && self.lan_password.trim().len() < 6 {
            self.lan_password = random_password();
        }
        self.split_bypass_cidrs.retain(|c| valid_cidr(c));
        self.split_direct_domains = clean_domains(&self.split_direct_domains);
        self.split_block_domains = clean_domains(&self.split_block_domains);
        let mut seen_dns = std::collections::HashSet::new();
        self.dns_servers
            .retain(|d| d.parse::<std::net::Ipv4Addr>().is_ok() && seen_dns.insert(d.clone()));
        self.dns_servers.truncate(4);
        if let Some(e) = &self.ech {
            let t = e.trim();
            if !(t.is_empty()
                || t == "auto"
                || t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c)))
            {
                self.ech = None;
            }
        }
        if !["fa", "en"].contains(&self.lang.as_str()) {
            self.lang = "fa".into();
        }
        if !["dark", "light"].contains(&self.theme.as_str()) {
            self.theme = "dark".into();
        }
        if !crate::windscribe::WG_PORTS.contains(&self.windscribe_port) {
            self.windscribe_port = 443;
        }
        if self.windscribe_location < 0 {
            self.windscribe_location = 0;
        }
        if self.windscribe_dns.parse::<std::net::Ipv4Addr>().is_err() {
            self.windscribe_dns.clear();
        }
        if !["auto", "wireguard", "ikev2"].contains(&self.windscribe_protocol.as_str()) {
            self.windscribe_protocol = "auto".into();
        }
        let mut seen_dc = std::collections::HashSet::new();
        self.windscribe_favorites
            .retain(|d| *d > 0 && seen_dc.insert(*d));
        self.windscribe_favorites.truncate(64);
        let mut seen = std::collections::HashSet::new();
        self.favorites = self
            .favorites
            .iter()
            .map(|f| regions::normalize(f))
            .filter(|f| !f.is_empty() && seen.insert(f.clone()))
            .collect();
        self
    }

    pub fn load() -> Self {
        std::fs::read(paths::config_file())
            .ok()
            .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
            .unwrap_or_default()
            .sanitize()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let p = paths::config_file();
        if let Some(d) = p.parent() {
            paths::ensure_dir(d)?;
        }
        let tmp = p.with_extension("tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?,
        )?;
        std::fs::rename(tmp, p)
    }
}

/// Lower-cased, de-duplicated, syntactically plausible domain rules.
pub fn clean_domains(list: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.iter()
        .map(|d| {
            d.trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|d| {
            !d.is_empty()
                && d.len() <= 253
                && d.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                && !d.starts_with('-')
                && seen.insert(d.clone())
        })
        .collect()
}

pub fn valid_cidr(c: &str) -> bool {
    let Some((ip, bits)) = c.split_once('/') else {
        return c.parse::<std::net::Ipv4Addr>().is_ok();
    };
    ip.parse::<std::net::Ipv4Addr>().is_ok() && bits.parse::<u8>().map(|b| b <= 32).unwrap_or(false)
}

pub fn random_password() -> String {
    let mut buf = [0u8; 9];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    }
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_cleans_everything_dangerous() {
        let s = Settings {
            region: "'; DROP".into(),
            bridge_port: 80,
            lan_share: true,
            lan_password: "x".into(),
            split_bypass_cidrs: vec![
                "10.0.0.0/8".into(),
                "evil; rm -rf /".into(),
                "1.2.3.4/99".into(),
            ],
            ech: Some("a b; c".into()),
            lang: "zz".into(),
            theme: "neon".into(),
            favorites: vec![
                "de".into(),
                "DE".into(),
                "'; x".into(),
                "".into(),
                "NL".into(),
            ],
            ..Default::default()
        }
        .sanitize();
        assert_eq!(s.theme, "dark");
        assert_eq!(s.favorites, vec!["DE", "NL"]);
        assert_eq!(s.region, "");
        assert_eq!(s.bridge_port, crate::BRIDGE_PORT);
        assert!(s.lan_password.len() >= 6);
        assert_eq!(s.split_bypass_cidrs, vec!["10.0.0.0/8"]);
        assert_eq!(s.ech, None);
        assert_eq!(s.lang, "fa");
    }

    #[test]
    fn four_modes_with_stable_ids() {
        for (m, id) in [
            (Mode::Aether, "aether"),
            (Mode::Chain, "chain"),
            (Mode::Windscribe, "windscribe"),
            (Mode::AetherWindscribe, "aether_windscribe"),
        ] {
            assert_eq!(m.id(), id);
            assert_eq!(Mode::parse(id), Some(m));
            assert_eq!(serde_json::to_string(&m).unwrap(), format!("\"{id}\""));
            let back: Mode = serde_json::from_str(&format!("\"{id}\"")).unwrap();
            assert_eq!(back, m);
        }
        assert_eq!(
            Mode::parse("aether-windscribe"),
            Some(Mode::AetherWindscribe)
        );
        assert_eq!(Mode::parse("tor"), None);
        assert!(!Mode::Windscribe.uses_aether());
        assert!(Mode::AetherWindscribe.uses_aether() && Mode::AetherWindscribe.uses_windscribe());
        assert!(!Mode::Chain.uses_windscribe());
    }

    #[test]
    fn windscribe_settings_are_sanitized() {
        let s = Settings {
            windscribe_port: 8080,
            windscribe_location: -4,
            windscribe_dns: "evil; rm".into(),
            windscribe_favorites: vec![5, 5, -1, 0, 9],
            ..Default::default()
        }
        .sanitize();
        assert_eq!(s.windscribe_port, 443);
        assert_eq!(s.windscribe_location, 0);
        assert!(s.windscribe_dns.is_empty());
        assert_eq!(s.windscribe_favorites, vec![5, 9]);
        let ok = Settings {
            windscribe_port: 1194,
            windscribe_dns: "9.9.9.9".into(),
            ..Default::default()
        }
        .sanitize();
        assert_eq!(
            (ok.windscribe_port, ok.windscribe_dns.as_str()),
            (1194, "9.9.9.9")
        );
    }

    #[test]
    fn defaults_are_safe() {
        let s = Settings::default();
        assert_eq!(s.mode, Mode::Aether);
        assert_eq!(s.routing, Routing::Proxy);
        assert!(s.ech.is_none(), "ECH is manual-only");
        assert!(!s.lan_share);
    }

    #[test]
    fn json_roundtrip_uses_lowercase_enums() {
        let j = serde_json::to_string(&Settings {
            mode: Mode::Chain,
            routing: Routing::Tun,
            ..Default::default()
        })
        .unwrap();
        assert!(j.contains("\"mode\":\"chain\"") && j.contains("\"routing\":\"tun\""));
        let back: Settings = serde_json::from_str("{\"mode\":\"chain\"}").unwrap();
        assert_eq!(back.mode, Mode::Chain);
    }
}

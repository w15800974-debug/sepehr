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
    /// v0.6.0 "AI Mode": the AI services (OpenAI, Claude, Gemini, ...) go through the Clean-IP lane.
    pub ai_mode: bool,
    /// v0.6.0: the built-in YouTube / Telegram / daily-traffic category goes through the Aether lane.
    pub route_aether_defaults: bool,
    /// v0.6.0: user domains that always take the Aether lane / the Clean-IP lane (suffix match).
    /// (The Direct lane's own list is `split_direct_domains`, unchanged since v0.5.x.)
    pub route_aether_domains: Vec<String>,
    pub route_clean_domains: Vec<String>,
    /// Split tunnelling (Android): package names (`com.example.app`) whose traffic skips the VPN.
    pub split_bypass_packages: Vec<String>,
    /// v0.6.1: in `aether_windscribe` with three-lane routing (AI Mode / Clean-IP rules), connect
    /// Windscribe directly (`true`, default: lower ping and no double tunnel while Aether runs
    /// alongside) instead of tunnelling Windscribe through Aether (`false`).
    pub windscribe_direct_clean: bool,
    /// v0.11.0: extra Windscribe API domains tried after `windscribe.com` (user-supplied).
    pub windscribe_api_domains: Vec<String>,
    /// v0.11.0 (Android): `"exclude"` (default: listed apps bypass VPN) or `"include"` (only listed apps use VPN).
    pub split_bypass_mode: String,
    /// One switch for days of very heavy filtering: every anti-DPI means at once.
    pub emergency: bool,
    /// Dial through the user's own bridge server(s).
    pub bridge_enabled: bool,
    pub bridges: Vec<crate::upstream::Server>,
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
            ai_mode: false,
            route_aether_defaults: false,
            route_aether_domains: vec![],
            route_clean_domains: vec![],
            split_bypass_packages: vec![],
            windscribe_direct_clean: true,
            windscribe_api_domains: vec![],
            split_bypass_mode: "exclude".into(),
            emergency: false,
            bridge_enabled: false,
            bridges: vec![],
        }
    }
}

/// Upper bound of each custom lane list (v0.6.0): keeps the file and the index small.
pub const MAX_ROUTE_DOMAINS: usize = 1000;

impl Settings {
    /// With two engines, does traffic that matches no rule take the Aether lane (v0.6.0)? True when
    /// the user wants something kept clean (AI Mode or Clean-IP domains): then only that goes through
    /// the metered clean engine. Otherwise the v0.5.x default (everything through the second engine).
    pub fn bridge_active(&self) -> bool {
        self.bridge_enabled && !self.bridges.is_empty()
    }

    /// The settings a session really runs with. A bridge carries TCP only, so
    /// Windscribe has to ride Aether (WireGuard) behind it.
    pub fn effective(&self) -> Settings {
        let mut s = self.clone();
        if s.bridge_active() && s.mode.uses_windscribe() {
            s.mode = Mode::AetherWindscribe;
            s.windscribe_direct_clean = false;
            s.windscribe_protocol = "wireguard".into();
        }
        s
    }

    pub fn default_to_aether(&self) -> bool {
        self.ai_mode || !self.route_clean_domains.is_empty()
    }

    /// Validate everything that ends up in a command line, JSON or firewall rule.
    pub fn sanitize(mut self) -> Self {
        self.region = regions::normalize(&self.region);
        if self.bridge_port < 1024 {
            self.bridge_port = crate::BRIDGE_PORT;
        }
        if self.lan_share && self.lan_password.trim().len() < 6 {
            self.lan_password = random_password();
        }
        crate::log::add_secret(&self.lan_password);
        let mut seen_cidr = std::collections::HashSet::new();
        self.split_bypass_cidrs = self
            .split_bypass_cidrs
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| valid_cidr(c) && seen_cidr.insert(c.clone()))
            .take(MAX_ROUTE_DOMAINS)
            .collect();
        let mut seen_uid = std::collections::HashSet::new();
        self.split_bypass_uids.retain(|u| seen_uid.insert(*u));
        self.split_bypass_uids.truncate(128);
        self.split_direct_domains = clean_domains(&self.split_direct_domains);
        self.split_direct_domains.truncate(MAX_ROUTE_DOMAINS);
        self.split_block_domains = clean_domains(&self.split_block_domains);
        self.split_block_domains.truncate(MAX_ROUTE_DOMAINS);
        self.route_aether_domains = clean_domains(&self.route_aether_domains);
        self.route_aether_domains.truncate(MAX_ROUTE_DOMAINS);
        self.route_clean_domains = clean_domains(&self.route_clean_domains);
        self.route_clean_domains.truncate(MAX_ROUTE_DOMAINS);
        self.split_bypass_packages = clean_packages(&self.split_bypass_packages);
        self.split_bypass_packages.truncate(MAX_ROUTE_DOMAINS);
        self.windscribe_api_domains = clean_domains(&self.windscribe_api_domains);
        self.windscribe_api_domains.truncate(16);
        let mut seen_dns = std::collections::HashSet::new();
        self.dns_servers = self
            .dns_servers
            .iter()
            .map(|d| d.trim().to_string())
            .filter(|d| d.parse::<std::net::Ipv4Addr>().is_ok() && seen_dns.insert(d.clone()))
            .take(4)
            .collect();
        self.ech = self.ech.take().and_then(|e| {
            let t = e.trim();
            if t.is_empty()
                || t.eq_ignore_ascii_case("auto")
                || t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
            {
                Some(if t.eq_ignore_ascii_case("auto") {
                    "auto".to_string()
                } else {
                    t.to_string()
                })
            } else {
                None
            }
        });
        self.bridges = crate::upstream::sanitize(&self.bridges);
        for b in &self.bridges {
            crate::log::add_secret(&b.password);
        }
        self.lang = self.lang.trim().to_ascii_lowercase();
        if !["fa", "en"].contains(&self.lang.as_str()) {
            self.lang = "fa".into();
        }
        self.theme = self.theme.trim().to_ascii_lowercase();
        if !["dark", "light"].contains(&self.theme.as_str()) {
            self.theme = "dark".into();
        }
        if !crate::windscribe::WG_PORTS.contains(&self.windscribe_port) {
            self.windscribe_port = 443;
        }
        if self.windscribe_location < 0 {
            self.windscribe_location = 0;
        }
        self.windscribe_dns = self.windscribe_dns.trim().to_string();
        if self.windscribe_dns.parse::<std::net::Ipv4Addr>().is_err() {
            self.windscribe_dns.clear();
        }
        self.windscribe_protocol = self.windscribe_protocol.trim().to_ascii_lowercase();
        if !["auto", "wireguard", "ikev2"].contains(&self.windscribe_protocol.as_str()) {
            self.windscribe_protocol = "auto".into();
        }
        self.split_bypass_mode = self.split_bypass_mode.trim().to_ascii_lowercase();
        if !["exclude", "include"].contains(&self.split_bypass_mode.as_str()) {
            self.split_bypass_mode = "exclude".into();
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
        let path = paths::config_file();
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => return Self::default().sanitize(),
        };
        match serde_json::from_slice::<Settings>(&bytes) {
            Ok(s) => s.sanitize(),
            Err(e) => {
                let bak = path.with_extension("json.corrupt");
                let _ = paths::write_private(&bak, &bytes);
                crate::log::error(
                    "config",
                    &format!(
                        // position only: the parser's message can quote a value (a password)
                        "settings.json could not be parsed (line {}, column {}); backed up to {}",
                        e.line(),
                        e.column(),
                        bak.display()
                    ),
                );
                Self::default().sanitize()
            }
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&paths::config_file())
    }

    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        paths::write_private(path, &bytes)
    }
}

/// Normalize one domain input: strips URL scheme, path, query, port and leading `*.`.
pub fn normalize_domain(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once(['/', '?', '#']) {
        s = host.to_string();
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            s = host.to_string();
        }
    }
    s.trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_string()
}

/// Strictly validates a DNS domain suffix rule (requires at least one dot except for `localhost`,
/// no empty labels, no leading/trailing hyphens on any label, ASCII host chars only).
pub fn valid_domain_rule(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && (d == "localhost" || d.contains('.'))
        && d.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Lower-cased, de-duplicated, syntactically valid domain rules.
pub fn clean_domains(list: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.iter()
        .map(|d| normalize_domain(d))
        .filter(|d| valid_domain_rule(d) && seen.insert(d.clone()))
        .collect()
}

/// De-duplicated, syntactically valid Android application package names.
pub fn clean_packages(list: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.iter()
        .map(|p| p.trim().to_string())
        .filter(|p| valid_package_name(p) && seen.insert(p.clone()))
        .collect()
}

pub fn valid_package_name(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.contains('.')
        && !p.starts_with('.')
        && !p.ends_with('.')
        && !p.contains("..")
        && p.split('.').all(|seg| {
            !seg.is_empty()
                && seg.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

pub fn valid_cidr(c: &str) -> bool {
    let Some((ip, bits)) = c.split_once('/') else {
        return c.parse::<std::net::Ipv4Addr>().is_ok();
    };
    ip.parse::<std::net::Ipv4Addr>().is_ok() && bits.parse::<u8>().map(|b| b <= 32).unwrap_or(false)
}

pub fn random_password() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 12];
    if SystemRandom::new().fill(&mut buf).is_err() {
        panic!("OS CSPRNG unavailable for random_password");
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

    // --------------------------------------------- v0.6.0: settings compatibility --

    /// A realistic `settings.json` written by v0.5.7 (no v0.6.0 key at all).
    const V057_SETTINGS: &str = r#"{
        "mode": "aether_windscribe",
        "routing": "tun",
        "region": "DE",
        "bridge_port": 18180,
        "lan_share": false,
        "lan_password": "",
        "bypass_iran": true,
        "block_ads": true,
        "kill_switch": true,
        "anti_webrtc": false,
        "set_system_proxy": true,
        "fragment": false,
        "ech": null,
        "auto_reconnect": true,
        "race": true,
        "split_bypass_uids": [1001],
        "split_bypass_cidrs": ["203.0.113.0/24"],
        "split_direct_domains": ["office.example.net"],
        "split_block_domains": ["tracker.example.net"],
        "dns_servers": ["1.1.1.1"],
        "lang": "en",
        "favorites": ["NL"],
        "theme": "light",
        "windscribe_location": 12,
        "windscribe_port": 1194,
        "windscribe_favorites": [3, 4],
        "windscribe_dns": "9.9.9.9",
        "windscribe_protocol": "ikev2",
        "windscribe_auto_switch": false
    }"#;

    #[test]
    fn v060_reads_a_v057_settings_file_and_keeps_every_old_value() {
        let s: Settings = serde_json::from_str(V057_SETTINGS).unwrap();
        let s = s.sanitize();
        // everything the old file said is kept
        assert_eq!(s.mode, Mode::AetherWindscribe);
        assert_eq!(s.routing, Routing::Tun);
        assert_eq!(s.region, "DE");
        assert!(s.bypass_iran && s.block_ads && s.kill_switch);
        assert_eq!(s.split_bypass_uids, vec![1001]);
        assert_eq!(s.split_bypass_cidrs, vec!["203.0.113.0/24"]);
        assert_eq!(s.split_direct_domains, vec!["office.example.net"]);
        assert_eq!(s.split_block_domains, vec!["tracker.example.net"]);
        assert_eq!((s.lang.as_str(), s.theme.as_str()), ("en", "light"));
        assert_eq!(s.windscribe_port, 1194);
        assert_eq!(s.windscribe_protocol, "ikev2");
        assert!(!s.windscribe_auto_switch);
        // the new keys take their safe defaults: nothing changes for an upgraded user
        assert!(!s.ai_mode);
        assert!(!s.route_aether_defaults);
        assert!(s.route_aether_domains.is_empty() && s.route_clean_domains.is_empty());
        assert!(
            !s.default_to_aether(),
            "v0.5.x two-engine routing stays as it was"
        );
    }

    #[test]
    fn v060_old_and_minimal_files_still_load() {
        for j in [
            "{}",
            r#"{"mode":"chain"}"#,
            r#"{"lang":"fa","theme":"dark"}"#,
        ] {
            let s: Settings = serde_json::from_str(j).unwrap();
            assert!(!s.ai_mode && s.route_clean_domains.is_empty(), "{j}");
        }
        // a file from a FUTURE version with keys we do not know is read too (forward compatible)
        let s: Settings =
            serde_json::from_str(r#"{"ai_mode":true,"from_the_future":{"x":1},"mode":"chain"}"#)
                .unwrap();
        assert!(s.ai_mode);
        assert_eq!(s.mode, Mode::Chain);
    }

    #[test]
    fn v060_new_fields_roundtrip_and_old_fields_are_still_written() {
        let s = Settings {
            ai_mode: true,
            route_aether_defaults: true,
            route_aether_domains: vec!["fast.example.net".into()],
            route_clean_domains: vec!["bank.example.net".into()],
            split_direct_domains: vec!["office.example.net".into()],
            ..Default::default()
        };
        let j = serde_json::to_string_pretty(&s).unwrap();
        for key in [
            "\"ai_mode\": true",
            "\"route_aether_defaults\": true",
            "\"route_aether_domains\"",
            "\"route_clean_domains\"",
            // a v0.5.x reader still finds the keys it knows
            "\"split_direct_domains\"",
            "\"windscribe_protocol\"",
            "\"bypass_iran\"",
        ] {
            assert!(j.contains(key), "missing {key} in {j}");
        }
        let back: Settings = serde_json::from_str(&j).unwrap();
        assert!(back.ai_mode && back.route_aether_defaults);
        assert_eq!(back.route_aether_domains, vec!["fast.example.net"]);
        assert_eq!(back.route_clean_domains, vec!["bank.example.net"]);
        assert_eq!(back.split_direct_domains, vec!["office.example.net"]);
        assert!(back.default_to_aether());
    }

    #[test]
    fn v060_sanitize_cleans_and_limits_the_lane_lists() {
        let s = Settings {
            route_aether_domains: vec![
                " YouTube.com ".into(),
                "*.youtube.com".into(),
                "bad domain; rm -rf /".into(),
                "".into(),
                "-nope.com".into(),
                "ok-site.net.".into(),
            ],
            route_clean_domains: (0..MAX_ROUTE_DOMAINS + 50)
                .map(|i| format!("site{i}.example.net"))
                .collect(),
            ..Default::default()
        }
        .sanitize();
        assert_eq!(s.route_aether_domains, vec!["youtube.com", "ok-site.net"]);
        assert_eq!(s.route_clean_domains.len(), MAX_ROUTE_DOMAINS);
    }

    #[test]
    fn v060_only_a_wish_for_a_clean_ip_moves_the_default_lane() {
        let mut s = Settings::default();
        assert!(!s.default_to_aether());
        s.route_aether_defaults = true;
        s.route_aether_domains = vec!["a.example.net".into()];
        assert!(
            !s.default_to_aether(),
            "Aether-side options keep the v0.5.x default"
        );
        s.route_clean_domains = vec!["b.example.net".into()];
        assert!(s.default_to_aether());
        s.route_clean_domains.clear();
        s.ai_mode = true;
        assert!(s.default_to_aether());
    }

    #[test]
    fn v060_save_and_load_roundtrip_on_disk_with_an_old_file_first() {
        let dir = std::env::temp_dir().join(format!("sepehr-cfg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("SEPEHR_DATA_DIR", &dir);
        // 1. an old file on disk loads
        std::fs::write(paths::config_file(), V057_SETTINGS).unwrap();
        let old = Settings::load();
        assert_eq!(old.mode, Mode::AetherWindscribe);
        assert!(!old.ai_mode);
        // 2. the new build saves it back with the new keys and the old values
        let mut s = old.clone();
        s.ai_mode = true;
        s.route_clean_domains = vec!["bank.example.net".into()];
        s.save().unwrap();
        let again = Settings::load();
        assert!(again.ai_mode);
        assert_eq!(again.route_clean_domains, vec!["bank.example.net"]);
        assert_eq!(again.split_direct_domains, old.split_direct_domains);
        assert_eq!(again.windscribe_location, 12);
        std::env::remove_var("SEPEHR_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --------------------------------------------- v0.6.1: direct Windscribe --

    #[test]
    fn v061_windscribe_direct_clean_defaults_to_true_and_stays_backwards_compatible() {
        let def = Settings::default();
        assert!(def.windscribe_direct_clean);

        // v0.5.7 / v0.6.0 files without `windscribe_direct_clean` deserialize with the new default
        let old: Settings = serde_json::from_str(V057_SETTINGS).unwrap();
        assert!(old.windscribe_direct_clean);

        let v060: Settings =
            serde_json::from_str(r#"{"mode":"aether_windscribe","ai_mode":true}"#).unwrap();
        assert!(v060.windscribe_direct_clean);

        let custom = Settings {
            mode: Mode::AetherWindscribe,
            ai_mode: true,
            windscribe_direct_clean: false,
            ..Default::default()
        };
        let json = serde_json::to_string(&custom).unwrap();
        assert!(json.contains("\"windscribe_direct_clean\":false"));
        let back: Settings = serde_json::from_str(&json).unwrap();
        assert!(!back.windscribe_direct_clean);
    }

    #[cfg(unix)]
    #[test]
    fn saved_config_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sepehr-cfg-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("settings.json");

        // Pre-seed with overly broad 0644 permissions to ensure save_to tightens it to 0600
        std::fs::write(&cfg_path, "{}").unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let s = Settings {
            lan_password: "secret-password".into(),
            ..Default::default()
        };
        s.save_to(&cfg_path).unwrap();

        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded: Settings = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(loaded.lan_password, "secret-password");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_bypass_packages_validates_and_deduplicates() {
        let s = Settings {
            split_bypass_packages: vec![
                " com.example.bank ".into(),
                "com.example.bank".into(),
                "bad package!".into(),
                "no_dots".into(),
                "1starts.with.digit".into(),
                "ir.mci.ecareapp".into(),
                ".leading.dot".into(),
            ],
            ..Default::default()
        }
        .sanitize();
        assert_eq!(
            s.split_bypass_packages,
            vec!["com.example.bank", "ir.mci.ecareapp"]
        );
    }

    #[test]
    fn a_bridge_keeps_windscribe_on_tcp_capable_paths_only_while_enabled() {
        let mut s = Settings {
            mode: Mode::Windscribe,
            bridges: vec![crate::upstream::Server {
                host: "bridge.example".into(),
                user: "root".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(s.effective().mode, Mode::Windscribe);
        s.bridge_enabled = true;
        let e = s.sanitize().effective();
        assert_eq!(e.mode, Mode::AetherWindscribe);
        assert_eq!(e.bridges[0].port, 22);
    }
}

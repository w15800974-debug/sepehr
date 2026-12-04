//! Windscribe account + API client (pure Rust, no Windscribe binary involved).
//!
//! Endpoints and field names follow the open-source Windscribe clients
//! (`Windscribe/Desktop-App` and `Windscribe/wsnet`):
//!
//! | call                         | purpose                                           |
//! |------------------------------|---------------------------------------------------|
//! | `POST /Session`              | login (`username`, `password`, `2fa_code`)        |
//! | `GET  /Session`              | `SessionStatus` (plan, traffic, reset date)       |
//! | `DELETE /Session`            | logout                                            |
//! | `GET  /Inventory/locations`  | countries → data centres (free / Pro, WG pubkey)  |
//! | `GET  /Inventory/servers`    | nodes (host, ip, ip2, ip3, dc_id, weight, load)   |
//! | `POST /WgConfigs/init`       | register our WireGuard public key                 |
//! | `POST /WgConfigs/connect`    | per-server WireGuard parameters                   |
//!
//! Authenticated calls use `Authorization: Bearer <session_auth_hash>`.
//!
//! Reachability: the first attempt is direct (primary domain, then any extra
//! domains the user configured); if the network is filtered the same request is
//! repeated through the local Aether SOCKS5 port. The raw password is never
//! written to disk; the private WireGuard key lives only in the 0600 session
//! file and is never logged (`WgConfig`'s `Debug` redacts it).
use crate::{log, paths, STAGE1_PORT};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::Duration;

const TAG: &str = "windscribe";
/// Primary API domain (`api.<domain>`), the only one in the public sources.
pub const PRIMARY_DOMAIN: &str = "windscribe.com";
/// WireGuard UDP ports Windscribe accepts; the first is the default.
pub const WG_PORTS: [u16; 6] = [443, 80, 53, 123, 1194, 65142];
/// DNS server reachable inside the Windscribe WireGuard tunnel.
pub const WG_DNS: &str = "10.255.255.1";
pub const FREE_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
const PLATFORM: &str = "linux";
const APP_VERSION: &str = "2.14.0";
const SESSION_TYPE_ID: &str = "3";

// ------------------------------------------------------------------ errors --

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    /// 702 — wrong username or password.
    BadCredentials,
    /// 1340 — the account has 2FA and no code was sent.
    Need2fa,
    /// 1341 — the 2FA code was wrong.
    Bad2fa,
    /// 707 — too many attempts.
    RateLimited,
    /// 703 / 706 — disabled or banned, with the server's message.
    Disabled(String),
    /// 701 — the stored session is no longer valid.
    SessionInvalid,
    /// The login endpoint wants a CAPTCHA (cannot be solved without a browser).
    Captcha,
    /// 1313 — all WireGuard key slots of the account are used.
    KeyLimit,
    /// Free quota used up.
    QuotaExceeded,
    /// Transport failure (DNS, TLS, timeout, filtered).
    Network(String),
    /// Anything else the API said.
    Api(i64, String),
    NotLoggedIn,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::BadCredentials => write!(f, "Windscribe: wrong username or password (702)"),
            WsError::Need2fa => write!(f, "Windscribe: a 2FA code is required (1340)"),
            WsError::Bad2fa => write!(f, "Windscribe: the 2FA code is wrong (1341)"),
            WsError::RateLimited => write!(f, "Windscribe: rate limited, try again later (707)"),
            WsError::Disabled(m) => write!(f, "Windscribe: account disabled: {m}"),
            WsError::SessionInvalid => write!(f, "Windscribe: session expired, log in again (701)"),
            WsError::Captcha => write!(f, "Windscribe: login needs a CAPTCHA"),
            WsError::KeyLimit => write!(f, "Windscribe: WireGuard key limit reached (1313)"),
            WsError::QuotaExceeded => write!(f, "Windscribe: free data quota used up"),
            WsError::Network(m) => write!(f, "Windscribe: network error: {m}"),
            WsError::Api(c, m) => write!(f, "Windscribe: API error {c}: {m}"),
            WsError::NotLoggedIn => write!(f, "Windscribe: not logged in"),
        }
    }
}

impl std::error::Error for WsError {}

impl WsError {
    /// Only transport failures justify trying another route.
    pub fn is_network(&self) -> bool {
        matches!(self, WsError::Network(_))
    }
}

// ------------------------------------------------------------------- types --

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionInfo {
    pub username: String,
    pub email: String,
    /// 0 = unconfirmed.
    pub email_status: i64,
    pub is_premium: bool,
    pub billing_plan_id: i64,
    pub traffic_used: i64,
    /// `-1`/`0` for unlimited (Pro).
    pub traffic_max: i64,
    pub last_reset: String,
    pub premium_expiry: String,
    pub loc_hash: String,
}

impl SessionInfo {
    pub fn unlimited(&self) -> bool {
        self.is_premium && self.traffic_max <= 0
    }
    pub fn plan(&self) -> &'static str {
        if self.is_premium {
            "pro"
        } else {
            "free"
        }
    }
    /// Free accounts without data left cannot connect.
    pub fn exhausted(&self) -> bool {
        !self.unlimited() && self.traffic_max > 0 && self.traffic_used >= self.traffic_max
    }
    pub fn quota(&self) -> i64 {
        if self.unlimited() {
            0
        } else if self.traffic_max > 0 {
            self.traffic_max
        } else {
            FREE_QUOTA_BYTES
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Datacenter {
    pub id: i64,
    pub city: String,
    pub nick: String,
    pub premium: bool,
    pub status: i64,
    pub p2p: bool,
    pub wg_pubkey: String,
    pub wg_endpoint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Location {
    pub id: i64,
    pub name: String,
    pub country_code: String,
    pub continent: String,
    pub datacenters: Vec<Datacenter>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub id: i64,
    pub host: String,
    pub ip: String,
    pub ip2: String,
    pub ip3: String,
    pub dc_id: i64,
    pub weight: i64,
    pub net_load: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    pub locations: Vec<Location>,
    pub nodes: Vec<Node>,
}

impl Inventory {
    pub fn datacenter(&self, id: i64) -> Option<(&Location, &Datacenter)> {
        self.locations
            .iter()
            .find_map(|l| l.datacenters.iter().find(|d| d.id == id).map(|d| (l, d)))
    }
    /// Healthiest node of a data centre: lowest load, then highest weight.
    pub fn best_node(&self, dc: i64) -> Option<&Node> {
        self.nodes
            .iter()
            .filter(|n| n.dc_id == dc && !n.host.is_empty())
            .min_by_key(|n| (n.net_load, -n.weight))
    }
    /// A data centre the account may use, preferring `want`.
    pub fn pick_dc(&self, want: i64, premium: bool) -> Option<i64> {
        let usable = |d: &Datacenter| {
            d.status != 0 && (premium || !d.premium) && self.best_node(d.id).is_some()
        };
        if want != 0 {
            if let Some((_, d)) = self.datacenter(want) {
                if usable(d) {
                    return Some(want);
                }
            }
        }
        self.locations
            .iter()
            .flat_map(|l| l.datacenters.iter())
            .filter(|d| usable(d))
            .filter_map(|d| self.best_node(d.id).map(|n| (n.net_load, d.id)))
            .min()
            .map(|(_, id)| id)
    }
}

/// Everything needed to bring a WireGuard tunnel up. `Debug` never prints keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgConfig {
    pub private_key: String,
    pub preshared_key: String,
    pub peer_public_key: String,
    /// Client address inside the tunnel, e.g. `100.64.12.7/32`.
    pub address: String,
    pub dns: String,
    pub endpoint_ip: Ipv4Addr,
    pub port: u16,
    pub allowed_ips: String,
    pub host: String,
}

impl std::fmt::Debug for WgConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgConfig")
            .field("private_key", &"<redacted>")
            .field("preshared_key", &"<redacted>")
            .field("peer_public_key", &self.peer_public_key)
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("endpoint", &format!("{}:{}", self.endpoint_ip, self.port))
            .field("host", &self.host)
            .finish()
    }
}

impl WgConfig {
    pub fn endpoint(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.endpoint_ip), self.port)
    }
    pub fn with_port(&self, port: u16) -> WgConfig {
        WgConfig {
            port,
            ..self.clone()
        }
    }
    /// Candidate ports: the chosen one first, then every other WireGuard port.
    pub fn port_order(first: u16) -> Vec<u16> {
        let head = if WG_PORTS.contains(&first) {
            first
        } else {
            WG_PORTS[0]
        };
        let mut v = vec![head];
        v.extend(WG_PORTS.iter().copied().filter(|p| *p != head));
        v
    }
}

// -------------------------------------------------------------- persistence --

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Stored {
    pub auth_hash: String,
    pub username: String,
    pub info: SessionInfo,
    pub wg_private: String,
    pub wg_public: String,
    pub preshared: String,
    pub allowed_ips: String,
    pub hashed_cidr: String,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("username", &self.username)
            .field("auth_hash", &"<redacted>")
            .field("wg_private", &"<redacted>")
            .finish()
    }
}

pub fn session_file() -> std::path::PathBuf {
    paths::data_dir().join("windscribe.json")
}

fn inventory_file() -> std::path::PathBuf {
    paths::data_dir().join("windscribe-inventory.json")
}

/// Write `bytes` atomically with mode 0600 (never world/group readable, not even briefly).
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        paths::ensure_dir(d)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(tmp, path)
}

impl Stored {
    pub fn load() -> Option<Stored> {
        let b = std::fs::read(session_file()).ok()?;
        let s: Stored = serde_json::from_slice(&b).ok()?;
        (!s.auth_hash.is_empty()).then_some(s)
    }
    pub fn save(&self) -> std::io::Result<()> {
        write_private(
            &session_file(),
            &serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?,
        )
    }
    pub fn clear() {
        let _ = std::fs::remove_file(session_file());
        let _ = std::fs::remove_file(inventory_file());
    }
}

pub fn load_inventory() -> Option<Inventory> {
    serde_json::from_slice(&std::fs::read(inventory_file()).ok()?).ok()
}

fn save_inventory(i: &Inventory) {
    if let Ok(b) = serde_json::to_vec(i) {
        let _ = write_private(&inventory_file(), &b);
    }
}

// ------------------------------------------------------------------ parsing --

fn int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_f64().map(|f| f as i64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        .unwrap_or(0)
}

fn text(v: &Value) -> String {
    v.as_str().map(str::to_string).unwrap_or_default()
}

fn flag(v: &Value) -> bool {
    v.as_bool().unwrap_or_else(|| int(v) != 0)
}

/// Map an API `errorCode` envelope to a typed error (None = no error).
pub fn api_error(v: &Value) -> Option<WsError> {
    let code = v.get("errorCode").map(int)?;
    let msg = v
        .get("errorMessage")
        .map(text)
        .filter(|m| !m.is_empty())
        .or_else(|| v.get("errorDescription").map(text))
        .unwrap_or_default();
    let low = msg.to_ascii_lowercase();
    Some(match code {
        701 => WsError::SessionInvalid,
        702 => WsError::BadCredentials,
        703 | 706 => WsError::Disabled(msg),
        707 => WsError::RateLimited,
        1313 => WsError::KeyLimit,
        1340 => WsError::Need2fa,
        1341 => WsError::Bad2fa,
        _ if low.contains("captcha") || low.contains("secure_token") => WsError::Captcha,
        _ if low.contains("bandwidth") || (low.contains("traffic") && low.contains("limit")) => {
            WsError::QuotaExceeded
        }
        c => WsError::Api(c, msg),
    })
}

fn parse_body(body: &[u8]) -> std::result::Result<Value, WsError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| WsError::Network("the server did not answer with JSON".into()))?;
    if let Some(e) = api_error(&v) {
        return Err(e);
    }
    if v.get("data").is_none() {
        return Err(WsError::Network("the response has no data".into()));
    }
    Ok(v)
}

/// `POST /Session` and `GET /Session` share the same `data` object.
pub fn parse_session(v: &Value) -> std::result::Result<(String, SessionInfo), WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    let d = v
        .get("data")
        .ok_or_else(|| WsError::Network("no data".into()))?;
    let g = |k: &str| d.get(k).map(int).unwrap_or(0);
    let s = |k: &str| d.get(k).map(text).unwrap_or_default();
    let info = SessionInfo {
        username: s("username"),
        email: s("email"),
        email_status: g("email_status"),
        is_premium: g("is_premium") == 1,
        billing_plan_id: g("billing_plan_id"),
        traffic_used: g("traffic_used"),
        traffic_max: g("traffic_max"),
        last_reset: s("last_reset"),
        premium_expiry: s("premium_expiry_date"),
        loc_hash: s("loc_hash"),
    };
    Ok((s("session_auth_hash"), info))
}

pub fn parse_locations(v: &Value) -> std::result::Result<Vec<Location>, WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    let arr = v["data"]["locations"]
        .as_array()
        .ok_or_else(|| WsError::Network("no locations in the response".into()))?;
    let mut out = vec![];
    for l in arr {
        let dcs = l["datacenters"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|d| Datacenter {
                        id: int(&d["id"]),
                        city: text(&d["city"]),
                        nick: text(&d["nick"]),
                        premium: flag(&d["premium"]),
                        status: d.get("status").map(int).unwrap_or(1),
                        p2p: flag(&d["p2p"]),
                        wg_pubkey: text(&d["wg_pubkey"]),
                        wg_endpoint: text(&d["wg_endpoint"]),
                    })
                    .filter(|d| d.id != 0)
                    .collect()
            })
            .unwrap_or_default();
        let cc = text(&l["country_code"]).to_ascii_uppercase();
        if cc.is_empty() {
            continue;
        }
        out.push(Location {
            id: int(&l["id"]),
            name: text(&l["name"]),
            country_code: cc,
            continent: text(&l["continent"]),
            datacenters: dcs,
        });
    }
    Ok(out)
}

pub fn parse_nodes(v: &Value) -> std::result::Result<Vec<Node>, WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    let arr = v["data"]["servers"]
        .as_array()
        .ok_or_else(|| WsError::Network("no servers in the response".into()))?;
    Ok(arr
        .iter()
        .map(|n| Node {
            id: int(&n["id"]),
            host: text(&n["host"]),
            ip: text(&n["ip"]),
            ip2: text(&n["ip2"]),
            ip3: text(&n["ip3"]),
            dc_id: int(&n["dc_id"]),
            weight: int(&n["weight"]),
            net_load: int(&n["net_load"]),
        })
        .collect())
}

/// Result of `WgConfigs/init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgInit {
    pub preshared_key: String,
    pub allowed_ips: String,
    pub hashed_cidr: Vec<String>,
}

pub fn parse_wg_init(v: &Value) -> std::result::Result<WgInit, WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    let c = &v["data"]["config"];
    let mut allowed = text(&c["AllowedIPs"]);
    if allowed.is_empty() {
        allowed = "0.0.0.0/0".into();
    }
    let cidr: Vec<String> = c["HashedCIDR"]
        .as_array()
        .map(|a| a.iter().map(text).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if cidr.is_empty() {
        return Err(WsError::Network(
            "WgConfigs/init: HashedCIDR is missing".into(),
        ));
    }
    Ok(WgInit {
        preshared_key: text(&c["PresharedKey"]),
        allowed_ips: allowed,
        hashed_cidr: cidr,
    })
}

/// The client address Windscribe derives from the public key: the network part
/// of `HashedCIDR` plus the first 4 bytes of SHA-256(pubkey) as host bits.
pub fn client_address(cidr: &str, public_key_b64: &str) -> Option<String> {
    let (ip, prefix) = cidr.split_once('/')?;
    let prefix: u32 = prefix.parse().ok().filter(|p| *p <= 32)?;
    let net: Ipv4Addr = ip.parse().ok()?;
    let key = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64)
        .ok()?;
    let h = Sha256::digest(&key);
    let hash = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
    let host_mask = if prefix == 0 {
        u32::MAX
    } else if prefix == 32 {
        0
    } else {
        (1u32 << (32 - prefix)) - 1
    };
    let v = (u32::from(net) & !host_mask) | (hash & host_mask);
    Some(format!("{}/32", Ipv4Addr::from(v)))
}

/// Parameters of a `WgConfigs/connect` answer. The schema is not published, so
/// the well-known WireGuard names are looked up (case-insensitive) anywhere under `data`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WgConnect {
    pub endpoint: String,
    pub public_key: String,
    pub dns: String,
    pub address: String,
    pub preshared_key: String,
}

pub fn parse_wg_connect(v: &Value) -> std::result::Result<WgConnect, WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    fn walk(v: &Value, out: &mut WgConnect) {
        match v {
            Value::Object(m) => {
                for (k, val) in m {
                    let s = val.as_str().unwrap_or("").to_string();
                    let slot = match k.to_ascii_lowercase().as_str() {
                        "endpoint" | "wg_endpoint" => Some(&mut out.endpoint),
                        "publickey" | "public_key" | "wg_pubkey" => Some(&mut out.public_key),
                        "dns" => Some(&mut out.dns),
                        "address" => Some(&mut out.address),
                        "presharedkey" | "preshared_key" => Some(&mut out.preshared_key),
                        _ => None,
                    };
                    if let Some(slot) = slot {
                        if slot.is_empty() {
                            *slot = s;
                        }
                    }
                    walk(val, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = WgConnect::default();
    walk(&v["data"], &mut out);
    Ok(out)
}

/// Split `ip:port` or a bare IPv4 into address + port.
pub fn parse_endpoint(e: &str, default_port: u16) -> Option<(Ipv4Addr, u16)> {
    let e = e.trim();
    if let Ok(sa) = e.parse::<SocketAddr>() {
        if let IpAddr::V4(ip) = sa.ip() {
            return Some((ip, sa.port()));
        }
    }
    if let Ok(ip) = e.parse::<Ipv4Addr>() {
        return Some((ip, default_port));
    }
    let (h, p) = e.rsplit_once(':')?;
    Some((h.parse().ok()?, p.parse().ok()?))
}

/// Assemble the final tunnel parameters from all API answers.
pub fn build_config(
    st: &Stored,
    init: &WgInit,
    connect: &WgConnect,
    dc: &Datacenter,
    node: &Node,
) -> Result<WgConfig> {
    let address = client_address(&init.hashed_cidr[0], &st.wg_public)
        .or_else(|| {
            connect
                .address
                .split(',')
                .next()
                .map(|a| a.trim().to_string())
        })
        .filter(|a| !a.is_empty())
        .ok_or_else(|| anyhow!("cannot derive the tunnel address"))?;
    // endpoint: explicit answer first, then the data-centre record, then the node IPs
    let mut ep = parse_endpoint(&connect.endpoint, WG_PORTS[0])
        .or_else(|| parse_endpoint(&dc.wg_endpoint, WG_PORTS[0]));
    if ep.is_none() {
        ep = [&node.ip3, &node.ip2, &node.ip]
            .iter()
            .find_map(|s| s.parse::<Ipv4Addr>().ok())
            .map(|ip| (ip, WG_PORTS[0]));
    }
    let (endpoint_ip, port) = ep.ok_or_else(|| anyhow!("no WireGuard endpoint for this server"))?;
    let peer = if connect.public_key.is_empty() {
        dc.wg_pubkey.clone()
    } else {
        connect.public_key.clone()
    };
    if !valid_key(&peer) {
        bail!("the server sent no valid WireGuard public key");
    }
    let psk = if init.preshared_key.is_empty() {
        connect.preshared_key.clone()
    } else {
        init.preshared_key.clone()
    };
    Ok(WgConfig {
        private_key: st.wg_private.clone(),
        preshared_key: psk,
        peer_public_key: peer,
        address,
        dns: if connect.dns.is_empty() {
            WG_DNS.into()
        } else {
            connect
                .dns
                .split(',')
                .next()
                .unwrap_or(WG_DNS)
                .trim()
                .into()
        },
        endpoint_ip,
        port: if WG_PORTS.contains(&port) {
            port
        } else {
            WG_PORTS[0]
        },
        allowed_ips: "0.0.0.0/0".into(),
        host: node.host.clone(),
    })
}

/// A WireGuard key is 32 bytes of standard base64 (44 chars).
pub fn valid_key(k: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(k)
        .map(|b| b.len() == 32)
        .unwrap_or(false)
}

/// New clamped X25519 key pair `(private, public)` as base64.
pub fn generate_keypair() -> Result<(String, String)> {
    use std::io::Read;
    let mut k = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut k)?;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let secret = boringtun::x25519::StaticSecret::from(k);
    let public = boringtun::x25519::PublicKey::from(&secret);
    let b = base64::engine::general_purpose::STANDARD;
    Ok((b.encode(k), b.encode(public.as_bytes())))
}

// --------------------------------------------------------------------- API --

/// How a request reaches the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Route {
    /// Direct first, Aether (if it is up) when the direct path fails.
    #[default]
    Auto,
    /// Only through the local Aether SOCKS5 port.
    Aether,
    /// Only direct.
    Direct,
}

#[derive(Debug, Clone)]
pub struct Api {
    pub route: Route,
    pub aether: SocketAddr,
    /// Extra API domains tried after the primary one (user supplied).
    pub extra_domains: Vec<String>,
    pub timeout: Duration,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            route: Route::Auto,
            aether: ([127, 0, 0, 1], STAGE1_PORT).into(),
            extra_domains: vec![],
            timeout: Duration::from_secs(12),
        }
    }
}

pub fn api_host(domain: &str) -> String {
    if domain.parse::<IpAddr>().is_ok() {
        domain.to_string()
    } else {
        format!("api.{domain}")
    }
}

#[derive(Clone, Copy)]
enum Method {
    Get,
    Post,
    Delete,
}

impl Api {
    fn client(&self, via: Option<SocketAddr>) -> Result<reqwest::Client> {
        let mut b = reqwest::Client::builder()
            .timeout(self.timeout)
            .connect_timeout(self.timeout)
            .user_agent("Windscribe/2.14 (Linux)")
            .no_proxy();
        if let Some(a) = via {
            b = b.proxy(reqwest::Proxy::all(format!("socks5h://{a}"))?);
        }
        Ok(b.build()?)
    }

    async fn once(
        &self,
        via: Option<SocketAddr>,
        host: &str,
        m: Method,
        path: &str,
        form: &[(&str, &str)],
        auth: Option<&str>,
    ) -> std::result::Result<Value, WsError> {
        let c = self
            .client(via)
            .map_err(|e| WsError::Network(e.to_string()))?;
        let url = format!("https://{host}/{path}");
        let mut all: Vec<(&str, &str)> = form.to_vec();
        all.push(("platform", PLATFORM));
        all.push(("app_version", APP_VERSION));
        let mut rb = match m {
            Method::Get => c.get(&url).query(&all),
            Method::Delete => c.delete(&url).query(&all),
            Method::Post => c.post(&url).form(&all),
        };
        if let Some(a) = auth {
            rb = rb.bearer_auth(a);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| WsError::Network(log::redact(&e.without_url().to_string())))?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| WsError::Network(e.without_url().to_string()))?;
        match parse_body(&body) {
            // a Cloudflare / CAPTCHA wall in front of the endpoint
            Err(WsError::Network(_)) if status.as_u16() == 403 => Err(WsError::Captcha),
            Err(WsError::Network(m)) if status.is_server_error() => {
                Err(WsError::Network(format!("{m} (HTTP {})", status.as_u16())))
            }
            other => other,
        }
    }

    /// One logical request with the whole anti-filter strategy.
    async fn call(
        &self,
        m: Method,
        path: &str,
        form: &[(&str, &str)],
        auth: Option<&str>,
    ) -> std::result::Result<Value, WsError> {
        let mut domains = vec![PRIMARY_DOMAIN.to_string()];
        domains.extend(self.extra_domains.iter().cloned());
        let mut last = WsError::Network("no route".into());
        if self.route != Route::Aether {
            for d in &domains {
                match self.once(None, &api_host(d), m, path, form, auth).await {
                    Err(e) if e.is_network() => {
                        log::warn(TAG, &format!("direct {path} via {d} failed: {e}"));
                        last = e;
                    }
                    other => return other,
                }
            }
            if self.route == Route::Direct {
                return Err(last);
            }
        }
        // second line: through the Aether bridge (filtered network)
        if crate::socks::greeting_ok(self.aether, Duration::from_millis(800)).await {
            for d in &domains {
                match self
                    .once(Some(self.aether), &api_host(d), m, path, form, auth)
                    .await
                {
                    Err(e) if e.is_network() => {
                        log::warn(TAG, &format!("{path} via Aether/{d} failed: {e}"));
                        last = e;
                    }
                    other => return other,
                }
            }
        } else if self.route == Route::Aether {
            return Err(WsError::Network(
                "Aether is not running (connect in Aether mode first)".into(),
            ));
        }
        Err(last)
    }

    /// Log in. The raw password is only sent, never stored.
    pub async fn login(
        &self,
        username: &str,
        password: &str,
        code_2fa: &str,
    ) -> std::result::Result<Stored, WsError> {
        let v = self
            .call(
                Method::Post,
                "Session",
                &[
                    ("username", username),
                    ("password", password),
                    ("2fa_code", code_2fa),
                    ("session_type_id", SESSION_TYPE_ID),
                ],
                None,
            )
            .await?;
        let (hash, info) = parse_session(&v)?;
        if hash.is_empty() {
            return Err(WsError::Api(0, "no session_auth_hash in the answer".into()));
        }
        let st = Stored {
            auth_hash: hash,
            username: if info.username.is_empty() {
                username.to_string()
            } else {
                info.username.clone()
            },
            info,
            ..Default::default()
        };
        st.save().map_err(|e| WsError::Network(e.to_string()))?;
        log::info(TAG, &format!("logged in as {}", st.username));
        Ok(st)
    }

    /// Refresh `SessionStatus` and persist it.
    pub async fn status(&self) -> std::result::Result<Stored, WsError> {
        let mut st = Stored::load().ok_or(WsError::NotLoggedIn)?;
        match self
            .call(Method::Get, "Session", &[], Some(&st.auth_hash))
            .await
        {
            Ok(v) => {
                let (_, info) = parse_session(&v)?;
                st.info = info;
                let _ = st.save();
                Ok(st)
            }
            Err(WsError::SessionInvalid) => {
                Stored::clear();
                Err(WsError::SessionInvalid)
            }
            Err(e) => Err(e),
        }
    }

    /// Delete the server-side session (best effort) and every local file.
    pub async fn logout(&self) {
        if let Some(st) = Stored::load() {
            let _ = self
                .call(Method::Delete, "Session", &[], Some(&st.auth_hash))
                .await;
        }
        Stored::clear();
        log::info(TAG, "logged out");
    }

    /// Locations + nodes (cached on disk; `refresh` forces the network).
    pub async fn inventory(&self, refresh: bool) -> std::result::Result<Inventory, WsError> {
        if !refresh {
            if let Some(i) = load_inventory().filter(|i| !i.locations.is_empty()) {
                return Ok(i);
            }
        }
        let st = Stored::load().ok_or(WsError::NotLoggedIn)?;
        let l = self
            .call(Method::Get, "Inventory/locations", &[], Some(&st.auth_hash))
            .await?;
        let s = self
            .call(Method::Get, "Inventory/servers", &[], Some(&st.auth_hash))
            .await?;
        let inv = Inventory {
            locations: parse_locations(&l)?,
            nodes: parse_nodes(&s)?,
        };
        save_inventory(&inv);
        Ok(inv)
    }

    /// Register our public key (once) and fetch the parameters for `dc_id`.
    pub async fn wg_config(&self, dc_id: i64) -> Result<WgConfig> {
        let mut st = Stored::load().ok_or(WsError::NotLoggedIn)?;
        if st.info.exhausted() {
            return Err(WsError::QuotaExceeded.into());
        }
        let inv = self.inventory(false).await?;
        let dc_id = inv
            .pick_dc(dc_id, st.info.is_premium)
            .ok_or_else(|| anyhow!("no usable Windscribe location for this account"))?;
        let (_, dc) = inv.datacenter(dc_id).context("unknown data centre")?;
        let node = inv.best_node(dc_id).context("no server in this location")?;
        let mut force = false;
        loop {
            if !valid_key(&st.wg_private) || !valid_key(&st.wg_public) {
                let (pr, pu) = generate_keypair()?;
                st.wg_private = pr;
                st.wg_public = pu;
                st.hashed_cidr.clear();
                st.save()?;
            }
            if st.hashed_cidr.is_empty() || force {
                let v = self
                    .call(
                        Method::Post,
                        "WgConfigs/init",
                        &[
                            ("wg_pubkey", &st.wg_public),
                            ("force_init", if force { "1" } else { "0" }),
                        ],
                        Some(&st.auth_hash),
                    )
                    .await;
                match v.and_then(|v| parse_wg_init(&v)) {
                    Ok(init) => {
                        st.preshared = init.preshared_key;
                        st.allowed_ips = init.allowed_ips;
                        st.hashed_cidr = init.hashed_cidr[0].clone();
                        st.save()?;
                    }
                    Err(WsError::KeyLimit) if !force => {
                        force = true; // drop the account's oldest key
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            break;
        }
        let init = WgInit {
            preshared_key: st.preshared.clone(),
            allowed_ips: st.allowed_ips.clone(),
            hashed_cidr: vec![st.hashed_cidr.clone()],
        };
        let v = self
            .call(
                Method::Post,
                "WgConfigs/connect",
                &[
                    ("wg_pubkey", &st.wg_public),
                    ("hostname", &node.host),
                    ("wg_ttl", "0"),
                ],
                Some(&st.auth_hash),
            )
            .await;
        let connect = match v.and_then(|v| parse_wg_connect(&v)) {
            Ok(c) => c,
            Err(WsError::SessionInvalid) => return Err(WsError::SessionInvalid.into()),
            // a refused connect still leaves enough to build from the inventory
            Err(e) => {
                log::warn(TAG, &format!("WgConfigs/connect: {e}; using the inventory"));
                WgConnect::default()
            }
        };
        let cfg = build_config(&st, &init, &connect, dc, node)?;
        log::info(TAG, &format!("WireGuard config ready: {cfg:?}"));
        Ok(cfg)
    }
}

/// Human readable usage line: `2.4 GB of 10.0 GB` / `2.4 GB (unlimited)`.
pub fn usage_line(i: &SessionInfo) -> String {
    let gb = |b: i64| format!("{:.1} GB", b as f64 / 1_073_741_824.0);
    if i.unlimited() {
        format!("{} (unlimited)", gb(i.traffic_used))
    } else {
        format!("{} of {}", gb(i.traffic_used), gb(i.quota()))
    }
}

/// JSON for the GUI/CLI: never contains the session hash or any key.
pub fn public_view() -> Value {
    match Stored::load() {
        None => serde_json::json!({"logged_in": false}),
        Some(s) => serde_json::json!({
            "logged_in": true,
            "username": s.username,
            "plan": s.info.plan(),
            "unlimited": s.info.unlimited(),
            "traffic_used": s.info.traffic_used,
            "traffic_max": s.info.quota(),
            "last_reset": s.info.last_reset,
            "premium_expiry": s.info.premium_expiry,
            "email": s.info.email,
            "email_confirmed": s.info.email_status != 0,
            "usage": usage_line(&s.info),
            "exhausted": s.info.exhausted(),
        }),
    }
}

/// Locations as the GUI needs them (no WireGuard keys).
pub fn locations_view(inv: &Inventory, premium: bool) -> Value {
    let list: Vec<Value> = inv
        .locations
        .iter()
        .map(|l| {
            let dcs: Vec<Value> = l
                .datacenters
                .iter()
                .filter(|d| d.status != 0)
                .map(|d| {
                    serde_json::json!({
                        "id": d.id, "city": d.city, "nick": d.nick,
                        "pro": d.premium, "locked": d.premium && !premium,
                        "online": inv.best_node(d.id).is_some(),
                    })
                })
                .collect();
            serde_json::json!({
                "id": l.id, "name": l.name, "cc": l.country_code,
                "continent": l.continent, "dcs": dcs,
            })
        })
        .filter(|l| !l["dcs"].as_array().map(|a| a.is_empty()).unwrap_or(true))
        .collect();
    Value::Array(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn login_ok() -> Value {
        json!({"data": {
            "session_auth_hash": "abc123", "username": "mina", "user_id": "u1",
            "email": "m@x.org", "email_status": 1, "is_premium": 0,
            "billing_plan_id": -9, "traffic_used": 2576980377.0f64,
            "traffic_max": 10737418240i64, "last_reset": "2026-05-01",
            "loc_hash": "h", "status": 1
        }})
    }

    #[test]
    fn login_answer_gives_hash_and_free_status() {
        let (h, i) = parse_session(&login_ok()).unwrap();
        assert_eq!(h, "abc123");
        assert_eq!(i.username, "mina");
        assert!(!i.is_premium && !i.unlimited());
        assert_eq!(i.plan(), "free");
        assert_eq!(usage_line(&i), "2.4 GB of 10.0 GB");
        assert!(!i.exhausted());
    }

    #[test]
    fn pro_account_is_unlimited() {
        let v = json!({"data": {"session_auth_hash": "x", "username": "p",
            "is_premium": 1, "traffic_used": 1073741824i64, "traffic_max": -1}});
        let (_, i) = parse_session(&v).unwrap();
        assert!(i.unlimited());
        assert_eq!(usage_line(&i), "1.0 GB (unlimited)");
        assert_eq!(i.plan(), "pro");
    }

    #[test]
    fn exhausted_free_quota_is_detected() {
        let i = SessionInfo {
            traffic_used: 11 * 1024 * 1024 * 1024,
            traffic_max: FREE_QUOTA_BYTES,
            ..Default::default()
        };
        assert!(i.exhausted());
    }

    #[test]
    fn error_codes_map_to_typed_errors() {
        let e = |c: i64| api_error(&json!({"errorCode": c, "errorMessage": "m"})).unwrap();
        assert_eq!(e(702), WsError::BadCredentials);
        assert_eq!(e(1340), WsError::Need2fa);
        assert_eq!(e(1341), WsError::Bad2fa);
        assert_eq!(e(707), WsError::RateLimited);
        assert_eq!(e(701), WsError::SessionInvalid);
        assert_eq!(e(1313), WsError::KeyLimit);
        assert_eq!(e(706), WsError::Disabled("m".into()));
        assert!(matches!(e(9999), WsError::Api(9999, _)));
        assert_eq!(
            api_error(&json!({"errorCode": 1337, "errorMessage": "Captcha required"})),
            Some(WsError::Captcha)
        );
        assert_eq!(api_error(&login_ok()), None);
        assert_eq!(
            parse_session(&json!({"errorCode": 1340})),
            Err(WsError::Need2fa)
        );
    }

    #[test]
    fn locations_and_nodes_are_parsed_with_free_and_pro_split() {
        let l = json!({"data": {"locations": [
            {"id": 1, "name": "Canada", "country_code": "ca", "short_name": "CA",
             "datacenters": [
               {"id": 11, "city": "Toronto", "nick": "Mountie", "premium": 0, "status": 1, "p2p": 1,
                "wg_pubkey": "pk", "wg_endpoint": "1.2.3.4:443"},
               {"id": 12, "city": "Vancouver", "nick": "Granville", "premium": 1, "status": 1}]},
            {"id": 2, "name": "Israel", "country_code": "IL", "datacenters": []}
        ]}});
        let locs = parse_locations(&l).unwrap();
        assert_eq!(locs[0].country_code, "CA");
        assert!(!locs[0].datacenters[0].premium && locs[0].datacenters[1].premium);
        let n = json!({"data": {"servers": [
            {"id": 1, "host": "ca-001.example", "ip": "9.9.9.1", "ip2": "9.9.9.2", "ip3": "9.9.9.3", "dc_id": 11, "weight": 1, "net_load": 40},
            {"id": 2, "host": "ca-002.example", "ip": "9.9.9.4", "ip2": "9.9.9.5", "ip3": null, "dc_id": 11, "weight": 1, "net_load": 10},
            {"id": 3, "host": "ca-pro.example", "ip": "8.8.8.1", "ip2": "8.8.8.2", "ip3": "8.8.8.3", "dc_id": 12, "weight": 1, "net_load": 5}
        ]}});
        let inv = Inventory {
            locations: locs,
            nodes: parse_nodes(&n).unwrap(),
        };
        assert_eq!(inv.best_node(11).unwrap().host, "ca-002.example");
        // a free account never gets the Pro data centre
        assert_eq!(inv.pick_dc(12, false), Some(11));
        assert_eq!(inv.pick_dc(12, true), Some(12));
        assert_eq!(inv.pick_dc(0, false), Some(11));
        let view = locations_view(&inv, false);
        assert_eq!(view[0]["dcs"][1]["locked"], json!(true));
        assert_eq!(view[0]["dcs"][0]["locked"], json!(false));
    }

    #[test]
    fn wg_init_and_client_address() {
        let v = json!({"data": {"config": {
            "PresharedKey": "psk", "AllowedIPs": "0.0.0.0/0",
            "HashedCIDR": ["100.64.0.0/10"]}}});
        let i = parse_wg_init(&v).unwrap();
        assert_eq!(i.hashed_cidr, vec!["100.64.0.0/10"]);
        let (_, public) = generate_keypair().unwrap();
        let a = client_address(&i.hashed_cidr[0], &public).unwrap();
        assert!(a.ends_with("/32"));
        let ip: Ipv4Addr = a.trim_end_matches("/32").parse().unwrap();
        assert_eq!(
            u32::from(ip) & 0xffc0_0000,
            u32::from(Ipv4Addr::new(100, 64, 0, 0))
        );
        assert_eq!(a, client_address(&i.hashed_cidr[0], &public).unwrap());
        assert!(parse_wg_init(&json!({"data": {"config": {}}})).is_err());
        assert_eq!(
            parse_wg_init(&json!({"errorCode": 1313})),
            Err(WsError::KeyLimit)
        );
    }

    #[test]
    fn wg_connect_is_found_anywhere_and_config_is_built() {
        let v = json!({"data": {"config": {"Interface": {"Address": "100.64.1.2/32", "DNS": "10.255.255.1"},
            "Peer": {"Endpoint": "5.6.7.8:1194"}}}});
        let c = parse_wg_connect(&v).unwrap();
        assert_eq!(c.endpoint, "5.6.7.8:1194");
        assert_eq!(c.dns, "10.255.255.1");
        let (pr, pu) = generate_keypair().unwrap();
        let (_, srv_pub) = generate_keypair().unwrap();
        let st = Stored {
            wg_private: pr,
            wg_public: pu,
            ..Default::default()
        };
        let init = WgInit {
            preshared_key: "p".into(),
            allowed_ips: "0.0.0.0/0".into(),
            hashed_cidr: vec!["100.64.0.0/10".into()],
        };
        let dc = Datacenter {
            id: 1,
            wg_pubkey: srv_pub.clone(),
            ..Default::default()
        };
        let node = Node {
            host: "h".into(),
            ip3: "5.5.5.5".into(),
            ..Default::default()
        };
        let cfg = build_config(&st, &init, &c, &dc, &node).unwrap();
        assert_eq!(cfg.endpoint(), "5.6.7.8:1194".parse().unwrap());
        assert_eq!(cfg.peer_public_key, srv_pub);
        // no endpoint anywhere -> node ip3 on 443
        let cfg = build_config(&st, &init, &WgConnect::default(), &dc, &node).unwrap();
        assert_eq!(cfg.endpoint(), "5.5.5.5:443".parse().unwrap());
        assert_eq!(cfg.dns, WG_DNS);
        // a bad public key is refused
        let bad = Datacenter {
            wg_pubkey: "nope".into(),
            ..Default::default()
        };
        assert!(build_config(&st, &init, &WgConnect::default(), &bad, &node).is_err());
    }

    #[test]
    fn private_key_never_reaches_debug_output_or_the_log_redactor() {
        let (pr, _) = generate_keypair().unwrap();
        let cfg = WgConfig {
            private_key: pr.clone(),
            preshared_key: pr.clone(),
            peer_public_key: "pub".into(),
            address: "100.64.0.1/32".into(),
            dns: WG_DNS.into(),
            endpoint_ip: Ipv4Addr::new(1, 2, 3, 4),
            port: 443,
            allowed_ips: "0.0.0.0/0".into(),
            host: "h".into(),
        };
        assert!(!format!("{cfg:?}").contains(&pr));
        let st = Stored {
            wg_private: pr.clone(),
            auth_hash: "SECRETHASH".into(),
            ..Default::default()
        };
        let d = format!("{st:?}");
        assert!(!d.contains(&pr) && !d.contains("SECRETHASH"));
        let line = format!("PrivateKey = {pr} and wg_private: {pr}");
        assert!(!log::redact(&line).contains(&pr));
        assert!(!log::redact(&format!("bare {pr} key")).contains(&pr));
        assert!(!log::redact("session_auth_hash=abc123def").contains("abc123def"));
    }

    #[test]
    fn endpoint_parsing_and_port_order() {
        assert_eq!(
            parse_endpoint("1.2.3.4:80", 443),
            Some((Ipv4Addr::new(1, 2, 3, 4), 80))
        );
        assert_eq!(
            parse_endpoint("1.2.3.4", 443),
            Some((Ipv4Addr::new(1, 2, 3, 4), 443))
        );
        assert_eq!(parse_endpoint("host.example:443", 443), None);
        assert_eq!(WgConfig::port_order(0), vec![443, 80, 53, 123, 1194, 65142]);
        assert_eq!(
            WgConfig::port_order(53),
            vec![53, 443, 80, 123, 1194, 65142]
        );
        assert_eq!(api_host("windscribe.com"), "api.windscribe.com");
        assert_eq!(api_host("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn session_file_is_private_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("sepehr-ws-{}", std::process::id()));
        let p = dir.join("windscribe.json");
        write_private(&p, b"{}").unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_private(&p, b"{\"a\":1}").unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keypair_is_valid_and_clamped() {
        let (pr, pu) = generate_keypair().unwrap();
        assert!(valid_key(&pr) && valid_key(&pu));
        let raw = base64::engine::general_purpose::STANDARD
            .decode(pr)
            .unwrap();
        assert_eq!(raw[0] & 7, 0);
        assert_eq!(raw[31] & 0xc0, 0x40);
    }
}

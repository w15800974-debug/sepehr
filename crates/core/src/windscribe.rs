//! Windscribe account + API client (pure Rust, no Windscribe binary involved).
//!
//! Endpoints and field names follow the open-source Windscribe clients
//! (`Windscribe/Desktop-App` and `Windscribe/wsnet`):
//!
//! | call                         | purpose                                           |
//! |------------------------------|---------------------------------------------------|
//! | `POST /AuthToken/login`      | secure token for the login (no CAPTCHA case)      |
//! | `POST /Session`              | login (`username`, `password`, `2fa_code`)        |
//! | `GET  /Session`              | `SessionStatus` (plan, traffic, reset date)       |
//! | `DELETE /Session`            | logout                                            |
//! | `GET  /Inventory/locations`  | countries → data centres (free / Pro, WG pubkey)  |
//! | `GET  /Inventory/servers`    | nodes (host, ip, ip2, ip3, dc_id, weight, load)   |
//! | `POST /WgConfigs/init`       | register our WireGuard public key                 |
//! | `POST /WgConfigs/connect`    | per-server WireGuard parameters                   |
//!
//! Request contract (verified against `Windscribe/wsnet` and `Windscribe/Desktop-App`, v2.26.x):
//!
//! * every request carries `Authorization: Bearer <session_auth_hash>`; calls without a session
//!   (login, `AuthToken/login`) send the wsnet default `Bearer 0`. Without the header the API
//!   answers `500 Missing client authentication values.`
//! * `platform` and `app_version` go into the query (GET/DELETE) or the form body (POST);
//!   empty values (e.g. an empty `2fa_code`) are dropped, exactly like wsnet does.
//! * login = `AuthToken/login` (username) → `secure_token`, then `POST /Session` with
//!   `secure_token` + `secure_token_sig = SHA-256(secure_token + salt)`.
//! * CAPTCHA (v0.4.2): the API often answers `AuthToken/login` with a `captcha` object. `captcha_type=ascii`
//!   asks for the text variant (`ascii_art`, base64; the user types the digits), the default is a slider
//!   puzzle (`background`, `slider`, `top`). Either way the solution goes into `POST /Session` as
//!   `captcha_solution` (+ `captcha_trail[x|y][i]` for the slider) next to `secure_token(_sig)`. A wrong answer
//!   is `708 Invalid CAPTCHA solution` and simply yields a fresh challenge.
//! * `time` + `client_auth_hash = MD5(shared key + time)` and a `session_auth_hash` parameter are
//!   the pre-v2.17.1 contract; they are only used as an automatic fallback when the API still
//!   answers "Missing client authentication values" to the Bearer form.
//!
//! Reachability: the first attempt is direct (primary domain, then any extra
//! domains the user configured); if the network is filtered the same request is
//! repeated through the local Aether SOCKS5 port. The raw password is never
//! written to disk; the private WireGuard key lives only in the 0600 session
//! file and is never logged (`WgConfig`'s `Debug` redacts it).
use crate::{log, paths, STAGE1_PORT};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use md5::Md5;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

const TAG: &str = "windscribe";
/// Primary API domain (`api.<domain>`), the only one in the public sources.
pub const PRIMARY_DOMAIN: &str = "windscribe.com";
/// WireGuard UDP ports Windscribe accepts; the first is the default.
pub const WG_PORTS: [u16; 6] = [443, 80, 53, 123, 1194, 65142];
/// DNS server reachable inside the Windscribe WireGuard tunnel.
pub const WG_DNS: &str = "10.255.255.1";
pub const FREE_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
/// Platform name of the official Linux client (`Desktop-App` `LinuxUtils`, DEB default).
/// Intentionally shared on Android too so `(platform, app_version)` always matches `APP_VERSIONS`.
#[cfg(target_arch = "aarch64")]
const PLATFORM: &str = "linux_deb_arm64";
#[cfg(not(target_arch = "aarch64"))]
const PLATFORM: &str = "linux_deb_x64";
/// Official Desktop-App versions, newest first. Only the login ladder uses more than the first one:
/// the API answers `1337 Unexpected client version` to a version it does not know (yet).
pub const APP_VERSIONS: [&str; 3] = ["2.26.6", "2.26.4", "2.25.8"];
const APP_VERSION: &str = APP_VERSIONS[0];
const SESSION_TYPE_ID: &str = "3";
/// wsnet's default bearer token for requests that have no session yet.
const ANON_BEARER: &str = "0";
/// `Settings::serverSharedKey()` of wsnet (legacy `client_auth_hash` secret).
const CLIENT_SHARED_KEY: &str = "952b4412f002315aa50751032fcaab03";
/// `Settings::signatureToken()` of wsnet (salt of `secure_token_sig`).
const SECURE_TOKEN_SALT: &str = "if_you_copy_this_you_might_die_a_painful_death";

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
    /// A CAPTCHA of a kind this client cannot show (or a block page in front of the API).
    Captcha,
    /// v0.5.5: the official hash login (hash as user name and password) wants a CAPTCHA first.
    HashCaptcha,
    /// 708 — the CAPTCHA answer was wrong.
    CaptchaWrong,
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
            WsError::Captcha => write!(
                f,
                "Windscribe: login needs a CAPTCHA of an unsupported kind"
            ),
            WsError::HashCaptcha => write!(
                f,
                "Windscribe: this hash needs a CAPTCHA to log in (official hash login); log in once with the user name and password in the GUI, or try again later"
            ),
            WsError::CaptchaWrong => write!(f, "Windscribe: the CAPTCHA answer was wrong (708)"),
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
    /// `500 Missing client authentication values.`: the request had no usable client auth.
    pub fn is_client_auth(&self) -> bool {
        matches!(self, WsError::Api(500, m) if m.to_ascii_lowercase().contains("client authentication"))
    }
    /// `1337 Unexpected client version`: the API does not accept our `app_version`.
    pub fn is_bad_version(&self) -> bool {
        matches!(self, WsError::Api(1337, _))
    }
    /// The secure token (or its CAPTCHA) was refused: a fresh `AuthToken/login` fixes it.
    pub fn is_stale_token(&self) -> bool {
        matches!(self, WsError::CaptchaWrong | WsError::Api(708, _))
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
    /// `1` = active, `2` = expired / out of data, `3` = banned (`0` = legacy cached file).
    pub status: i64,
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
    /// Server reported this account disabled, expired or banned (`status = 2` or `3`).
    pub fn suspended(&self) -> bool {
        self.status > 1
    }
    /// Free accounts without data left cannot connect.
    pub fn exhausted(&self) -> bool {
        !self.unlimited() && self.traffic_max > 0 && self.traffic_used >= self.traffic_max
    }
    /// Account cannot establish new tunnels (quota exhausted or `status = 2` / `3`).
    pub fn unusable(&self) -> bool {
        self.exhausted() || self.suspended()
    }
    /// Typed error when this stored session is already known to be unusable.
    pub fn check_usable(&self) -> std::result::Result<(), WsError> {
        if self.suspended() {
            return Err(WsError::Disabled(format!("account status {}", self.status)));
        }
        if self.exhausted() {
            return Err(WsError::QuotaExceeded);
        }
        Ok(())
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
    /// Cached IKEv2 credentials (`ServerCredentials?type=ikev2`) so IKEv2 works
    /// even when `api.windscribe.com` is filtered directly (v0.11.0).
    pub ike_user: String,
    pub ike_pass: String,
    /// Unix timestamp when `ike_user`/`ike_pass` were last fetched (0 = never).
    pub ike_fetched_at: u64,
}

impl Stored {
    pub fn has_ike_creds(&self) -> bool {
        !self.ike_user.is_empty() && !self.ike_pass.is_empty()
    }
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("username", &self.username)
            .field("auth_hash", &"<redacted>")
            .field("wg_private", &"<redacted>")
            .field("ike_user", &"<redacted>")
            .field("ike_pass", &"<redacted>")
            .finish()
    }
}

pub fn session_file() -> std::path::PathBuf {
    paths::data_dir().join("windscribe.json")
}

pub use crate::paths::write_private;

pub fn inventory_file() -> std::path::PathBuf {
    paths::data_dir().join("windscribe-inventory.json")
}

impl Stored {
    pub fn load() -> Option<Stored> {
        let b = std::fs::read(session_file()).ok()?;
        let s: Stored = serde_json::from_slice(&b).ok()?;
        (!s.auth_hash.is_empty()).then_some(s)
    }
    /// The active session file only (the account vault is not touched).
    pub fn write_session(&self) -> std::io::Result<()> {
        write_private(
            &session_file(),
            &serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?,
        )
    }
    /// Save the active session and mirror it into the account vault (v0.5.0).
    pub fn save(&self) -> std::io::Result<()> {
        self.write_session()?;
        crate::wsaccounts::sync(self);
        Ok(())
    }
    /// Is this still the signed-in account? A request takes seconds; the user may have logged
    /// out or switched in the meantime.
    pub fn is_current(&self) -> bool {
        Stored::load().is_some_and(|s| s.auth_hash == self.auth_hash)
    }
    /// Save what a request brought back, without bringing a logged-out account back to disk or
    /// undoing an account switch.
    pub fn save_if_current(&self) -> std::io::Result<()> {
        if self.is_current() {
            self.save()
        } else {
            Ok(())
        }
    }
    /// Forget the active account (session file, location cache and its vault entry).
    pub fn clear() {
        crate::wsaccounts::forget_active();
        Self::clear_files();
    }
    /// Remove the active-session files only.
    pub fn clear_files() {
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
        703 | 706 | 1700 => WsError::Disabled(msg),
        707 => WsError::RateLimited,
        1313 => WsError::KeyLimit,
        1340 => WsError::Need2fa,
        1341 => WsError::Bad2fa,
        708 if low.contains("captcha") => WsError::CaptchaWrong,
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
        status: d.get("status").map(int).unwrap_or(1),
    };
    Ok((s("session_auth_hash"), info))
}

/// A CAPTCHA the login endpoint wants solved.
#[derive(Clone, PartialEq, Eq)]
pub enum Challenge {
    /// Digits drawn with characters (`captcha_type=ascii`); the user types what they read.
    Ascii { art: String },
    /// Slider puzzle: base64 PNGs (`background` 700x400, `slider` piece) and the piece's vertical
    /// offset `top` in background pixels. The answer is the horizontal offset in background pixels.
    Slider {
        background: String,
        slider: String,
        top: i64,
    },
}

impl std::fmt::Debug for Challenge {
    // never dump the (large) images
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Challenge::Ascii { art } => write!(f, "Challenge::Ascii({} bytes)", art.len()),
            Challenge::Slider { top, .. } => write!(f, "Challenge::Slider(top {top})"),
        }
    }
}

impl Challenge {
    /// What the GUI needs to show the CAPTCHA (no token, nothing secret).
    pub fn view(&self) -> Value {
        match self {
            Challenge::Ascii { art } => serde_json::json!({"kind": "ascii", "art": art}),
            Challenge::Slider {
                background,
                slider,
                top,
            } => serde_json::json!({
                "kind": "slider", "background": background, "slider": slider, "top": top,
            }),
        }
    }
}

/// A secure token together with the CAPTCHA that guards it.
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket {
    token: String,
    /// The `app_version` the token was issued for (the login must reuse it).
    version: String,
    pub challenge: Challenge,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ticket({:?}, token redacted)", self.challenge)
    }
}

/// The user's answer to a [`Challenge`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Solution {
    /// Typed digits (ascii) or the slider offset in background pixels.
    pub answer: String,
    /// Pointer trail of the slider (what the official client sends); empty for the ascii variant.
    pub trail_x: Vec<f32>,
    pub trail_y: Vec<f32>,
}

/// Outcome of a login step.
pub enum LoginStep {
    Done(Box<Stored>),
    /// The API wants a CAPTCHA first. `wrong`: the previous answer was refused (this is a new one).
    Captcha {
        ticket: Ticket,
        wrong: bool,
    },
}

/// The official client keeps the last 50 trail points (`CaptchaItem::kMaxTrailSize`).
const MAX_TRAIL: usize = 50;
/// Sanity limit for the images / art we accept from the network.
const MAX_CAPTCHA_B64: usize = 600 * 1024;

fn b64_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CAPTCHA_B64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
}

/// `ascii_art` is base64 of the drawing; accept plain text too. Control characters (ANSI escapes,
/// carriage returns) are dropped, the drawing is trimmed to its content.
fn decode_ascii_art(raw: &str) -> Option<String> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok());
    let text = decoded.unwrap_or_else(|| raw.to_string());
    let clean: String = text
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect();
    let clean = clean.trim_matches('\n').trim_end().to_string();
    (!clean.trim().is_empty() && clean.len() <= 8192).then_some(clean)
}

fn parse_challenge(c: &Value) -> Option<Challenge> {
    if let Some(art) = c.get("ascii_art").map(text).filter(|a| !a.is_empty()) {
        return decode_ascii_art(&art).map(|art| Challenge::Ascii { art });
    }
    let background = c.get("background").map(text).unwrap_or_default();
    let slider = c.get("slider").map(text).unwrap_or_default();
    if b64_ok(&background) && b64_ok(&slider) {
        let top = c.get("top").map(int).unwrap_or(0).clamp(0, 4096);
        return Some(Challenge::Slider {
            background,
            slider,
            top,
        });
    }
    None
}

/// `AuthToken/login` answer: the secure token and, when the API wants one, its CAPTCHA.
pub fn parse_auth_ticket(v: &Value) -> std::result::Result<(String, Option<Challenge>), WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    let d = &v["data"];
    let token = text(&d["token"]);
    if token.is_empty() {
        return Err(WsError::Network("AuthToken/login: no token".into()));
    }
    match d.get("captcha").filter(|c| !c.is_null()) {
        None => Ok((token, None)),
        Some(c) => parse_challenge(c)
            .map(|ch| (token, Some(ch)))
            .ok_or(WsError::Captcha),
    }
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
    use ring::rand::{SecureRandom, SystemRandom};
    let mut k = [0u8; 32];
    SystemRandom::new()
        .fill(&mut k)
        .map_err(|_| anyhow!("OS CSPRNG unavailable"))?;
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

impl Api {
    /// Target an explicit Aether/bridge SOCKS5 address (e.g. a winning parallel-race port).
    pub fn with_aether(mut self, addr: SocketAddr) -> Self {
        self.aether = addr;
        self
    }

    /// Build an `Api` using `active_bridge` when connected, falling back to `STAGE1_PORT`.
    pub fn for_bridge(via_aether: bool, active_bridge: Option<SocketAddr>) -> Self {
        Self {
            route: if via_aether {
                Route::Aether
            } else {
                Route::Auto
            },
            aether: active_bridge.unwrap_or_else(|| ([127, 0, 0, 1], STAGE1_PORT).into()),
            ..Default::default()
        }
    }

    /// Attach user-configured extra API domains from settings.
    pub fn with_extra_domains(mut self, domains: &[String]) -> Self {
        self.extra_domains = domains
            .iter()
            .filter(|d| !d.eq_ignore_ascii_case(PRIMARY_DOMAIN))
            .cloned()
            .collect();
        self
    }
}

/// Walk the full `std::error::Error::source()` chain so logs reveal DNS/TLS/RST causes
/// instead of reqwest's opaque `"error sending request"`.
pub fn format_reqwest_error(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut parts = vec![log::redact(&e.to_string())];
    let mut cur: Option<&(dyn std::error::Error + 'static)> = e.source();
    let mut depth = 0;
    while let Some(src) = cur {
        if depth >= 4 {
            break;
        }
        let s = log::redact(&src.to_string());
        if !s.is_empty() && parts.last().map(|p| p != &s).unwrap_or(true) {
            parts.push(s);
        }
        cur = src.source();
        depth += 1;
    }
    // Strip any URL query/host leakage via log::redact and remove reqwest URL suffix if present.
    let joined = parts.join(": ");
    if let Some(pos) = joined.find(" for url (") {
        let end = joined[pos..]
            .find(')')
            .map(|i| pos + i + 1)
            .unwrap_or(joined.len());
        format!("{}{}", &joined[..pos], &joined[end..])
    } else {
        joined
    }
}

type ClientKey = (Option<SocketAddr>, String, u64);

fn client_pool() -> &'static std::sync::Mutex<std::collections::HashMap<ClientKey, reqwest::Client>>
{
    static POOL: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<ClientKey, reqwest::Client>>,
    > = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

static DIRECT_DOWN_UNTIL: std::sync::OnceLock<std::sync::Mutex<Option<std::time::Instant>>> =
    std::sync::OnceLock::new();

fn direct_down_slot() -> &'static std::sync::Mutex<Option<std::time::Instant>> {
    DIRECT_DOWN_UNTIL.get_or_init(|| std::sync::Mutex::new(None))
}

static TUNNEL_PROXY: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);

/// While a session is connected: the local bridge that leads into the tunnel.
/// Signed-in API calls then go through it and never directly.
pub fn set_tunnel_proxy(addr: Option<SocketAddr>) {
    *TUNNEL_PROXY.lock().unwrap_or_else(|e| e.into_inner()) = addr;
}

fn tunnel_proxy() -> Option<SocketAddr> {
    *TUNNEL_PROXY.lock().unwrap_or_else(|e| e.into_inner())
}

/// How long a request that has a usable cached answer may hold up a connect
/// when no tunnel is there to carry it.
const CACHED_CALL_BUDGET: Duration = Duration::from_secs(3);

/// Cached IKEv2 credentials younger than this are used without asking first.
const IKE_CACHE_SECS: u64 = 7 * 24 * 3600;

/// Reset the negative reachability cache (called on network change / reconnect).
pub fn reset_reachability_cache() {
    if let Ok(mut g) = direct_down_slot().lock() {
        *g = None;
    }
}

fn note_direct_down(for_secs: u64) {
    if let Ok(mut g) = direct_down_slot().lock() {
        *g = Some(std::time::Instant::now() + Duration::from_secs(for_secs));
    }
}

fn direct_recently_failed() -> bool {
    direct_down_slot()
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|until| std::time::Instant::now() < until)
}

/// The API host names a direct (no Aether) reconnect asks.
pub fn api_hosts(extra_domains: &[String]) -> Vec<String> {
    std::iter::once(PRIMARY_DOMAIN)
        .chain(extra_domains.iter().map(String::as_str))
        .map(api_host)
        .collect()
}

pub fn api_host(domain: &str) -> String {
    if domain.parse::<IpAddr>().is_ok() {
        domain.to_string()
    } else {
        format!("api.{domain}")
    }
}

/// Lower-case hex MD5 (RFC 1321).
pub fn md5_hex(input: &str) -> String {
    hex(&Md5::digest(input.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Legacy `client_auth_hash` (wsnet <= 2.16.14): `MD5(shared key + unix time)`.
pub fn client_auth_hash(time: u64) -> String {
    md5_hex(&format!("{CLIENT_SHARED_KEY}{time}"))
}

/// `secure_token_sig` of the login: `SHA-256(secure_token + salt)` as hex.
pub fn secure_token_sig(token: &str) -> String {
    hex(&Sha256::digest(
        format!("{token}{SECURE_TOKEN_SALT}").as_bytes(),
    ))
}

/// Form fields of a CAPTCHA answer, like wsnet's `buildCaptchaParams` (trail values with 3 decimals,
/// at most the last [`MAX_TRAIL`] points).
pub fn captcha_params(sol: &Solution) -> Vec<(String, String)> {
    let answer: String = sol.answer.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = vec![("captcha_solution".to_string(), answer)];
    for (axis, pts) in [("x", &sol.trail_x), ("y", &sol.trail_y)] {
        let skip = pts.len().saturating_sub(MAX_TRAIL);
        for (i, v) in pts.iter().skip(skip).enumerate() {
            if v.is_finite() {
                out.push((format!("captcha_trail[{axis}][{i}]"), format!("{v:.3}")));
            }
        }
    }
    out
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// How the client proves itself to the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthMode {
    /// wsnet >= 2.17.1: `Authorization: Bearer <session hash | 0>`.
    Bearer,
    /// wsnet <= 2.16.14: `time` + `client_auth_hash` (+ `session_auth_hash`) as parameters.
    Legacy,
}

/// What actually goes on the wire (no `Debug`: it holds the password and the session hash).
struct Prepared {
    /// Query (GET/DELETE) or form body (POST).
    params: Vec<(String, String)>,
    bearer: Option<String>,
}

fn prepare(
    mode: AuthMode,
    form: &[(&str, &str)],
    session: Option<&str>,
    version: &str,
    now: u64,
) -> Prepared {
    // wsnet drops every empty-valued parameter (an empty `2fa_code` is rejected by the API)
    let mut params: Vec<(String, String)> = form
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let mut bearer = None;
    match mode {
        AuthMode::Bearer => bearer = Some(session.unwrap_or(ANON_BEARER).to_string()),
        AuthMode::Legacy => {
            params.push(("time".into(), now.to_string()));
            params.push(("client_auth_hash".into(), client_auth_hash(now)));
            if let Some(h) = session {
                params.push(("session_auth_hash".into(), h.to_string()));
            }
        }
    }
    params.push(("platform".into(), PLATFORM.into()));
    params.push(("app_version".into(), version.into()));
    Prepared { params, bearer }
}

#[derive(Clone, Copy)]
enum Method {
    Get,
    Post,
    Delete,
}

/// One logical request (everything except the route).
#[derive(Clone, Copy)]
struct Req<'a> {
    m: Method,
    path: &'a str,
    form: &'a [(&'a str, &'a str)],
    /// `session_auth_hash`, `None` before the login.
    auth: Option<&'a str>,
    version: &'a str,
}

impl Api {
    fn client(&self, via: Option<SocketAddr>, version: &str) -> Result<reqwest::Client> {
        let key: ClientKey = (via, version.to_string(), self.timeout.as_secs());
        if let Ok(g) = client_pool().lock() {
            if let Some(c) = g.get(&key) {
                return Ok(c.clone());
            }
        }
        let mut b = reqwest::Client::builder()
            .timeout(self.timeout)
            .connect_timeout(self.timeout.min(Duration::from_secs(8)))
            .pool_idle_timeout(Duration::from_secs(60))
            .user_agent(format!("Windscribe/{version} ({PLATFORM})"))
            .no_proxy();
        if let Some(a) = via {
            b = b.proxy(reqwest::Proxy::all(format!("socks5h://{a}"))?);
        }
        let built = b.build()?;
        if let Ok(mut g) = client_pool().lock() {
            if g.len() > 16 {
                g.clear();
            }
            g.insert(key, built.clone());
        }
        Ok(built)
    }

    /// One HTTP exchange in the given auth mode.
    async fn exchange(
        &self,
        via: Option<SocketAddr>,
        host: &str,
        r: &Req<'_>,
        mode: AuthMode,
    ) -> std::result::Result<Value, WsError> {
        let c = self
            .client(via, r.version)
            .map_err(|e| WsError::Network(e.to_string()))?;
        let url = format!("https://{host}/{}", r.path);
        let prep = prepare(mode, r.form, r.auth, r.version, unix_now());
        let mut rb = match r.m {
            Method::Get => c.get(&url).query(&prep.params),
            Method::Delete => c.delete(&url).query(&prep.params),
            Method::Post => c.post(&url).form(&prep.params),
        };
        if let Some(b) = &prep.bearer {
            rb = rb.bearer_auth(b);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| WsError::Network(format_reqwest_error(&e)))?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| WsError::Network(format_reqwest_error(&e)))?;
        match parse_body(&body) {
            // a Cloudflare / CAPTCHA wall in front of the endpoint
            Err(WsError::Network(_)) if status.as_u16() == 403 => Err(WsError::Captcha),
            Err(WsError::Network(m)) if status.is_server_error() => {
                Err(WsError::Network(format!("{m} (HTTP {})", status.as_u16())))
            }
            other => other,
        }
    }

    /// Bearer contract first; the pre-2.17.1 contract only if the API still asks for client auth.
    async fn once(
        &self,
        via: Option<SocketAddr>,
        host: &str,
        r: &Req<'_>,
    ) -> std::result::Result<Value, WsError> {
        match self.exchange(via, host, r, AuthMode::Bearer).await {
            Err(e) if e.is_client_auth() => {
                log::warn(
                    TAG,
                    "API wants client authentication; retrying with time + client_auth_hash",
                );
                self.exchange(via, host, r, AuthMode::Legacy).await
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
        self.call_v(m, path, form, auth, APP_VERSION).await
    }

    async fn call_v(
        &self,
        m: Method,
        path: &str,
        form: &[(&str, &str)],
        auth: Option<&str>,
        version: &str,
    ) -> std::result::Result<Value, WsError> {
        let r = Req {
            m,
            path,
            form,
            auth,
            version,
        };
        let mut domains = vec![PRIMARY_DOMAIN.to_string()];
        for d in &self.extra_domains {
            if !domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                domains.push(d.clone());
            }
        }
        let mut last = WsError::Network("no route".into());
        // connected: a signed-in request goes through the tunnel and nowhere else
        if let Some(t) = tunnel_proxy().filter(|_| self.route != Route::Direct && auth.is_some()) {
            if crate::socks::greeting_ok(t, Duration::from_millis(500)).await {
                for d in &domains {
                    match self.once(Some(t), &api_host(d), &r).await {
                        Err(e) if e.is_network() => {
                            log::warn(
                                TAG,
                                &format!("{path} through the tunnel via {d} failed: {e}"),
                            );
                            last = e;
                        }
                        other => return other,
                    }
                }
                return Err(last);
            }
        }
        let aether_up = self.route != Route::Direct
            && crate::socks::greeting_ok(self.aether, Duration::from_millis(500)).await;
        // With Aether already up, signed-in requests use it first: no stall on a
        // filtered direct path. (Logins stay direct-first, away from captchas.)
        let tunnel_first = self.route == Route::Aether || (aether_up && auth.is_some());
        // Skip direct temporarily when it just failed and Aether is already up (avoids repeated stalls).
        let skip_direct = self.route == Route::Auto && aether_up && direct_recently_failed();
        let order: [bool; 2] = if tunnel_first {
            [true, false]
        } else {
            [false, true]
        };
        for through_aether in order {
            if through_aether {
                if aether_up {
                    for d in &domains {
                        match self.once(Some(self.aether), &api_host(d), &r).await {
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
            } else if self.route != Route::Aether && !skip_direct {
                for d in &domains {
                    match self.once(None, &api_host(d), &r).await {
                        Err(e) if e.is_network() => {
                            log::warn(TAG, &format!("direct {path} via {d} failed: {e}"));
                            last = e;
                        }
                        other => {
                            reset_reachability_cache();
                            return other;
                        }
                    }
                }
                note_direct_down(60);
            }
        }
        Err(last)
    }

    /// `AuthToken/login`: the secure token the login must present (wsnet `authTokenLogin`) and the
    /// CAPTCHA that guards it. We always ask for the text variant (`captcha_type=ascii`, what the
    /// official Linux CLI does): it needs no image decoding and no pointer trail.
    async fn auth_ticket(
        &self,
        username: &str,
        version: &str,
    ) -> std::result::Result<(String, Option<Challenge>), WsError> {
        self.auth_ticket_at("AuthToken/login", username, version)
            .await
    }

    async fn auth_ticket_at(
        &self,
        path: &str,
        username: &str,
        version: &str,
    ) -> std::result::Result<(String, Option<Challenge>), WsError> {
        let v = self
            .call_v(
                Method::Post,
                path,
                &[("username", username), ("captcha_type", "ascii")],
                None,
                version,
            )
            .await
            .map_err(|e| match e {
                // the API rejected the username itself
                WsError::Api(502, _) => WsError::BadCredentials,
                e => e,
            })?;
        parse_auth_ticket(&v)
    }

    /// `POST /Session` with a secure token (and the CAPTCHA solution, if there was a CAPTCHA).
    async fn session_login(
        &self,
        (username, password, code_2fa): (&str, &str, &str),
        (token, version): (&str, &str),
        solution: Option<&Solution>,
    ) -> std::result::Result<Value, WsError> {
        let sig = secure_token_sig(token);
        let mut form: Vec<(String, String)> = vec![
            ("username".into(), username.into()),
            ("password".into(), password.into()),
            ("2fa_code".into(), code_2fa.into()),
            ("session_type_id".into(), SESSION_TYPE_ID.into()),
            ("secure_token".into(), token.into()),
            ("secure_token_sig".into(), sig),
        ];
        if let Some(sol) = solution {
            form.extend(captcha_params(sol));
        }
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.call_v(Method::Post, "Session", &form, None, version)
            .await
    }

    /// Turn the `POST /Session` answer into a stored session.
    fn finish_login(username: &str, v: &Value) -> std::result::Result<LoginStep, WsError> {
        let (hash, info) = parse_session(v)?;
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
        log::info(TAG, &format!("logged in as {}", display_name(&st.username)));
        Ok(LoginStep::Done(Box::new(st)))
    }

    /// First step of the login. Either the session (no CAPTCHA wanted) or the CAPTCHA to solve; the
    /// answer then goes to [`Api::login_solve`]. The raw password is only sent, never stored.
    pub async fn login_begin(
        &self,
        username: &str,
        password: &str,
        code_2fa: &str,
    ) -> std::result::Result<LoginStep, WsError> {
        let mut last = WsError::Api(1337, "Unexpected client version".into());
        for version in APP_VERSIONS {
            let (token, challenge) = match self.auth_ticket(username, version).await {
                Ok(t) => t,
                Err(e) if e.is_bad_version() => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if let Some(challenge) = challenge {
                log::info(TAG, "the login needs a CAPTCHA");
                return Ok(LoginStep::Captcha {
                    ticket: Ticket {
                        token,
                        version: version.to_string(),
                        challenge,
                    },
                    wrong: false,
                });
            }
            match self
                .session_login((username, password, code_2fa), (&token, version), None)
                .await
            {
                Err(e) if e.is_bad_version() => {
                    log::warn(TAG, &format!("app_version {version} was not accepted"));
                    last = e;
                }
                Err(e) => return Err(e),
                Ok(v) => return Self::finish_login(username, &v),
            }
        }
        Err(last)
    }

    /// Second step: log in with the answer to the CAPTCHA of `ticket`. A wrong (or expired) answer
    /// gives a fresh CAPTCHA (`wrong: true`) instead of an error.
    pub async fn login_solve(
        &self,
        (username, password, code_2fa): (&str, &str, &str),
        ticket: &Ticket,
        solution: &Solution,
    ) -> std::result::Result<LoginStep, WsError> {
        let creds = (username, password, code_2fa);
        match self
            .session_login(creds, (&ticket.token, &ticket.version), Some(solution))
            .await
        {
            Ok(v) => Self::finish_login(username, &v),
            Err(e) if e.is_stale_token() => {
                let wrong = e == WsError::CaptchaWrong;
                log::info(
                    TAG,
                    if wrong {
                        "the CAPTCHA answer was refused; asking for a new one"
                    } else {
                        "the secure token expired; asking for a new CAPTCHA"
                    },
                );
                self.login_again(creds, ticket, wrong).await
            }
            Err(e) => Err(e),
        }
    }

    /// A new CAPTCHA for the same login (the user cannot read this one, or the answer was wrong).
    pub async fn login_again(
        &self,
        (username, password, code_2fa): (&str, &str, &str),
        old: &Ticket,
        wrong: bool,
    ) -> std::result::Result<LoginStep, WsError> {
        match self.auth_ticket(username, &old.version).await? {
            (token, Some(challenge)) => Ok(LoginStep::Captcha {
                ticket: Ticket {
                    token,
                    version: old.version.clone(),
                    challenge,
                },
                wrong,
            }),
            // the API stopped asking
            (token, None) => {
                let v = self
                    .session_login((username, password, code_2fa), (&token, &old.version), None)
                    .await?;
                Self::finish_login(username, &v)
            }
        }
    }

    /// Non-interactive login: a CAPTCHA is reported as [`WsError::Captcha`]. GUI and CLI use
    /// [`Api::login_begin`] / [`Api::login_solve`] instead.
    pub async fn login(
        &self,
        username: &str,
        password: &str,
        code_2fa: &str,
    ) -> std::result::Result<Stored, WsError> {
        match self.login_begin(username, password, code_2fa).await? {
            LoginStep::Done(st) => Ok(*st),
            LoginStep::Captcha { .. } => Err(WsError::Captcha),
        }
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
                let _ = st.save_if_current();
                Ok(st)
            }
            Err(WsError::SessionInvalid) => {
                // keep the entry (flagged) so the user can see which account expired
                if st.is_current() {
                    crate::wsaccounts::mark_invalid_active();
                    Stored::clear_files();
                }
                Err(WsError::SessionInvalid)
            }
            Err(WsError::Disabled(m)) => {
                // Keep windscribe.json for single-account error context while flagging vault entry.
                if st.is_current() {
                    crate::wsaccounts::mark_invalid_active();
                }
                Err(WsError::Disabled(m))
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
        st.info.check_usable()?;
        let inv = self.inventory(false).await?;
        let dc_id = inv
            .pick_dc(dc_id, st.info.is_premium)
            .ok_or_else(|| anyhow!("no usable Windscribe location for this account"))?;
        let (_, dc) = inv.datacenter(dc_id).context("unknown data centre")?;
        let node = inv.best_node(dc_id).context("no server in this location")?;
        let cached_init = !st.hashed_cidr.is_empty() && valid_key(&st.wg_private);
        let mut force = false;
        loop {
            if !valid_key(&st.wg_private) || !valid_key(&st.wg_public) {
                let (pr, pu) = generate_keypair()?;
                st.wg_private = pr;
                st.wg_public = pu;
                st.hashed_cidr.clear();
                st.save_if_current()?;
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
                        st.save_if_current()?;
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
        let form = [
            ("wg_pubkey", st.wg_public.as_str()),
            ("hostname", node.host.as_str()),
            ("wg_ttl", "0"),
        ];
        let call = self.call(
            Method::Post,
            "WgConfigs/connect",
            &form,
            Some(&st.auth_hash),
        );
        let carried = tunnel_proxy().is_some()
            || crate::socks::greeting_ok(self.aether, Duration::from_millis(300)).await;
        let v = if cached_init && !carried {
            tokio::time::timeout(CACHED_CALL_BUDGET, call)
                .await
                .unwrap_or_else(|_| Err(WsError::Network("no answer in time".into())))
        } else {
            call.await
        };
        let connect = match v.and_then(|v| parse_wg_connect(&v)) {
            Ok(c) => c,
            Err(e @ (WsError::SessionInvalid | WsError::Disabled(_) | WsError::QuotaExceeded)) => {
                return Err(e.into());
            }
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

// ------------------------------------------------- hashed / anonymous accounts --

/// A hashed account's key: the account's `session_auth_hash` (what the official clients keep
/// after a login and send as the Bearer token). The API accepts only plain token characters.
pub fn valid_account_hash(h: &str) -> bool {
    let h = h.trim();
    (16..=128).contains(&h.len())
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.~+/=".contains(c))
}

/// The bare hash out of what a user pastes: the 32-character account hash of a hashed Windscribe
/// account (the `authHash` of the official apps, i.e. their `session_auth_hash`), possibly with
/// quotes, a `Bearer ` / `Authorization:` header prefix or an `authHash=` / `session_auth_hash=` key
/// in front. It is the same token the official clients send as `Authorization: Bearer <hash>`.
pub fn normalize_account_hash(input: &str) -> String {
    const PREFIXES: [&str; 6] = [
        "authorization:",
        "bearer ",
        "session_auth_hash",
        "auth_hash",
        "authhash",
        "hash",
    ];
    let mut s = input.trim();
    for _ in 0..4 {
        let before = s;
        s = s.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
        let lower = s.to_ascii_lowercase();
        for p in PREFIXES {
            if lower.starts_with(p) {
                let rest = s[p.len()..].trim_start();
                // a key needs its separator; a header word / `Bearer ` does not
                let rest = if p.ends_with(':') || p.ends_with(' ') {
                    Some(rest)
                } else {
                    rest.strip_prefix('=').or_else(|| rest.strip_prefix(':'))
                };
                if let Some(r) = rest {
                    s = r;
                    break;
                }
            }
        }
        if s == before {
            break;
        }
    }
    s.to_string()
}

/// The official account hash of windscribe.com/signup in the form the apps send it: `0x` followed by
/// 32 lower-case hex digits (a truncated SHA-256). `None` for anything else (such as a session hash).
pub fn official_hash(h: &str) -> Option<String> {
    let h = h.trim();
    let hex = h
        .strip_prefix("0x")
        .or_else(|| h.strip_prefix("0X"))
        .unwrap_or(h);
    (hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| format!("0x{}", hex.to_ascii_lowercase()))
}

/// After `GET /Session` failed with `e` for `hash`: the official hash to log in with, if this was
/// the 701 an official hash gets there. Any other error (network, rate limit, ...) stays an error.
fn official_fallback(e: &WsError, hash: &str) -> Option<String> {
    if *e == WsError::SessionInvalid {
        official_hash(hash)
    } else {
        None
    }
}

/// A user name that is safe to show and log: an official hash (which is the user name of such an
/// account) is replaced by `hash …abcd`.
fn display_name(username: &str) -> String {
    match official_hash(username) {
        Some(h) => format!("hash …{}", &h[h.len() - 4..]),
        None => username.to_string(),
    }
}

/// What a freshly created account looks like to the user (shown once, in the GUI).
#[derive(Clone, PartialEq, Eq)]
pub struct NewAccount {
    pub username: String,
    pub password: String,
    /// The account's hash: log in with it later instead of the password.
    pub hash: String,
}

impl std::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("hash", &"<redacted>")
            .finish()
    }
}

/// Where the sign-up stands.
pub enum SignupStep {
    Done(Box<Stored>, NewAccount),
    /// Solve this, then call [`Api::signup_solve`].
    Captcha {
        ticket: Ticket,
        wrong: bool,
    },
}

fn urandom(n: usize) -> Vec<u8> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = vec![0u8; n];
    if SystemRandom::new().fill(&mut b).is_err() {
        panic!("OS CSPRNG unavailable");
    }
    b
}

/// Random lower-case/digit string (usernames) or a mixed one (passwords) of `n` characters.
pub fn random_text(n: usize, mixed: bool) -> String {
    const LOWER: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    const MIXED: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let set = if mixed { MIXED } else { LOWER };
    urandom(n)
        .iter()
        .map(|b| set[*b as usize % set.len()] as char)
        .collect()
}

/// `data.<key>` of a `CredGenerator` answer when it is a sane credential.
pub fn parse_generated(v: &Value, key: &str) -> Option<String> {
    let s = v.get("data")?.get(key)?.as_str()?.trim().to_string();
    (!s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(s)
}

/// Does this API answer mean "no more accounts / too many sign-ups from here"?
pub fn signup_refusal(e: &WsError) -> Option<&'static str> {
    match e {
        WsError::RateLimited => Some("too many attempts from this network; wait and try later"),
        WsError::Api(_, m) => {
            let m = m.to_ascii_lowercase();
            if m.contains("attestation") || m.contains("installer") {
                Some("Windscribe only creates accounts from its official apps on this network")
            } else if m.contains("limit") || m.contains("too many") || m.contains("already") {
                Some("Windscribe refused the sign-up (limit reached or name taken)")
            } else {
                None
            }
        }
        _ => None,
    }
}

impl Api {
    /// Log in with an account hash. Only the session hash is stored. The account becomes the active
    /// one. Two kinds of hash are accepted (v0.5.5):
    /// 1. Sepehr's own `session_auth_hash` (what the official clients keep and send as the Bearer
    ///    token): `GET /Session` takes it as it is.
    /// 2. The official 32-character account hash of windscribe.com/signup (`0x` + 32 hex digits):
    ///    `GET /Session` answers 701 to it, so it goes through the official hashed login like
    ///    Windscribe's own apps do it: the hash is both the user name and the password of the
    ///    normal `AuthToken/login` + `POST /Session` flow. A CAPTCHA or a 2FA request comes back as
    ///    a clear error.
    pub async fn login_hash(&self, hash: &str) -> std::result::Result<Stored, WsError> {
        match self.login_hash_begin(hash).await? {
            LoginStep::Done(st) => Ok(*st),
            LoginStep::Captcha { .. } => Err(WsError::HashCaptcha),
        }
    }

    /// Like [`Api::login_hash`], but an official-hash login that wants a CAPTCHA returns the CAPTCHA
    /// to solve ([`Api::login_solve`] with the hash from [`official_hash`] as user name and password).
    pub async fn login_hash_begin(&self, hash: &str) -> std::result::Result<LoginStep, WsError> {
        let hash = normalize_account_hash(hash);
        let hash = hash.as_str();
        if !valid_account_hash(hash) {
            return Err(WsError::SessionInvalid);
        }
        match self.call(Method::Get, "Session", &[], Some(hash)).await {
            Ok(v) => Ok(LoginStep::Done(Box::new(Self::finish_hash_login(
                hash, &v,
            )?))),
            Err(e) => match official_fallback(&e, hash) {
                Some(official) => {
                    log::info(
                        TAG,
                        "hashed login: not a session hash, using the official hash login",
                    );
                    match self.login_begin(&official, &official, "").await? {
                        LoginStep::Done(st) => {
                            Ok(LoginStep::Done(Box::new(Self::mark_hashed_login(*st)?)))
                        }
                        captcha => Ok(captcha),
                    }
                }
                None => Err(e),
            },
        }
    }

    /// The stored session of a hash that `GET /Session` took directly.
    fn finish_hash_login(hash: &str, v: &Value) -> std::result::Result<Stored, WsError> {
        let (_, info) = parse_session(v)?;
        let st = Stored {
            auth_hash: hash.to_string(),
            username: info.username.clone(),
            info,
            ..Default::default()
        };
        Self::mark_hashed_login(st)
    }

    /// Flag the account as a hashed one and save it (the user name of an official-hash account is
    /// the hash itself: it is masked so it is not shown or logged).
    fn mark_hashed_login(mut st: Stored) -> std::result::Result<Stored, WsError> {
        st.username = display_name(&st.username);
        crate::wsaccounts::mark_hashed(&st.auth_hash);
        st.save().map_err(|e| WsError::Network(e.to_string()))?;
        log::info(TAG, &format!("hashed login: {}", st.username));
        Ok(st)
    }

    /// Refresh the plan and the data usage of any account (not only the active one).
    pub async fn refresh_stored(&self, st: &mut Stored) -> std::result::Result<(), WsError> {
        let v = self
            .call(Method::Get, "Session", &[], Some(&st.auth_hash))
            .await?;
        let (_, info) = parse_session(&v)?;
        st.info = info;
        Ok(())
    }

    /// A random username + password from the server (`CredGenerator`), local random as fallback.
    pub async fn generate_credentials(&self) -> (String, String) {
        let u = self
            .call(Method::Get, "CredGenerator/username", &[], None)
            .await
            .ok()
            .and_then(|v| parse_generated(&v, "username"))
            .unwrap_or_else(|| format!("sp{}", random_text(10, false)));
        let p = self
            .call(Method::Get, "CredGenerator/password", &[], None)
            .await
            .ok()
            .and_then(|v| parse_generated(&v, "password"))
            .unwrap_or_else(|| random_text(20, true));
        (u, p)
    }

    async fn users_signup(
        &self,
        (username, password): (&str, &str),
        (token, version): (&str, &str),
        solution: Option<&Solution>,
    ) -> std::result::Result<Value, WsError> {
        let sig = secure_token_sig(token);
        let mut form: Vec<(String, String)> = vec![
            ("username".into(), username.into()),
            ("password".into(), password.into()),
            ("session_type_id".into(), SESSION_TYPE_ID.into()),
            ("installer".into(), "none".into()),
            ("secure_token".into(), token.into()),
            ("secure_token_sig".into(), sig),
        ];
        if let Some(sol) = solution {
            form.extend(captcha_params(sol));
        }
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.call_v(Method::Post, "Users", &form, None, version)
            .await
    }

    fn finish_signup(
        (username, password): (&str, &str),
        v: &Value,
    ) -> std::result::Result<SignupStep, WsError> {
        let (hash, info) = parse_session(v)?;
        if hash.is_empty() {
            return Err(WsError::Api(0, "no session_auth_hash in the answer".into()));
        }
        let st = Stored {
            auth_hash: hash.clone(),
            username: if info.username.is_empty() {
                username.to_string()
            } else {
                info.username.clone()
            },
            info,
            ..Default::default()
        };
        crate::wsaccounts::mark_hashed(&st.auth_hash);
        st.save().map_err(|e| WsError::Network(e.to_string()))?;
        log::info(
            TAG,
            &format!("hashed account created: {}", display_name(&st.username)),
        );
        let made = NewAccount {
            username: st.username.clone(),
            password: password.to_string(),
            hash,
        };
        Ok(SignupStep::Done(Box::new(st), made))
    }

    /// Create a hashed (anonymous, e-mail-less) account: `AuthToken/signup` → (CAPTCHA) → `POST /Users`.
    /// The user name and password are generated (`creds`) unless the caller chose them.
    pub async fn signup_begin(
        &self,
        creds: (&str, &str),
    ) -> std::result::Result<SignupStep, WsError> {
        let mut last = WsError::Api(1337, "Unexpected client version".into());
        for version in APP_VERSIONS {
            let (token, challenge) = match self
                .auth_ticket_at("AuthToken/signup", creds.0, version)
                .await
            {
                Ok(t) => t,
                Err(e) if e.is_bad_version() => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if let Some(challenge) = challenge {
                return Ok(SignupStep::Captcha {
                    ticket: Ticket {
                        token,
                        version: version.to_string(),
                        challenge,
                    },
                    wrong: false,
                });
            }
            match self.users_signup(creds, (&token, version), None).await {
                Err(e) if e.is_bad_version() => last = e,
                Err(e) => return Err(e),
                Ok(v) => return Self::finish_signup(creds, &v),
            }
        }
        Err(last)
    }

    /// Answer the sign-up CAPTCHA. A wrong/expired answer gives a new CAPTCHA.
    pub async fn signup_solve(
        &self,
        creds: (&str, &str),
        ticket: &Ticket,
        solution: &Solution,
    ) -> std::result::Result<SignupStep, WsError> {
        match self
            .users_signup(creds, (&ticket.token, &ticket.version), Some(solution))
            .await
        {
            Ok(v) => Self::finish_signup(creds, &v),
            Err(e) if e.is_stale_token() => {
                let wrong = e == WsError::CaptchaWrong;
                self.signup_again(creds, ticket, wrong).await
            }
            Err(e) => Err(e),
        }
    }

    /// A new CAPTCHA for the same sign-up.
    pub async fn signup_again(
        &self,
        creds: (&str, &str),
        old: &Ticket,
        wrong: bool,
    ) -> std::result::Result<SignupStep, WsError> {
        match self
            .auth_ticket_at("AuthToken/signup", creds.0, &old.version)
            .await?
        {
            (token, Some(challenge)) => Ok(SignupStep::Captcha {
                ticket: Ticket {
                    token,
                    version: old.version.clone(),
                    challenge,
                },
                wrong,
            }),
            (token, None) => {
                let v = self
                    .users_signup(creds, (&token, &old.version), None)
                    .await?;
                Self::finish_signup(creds, &v)
            }
        }
    }
}

// ------------------------------------------------------------------- IKEv2 --

/// Everything needed to bring an IKEv2 tunnel up. `Debug` never prints the credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct IkeConfig {
    pub server: Ipv4Addr,
    /// The node's host name (the IKE identity of the server).
    pub remote_id: String,
    pub username: String,
    pub password: String,
    pub dns: String,
}

impl std::fmt::Debug for IkeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IkeConfig")
            .field("server", &self.server)
            .field("remote_id", &self.remote_id)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("dns", &self.dns)
            .finish()
    }
}

/// `ServerCredentials?type=ikev2` answer: `data.username` / `data.password`, both base64.
pub fn parse_ike_credentials(v: &Value) -> std::result::Result<(String, String), WsError> {
    if let Some(e) = api_error(v) {
        return Err(e);
    }
    let d = v
        .get("data")
        .ok_or_else(|| WsError::Network("no data".into()))?;
    let dec = |k: &str| -> Option<String> {
        let raw = d.get(k)?.as_str()?;
        let b = base64::engine::general_purpose::STANDARD
            .decode(raw.trim())
            .ok()?;
        let s = String::from_utf8(b).ok()?;
        (!s.is_empty()).then_some(s)
    };
    match (dec("username"), dec("password")) {
        (Some(u), Some(p)) => Ok((u, p)),
        _ => Err(WsError::Api(
            0,
            "the server sent no usable IKEv2 credentials".into(),
        )),
    }
}

/// The node address IKEv2 connects to: `ip`, then `ip2`, `ip3`.
pub fn ike_server_of(node: &Node) -> Option<Ipv4Addr> {
    [&node.ip, &node.ip2, &node.ip3]
        .iter()
        .find_map(|s| s.parse::<Ipv4Addr>().ok())
}

impl Api {
    /// Fetch and persist IKEv2 credentials (`ServerCredentials?type=ikev2`) for the active account.
    pub async fn refresh_ike_credentials(&self) -> std::result::Result<(String, String), WsError> {
        let mut st = Stored::load().ok_or(WsError::NotLoggedIn)?;
        let v = self
            .call(
                Method::Get,
                "ServerCredentials",
                &[("type", "ikev2")],
                Some(&st.auth_hash),
            )
            .await?;
        let (username, password) = parse_ike_credentials(&v)?;
        st.ike_user = username.clone();
        st.ike_pass = password.clone();
        st.ike_fetched_at = unix_now();
        let _ = st.save_if_current();
        Ok((username, password))
    }

    /// IKEv2 parameters for `dc_id` (same account / quota rules as [`Api::wg_config`]).
    /// Caches `ServerCredentials` on disk (`0600`) so standalone IKEv2 keeps working when
    /// `api.windscribe.com` is filtered directly.
    pub async fn ike_config(&self, dc_id: i64) -> Result<IkeConfig> {
        let mut st = Stored::load().ok_or(WsError::NotLoggedIn)?;
        st.info.check_usable()?;
        let inv = self.inventory(false).await?;
        let dc_id = inv
            .pick_dc(dc_id, st.info.is_premium)
            .ok_or_else(|| anyhow!("no usable Windscribe location for this account"))?;
        let node = inv.best_node(dc_id).context("no server in this location")?;
        let server = ike_server_of(node).context("no IKEv2 address for this server")?;
        let fresh = st.has_ike_creds()
            && st.ike_fetched_at > 0
            && unix_now().saturating_sub(st.ike_fetched_at) < IKE_CACHE_SECS;
        let carried = tunnel_proxy().is_some()
            || crate::socks::greeting_ok(self.aether, Duration::from_millis(300)).await;
        if fresh && !carried {
            // no stall on a filtered line: refreshed inside the tunnel once connected
            let (username, password) = (st.ike_user.clone(), st.ike_pass.clone());
            return Ok(IkeConfig {
                server,
                remote_id: node.host.clone(),
                username,
                password,
                dns: WG_DNS.into(),
            });
        }
        let (username, password) = match self
            .call(
                Method::Get,
                "ServerCredentials",
                &[("type", "ikev2")],
                Some(&st.auth_hash),
            )
            .await
            .and_then(|v| parse_ike_credentials(&v))
        {
            Ok((u, p)) => {
                if st.ike_user != u || st.ike_pass != p || st.ike_fetched_at == 0 {
                    st.ike_user = u.clone();
                    st.ike_pass = p.clone();
                    st.ike_fetched_at = unix_now();
                    let _ = st.save_if_current();
                }
                (u, p)
            }
            Err(WsError::Network(msg)) if st.has_ike_creds() => {
                log::warn(
                    TAG,
                    &format!(
                        "ServerCredentials unreachable ({msg}); using cached IKEv2 credentials"
                    ),
                );
                (st.ike_user.clone(), st.ike_pass.clone())
            }
            Err(e) => return Err(e.into()),
        };
        Ok(IkeConfig {
            server,
            remote_id: node.host.clone(),
            username,
            password,
            dns: WG_DNS.into(),
        })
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
            "disabled": s.info.suspended(),
            "status": s.info.status,
            "ike_cached": s.has_ike_creds(),
            "ike_fetched_at": s.ike_fetched_at,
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
        assert_eq!(e(1700), WsError::Disabled("m".into()));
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
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sepehr-ws-{}", std::process::id()));
        let p = dir.join("windscribe.json");
        write_private(&p, b"{}").unwrap();
        assert!(p.exists());
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_private(&p, b"{\"a\":1}").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"a\":1}");
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn api_for_bridge_targets_custom_bridge_port() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let def = Api::for_bridge(true, None);
        assert_eq!(def.route, Route::Aether);
        assert_eq!(def.aether.port(), STAGE1_PORT);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let custom_addr = listener.local_addr().unwrap();
        let hit = Arc::new(AtomicBool::new(false));
        let hit_srv = hit.clone();

        let j = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                hit_srv.store(true, Ordering::SeqCst);
                let mut buf = [0u8; 64];
                if s.read(&mut buf).await.unwrap_or(0) > 0 {
                    // Distinguish greeting_ok (3-4 bytes: VER, NMETHODS, ...) vs SOCKS5 session
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let _ = s
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                    }
                }
            }
        });

        let api = Api::for_bridge(true, Some(custom_addr));
        assert_eq!(api.route, Route::Aether);
        assert_eq!(api.aether, custom_addr);
        let _ = api.generate_credentials().await;
        j.abort();
        assert!(hit.load(Ordering::SeqCst));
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

    // ---- v0.4.1: request contract of Windscribe/wsnet ---------------------------------------

    fn has<'a>(p: &'a Prepared, k: &str) -> Option<&'a str> {
        p.params
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn client_auth_hash_is_md5_of_shared_key_and_time() {
        // vector computed independently (md5sum) and accepted by the live API
        assert_eq!(
            client_auth_hash(1_796_381_256),
            "abce400ce7aef23e767c3c1edae6f763"
        );
        assert_eq!(
            client_auth_hash(1_796_381_256),
            md5_hex("952b4412f002315aa50751032fcaab031796381256")
        );
        assert_eq!(client_auth_hash(0).len(), 32);
    }

    #[test]
    fn secure_token_signature_is_sha256_of_token_and_salt() {
        // the API itself returned this exact `token_sig` for this `token`
        assert_eq!(
            secure_token_sig("dcc1a0a789aa25aeeaf336fb6778a8c2ac3f0594a684efee"),
            "bb32b4fbe4cdc3474c3d9e88ead998e628d126eac71d360961b4c6afcbe600d3"
        );
    }

    #[test]
    fn login_request_carries_anonymous_bearer_and_no_empty_2fa() {
        let form = [
            ("username", "u"),
            ("password", "p"),
            ("2fa_code", ""),
            ("session_type_id", "3"),
            ("secure_token", "tok"),
            ("secure_token_sig", "sig"),
        ];
        let p = prepare(AuthMode::Bearer, &form, None, APP_VERSION, 1);
        assert_eq!(p.bearer.as_deref(), Some("0"));
        assert_eq!(has(&p, "2fa_code"), None, "empty 2fa_code must be dropped");
        assert_eq!(has(&p, "username"), Some("u"));
        assert_eq!(has(&p, "secure_token"), Some("tok"));
        assert_eq!(has(&p, "platform"), Some(PLATFORM));
        assert_eq!(has(&p, "app_version"), Some(APP_VERSION));
        assert_eq!(has(&p, "client_auth_hash"), None);
        assert_eq!(has(&p, "session_auth_hash"), None);
        let with_code = [("2fa_code", "123456")];
        let p = prepare(AuthMode::Bearer, &with_code, None, APP_VERSION, 1);
        assert_eq!(has(&p, "2fa_code"), Some("123456"));
    }

    #[test]
    fn session_inventory_and_wgconfigs_requests_use_the_session_bearer() {
        let h = "s".repeat(52);
        let init = [("wg_pubkey", "K"), ("force_init", "0")];
        let connect = [("wg_pubkey", "K"), ("hostname", "h"), ("wg_ttl", "0")];
        let cases: [(&str, &[(&str, &str)]); 5] = [
            ("Session", &[]),
            ("Inventory/locations", &[]),
            ("Inventory/servers", &[]),
            ("WgConfigs/init", &init),
            ("WgConfigs/connect", &connect),
        ];
        for (path, form) in cases {
            let p = prepare(AuthMode::Bearer, form, Some(&h), APP_VERSION, 1);
            assert_eq!(p.bearer.as_deref(), Some(h.as_str()), "{path}");
            assert_eq!(has(&p, "platform"), Some(PLATFORM), "{path}");
            assert_eq!(has(&p, "app_version"), Some(APP_VERSION), "{path}");
            assert_eq!(
                has(&p, "session_auth_hash"),
                None,
                "{path}: hash is a header"
            );
            for (k, v) in form {
                assert_eq!(has(&p, k), Some(*v), "{path} {k}");
            }
        }
    }

    #[test]
    fn legacy_mode_adds_time_hash_and_session_hash_parameters() {
        let h = "s".repeat(52);
        let p = prepare(AuthMode::Legacy, &[], Some(&h), "2.14.0", 1_796_381_256);
        assert_eq!(p.bearer, None);
        assert_eq!(has(&p, "time"), Some("1796381256"));
        assert_eq!(
            has(&p, "client_auth_hash"),
            Some("abce400ce7aef23e767c3c1edae6f763")
        );
        assert_eq!(has(&p, "session_auth_hash"), Some(h.as_str()));
        assert_eq!(has(&p, "app_version"), Some("2.14.0"));
    }

    #[test]
    fn versions_and_platform_follow_the_official_client() {
        assert!(PLATFORM.starts_with("linux_deb_"));
        // never older than the first release without client_auth_hash (2.17.1)
        for v in APP_VERSIONS {
            let n: Vec<u32> = v.split('.').map(|x| x.parse().unwrap()).collect();
            assert!((n[0], n[1]) >= (2, 17), "{v}");
        }
    }

    #[test]
    fn client_auth_and_version_errors_are_recognised() {
        let v: Value = serde_json::from_str(
            r#"{"errorCode":500,"errorMessage":"Missing client authentication values.","errorDescription":"Invalid auth hash","logStatus":null}"#,
        )
        .unwrap();
        let e = api_error(&v).unwrap();
        assert!(e.is_client_auth());
        assert!(!e.is_network());
        assert_eq!(
            e.to_string(),
            "Windscribe: API error 500: Missing client authentication values."
        );
        let v: Value = serde_json::from_str(
            r#"{"errorCode":1337,"errorMessage":"Unexpected client version. Please update your app."}"#,
        )
        .unwrap();
        assert!(api_error(&v).unwrap().is_bad_version());
        assert_eq!(
            api_error(&serde_json::json!({"errorCode": 701})),
            Some(WsError::SessionInvalid)
        );
    }

    #[test]
    fn auth_token_answers_are_parsed() {
        let ok: Value = serde_json::from_str(
            r#"{"data":{"success":1,"token":"abc","token_sig":"x","expires_at":1,"entropy":{"e":"1","s":"2"}}}"#,
        )
        .unwrap();
        assert_eq!(parse_auth_ticket(&ok).unwrap(), ("abc".to_string(), None));
        let limited = serde_json::json!({"errorCode": 707, "errorMessage": "slow down"});
        assert_eq!(parse_auth_ticket(&limited), Err(WsError::RateLimited));
        assert!(parse_auth_ticket(&serde_json::json!({"data": {}})).is_err());
        // `"captcha": null` is no CAPTCHA
        let null: Value =
            serde_json::from_str(r#"{"data":{"token":"abc","captcha":null}}"#).unwrap();
        assert_eq!(parse_auth_ticket(&null).unwrap().1, None);
    }

    /// Shape of the live API (checked against api.windscribe.com, `captcha_type=ascii`).
    const LIVE_ASCII: &str = r#"{"data":{"captcha":{"type":"ascii","ascii_art":"Ky0rICArLSsgICstKyAgKy0rCnwgfCAgICB8ICB8IHwgICAgfAorLSsgICstKyAgKy0rICArLSsKfCB8ICAgIHwgIHwgfCAgICB8CistKyAgKy0rICArLSsgICstKw==","style":"lines"},"success":1,"token":"tok","token_sig":"s","expires_at":1}}"#;

    #[test]
    fn ascii_captcha_of_the_live_api_is_decoded() {
        let v: Value = serde_json::from_str(LIVE_ASCII).unwrap();
        let (token, ch) = parse_auth_ticket(&v).unwrap();
        assert_eq!(token, "tok");
        let Some(Challenge::Ascii { art }) = ch else {
            panic!("expected the text CAPTCHA");
        };
        assert_eq!(art.lines().count(), 5);
        assert!(art.starts_with("+-+  +-+"));
        assert!(!art.contains('\r'));
    }

    #[test]
    fn slider_captcha_is_parsed_and_validated() {
        let v: Value = serde_json::from_str(
            r#"{"data":{"token":"abc","captcha":{"type":"image","background":"AAAA","slider":"BBBB","top":12}}}"#,
        )
        .unwrap();
        let (_, ch) = parse_auth_ticket(&v).unwrap();
        assert_eq!(
            ch,
            Some(Challenge::Slider {
                background: "AAAA".into(),
                slider: "BBBB".into(),
                top: 12
            })
        );
        // data that is not base64 must never reach the page
        let bad: Value = serde_json::from_str(
            r#"{"data":{"token":"abc","captcha":{"background":"\"><script>","slider":"BBBB","top":1}}}"#,
        )
        .unwrap();
        assert_eq!(parse_auth_ticket(&bad), Err(WsError::Captcha));
        // an unknown kind of CAPTCHA is reported, not mistaken for success
        let unknown: Value =
            serde_json::from_str(r#"{"data":{"token":"abc","captcha":{"type":"hologram"}}}"#)
                .unwrap();
        assert_eq!(parse_auth_ticket(&unknown), Err(WsError::Captcha));
    }

    #[test]
    fn ascii_art_accepts_plain_text_and_strips_control_codes() {
        assert_eq!(decode_ascii_art("+-+\n| |\n+-+").unwrap(), "+-+\n| |\n+-+");
        let b64 = base64::engine::general_purpose::STANDARD.encode("\u{1b}[31m+-+\r\n| |\n\n");
        assert_eq!(decode_ascii_art(&b64).unwrap(), "[31m+-+\n| |");
        assert_eq!(decode_ascii_art("   "), None);
    }

    #[test]
    fn wrong_captcha_answer_is_recognised() {
        let v: Value = serde_json::from_str(
            r#"{"errorCode":708,"errorMessage":"Invalid CAPTCHA solution - try again","errorDescription":"Invalid or expired token.","logStatus":null}"#,
        )
        .unwrap();
        let e = api_error(&v).unwrap();
        assert_eq!(e, WsError::CaptchaWrong);
        assert!(e.is_stale_token());
        // a bad signature is also a stale token, but it is a plain API error
        let sig = serde_json::json!({"errorCode": 708, "errorMessage": "Invalid security token signature"});
        let e = api_error(&sig).unwrap();
        assert!(matches!(e, WsError::Api(708, _)));
        assert!(e.is_stale_token());
        assert!(!WsError::BadCredentials.is_stale_token());
    }

    #[test]
    fn captcha_answer_fields_follow_wsnet() {
        let ascii = Solution {
            answer: " 83 17\n".into(),
            ..Default::default()
        };
        assert_eq!(
            captcha_params(&ascii),
            vec![("captcha_solution".to_string(), "8317".to_string())]
        );
        let slider = Solution {
            answer: "412".into(),
            trail_x: vec![1.0, 2.5, f32::NAN, 7.123_45],
            trail_y: vec![3.0, 3.0],
        };
        let p = captcha_params(&slider);
        let get = |k: &str| p.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str());
        assert_eq!(get("captcha_solution"), Some("412"));
        assert_eq!(get("captcha_trail[x][0]"), Some("1.000"));
        assert_eq!(get("captcha_trail[x][1]"), Some("2.500"));
        assert_eq!(
            get("captcha_trail[x][2]"),
            None,
            "non-finite points are skipped"
        );
        assert_eq!(get("captcha_trail[x][3]"), Some("7.123"));
        assert_eq!(get("captcha_trail[y][1]"), Some("3.000"));
        // only the last MAX_TRAIL points are sent
        let long = Solution {
            answer: "1".into(),
            trail_x: (0..80).map(|i| i as f32).collect(),
            trail_y: vec![],
        };
        let p = captcha_params(&long);
        assert_eq!(p.len(), 1 + MAX_TRAIL);
        assert_eq!(
            p.iter()
                .find(|(k, _)| k == "captcha_trail[x][0]")
                .map(|(_, v)| v.as_str()),
            Some("30.000")
        );
    }

    #[test]
    fn challenge_view_carries_only_what_the_gui_shows() {
        let a = Challenge::Ascii { art: "+-+".into() }.view();
        assert_eq!(a, serde_json::json!({"kind": "ascii", "art": "+-+"}));
        let s = Challenge::Slider {
            background: "B".into(),
            slider: "S".into(),
            top: 7,
        }
        .view();
        assert_eq!(s["kind"], "slider");
        assert_eq!(s["top"], 7);
    }

    #[test]
    fn captcha_tickets_never_print_the_token_or_images() {
        let t = Ticket {
            token: "SECRET-TOKEN".into(),
            version: "2.26.6".into(),
            challenge: Challenge::Slider {
                background: "B".repeat(1000),
                slider: "S".repeat(1000),
                top: 5,
            },
        };
        let d = format!("{t:?}");
        assert!(
            !d.contains("SECRET-TOKEN") && !d.contains("BBBB") && d.len() < 100,
            "{d}"
        );
    }

    #[test]
    fn real_session_answer_is_parsed() {
        let v: Value = serde_json::from_str(
            r#"{"data":{"session_auth_hash":"HASH","username":"bob","user_id":"1","email":"b@x.io","email_status":1,
               "status":1,"is_premium":0,"billing_plan_id":-9,"traffic_used":1073741824,"traffic_max":10737418240,
               "loc_hash":"abc","last_reset":"2026-12-01","premium_expiry_date":"0000-00-00"}}"#,
        )
        .unwrap();
        let (hash, info) = parse_session(&v).unwrap();
        assert_eq!(hash, "HASH");
        assert_eq!(info.username, "bob");
        assert_eq!(info.plan(), "free");
        assert_eq!(info.traffic_max, 10 * 1024 * 1024 * 1024);
        assert!(!info.exhausted());
        // the answer of GET /Session carries no hash
        let mut g = v.clone();
        g["data"]
            .as_object_mut()
            .unwrap()
            .remove("session_auth_hash");
        assert_eq!(parse_session(&g).unwrap().0, "");
        let bad = serde_json::json!({"errorCode": 702, "errorMessage": "Invalid"});
        assert_eq!(parse_session(&bad), Err(WsError::BadCredentials));
        let tfa = serde_json::json!({"errorCode": 1340});
        assert_eq!(parse_session(&tfa), Err(WsError::Need2fa));
        let mut suspended = v.clone();
        suspended["data"]["status"] = serde_json::json!(2);
        let (_, susp_info) = parse_session(&suspended).unwrap();
        assert_eq!(susp_info.status, 2);
        assert!(susp_info.suspended());
        assert!(susp_info.unusable());
        assert!(matches!(
            susp_info.check_usable(),
            Err(WsError::Disabled(_))
        ));
    }

    #[test]
    fn real_inventory_answers_are_parsed() {
        let l: Value = serde_json::from_str(
            r#"{"data":{"locations":[
              {"id":1,"name":"Canada East","country_code":"ca","short_name":"CA","continent":"North America","premium_only":0,
               "datacenters":[
                {"id":10,"city":"Toronto","nick":"Mansion","iata":"YYZ","status":1,"p2p":1,"premium":0,
                 "wg_pubkey":"pk","wg_endpoint":"1.2.3.4","ovpn_x509":"x","link_speed":10000},
                {"id":11,"city":"Montreal","nick":"Fleur","iata":"YUL","status":1,"p2p":1,"premium":1,
                 "wg_pubkey":"pk2","wg_endpoint":"5.6.7.8","ovpn_x509":"x","link_speed":10000}]}]}}"#,
        )
        .unwrap();
        let s: Value = serde_json::from_str(
            r#"{"data":{"revision":5,"servers":[
              {"id":100,"host":"yyz-1.whiskergalaxy.com","ip":"1.1.1.1","ip2":"1.1.1.2","ip3":null,"ipv6":0,"dc_id":10,"weight":3,"net_load":20,"s_class":1},
              {"id":101,"host":"yyz-2.whiskergalaxy.com","ip":"2.2.2.1","ip2":"2.2.2.2","ip3":"2.2.2.3","dc_id":10,"weight":5,"net_load":20},
              {"id":102,"host":"yul-1.whiskergalaxy.com","ip":"3.3.3.1","ip2":"3.3.3.2","ip3":"3.3.3.3","dc_id":11,"weight":1,"net_load":5}]}}"#,
        )
        .unwrap();
        let inv = Inventory {
            locations: parse_locations(&l).unwrap(),
            nodes: parse_nodes(&s).unwrap(),
        };
        assert_eq!(inv.locations[0].country_code, "CA");
        let (_, dc) = inv.datacenter(10).unwrap();
        assert_eq!(
            (dc.wg_pubkey.as_str(), dc.wg_endpoint.as_str()),
            ("pk", "1.2.3.4")
        );
        assert!(!dc.premium && inv.datacenter(11).unwrap().1.premium);
        assert_eq!(inv.nodes[0].ip3, "", "a null ip3 becomes empty");
        assert_eq!(
            inv.best_node(10).unwrap().id,
            101,
            "equal load: higher weight wins"
        );
        // Free accounts never get a Pro data centre
        assert_eq!(inv.pick_dc(11, false), Some(10));
        assert_eq!(inv.pick_dc(11, true), Some(11));
    }

    #[test]
    fn wg_init_answer_follows_desktop_app_fields() {
        let v: Value = serde_json::from_str(
            r#"{"data":{"success":1,"config":{"PresharedKey":"PSK","AllowedIPs":"0.0.0.0/0, ::/0",
               "HashedCIDR":["10.9.0.0/16"],"HashedCIDRv6":["fd00::/64"]}}}"#,
        )
        .unwrap();
        let i = parse_wg_init(&v).unwrap();
        assert_eq!(i.preshared_key, "PSK");
        assert_eq!(i.hashed_cidr, vec!["10.9.0.0/16".to_string()]);
        let none = serde_json::json!({"data": {"config": {"PresharedKey": "x"}}});
        assert!(parse_wg_init(&none).is_err());
        let limit = serde_json::json!({"errorCode": 1313});
        assert_eq!(parse_wg_init(&limit), Err(WsError::KeyLimit));
    }

    #[test]
    fn account_hash_validation_accepts_tokens_and_rejects_junk() {
        assert!(valid_account_hash("0123456789abcdef0123456789abcdef"));
        assert!(valid_account_hash("  Ab3-_.~+/=Ab3-_.~+/=Ab3  "));
        for bad in [
            "",
            "short",
            "has space in the middle of the hash!!",
            "inject\nline-feed-0123456789",
            &"a".repeat(129),
        ] {
            assert!(!valid_account_hash(bad), "{bad:?}");
        }
    }

    #[test]
    fn pasted_hashes_are_reduced_to_the_bare_32_character_hash() {
        let h = "0123456789abcdef0123456789abcdef";
        for pasted in [
            h.to_string(),
            format!("  {h}\n"),
            format!("\"{h}\""),
            format!("Bearer {h}"),
            format!("Authorization: Bearer {h}"),
            format!("authHash={h}"),
            format!("authHash = '{h}'"),
            format!("session_auth_hash: {h}"),
        ] {
            let n = normalize_account_hash(&pasted);
            assert_eq!(n, h, "{pasted:?}");
            assert!(valid_account_hash(&n));
        }
        // a hash that merely starts like a key word is left alone
        assert_eq!(
            normalize_account_hash("hashABCDEF0123456789abcdef"),
            "hashABCDEF0123456789abcdef"
        );
        assert_eq!(normalize_account_hash(""), "");
    }

    #[test]
    fn ike_credentials_are_base64_decoded_and_secrets_stay_out_of_debug() {
        let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let v = json!({"data": {"username": b("ikeuser"), "password": b("ikepass-123")}});
        assert_eq!(
            parse_ike_credentials(&v).unwrap(),
            ("ikeuser".into(), "ikepass-123".into())
        );
        assert!(parse_ike_credentials(&json!({"data": {"username": "###"}})).is_err());
        assert!(parse_ike_credentials(&json!({"errorCode": 701, "errorMessage": "x"})).is_err());
        let cfg = IkeConfig {
            server: "1.2.3.4".parse().unwrap(),
            remote_id: "h.example".into(),
            username: "ikeuser".into(),
            password: "ikepass-123".into(),
            dns: WG_DNS.into(),
        };
        let d = format!("{cfg:?}");
        assert!(!d.contains("ikeuser") && !d.contains("ikepass"), "{d}");
        let n = NewAccount {
            username: "u".into(),
            password: "pw-secret".into(),
            hash: "hash-secret-0123456789".into(),
        };
        let d = format!("{n:?}");
        assert!(
            !d.contains("pw-secret") && !d.contains("hash-secret"),
            "{d}"
        );
    }

    #[test]
    fn ikev2_goes_to_the_first_valid_node_address() {
        let n = Node {
            ip: "not-an-ip".into(),
            ip2: "5.6.7.8".into(),
            ip3: "9.9.9.9".into(),
            ..Default::default()
        };
        assert_eq!(ike_server_of(&n), Some("5.6.7.8".parse().unwrap()));
        assert_eq!(ike_server_of(&Node::default()), None);
    }

    #[test]
    fn generated_credentials_are_sanity_checked_and_random_text_is_sane() {
        assert_eq!(
            parse_generated(&json!({"data": {"username": "brave_otter42"}}), "username").as_deref(),
            Some("brave_otter42")
        );
        assert_eq!(
            parse_generated(&json!({"data": {"username": "bad name!"}}), "username"),
            None
        );
        assert_eq!(parse_generated(&json!({"data": {}}), "password"), None);
        let (a, b) = (random_text(20, true), random_text(20, true));
        assert_eq!(a.len(), 20);
        assert_ne!(a, b);
        assert!(random_text(10, false)
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    fn official_hash_is_0x_plus_32_hex() {
        let hex = "0123456789abcdef0123456789ABCDEF";
        let want = "0x0123456789abcdef0123456789abcdef";
        assert_eq!(official_hash(hex).as_deref(), Some(want));
        assert_eq!(official_hash(&format!("0x{hex}")).as_deref(), Some(want));
        assert_eq!(official_hash(&format!("  {want}\n")).as_deref(), Some(want));
        // a session hash, a wrong length and non-hex text are not official hashes
        assert_eq!(official_hash("0123456789abcdef0123456789abcde"), None);
        assert_eq!(official_hash("0123456789abcdef0123456789abcdef0"), None);
        assert_eq!(official_hash("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"), None);
        assert_eq!(
            official_hash("Xy9-session_Hash.value~with+token/chars="),
            None
        );
    }

    #[test]
    fn dual_hash_login_decides_by_the_session_answer() {
        let official = "0x0123456789abcdef0123456789abcdef";
        let bare = "0123456789abcdef0123456789abcdef";
        // 701 on an official hash: take the official hashed login (with the 0x form)
        assert_eq!(
            official_fallback(&WsError::SessionInvalid, official).as_deref(),
            Some(official)
        );
        assert_eq!(
            official_fallback(&WsError::SessionInvalid, bare).as_deref(),
            Some(official)
        );
        // 701 on Sepehr's own session hash: a real invalid session, no second flow
        assert_eq!(
            official_fallback(
                &WsError::SessionInvalid,
                "Zk3dQ8vN1pLw0aXcR7tYbM5uHe2JgFoS9iKq"
            ),
            None
        );
        // any other answer is final
        for e in [
            WsError::Network("x".into()),
            WsError::RateLimited,
            WsError::Captcha,
            WsError::Disabled("banned".into()),
            WsError::Api(500, "x".into()),
        ] {
            assert_eq!(official_fallback(&e, official), None);
        }
        // the hash is also what the account is called: never shown or logged whole
        let shown = display_name(official);
        assert_eq!(shown, "hash …cdef");
        assert!(!shown.contains("0123456789"));
        assert_eq!(display_name("sepehruser"), "sepehruser");
        assert!(WsError::HashCaptcha.to_string().contains("CAPTCHA"));
    }

    #[test]
    fn signup_refusals_get_a_clear_reason() {
        assert!(signup_refusal(&WsError::RateLimited)
            .unwrap()
            .contains("too many attempts"));
        assert!(
            signup_refusal(&WsError::Api(1400, "Attestation required".into()))
                .unwrap()
                .contains("official apps")
        );
        assert!(
            signup_refusal(&WsError::Api(1401, "Signup limit reached".into()))
                .unwrap()
                .contains("refused the sign-up")
        );
        assert!(signup_refusal(&WsError::Network("x".into())).is_none());
    }

    #[test]
    fn the_signup_request_follows_wsnet() {
        // POST /Users: username, password, session type, installer=none, secure token (+ signature)
        let sig = secure_token_sig("tok");
        assert_eq!(sig.len(), 64);
        let form: Vec<(&str, &str)> = vec![
            ("username", "u"),
            ("password", "p"),
            ("installer", "none"),
            ("email", ""),
        ];
        let p = prepare(AuthMode::Bearer, &form, None, "2.26.6", 0);
        assert_eq!(has(&p, "installer"), Some("none"));
        assert_eq!(has(&p, "email"), None, "empty values are dropped");
        assert_eq!(p.bearer.as_deref(), Some("0"));
    }
}

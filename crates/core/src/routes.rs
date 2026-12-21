//! Smart routes: Iran bypass + ad blocking + three-lane routing (v0.6.0) with a fast index.
//!
//! * domains: `HashSet` of suffix rules, looked up label by label
//! * IPv4: sorted, merged `[start,end]` ranges + binary search
//!
//! # Three lanes (v0.6.0)
//!
//! Every destination leaves through exactly one lane:
//!
//! * **Direct**: Iranian sites and the user's own direct domains, no tunnel at all;
//! * **Aether**: fast, unmetered everyday traffic (YouTube, Telegram, ordinary browsing);
//! * **Clean-IP**: AI services and IP-sensitive sites, through the clean engine (Windscribe or
//!   Psiphon) so the shared Aether address is never what they see.
//!
//! The decision is made in two steps. [`RouteIndex::judge_host`] / [`judge_ip`](RouteIndex::judge_ip)
//! apply the rules in this fixed priority order, the first hit wins:
//!
//! 1. blocked: ads/trackers and `split_block_domains`;
//! 2. the user's own rules (`split_direct_domains`, `route_aether_domains`, `route_clean_domains`);
//!    when several match, the **most specific** (longest) rule wins, a tie goes Direct > Clean-IP > Aether;
//! 3. AI Mode (when on): the AI service list goes Clean-IP;
//! 4. Iran bypass: Iranian domains / addresses go Direct;
//! 5. the daily-traffic category (when on): YouTube, Telegram... go Aether;
//! 6. otherwise [`Verdict::Proxy`], "the default route of the current mode".
//!
//! [`RouteIndex::lane_for`] then maps the verdict onto the engines that really exist. With one engine
//! (Aether alone, Windscribe alone) there is no second lane: Aether and Clean-IP verdicts quietly use
//! the one egress, nothing fails.
use crate::config::{Mode, Settings};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const IRAN_DOMAINS: &str = include_str!("../../../assets/routing/iran_domains.txt");
const IRAN_CIDR: &str = include_str!("../../../assets/routing/iran_cidr.txt");
const ADS_DOMAINS: &str = include_str!("../../../assets/routing/ads_domains.txt");
const AI_DOMAINS: &str = include_str!("../../../assets/routing/ai_domains.txt");
const DAILY_DOMAINS: &str = include_str!("../../../assets/routing/daily_domains.txt");
const DAILY_CIDR: &str = include_str!("../../../assets/routing/daily_cidr.txt");

/// The two hosts of the connection gate always use the clean-IP/default egress (never the Aether
/// lane), so the exit IP shown in the UI is the one the clean engine really gives.
const GATE_HOSTS: [&str; 2] = ["cp.cloudflare.com", "www.cloudflare.com"];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteExplanation {
    pub domain: String,
    pub verdict: &'static str,
    pub lane: &'static str,
    pub rule: &'static str,
    pub has_aether_lane: bool,
}

#[derive(Debug, Default, Clone)]
pub struct DomainSet {
    set: HashSet<String>,
}

impl DomainSet {
    pub fn parse(text: &str) -> Self {
        let mut set = HashSet::new();
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            // hosts-file format: "0.0.0.0 domain"
            let tok = l.split_whitespace().last().unwrap_or("");
            let d = tok
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.');
            if d.is_empty() || d.contains('/') || d.contains(':') {
                continue;
            }
            set.insert(d.to_ascii_lowercase());
        }
        Self { set }
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Suffix match: `a.b.example.ir` hits a rule `example.ir` or `ir`.
    pub fn matches(&self, host: &str) -> bool {
        self.match_labels(host).is_some()
    }

    fn matches_lower(&self, lower: &str) -> bool {
        self.match_labels_lower(lower).is_some()
    }

    fn match_labels_lower(&self, lower: &str) -> Option<usize> {
        if self.set.is_empty() {
            return None;
        }
        let mut cur: &str = lower;
        loop {
            if self.set.contains(cur) {
                return Some(cur.split('.').count());
            }
            let i = cur.find('.')?;
            cur = &cur[i + 1..];
        }
    }

    /// Suffix match that tells how specific the rule is: the number of labels of the longest
    /// matching rule (`example.ir` = 2, `ir` = 1). Used to let the most specific rule win.
    pub fn match_labels(&self, host: &str) -> Option<usize> {
        if self.set.is_empty() {
            return None;
        }
        let bare = host.trim_end_matches('.');
        if bare.bytes().any(|b| b.is_ascii_uppercase()) {
            self.match_labels_lower(&bare.to_ascii_lowercase())
        } else {
            self.match_labels_lower(bare)
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CidrSet {
    ranges: Vec<(u32, u32)>,
}

impl CidrSet {
    pub fn parse(text: &str) -> Self {
        let mut raw: Vec<(u32, u32)> = Vec::new();
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            let (ip, bits) = match l.split_once('/') {
                Some((a, b)) => {
                    let Ok(bits) = b.trim().parse::<u32>() else {
                        continue;
                    };
                    (a.trim(), bits)
                }
                None => (l, 32),
            };
            let Ok(ip) = ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if bits > 32 {
                continue;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let start = u32::from(ip) & mask;
            let end = start | !mask;
            raw.push((start, end));
        }
        raw.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw.len());
        for (s, e) in raw {
            match merged.last_mut() {
                Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        Self { ranges: merged }
    }

    /// Everything in `self` that is not in `other` (v0.5.0: the tunnel's own resolver must
    /// never stay inside a bypass range such as `10.0.0.0/8`).
    pub fn subtract(&self, other: &CidrSet) -> CidrSet {
        let mut out: Vec<(u32, u32)> = Vec::new();
        for &(s, e) in &self.ranges {
            let mut start = s as u64;
            let end = e as u64;
            for &(os, oe) in &other.ranges {
                let (os, oe) = (os as u64, oe as u64);
                if oe < start || os > end {
                    continue;
                }
                if os > start {
                    out.push((start as u32, (os - 1) as u32));
                }
                start = oe + 1;
                if start > end {
                    break;
                }
            }
            if start <= end {
                out.push((start as u32, end as u32));
            }
        }
        CidrSet { ranges: out }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        match self.ranges.binary_search_by(|&(s, _)| s.cmp(&v)) {
            Ok(_) => true,
            Err(0) => false,
            Err(i) => self.ranges[i - 1].1 >= v,
        }
    }

    /// Ranges back as CIDR strings (used by the helper for `ip rule` bypass).
    pub fn to_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for &(s, e) in &self.ranges {
            let mut start = s as u64;
            let end = e as u64;
            while start <= end {
                let mut size = if start == 0 {
                    1u64 << 32
                } else {
                    1u64 << start.trailing_zeros()
                };
                while start + size - 1 > end {
                    size >>= 1;
                }
                let bits = 32 - size.trailing_zeros();
                out.push(format!("{}/{}", Ipv4Addr::from(start as u32), bits));
                start += size;
            }
        }
        out
    }
}

/// What the rules say about a destination (before the engines are taken into account).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No rule matched: the default route of the current mode (see [`RouteIndex::lane_for`]).
    Proxy,
    /// Connect directly, bypassing the tunnel.
    Direct,
    /// Refuse (ads/trackers).
    Block,
    /// Fast unmetered lane: straight out of Aether (v0.6.0).
    Aether,
    /// Clean-IP lane: out of Windscribe / Psiphon (v0.6.0).
    Clean,
}

/// The lane a connection really takes, once the engines that exist are known (v0.6.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Block,
    Direct,
    /// Straight out of Aether (only when a second engine exists, otherwise folded into `Clean`).
    Aether,
    /// The bridge's egress: Windscribe / Psiphon behind Aether, or the only engine there is.
    Clean,
}

/// Which three-lane situation a settings/mode pair is in; the UI shows a hint for `SingleEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartState {
    /// Nothing asks for the smart lanes.
    Off,
    /// Two engines: all three lanes are live.
    ThreeLane,
    /// The user asked for AI Mode / Clean-IP rules but only one engine runs: everything keeps
    /// working on that engine, the UI suggests Aether + Windscribe / Aether + Psiphon.
    SingleEngine,
}

impl SmartState {
    pub fn id(self) -> &'static str {
        match self {
            SmartState::Off => "",
            SmartState::ThreeLane => "three",
            SmartState::SingleEngine => "single",
        }
    }
}

/// Two engines run in this mode (Aether + Psiphon, Aether + Windscribe): the Aether lane exists.
pub fn has_aether_lane(mode: Mode) -> bool {
    matches!(mode, Mode::Chain | Mode::AetherWindscribe)
}

/// The address of the Aether lane for a mode: Aether's own SOCKS5 when a second engine exists.
pub fn aether_lane_for(mode: Mode, stage1: std::net::SocketAddr) -> Option<std::net::SocketAddr> {
    has_aether_lane(mode).then_some(stage1)
}

/// Did the user ask for the smart lanes at all, and can the mode serve them?
pub fn smart_state(s: &Settings, mode: Mode) -> SmartState {
    let clean_wanted = s.ai_mode || !s.route_clean_domains.is_empty();
    let aether_wanted = s.route_aether_defaults || !s.route_aether_domains.is_empty();
    if has_aether_lane(mode) {
        if clean_wanted || aether_wanted {
            SmartState::ThreeLane
        } else {
            SmartState::Off
        }
    } else if clean_wanted {
        SmartState::SingleEngine
    } else {
        SmartState::Off
    }
}

/// How long an address learned from a DNS answer keeps its lane.
const LEARNED_TTL: Duration = Duration::from_secs(30 * 60);
/// Upper bound of learned addresses (the map is pruned, then cleared, when it grows past this).
const LEARNED_MAX: usize = 50_000;

/// Addresses that DNS answers tied to a lane (v0.6.0).
///
/// In **TUN mode** the bridge sees an IP address, not a name (the tunnel hands over packets), so a
/// domain rule such as "chatgpt.com -> Clean-IP" could not apply. The shim therefore records the
/// addresses of every answer whose *name* (or CNAME target) has an Aether / Clean-IP verdict, and
/// [`RouteIndex::judge_ip`] consults the map. Clean-IP is the safe lane (it works for every site),
/// so on a shared address (CDN) Clean-IP wins over Aether and nothing ever downgrades it.
/// Cloning shares the map (the shim and every bridge use one index).
#[derive(Debug, Default, Clone)]
pub struct LaneMap(Arc<RwLock<HashMap<Ipv4Addr, (Verdict, Instant)>>>);

impl LaneMap {
    /// Remember that `ips` belong to `lane` (only [`Verdict::Aether`] / [`Verdict::Clean`] are kept).
    pub fn note(&self, lane: Verdict, ips: &[Ipv4Addr]) {
        if !matches!(lane, Verdict::Aether | Verdict::Clean) || ips.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut m = self.0.write().unwrap_or_else(|e| e.into_inner());
        if m.len() + ips.len() > LEARNED_MAX {
            m.retain(|_, (_, t)| now.duration_since(*t) < LEARNED_TTL);
            if m.len() + ips.len() > LEARNED_MAX {
                let target_len = LEARNED_MAX.saturating_sub(ips.len()).min(LEARNED_MAX / 2);
                let mut entries: Vec<(Ipv4Addr, Instant)> =
                    m.iter().map(|(ip, (_, t))| (*ip, *t)).collect();
                entries.sort_unstable_by_key(|(_, t)| *t);
                let drop_n = m.len().saturating_sub(target_len);
                for (ip, _) in entries.into_iter().take(drop_n) {
                    m.remove(&ip);
                }
            }
        }
        for ip in ips {
            let keep_clean = matches!(
                m.get(ip),
                Some((Verdict::Clean, t)) if now.duration_since(*t) < LEARNED_TTL
            );
            if lane == Verdict::Aether && keep_clean {
                continue;
            }
            m.insert(*ip, (lane, now));
        }
    }

    pub fn get(&self, ip: Ipv4Addr) -> Option<Verdict> {
        let m = self.0.read().unwrap_or_else(|e| e.into_inner());
        m.get(&ip)
            .filter(|(_, t)| t.elapsed() < LEARNED_TTL)
            .map(|(v, _)| *v)
    }

    pub fn len(&self) -> usize {
        self.0.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Default, Clone)]
pub struct RouteIndex {
    pub iran_domains: DomainSet,
    pub iran_cidr: CidrSet,
    pub ads: DomainSet,
    pub bypass_iran: bool,
    pub block_ads: bool,
    /// Extra user rules (`--route-direct`, `--route-block`).
    pub user_direct: DomainSet,
    pub user_block: DomainSet,
    /// v0.6.0: user domains for the Aether and the Clean-IP lane.
    pub user_aether: DomainSet,
    pub user_clean: DomainSet,
    /// v0.6.0: AI Mode and its service list (Clean-IP).
    pub ai_mode: bool,
    pub ai: DomainSet,
    /// v0.6.0: the YouTube / Telegram / daily-traffic category (Aether), by name and by address.
    pub aether_daily: bool,
    pub daily: DomainSet,
    pub daily_cidr: CidrSet,
    /// v0.6.0: with two engines, traffic that matches no rule takes the Aether lane instead of the
    /// clean-IP egress (AI Mode / Clean-IP rules on: only what must be clean uses the metered engine).
    pub default_aether: bool,
    /// v0.6.0: addresses learned from DNS answers (TUN mode), see [`LaneMap`].
    pub learned: LaneMap,
    /// Addresses explicitly tied to `Verdict::Direct` via DNS answers (e.g. `split_direct_domains`
    /// and CDN-backed Iranian domains on Android where nftables `@dyn_bypass4` is absent).
    direct_map: Arc<RwLock<HashMap<Ipv4Addr, Instant>>>,
}

impl RouteIndex {
    /// Built-in lists, overridable by `~/.local/share/sepehr/routing/<name>.txt`.
    pub fn load(bypass_iran: bool, block_ads: bool) -> Self {
        let dir = crate::paths::data_dir().join("routing");
        let pick = |name: &str, builtin: &str| -> String {
            std::fs::read_to_string(dir.join(name)).unwrap_or_else(|_| builtin.to_string())
        };
        Self {
            iran_domains: DomainSet::parse(&pick("iran_domains.txt", IRAN_DOMAINS)),
            iran_cidr: CidrSet::parse(&pick("iran_cidr.txt", IRAN_CIDR)),
            ads: DomainSet::parse(&pick("ads_domains.txt", ADS_DOMAINS)),
            bypass_iran,
            block_ads,
            ai: DomainSet::parse(&pick("ai_domains.txt", AI_DOMAINS)),
            daily: DomainSet::parse(&pick("daily_domains.txt", DAILY_DOMAINS)),
            daily_cidr: CidrSet::parse(&pick("daily_cidr.txt", DAILY_CIDR)),
            ..Default::default()
        }
    }

    /// The whole index for a session: built-in lists plus every switch and user rule of `s`.
    pub fn from_settings(s: &Settings) -> Self {
        let mut r = Self::load(s.bypass_iran, s.block_ads);
        r.apply_settings(s);
        r
    }

    /// Switches and user rules of `s` (the lists themselves are left alone).
    pub fn apply_settings(&mut self, s: &Settings) {
        self.bypass_iran = s.bypass_iran;
        self.block_ads = s.block_ads;
        self.user_direct = DomainSet::parse(&s.split_direct_domains.join("\n"));
        self.user_block = DomainSet::parse(&s.split_block_domains.join("\n"));
        self.user_aether = DomainSet::parse(&s.route_aether_domains.join("\n"));
        self.user_clean = DomainSet::parse(&s.route_clean_domains.join("\n"));
        self.ai_mode = s.ai_mode;
        self.aether_daily = s.route_aether_defaults;
        self.default_aether = s.default_to_aether();
    }

    pub fn builtin_iran_cidrs() -> Vec<String> {
        CidrSet::parse(IRAN_CIDR).to_cidrs()
    }

    /// The user's own rules for a pre-lowercased host: the most specific one wins;
    /// on a tie Direct beats Clean-IP beats Aether.
    fn user_verdict_detail_lower(&self, lower: &str) -> Option<(Verdict, &'static str)> {
        let hits = [
            (
                self.user_direct.match_labels_lower(lower),
                3,
                Verdict::Direct,
                "user_direct",
            ),
            (
                self.user_clean.match_labels_lower(lower),
                2,
                Verdict::Clean,
                "user_clean",
            ),
            (
                self.user_aether.match_labels_lower(lower),
                1,
                Verdict::Aether,
                "user_aether",
            ),
        ];
        hits.into_iter()
            .filter_map(|(labels, rank, v, rule)| labels.map(|l| (l, rank, v, rule)))
            .max_by_key(|&(l, rank, _, _)| (l, rank))
            .map(|(_, _, v, rule)| (v, rule))
    }

    /// The rules and matching reason in priority order.
    pub fn judge_host_detail(&self, host: &str) -> (Verdict, &'static str) {
        let bare = host.trim_end_matches('.');
        let lower: Cow<'_, str> = if bare.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(bare.to_ascii_lowercase())
        } else {
            Cow::Borrowed(bare)
        };
        let h = lower.as_ref();
        if self.user_block.matches_lower(h) {
            return (Verdict::Block, "user_block");
        }
        if self.block_ads && self.ads.matches_lower(h) {
            return (Verdict::Block, "ad_block");
        }
        if let Some(hit) = self.user_verdict_detail_lower(h) {
            return hit;
        }
        if GATE_HOSTS.contains(&h) {
            return (Verdict::Clean, "gate_host");
        }
        if self.ai_mode && self.ai.matches_lower(h) {
            return (Verdict::Clean, "ai_mode");
        }
        if self.bypass_iran && self.iran_domains.matches_lower(h) {
            return (Verdict::Direct, "iran_domain");
        }
        if self.aether_daily && self.daily.matches_lower(h) {
            return (Verdict::Aether, "daily_aether");
        }
        (Verdict::Proxy, "default")
    }

    /// The rules, in priority order (see the module docs): blocked, the user's rules, AI Mode,
    /// Iran bypass, the daily category, then the mode's default route.
    pub fn judge_host(&self, host: &str) -> Verdict {
        self.judge_host_detail(host).0
    }

    /// Explain clearly how a user-supplied domain or URL routes under `mode`.
    pub fn explain_domain(&self, raw: &str, mode: Mode) -> Option<RouteExplanation> {
        let mut s = raw.trim();
        if let Some((_, rest)) = s.split_once("://") {
            s = rest;
        }
        if let Some((_, rest)) = s.split_once('@') {
            s = rest;
        }
        s = s.split(['/', '?', '#']).next().unwrap_or(s);
        if let Some((host, _)) = s.split_once(':') {
            s = host;
        }
        let host = s
            .trim()
            .trim_start_matches("*.")
            .trim_matches('.')
            .to_ascii_lowercase();
        if host.is_empty()
            || host.len() > 253
            || !host.contains('.')
            || host
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
        {
            return None;
        }
        let (verdict, raw_rule) = self.judge_host_detail(&host);
        let has_aether = has_aether_lane(mode);
        let lane = self.lane_for(verdict, has_aether);
        let rule = if verdict == Verdict::Proxy {
            if !has_aether {
                "single_engine"
            } else if self.default_aether {
                "default_aether"
            } else {
                "default_clean"
            }
        } else if !has_aether && matches!(verdict, Verdict::Aether | Verdict::Clean) {
            "single_engine"
        } else {
            raw_rule
        };
        let to_name = |l: Lane| match l {
            Lane::Direct => "direct",
            Lane::Aether => "aether",
            Lane::Clean => "clean",
            Lane::Block => "block",
        };
        Some(RouteExplanation {
            domain: host,
            verdict: match verdict {
                Verdict::Direct => "direct",
                Verdict::Aether => "aether",
                Verdict::Clean => "clean",
                Verdict::Proxy => "proxy",
                Verdict::Block => "block",
            },
            lane: to_name(lane),
            rule,
            has_aether_lane: has_aether,
        })
    }

    /// Map a verdict onto the lanes that exist. `has_aether` is true when a second engine runs, i.e.
    /// Aether can carry traffic by itself next to the clean-IP egress. With one engine the Aether and
    /// Clean-IP verdicts fall back to the only egress: nothing breaks.
    pub fn lane_for(&self, v: Verdict, has_aether: bool) -> Lane {
        match v {
            Verdict::Block => Lane::Block,
            Verdict::Direct => Lane::Direct,
            Verdict::Clean => Lane::Clean,
            Verdict::Aether => {
                if has_aether {
                    Lane::Aether
                } else {
                    Lane::Clean
                }
            }
            Verdict::Proxy => {
                if has_aether && self.default_aether {
                    Lane::Aether
                } else {
                    Lane::Clean
                }
            }
        }
    }

    /// Smart detection on a DNS answer: which of the returned `ips` must be sent direct.
    ///
    /// * the queried name (or any CNAME target in the answer) is a direct name, i.e. in the
    ///   Iranian domain list or in `split_direct_domains`: **every** returned address is direct. This is
    ///   what catches an Iranian site behind a foreign CDN (Cloudflare, ...), whose address
    ///   is not in `iran_cidr`;
    /// * otherwise, with Iran bypass on, the addresses that fall inside `iran_cidr` are direct,
    ///   so an Iranian-hosted site on any domain is recognised by where it lives;
    /// * a blocked name never yields anything.
    ///
    /// Loopback / unspecified / multicast / broadcast addresses are never returned.
    pub fn direct_ips(&self, host: &str, aliases: &[String], ips: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
        let usable: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
            })
            .collect();
        if usable.is_empty() || self.judge_host(host) == Verdict::Block {
            return vec![];
        }
        let direct_name = self.judge_host(host) == Verdict::Direct
            || aliases
                .iter()
                .any(|a| self.judge_host(a) == Verdict::Direct);
        if direct_name {
            return usable;
        }
        if self.bypass_iran {
            return usable
                .into_iter()
                .filter(|ip| self.iran_cidr.contains(*ip))
                .collect();
        }
        vec![]
    }

    /// Is a CNAME target of the answer blocked (a tracker hiding behind a first-party name)?
    pub fn blocked_alias(&self, aliases: &[String]) -> bool {
        aliases.iter().any(|a| self.judge_host(a) == Verdict::Block)
    }

    /// Record a direct IPv4 address (bounded to `LEARNED_MAX`, 30 min TTL).
    pub fn note_direct_ip(&self, ip: Ipv4Addr) {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return;
        }
        let now = Instant::now();
        let mut m = self.direct_map.write().unwrap_or_else(|e| e.into_inner());
        if m.len() >= LEARNED_MAX && !m.contains_key(&ip) {
            m.retain(|_, t| now.duration_since(*t) < LEARNED_TTL);
            if m.len() >= LEARNED_MAX {
                let target_len = LEARNED_MAX / 2;
                let mut entries: Vec<(Ipv4Addr, Instant)> =
                    m.iter().map(|(k, t)| (*k, *t)).collect();
                entries.sort_unstable_by_key(|(_, t)| *t);
                let drop_n = m.len().saturating_sub(target_len);
                for (k, _) in entries.into_iter().take(drop_n) {
                    m.remove(&k);
                }
            }
        }
        m.insert(ip, now);
    }

    fn is_direct_ip(&self, ip: Ipv4Addr) -> bool {
        self.direct_map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ip)
            .is_some_and(|t| t.elapsed() < LEARNED_TTL)
    }

    /// Record a DNS answer (v0.6.0, TUN mode): when the queried name - or a CNAME target of the
    /// answer - has an Aether / Clean-IP verdict, its addresses take that lane from now on
    /// ([`judge_ip`](Self::judge_ip)). `GATE_HOSTS` are excluded so shared Cloudflare anycast IPs
    /// are never pinned to Clean-IP. `Verdict::Direct` answers are stored in `direct_map` (checked
    /// before `learned` in [`judge_ip`](Self::judge_ip)) while still returning `None` so callers
    /// that only track Aether/Clean lanes are unchanged.
    pub fn learn_answer(
        &self,
        host: &str,
        aliases: &[String],
        ips: &[Ipv4Addr],
    ) -> Option<Verdict> {
        let can_learn_lane = self.ai_mode
            || self.aether_daily
            || !self.user_aether.is_empty()
            || !self.user_clean.is_empty();
        if !can_learn_lane && !self.bypass_iran && self.user_direct.is_empty() {
            return None;
        }
        let usable: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
            })
            .collect();
        if usable.is_empty() {
            return None;
        }
        let (mut verdict, rule) = self.judge_host_detail(host);
        if rule == "gate_host" || verdict == Verdict::Block {
            return None;
        }
        if verdict == Verdict::Direct {
            for ip in usable {
                self.note_direct_ip(ip);
            }
            return None;
        }
        if verdict == Verdict::Proxy {
            let alias_details: Vec<(Verdict, &'static str)> = aliases
                .iter()
                .map(|a| self.judge_host_detail(a))
                .filter(|(_, r)| *r != "gate_host")
                .collect();
            if alias_details.iter().any(|(v, _)| *v == Verdict::Direct) {
                for ip in usable {
                    self.note_direct_ip(ip);
                }
                return None;
            }
            verdict = if alias_details.iter().any(|(v, _)| *v == Verdict::Clean) {
                Verdict::Clean
            } else if alias_details.iter().any(|(v, _)| *v == Verdict::Aether) {
                Verdict::Aether
            } else {
                Verdict::Proxy
            };
        }
        if can_learn_lane && matches!(verdict, Verdict::Aether | Verdict::Clean) {
            self.learned.note(verdict, &usable);
            Some(verdict)
        } else {
            None
        }
    }

    pub fn judge_ip(&self, ip: std::net::IpAddr) -> Verdict {
        if let std::net::IpAddr::V4(v4) = ip {
            if self.bypass_iran && self.iran_cidr.contains(v4) {
                return Verdict::Direct;
            }
            if self.is_direct_ip(v4) {
                return Verdict::Direct;
            }
            if let Some(v) = self.learned.get(v4) {
                return v;
            }
            if self.aether_daily && self.daily_cidr.contains(v4) {
                return Verdict::Aether;
            }
        }
        Verdict::Proxy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matching() {
        let d = DomainSet::parse("# c\nir\nexample.com\n0.0.0.0 tracker.net\n*.wild.org\n");
        assert!(d.matches("digikala.ir"));
        assert!(d.matches("a.b.example.com"));
        assert!(!d.matches("notexample.com"));
        assert!(d.matches("tracker.net"));
        assert!(d.matches("x.wild.org"));
        assert!(!d.matches("com"));
    }

    #[test]
    fn ranges_merge_and_search() {
        let c = CidrSet::parse("10.0.0.0/24\n10.0.1.0/24\n10.0.3.0/24\n192.168.0.0/16\n");
        assert_eq!(c.len(), 3, "adjacent /24s merge");
        assert!(c.contains("10.0.1.77".parse().unwrap()));
        assert!(!c.contains("10.0.2.1".parse().unwrap()));
        assert!(c.contains("10.0.3.255".parse().unwrap()));
        assert!(!c.contains("9.255.255.255".parse().unwrap()));
        assert!(c.contains("192.168.44.1".parse().unwrap()));
    }

    #[test]
    fn cidr_roundtrip() {
        let c = CidrSet::parse("10.0.0.0/24\n10.0.1.0/24\n");
        assert_eq!(c.to_cidrs(), vec!["10.0.0.0/23".to_string()]);
        let c2 = CidrSet::parse("1.2.3.4/32\n");
        assert_eq!(c2.to_cidrs(), vec!["1.2.3.4/32".to_string()]);
    }

    #[test]
    fn builtin_lists_load() {
        let r = RouteIndex::load(true, true);
        assert!(!r.iran_domains.is_empty());
        assert!(r.iran_cidr.len() > 100);
        assert!(!r.ads.is_empty());
        assert_eq!(r.judge_host("digikala.ir"), Verdict::Direct);
        assert_eq!(r.judge_host("example.org"), Verdict::Proxy);
    }

    #[test]
    fn toggles_off_means_proxy() {
        let r = RouteIndex::load(false, false);
        assert_eq!(r.judge_host("digikala.ir"), Verdict::Proxy);
    }

    #[test]
    fn subtract_carves_holes_out_of_ranges() {
        let a = CidrSet::parse("10.0.0.0/8\n192.168.0.0/16");
        let hole = CidrSet::parse("10.255.255.1/32\n10.255.255.0/24");
        let r = a.subtract(&hole);
        assert!(r.contains("10.0.0.1".parse().unwrap()));
        assert!(r.contains("10.255.254.255".parse().unwrap()));
        assert!(!r.contains("10.255.255.0".parse().unwrap()));
        assert!(!r.contains("10.255.255.1".parse().unwrap()));
        assert!(r.contains("192.168.5.5".parse().unwrap()));
        assert_eq!(a.subtract(&CidrSet::default()).to_cidrs(), a.to_cidrs());
        assert!(a.subtract(&CidrSet::parse("0.0.0.0/0")).is_empty());
        let edge = CidrSet::parse("10.0.0.0/8")
            .subtract(&CidrSet::parse("10.0.0.0/32\n10.255.255.255/32"));
        assert!(!edge.contains("10.0.0.0".parse().unwrap()));
        assert!(edge.contains("10.0.0.1".parse().unwrap()));
        assert!(!edge.contains("10.255.255.255".parse().unwrap()));
        assert!(edge.contains("10.255.255.254".parse().unwrap()));
    }

    fn full_index() -> RouteIndex {
        RouteIndex::load(true, true)
    }

    #[test]
    fn iran_database_is_comprehensive_and_clean() {
        // the built-in files, not the user's override
        let d = DomainSet::parse(IRAN_DOMAINS);
        let c = CidrSet::parse(IRAN_CIDR);
        assert!(d.len() > 250, "{} domains", d.len());
        assert!(c.len() > 1500, "{} ranges", c.len());
        for host in [
            "digikala.com",
            "cdn.digikala.com",
            "snapp.taxi",
            "app.snapp.cab",
            "tapsi.cab",
            "divar.cloud",
            "torob.com",
            "sheypoor.com",
            "zarinpal.com",
            "mydigipay.com",
            "asanpardakht.com",
            "arvancloud.com",
            "tehrantimes.com",
            "tasnimnews.com",
            "sharif.edu",
            "eitaa.com",
            "aparat.com",
            "bmi.ir",
            "www.sub.mellat.ir",
            "khamenei.ir",
            "x.ac.ir",
            "tebyan.net",
        ] {
            assert!(d.matches(host), "{host} must be an Iranian domain");
        }
        for host in [
            "google.com",
            "github.com",
            "example.org",
            "wikipedia.org",
            "notdigikala.com",
            "digikala.com.evil.example",
            "cloudflare.com",
        ] {
            assert!(!d.matches(host), "{host} must not be an Iranian domain");
        }
        // address ranges: Iranian blocks in, LAN / loopback / the virtual resolver / foreign out
        for ip in ["2.144.0.1", "2.176.5.5", "5.22.0.1"] {
            assert!(c.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.1.1.1",
            "192.168.1.1",
            "127.0.0.1",
            "198.18.0.2",
            "100.64.0.1",
            "224.0.0.1",
            "1.1.1.1",
            "8.8.8.8",
            "104.16.1.1",
            "140.82.112.3",
        ] {
            assert!(!c.contains(ip.parse().unwrap()), "{ip} must not be Iranian");
        }
        // the CIDR export for the kernel set is made of valid, non-overlapping blocks
        let cidrs = c.to_cidrs();
        assert!(cidrs.len() >= c.len());
        assert_eq!(CidrSet::parse(&cidrs.join("\n")).to_cidrs(), cidrs);
    }

    #[test]
    fn dns_answer_inside_iran_cidr_is_direct_even_for_an_unknown_domain() {
        let r = full_index();
        let host = "some-new-shop.example.com";
        assert_eq!(r.judge_host(host), Verdict::Proxy, "not in the text list");
        let iran: Ipv4Addr = "5.22.0.1".parse().unwrap();
        let foreign: Ipv4Addr = "93.184.216.34".parse().unwrap();
        assert_eq!(r.direct_ips(host, &[], &[iran, foreign]), vec![iran]);
        assert!(r.direct_ips(host, &[], &[foreign]).is_empty());
        // Iran bypass off: the address alone decides nothing
        let off = RouteIndex::load(false, false);
        assert!(off.direct_ips(host, &[], &[iran]).is_empty());
    }

    #[test]
    fn iranian_site_behind_a_foreign_cdn_is_found_by_name() {
        let r = full_index();
        // Cloudflare addresses are not Iranian, but the name is
        let cf: Vec<Ipv4Addr> = vec!["104.21.5.6".parse().unwrap(), "172.67.8.9".parse().unwrap()];
        assert!(!r.iran_cidr.contains(cf[0]) && !r.iran_cidr.contains(cf[1]));
        assert_eq!(r.direct_ips("www.digikala.com", &[], &cf), cf);
        assert_eq!(r.direct_ips("torob.com", &[], &cf), cf);
        // the same addresses for a foreign name stay in the tunnel
        assert!(r.direct_ips("example.org", &[], &cf).is_empty());
        // an alias (CNAME) to an Iranian name counts too
        assert_eq!(
            r.direct_ips("shop.example.org", &["edge.arvancloud.com".into()], &cf),
            cf
        );
    }

    #[test]
    fn user_direct_domains_work_with_iran_bypass_off_and_blocked_names_win() {
        let mut r = RouteIndex::load(false, true);
        r.user_direct = DomainSet::parse("my-office.example.net\nads.tracker.test");
        r.user_block = DomainSet::parse("blocked.example.net");
        let ip: Ipv4Addr = "203.0.113.7".parse().unwrap();
        assert_eq!(
            r.direct_ips("vpn.my-office.example.net", &[], &[ip]),
            vec![ip]
        );
        assert!(
            r.direct_ips("digikala.com", &[], &[ip]).is_empty(),
            "Iran bypass is off"
        );
        assert!(r.direct_ips("blocked.example.net", &[], &[ip]).is_empty());
        assert!(r.blocked_alias(&["blocked.example.net".to_string()]));
        assert!(!r.blocked_alias(&["fine.example.net".to_string()]));
        // loopback / unspecified / multicast are never injected
        let junk: Vec<Ipv4Addr> = ["127.0.0.1", "0.0.0.0", "224.0.0.9", "255.255.255.255"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert!(r
            .direct_ips("vpn.my-office.example.net", &[], &junk)
            .is_empty());
    }

    // ---------------------------------------------------- v0.6.0: three lanes --

    fn lanes(f: impl FnOnce(&mut Settings)) -> RouteIndex {
        let mut s = Settings::default();
        f(&mut s);
        RouteIndex::from_settings(&s.sanitize())
    }

    #[test]
    fn v060_priority_is_blocked_then_user_then_ai_then_iran_then_daily_then_default() {
        let r = lanes(|s| {
            s.ai_mode = true;
            s.route_aether_defaults = true;
            s.block_ads = true;
            s.split_block_domains = vec!["blocked.example.net".into()];
            s.split_direct_domains = vec!["chatgpt.com".into()];
            s.route_clean_domains = vec!["youtube.com".into()];
        });
        // 1. blocked beats everything (even a user rule for the same name)
        assert_eq!(r.judge_host("blocked.example.net"), Verdict::Block);
        let r2 = lanes(|s| {
            s.split_block_domains = vec!["chatgpt.com".into()];
            s.split_direct_domains = vec!["chatgpt.com".into()];
            s.ai_mode = true;
        });
        assert_eq!(r2.judge_host("chatgpt.com"), Verdict::Block);
        // 2. a user rule beats AI Mode and the daily category
        assert_eq!(r.judge_host("chatgpt.com"), Verdict::Direct);
        assert_eq!(r.judge_host("www.youtube.com"), Verdict::Clean);
        // 3. AI Mode beats the default
        assert_eq!(r.judge_host("claude.ai"), Verdict::Clean);
        // 4. Iran bypass beats the daily category and the default
        assert_eq!(r.judge_host("digikala.ir"), Verdict::Direct);
        // 5. the daily category
        assert_eq!(r.judge_host("t.me"), Verdict::Aether);
        // 6. nothing matched: the mode's default route
        assert_eq!(r.judge_host("example.org"), Verdict::Proxy);
    }

    #[test]
    fn v060_iran_bypass_beats_the_daily_category_and_ai_mode_beats_iran() {
        // a daily-list name that is also Iranian stays direct
        let mut r = lanes(|s| s.route_aether_defaults = true);
        r.daily = DomainSet::parse("aparat.ir\nyoutube.com");
        assert_eq!(r.judge_host("aparat.ir"), Verdict::Direct);
        assert_eq!(r.judge_host("youtube.com"), Verdict::Aether);
        // AI Mode is checked before the Iran bypass
        let mut r = lanes(|s| s.ai_mode = true);
        r.ai = DomainSet::parse("ai-service.ir");
        assert_eq!(r.judge_host("ai-service.ir"), Verdict::Clean);
    }

    #[test]
    fn v060_most_specific_user_rule_wins_and_ties_go_direct_clean_aether() {
        let r = lanes(|s| {
            s.split_direct_domains = vec!["example.com".into(), "same.org".into()];
            s.route_clean_domains = vec!["ai.example.com".into(), "same.org".into()];
            s.route_aether_domains = vec!["cdn.ai.example.com".into(), "same.org".into()];
        });
        assert_eq!(r.judge_host("www.example.com"), Verdict::Direct);
        assert_eq!(r.judge_host("ai.example.com"), Verdict::Clean);
        assert_eq!(r.judge_host("x.ai.example.com"), Verdict::Clean);
        assert_eq!(r.judge_host("cdn.ai.example.com"), Verdict::Aether);
        // identical rule in all three lists: Direct > Clean-IP > Aether
        assert_eq!(r.judge_host("same.org"), Verdict::Direct);
        let r = lanes(|s| {
            s.route_clean_domains = vec!["same.org".into()];
            s.route_aether_domains = vec!["same.org".into()];
        });
        assert_eq!(r.judge_host("same.org"), Verdict::Clean);
    }

    #[test]
    fn v060_ai_mode_matches_the_main_ai_services_and_only_when_on() {
        let on = lanes(|s| s.ai_mode = true);
        let off = lanes(|_| {});
        for h in [
            "chatgpt.com",
            "chat.openai.com",
            "api.openai.com",
            "auth.openai.com",
            "cdn.oaistatic.com",
            "files.oaiusercontent.com",
            "sora.com",
            "claude.ai",
            "api.anthropic.com",
            "console.anthropic.com",
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "notebooklm.google.com",
            "www.perplexity.ai",
            "pplx.ai",
            "api2.cursor.sh",
            "www.cursor.com",
            "api.githubcopilot.com",
            "copilot-proxy.githubusercontent.com",
            "grok.com",
            "api.x.ai",
            "www.midjourney.com",
            "CHATGPT.COM",
            "chatgpt.com.",
        ] {
            assert_eq!(
                on.judge_host(h),
                Verdict::Clean,
                "{h} must be Clean-IP in AI Mode"
            );
            assert_eq!(
                off.judge_host(h),
                Verdict::Proxy,
                "{h} is a normal name with AI Mode off"
            );
        }
        for h in [
            "notopenai.com",
            "openai.com.evil.example",
            "www.google.com",
            "mail.google.com",
            "youtube.com",
            "github.com",
            "raw.githubusercontent.com",
            "www.microsoft.com",
            "digikala.ir",
            "wikipedia.org",
        ] {
            assert_ne!(on.judge_host(h), Verdict::Clean, "{h} must not be Clean-IP");
        }
    }

    #[test]
    fn v060_builtin_lists_are_sane() {
        let ai = DomainSet::parse(AI_DOMAINS);
        let daily = DomainSet::parse(DAILY_DOMAINS);
        assert!(ai.len() > 60, "AI list too small: {}", ai.len());
        assert!(daily.len() > 50, "daily list too small: {}", daily.len());
        // no broad entry that would drag ordinary traffic onto the metered engine
        for broad in [
            "google.com",
            "googleapis.com",
            "github.com",
            "githubusercontent.com",
            "microsoft.com",
            "cloudflare.com",
            "amazonaws.com",
            "azure.com",
            "com",
            "ai",
            "io",
        ] {
            assert!(!ai.matches(broad), "AI list must not cover {broad}");
        }
        // an AI service is never an Iranian name, and the daily list never holds an AI service
        let iran = DomainSet::parse(IRAN_DOMAINS);
        for line in AI_DOMAINS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            assert!(!iran.matches(line.trim()), "{line} is in the Iran list");
            assert!(!daily.matches(line.trim()), "{line} is in the daily list");
        }
        for must in [
            "youtube.com",
            "googlevideo.com",
            "telegram.org",
            "t.me",
            "ytimg.com",
        ] {
            assert!(daily.matches(must), "{must} missing from the daily list");
        }
        // every Telegram block parses
        let tg = CidrSet::parse(DAILY_CIDR);
        assert!(tg.contains("149.154.167.51".parse().unwrap()));
        assert!(tg.contains("91.108.56.10".parse().unwrap()));
        assert!(!tg.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn v060_telegram_addresses_take_the_aether_lane_by_ip() {
        let r = lanes(|s| s.route_aether_defaults = true);
        let tg: std::net::IpAddr = "149.154.167.91".parse().unwrap();
        assert_eq!(r.judge_ip(tg), Verdict::Aether);
        assert_eq!(r.judge_ip("8.8.8.8".parse().unwrap()), Verdict::Proxy);
        // Iranian addresses are still direct
        let iranian = Ipv4Addr::from(r.iran_cidr.ranges[0].0);
        assert_eq!(r.judge_ip(iranian.into()), Verdict::Direct);
        // category off: plain default
        let off = lanes(|_| {});
        assert_eq!(off.judge_ip(tg), Verdict::Proxy);
    }

    #[test]
    fn v060_single_engine_never_breaks_it_falls_back_to_the_one_egress() {
        let r = lanes(|s| {
            s.ai_mode = true;
            s.route_aether_defaults = true;
            s.route_aether_domains = vec!["fast.example.net".into()];
        });
        for h in ["chatgpt.com", "t.me", "fast.example.net", "example.org"] {
            let v = r.judge_host(h);
            assert_eq!(
                r.lane_for(v, false),
                Lane::Clean,
                "{h}: one engine, one lane"
            );
        }
        // direct and blocked keep their meaning with one engine
        assert_eq!(r.lane_for(Verdict::Direct, false), Lane::Direct);
        assert_eq!(r.lane_for(Verdict::Block, false), Lane::Block);
    }

    #[test]
    fn v060_two_engines_use_all_three_lanes() {
        let r = lanes(|s| {
            s.mode = Mode::AetherWindscribe;
            s.ai_mode = true;
            s.route_aether_defaults = true;
        });
        assert!(
            r.default_aether,
            "AI Mode makes Aether the default of a two-engine mode"
        );
        assert_eq!(r.lane_for(r.judge_host("chatgpt.com"), true), Lane::Clean);
        assert_eq!(r.lane_for(r.judge_host("youtube.com"), true), Lane::Aether);
        assert_eq!(r.lane_for(r.judge_host("example.org"), true), Lane::Aether);
        assert_eq!(r.lane_for(r.judge_host("digikala.ir"), true), Lane::Direct);
    }

    #[test]
    fn v060_v05x_behaviour_is_unchanged_when_no_smart_option_is_on() {
        let r = lanes(|s| s.mode = Mode::AetherWindscribe);
        assert!(!r.default_aether);
        // everything that is not direct/blocked still goes through the second engine
        for h in ["chatgpt.com", "youtube.com", "example.org"] {
            assert_eq!(r.lane_for(r.judge_host(h), true), Lane::Clean);
        }
        assert_eq!(r.judge_host("digikala.ir"), Verdict::Direct);
        // Aether domains alone do not move the default
        let r = lanes(|s| s.route_aether_domains = vec!["fast.example.net".into()]);
        assert_eq!(
            r.lane_for(r.judge_host("fast.example.net"), true),
            Lane::Aether
        );
        assert_eq!(r.lane_for(r.judge_host("example.org"), true), Lane::Clean);
    }

    #[test]
    fn v060_the_connection_gate_always_uses_the_clean_egress() {
        let r = lanes(|s| s.ai_mode = true);
        for h in ["cp.cloudflare.com", "www.cloudflare.com"] {
            assert_eq!(r.judge_host(h), Verdict::Clean);
            assert_eq!(r.lane_for(Verdict::Clean, true), Lane::Clean);
        }
        // ...but a user rule can still override it
        let r = lanes(|s| s.split_direct_domains = vec!["www.cloudflare.com".into()]);
        assert_eq!(r.judge_host("www.cloudflare.com"), Verdict::Direct);
    }

    #[test]
    fn v060_dns_detection_follows_the_same_priority() {
        // an AI service is never a "direct name", the user's direct domain is
        let r = lanes(|s| {
            s.ai_mode = true;
            s.split_direct_domains = vec!["office.example.net".into()];
        });
        let ip: Ipv4Addr = "93.184.216.34".parse().unwrap();
        assert!(r.direct_ips("chatgpt.com", &[], &[ip]).is_empty());
        assert_eq!(r.direct_ips("office.example.net", &[], &[ip]), vec![ip]);
    }

    #[test]
    fn v060_smart_state_and_the_aether_lane_address() {
        let stage1: std::net::SocketAddr = "127.0.0.1:1819".parse().unwrap();
        let mut s = Settings::default();
        for m in [
            Mode::Aether,
            Mode::Chain,
            Mode::Windscribe,
            Mode::AetherWindscribe,
        ] {
            assert_eq!(smart_state(&s, m), SmartState::Off, "{m:?}: nothing asked");
        }
        s.ai_mode = true;
        assert_eq!(smart_state(&s, Mode::Aether), SmartState::SingleEngine);
        assert_eq!(smart_state(&s, Mode::Windscribe), SmartState::SingleEngine);
        assert_eq!(smart_state(&s, Mode::Chain), SmartState::ThreeLane);
        assert_eq!(
            smart_state(&s, Mode::AetherWindscribe),
            SmartState::ThreeLane
        );
        s.ai_mode = false;
        s.route_clean_domains = vec!["bank.example.net".into()];
        assert_eq!(smart_state(&s, Mode::Aether), SmartState::SingleEngine);
        // Aether-lane wishes alone are harmless with one engine (no hint)
        s.route_clean_domains.clear();
        s.route_aether_defaults = true;
        assert_eq!(smart_state(&s, Mode::Aether), SmartState::Off);
        assert_eq!(
            smart_state(&s, Mode::AetherWindscribe),
            SmartState::ThreeLane
        );
        assert_eq!(aether_lane_for(Mode::Aether, stage1), None);
        assert_eq!(aether_lane_for(Mode::Windscribe, stage1), None);
        assert_eq!(aether_lane_for(Mode::Chain, stage1), Some(stage1));
        assert_eq!(
            aether_lane_for(Mode::AetherWindscribe, stage1),
            Some(stage1)
        );
        assert_eq!(SmartState::SingleEngine.id(), "single");
    }

    #[test]
    fn v060_tun_dns_answers_teach_the_lanes_by_address() {
        let r = lanes(|s| {
            s.mode = Mode::AetherWindscribe;
            s.ai_mode = true;
            s.route_aether_defaults = true;
        });
        let openai: Ipv4Addr = "104.18.33.45".parse().unwrap();
        let yt: Ipv4Addr = "142.250.185.78".parse().unwrap();
        let other: Ipv4Addr = "93.184.216.34".parse().unwrap();
        // before any answer an address is just default traffic
        assert_eq!(r.judge_ip(openai.into()), Verdict::Proxy);
        assert_eq!(
            r.learn_answer("chatgpt.com", &[], &[openai]),
            Some(Verdict::Clean)
        );
        assert_eq!(
            r.learn_answer("www.youtube.com", &[], &[yt]),
            Some(Verdict::Aether)
        );
        assert_eq!(r.learn_answer("example.org", &[], &[other]), None);
        assert_eq!(r.judge_ip(openai.into()), Verdict::Clean);
        assert_eq!(r.judge_ip(yt.into()), Verdict::Aether);
        assert_eq!(r.judge_ip(other.into()), Verdict::Proxy);
        // a CNAME hop into an AI name counts
        let cdn: Ipv4Addr = "151.101.1.1".parse().unwrap();
        assert_eq!(
            r.learn_answer("chat.example.net", &["edge.openai.com".into()], &[cdn]),
            Some(Verdict::Clean)
        );
        assert_eq!(r.judge_ip(cdn.into()), Verdict::Clean);
        // an address shared by a Clean-IP and an Aether name stays Clean-IP, both ways round
        let shared: Ipv4Addr = "104.16.1.1".parse().unwrap();
        r.learn_answer("www.youtube.com", &[], &[shared]);
        r.learn_answer("api.openai.com", &[], &[shared]);
        r.learn_answer("www.youtube.com", &[], &[shared]);
        assert_eq!(r.judge_ip(shared.into()), Verdict::Clean);
        // loopback / unspecified answers are never learned
        assert_eq!(
            r.learn_answer("chatgpt.com", &[], &[Ipv4Addr::LOCALHOST]),
            None
        );
        // Iranian addresses stay direct whatever was learned
        let iranian = Ipv4Addr::from(r.iran_cidr.ranges[0].0);
        r.learned.note(Verdict::Clean, &[iranian]);
        assert_eq!(r.judge_ip(iranian.into()), Verdict::Direct);
    }

    #[test]
    fn v060_nothing_is_learned_when_no_rule_can_make_a_lane() {
        let r = lanes(|_| {});
        let ip: Ipv4Addr = "104.18.33.45".parse().unwrap();
        assert_eq!(r.learn_answer("chatgpt.com", &[], &[ip]), None);
        assert!(r.learned.is_empty());
        // blocked and direct names are never recorded as lanes
        let r = lanes(|s| {
            s.ai_mode = true;
            s.block_ads = true;
            s.split_block_domains = vec!["chatgpt.com".into()];
            s.split_direct_domains = vec!["office.example.net".into()];
        });
        assert_eq!(r.learn_answer("chatgpt.com", &[], &[ip]), None);
        assert_eq!(r.learn_answer("office.example.net", &[], &[ip]), None);
        assert!(r.learned.is_empty());
    }

    #[test]
    fn v060_the_learned_map_is_bounded() {
        let m = LaneMap::default();
        let ips: Vec<Ipv4Addr> = (0..LEARNED_MAX as u32)
            .map(|i| Ipv4Addr::from(0x0b00_0000 + i))
            .collect();
        m.note(Verdict::Aether, &ips);
        assert_eq!(m.len(), LEARNED_MAX);
        m.note(Verdict::Clean, &["12.0.0.1".parse().unwrap()]);
        assert!(m.len() <= LEARNED_MAX, "pruned instead of growing");
        assert_eq!(m.get("12.0.0.1".parse().unwrap()), Some(Verdict::Clean));
        // a lane other than Aether / Clean is ignored
        let m = LaneMap::default();
        m.note(Verdict::Direct, &["1.2.3.4".parse().unwrap()]);
        assert!(m.is_empty());
    }

    #[test]
    fn explain_domain_resolves_lanes_and_rules_accurately() {
        let s = Settings {
            mode: Mode::AetherWindscribe,
            ai_mode: true,
            bypass_iran: true,
            block_ads: true,
            route_aether_defaults: true,
            split_direct_domains: vec!["bank.example.net".into()],
            split_block_domains: vec!["evil.example.org".into()],
            ..Default::default()
        };
        let r = RouteIndex::from_settings(&s);
        let ai = r
            .explain_domain("https://ChatGPT.com/chat?x=1", Mode::AetherWindscribe)
            .unwrap();
        assert_eq!(ai.domain, "chatgpt.com");
        assert_eq!(ai.lane, "clean");
        assert_eq!(ai.rule, "ai_mode");

        let ir = r
            .explain_domain("digikala.ir", Mode::AetherWindscribe)
            .unwrap();
        assert_eq!(ir.lane, "direct");
        assert_eq!(ir.rule, "iran_domain");

        let custom = r
            .explain_domain("*.bank.example.net", Mode::AetherWindscribe)
            .unwrap();
        assert_eq!(custom.lane, "direct");
        assert_eq!(custom.rule, "user_direct");

        let blk = r
            .explain_domain("evil.example.org", Mode::AetherWindscribe)
            .unwrap();
        assert_eq!(blk.lane, "block");
        assert_eq!(blk.rule, "user_block");

        let other = r
            .explain_domain("example.com", Mode::AetherWindscribe)
            .unwrap();
        assert_eq!(other.lane, "aether");
        assert_eq!(other.rule, "default_aether");

        // Single-engine mode collapses Aether/Clean onto the single egress cleanly
        let single = r.explain_domain("chatgpt.com", Mode::Aether).unwrap();
        assert_eq!(single.lane, "clean");
        assert_eq!(single.rule, "single_engine");
        assert!(!single.has_aether_lane);

        assert!(r.explain_domain("not a host", Mode::Aether).is_none());
    }

    #[test]
    fn gate_hosts_are_excluded_from_learn_answer() {
        let r = lanes(|s| {
            s.ai_mode = true;
            s.route_aether_defaults = true;
        });
        let cf: Ipv4Addr = "104.16.132.229".parse().unwrap();
        assert_eq!(r.learn_answer("cp.cloudflare.com", &[], &[cf]), None);
        assert_eq!(r.learn_answer("www.cloudflare.com", &[], &[cf]), None);
        assert_eq!(
            r.learn_answer("x.example.com", &["www.cloudflare.com".into()], &[cf]),
            None
        );
        assert_eq!(r.judge_ip(cf.into()), Verdict::Proxy);
    }

    #[test]
    fn direct_map_overrides_learned_for_cdn_backed_direct_domains() {
        let r = lanes(|s| {
            s.ai_mode = true;
            s.bypass_iran = true;
            s.split_direct_domains = vec!["bank.example.net".into()];
        });
        let cf: Ipv4Addr = "104.21.5.6".parse().unwrap();
        // Even if another Clean-IP host already mapped this shared CDN IP:
        assert_eq!(
            r.learn_answer("chatgpt.com", &[], &[cf]),
            Some(Verdict::Clean)
        );
        assert_eq!(r.judge_ip(cf.into()), Verdict::Clean);
        // Learning a direct domain or CDN-backed Iranian domain pins it in direct_map:
        assert_eq!(r.learn_answer("bank.example.net", &[], &[cf]), None);
        assert_eq!(r.judge_ip(cf.into()), Verdict::Direct);

        let cf2: Ipv4Addr = "172.67.8.9".parse().unwrap();
        assert_eq!(r.learn_answer("www.digikala.com", &[], &[cf2]), None);
        assert_eq!(r.judge_ip(cf2.into()), Verdict::Direct);
        // note_direct_ip also works standalone and ignores loopback.
        let direct_ip: Ipv4Addr = "198.51.100.7".parse().unwrap();
        r.note_direct_ip(direct_ip);
        r.note_direct_ip(Ipv4Addr::LOCALHOST);
        assert_eq!(r.judge_ip(direct_ip.into()), Verdict::Direct);
        assert_eq!(r.judge_ip(Ipv4Addr::LOCALHOST.into()), Verdict::Proxy);
    }

    #[test]
    fn invalid_cidr_prefix_is_rejected() {
        let c = CidrSet::parse("1.2.3.4/abc\n5.6.7.8/33\n9.10.11.12/24\n");
        assert!(!c.contains("1.2.3.4".parse().unwrap()));
        assert!(!c.contains("5.6.7.8".parse().unwrap()));
        assert!(c.contains("9.10.11.55".parse().unwrap()));
    }
}

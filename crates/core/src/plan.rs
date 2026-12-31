//! Smart planner + adaptive anti-DPI brain.
//!
//! * `tactics()` — the ordered list of Aether lane configurations.
//! * `diagnose()` / `Knowledge` / `adapt()` — turn engine symptoms into the
//!   next tactic (UDP closed → TCP carriers first; TLS reset → fragmentation).
//! * `score()` / `rank()` — pick the best raced lane by latency and speed.
use crate::memory::Entry;
use crate::signals::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dpi {
    Open,
    SniFiltering,
    UdpThrottled,
    Hostile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Warp,
    Masque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Wireguard,
    Gool,
    Masque,
    Mim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hardness {
    Off,
    Light,
    Firewall,
    Balanced,
    Gfw,
    Aggressive,
}

impl Hardness {
    pub fn flag(self) -> &'static str {
        match self {
            Hardness::Off => "off",
            Hardness::Light => "light",
            Hardness::Firewall => "firewall",
            Hardness::Balanced => "balanced",
            Hardness::Gfw => "gfw",
            Hardness::Aggressive => "aggressive",
        }
    }

    pub fn from_flag(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Hardness::Off),
            "light" => Some(Hardness::Light),
            "firewall" => Some(Hardness::Firewall),
            "balanced" => Some(Hardness::Balanced),
            "gfw" => Some(Hardness::Gfw),
            "aggressive" => Some(Hardness::Aggressive),
            _ => None,
        }
    }
}

/// Stable memory key encoding the tactic id together with its effective disguise
/// attributes (`noize` hardness and ClientHello fragmentation), so boosted runs
/// are tracked separately from unboosted ones.
pub fn memory_key(t: &Tactic) -> String {
    let frag = if t.fragment { ":frag" } else { "" };
    format!("{}:{}{frag}", t.id, t.noize.flag())
}

fn parse_memory_key(stored: &str) -> (&str, Option<Hardness>, bool) {
    let mut parts = stored.split(':');
    let id = parts.next().unwrap_or(stored);
    let mut noize = None;
    let mut frag = false;
    for p in parts {
        if p == "frag" {
            frag = true;
        } else if noize.is_none() {
            noize = Hardness::from_flag(p);
        }
    }
    (id, noize, frag)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tactic {
    pub id: &'static str,
    pub family: Family,
    pub protocol: Proto,
    pub noize: Hardness,
    /// MASQUE over HTTP/2 (TCP) instead of HTTP/3 (QUIC).
    pub h2: bool,
    /// TLS ClientHello fragmentation (`--fragment`).
    pub fragment: bool,
    pub budget_ms: u64,
    pub overhead_milli: u32,
}

impl Tactic {
    pub fn overhead(&self) -> f64 {
        self.overhead_milli as f64 / 1000.0
    }
    pub fn two_hop(&self) -> bool {
        matches!(self.protocol, Proto::Gool | Proto::Mim)
    }

    /// Command-line arguments that realise this tactic (no bind / mark / config).
    pub fn args(&self, manual_ech: Option<&str>) -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        if self.id == PSIPHON_DIRECT {
            a.push("--psiphon-only".into());
            return a;
        }
        match self.protocol {
            Proto::Wireguard => a.push("--wg".into()),
            Proto::Masque => a.push("--masque".into()),
            Proto::Gool => a.push("--gool".into()),
            Proto::Mim => a.push("--mim".into()),
        }
        if self.h2 && self.protocol != Proto::Wireguard {
            a.push("--h2".into());
        } else if !self.h2 && self.protocol == Proto::Masque {
            a.push("--h3".into());
        }
        a.push("--noize".into());
        a.push(self.noize.flag().into());
        if self.fragment {
            a.extend([
                "--fragment".into(),
                "--fragment-size".into(),
                "8-16".into(),
                "--fragment-delay".into(),
                "2-10".into(),
            ]);
        }
        // ECH is only ever enabled by an explicit user choice.
        if let Some(e) = manual_ech {
            a.push("--ech".into());
            a.push(if e.trim().is_empty() {
                "auto".into()
            } else {
                e.trim().into()
            });
        }
        a
    }
}

#[derive(Debug, Clone)]
pub struct Lane {
    pub family: Family,
    pub tactics: Vec<Tactic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context {
    pub dpi: Dpi,
    pub quic: Option<bool>,
    pub prefer_tcp: bool,
}

impl Context {
    pub fn new(dpi: Dpi) -> Self {
        Self {
            dpi,
            quic: None,
            prefer_tcp: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Quality {
    pub rtt_ms: u64,
    pub down_kbps: u64,
    pub up_kbps: u64,
}

pub const LIGHT_MS: u64 = 20_000;
pub const HARDENED_MS: u64 = 25_000;
pub const TWO_HOP_MS: u64 = 40_000;
/// Fair race: how long after the first lane is ready the others may still join.
pub const QUALITY_WINDOW_MS: u64 = 3_000;
pub const QUALITY_WINDOW_MIN_MS: u64 = 2_500;
pub const QUALITY_WINDOW_MAX_MS: u64 = 3_500;
/// UDP is abandoned this early once the network is known to drop it.
pub const EARLY_ABANDON_MS: u64 = 7_000;
pub const FAST_DEATH_MS: u64 = 3_000;

pub const KNOWN_IDS: [&str; 8] = [
    "wg",
    "wg.noize",
    "wg.heavy",
    "gool",
    "masque.h3",
    "masque.h2",
    "masque.h2.frag",
    "mim",
];

pub fn h2_first(dpi: Dpi, quic_reachable: Option<bool>, prefer_tcp: bool) -> bool {
    prefer_tcp || matches!(dpi, Dpi::UdpThrottled | Dpi::Hostile) || quic_reachable == Some(false)
}

fn t(
    id: &'static str,
    family: Family,
    protocol: Proto,
    noize: Hardness,
    budget_ms: u64,
    overhead_milli: u32,
) -> Tactic {
    Tactic {
        id,
        family,
        protocol,
        noize,
        h2: false,
        fragment: false,
        budget_ms,
        overhead_milli,
    }
}

/// Ordered tactics of one family, light → heavy.
pub fn tactics(family: Family, ctx: Context) -> Vec<Tactic> {
    use Hardness::*;
    let dpi = ctx.dpi;
    match family {
        Family::Warp => {
            let bare = t("wg", Family::Warp, Proto::Wireguard, Off, LIGHT_MS, 1000);
            let noize = match dpi {
                Dpi::Open => Light,
                Dpi::SniFiltering => Balanced,
                Dpi::UdpThrottled => Gfw,
                Dpi::Hostile => Aggressive,
            };
            let hard = t(
                "wg.noize",
                Family::Warp,
                Proto::Wireguard,
                noize,
                HARDENED_MS,
                1030,
            );
            let heavy = t(
                "wg.heavy",
                Family::Warp,
                Proto::Wireguard,
                if noize == Aggressive { Gfw } else { Aggressive },
                HARDENED_MS,
                1060,
            );
            if matches!(dpi, Dpi::Open | Dpi::SniFiltering) {
                vec![bare, hard, heavy]
            } else {
                vec![hard, heavy, bare]
            }
        }
        Family::Masque => {
            let lead_h2 = h2_first(dpi, ctx.quic, ctx.prefer_tcp);
            let floor = match dpi {
                Dpi::Open => Off,
                Dpi::SniFiltering => Firewall,
                Dpi::UdpThrottled => Light,
                Dpi::Hostile => Gfw,
            };
            let h3 = t(
                "masque.h3",
                Family::Masque,
                Proto::Masque,
                floor,
                LIGHT_MS,
                1050,
            );
            let mut h2 = t(
                "masque.h2",
                Family::Masque,
                Proto::Masque,
                floor,
                LIGHT_MS,
                1100,
            );
            h2.h2 = true;
            let mut frag = t(
                "masque.h2.frag",
                Family::Masque,
                Proto::Masque,
                floor.max(Firewall),
                HARDENED_MS,
                1150,
            );
            frag.h2 = true;
            frag.fragment = true;
            let mut out = if lead_h2 || matches!(dpi, Dpi::SniFiltering | Dpi::Hostile) {
                vec![h2, frag, h3]
            } else {
                vec![h3, h2, frag]
            };
            let mut gool = t(
                "gool",
                Family::Masque,
                Proto::Gool,
                if dpi == Dpi::Open { Light } else { Aggressive },
                TWO_HOP_MS,
                1250,
            );
            gool.h2 = lead_h2;
            out.push(gool);
            let mut mim = t(
                "mim",
                Family::Masque,
                Proto::Mim,
                if dpi == Dpi::Open { Light } else { Firewall },
                TWO_HOP_MS,
                1350,
            );
            mim.h2 = lead_h2;
            out.push(mim);
            out
        }
    }
}

/// Aether's own Psiphon with no WARP tunnel under it (last resort).
pub const PSIPHON_DIRECT: &str = "psiphon.direct";
/// MASQUE H3 whose handshake is made through Psiphon, then moved to this line.
pub const MASQUE_VIA: &str = "masque.h3.via";

/// The fixed, patient chain of the emergency switch and of a bridge server.
///
/// * `emergency`: the heaviest means, raw WireGuard left out.
/// * `bridge`: the bridge carries TCP only, so only HTTP/2 carriers remain.
/// * `psiphon`: Aether may run Psiphon itself (binary present; its sockets
///   cannot be marked, so not under a Linux / Windows TUN that is already up).
pub fn special_tactics(emergency: bool, bridge: bool, psiphon: bool) -> Vec<Tactic> {
    let noize = if emergency {
        Hardness::Gfw
    } else {
        Hardness::Firewall
    };
    // Aether's balanced scan alone may take 120 s: never cut it short in an emergency.
    let make = |id, protocol, h2: bool, budget: u64| {
        let budget = if emergency {
            budget.max(135_000)
        } else {
            budget
        };
        let mut x = t(id, Family::Masque, protocol, noize, budget, 1100);
        x.h2 = h2;
        x.fragment = id == "masque.h2.frag";
        x
    };
    let h2 = make("masque.h2", Proto::Masque, true, LIGHT_MS * 2);
    let frag = make("masque.h2.frag", Proto::Masque, true, HARDENED_MS * 2);
    let gool = make("gool", Proto::Gool, true, TWO_HOP_MS);
    let mim = make("mim", Proto::Mim, true, TWO_HOP_MS);
    let mut out = if bridge {
        vec![h2, frag, gool, mim]
    } else {
        let mut v = vec![frag];
        if psiphon {
            // Psiphon has to come up first, then the hand-over
            v.push(make(MASQUE_VIA, Proto::Masque, false, 200_000));
        }
        v.extend([
            gool,
            make("masque.h3", Proto::Masque, false, HARDENED_MS),
            mim,
            h2,
        ]);
        v
    };
    if emergency && psiphon {
        out.push(make(PSIPHON_DIRECT, Proto::Masque, true, 200_000));
    }
    out
}

fn same(a: &Tactic, b: &Tactic) -> bool {
    a.id == b.id && a.family == b.family
}

fn order_by_evidence(
    list: Vec<Tactic>,
    remembered: Option<&Tactic>,
    memory: Option<&Entry>,
    now: i64,
) -> Vec<Tactic> {
    let failed = |t: &Tactic| {
        memory
            .map(|m| m.failed(&memory_key(t), now) || m.failed(t.id, now))
            .unwrap_or(false)
    };
    let (mut first, mut rest, mut last) = (vec![], vec![], vec![]);
    for t in list {
        if let Some(r) = remembered.filter(|r| same(r, &t)) {
            if failed(r) {
                last.push(t);
            } else {
                first.push(r.clone());
            }
        } else if failed(&t) {
            last.push(t);
        } else {
            rest.push(t);
        }
    }
    first.extend(rest);
    first.extend(last);
    first
}

/// Two lanes (WireGuard + MASQUE), ordered by what this network proved before.
/// The caller races lane[0].tactics[i] against lane[1].tactics[i].
pub fn plan(ctx: Context, memory: Option<&Entry>, now: i64) -> Vec<Lane> {
    let warp = tactics(Family::Warp, ctx);
    let masque = tactics(Family::Masque, ctx);
    let remembered = memory
        .filter(|m| m.proven(now))
        .and_then(|m| m.tactic_id.as_deref())
        .and_then(|stored| {
            let (base_id, noize, frag) = parse_memory_key(stored);
            let mut found = warp
                .iter()
                .chain(masque.iter())
                .find(|t| t.id == base_id)
                .cloned()?;
            let mut boosted = false;
            if let Some(n) = noize {
                if n != found.noize {
                    found.noize = n;
                    boosted = true;
                }
            }
            if frag && !found.fragment {
                found.fragment = true;
                boosted = true;
            }
            if boosted {
                found.budget_ms = found.budget_ms.max(HARDENED_MS);
                found.overhead_milli = found.overhead_milli.saturating_add(30);
            }
            Some(found)
        });
    let remembered_ok = remembered.as_ref().filter(|r| {
        !memory
            .map(|m| m.failed(&memory_key(r), now) || m.failed(r.id, now))
            .unwrap_or(false)
    });
    let masque_leads = match remembered_ok {
        Some(r) => r.family == Family::Masque,
        None => h2_first(ctx.dpi, ctx.quic, ctx.prefer_tcp),
    };
    let warp = order_by_evidence(warp, remembered.as_ref(), memory, now);
    let masque = order_by_evidence(masque, remembered.as_ref(), memory, now);
    let (a, b) = if masque_leads {
        ((Family::Masque, masque), (Family::Warp, warp))
    } else {
        ((Family::Warp, warp), (Family::Masque, masque))
    };
    vec![
        Lane {
            family: a.0,
            tactics: a.1,
        },
        Lane {
            family: b.0,
            tactics: b.1,
        },
    ]
}

/// Lower is better. Latency dominates; speed breaks ties; heavier disguises
/// pay their overhead. A zero-byte download is heavily penalized so any slow
/// working lane beats a lane that served no payload.
pub fn score(q: &Quality, overhead: f64) -> f64 {
    let rtt = q.rtt_ms.max(1) as f64;
    // `measure_quality` fetches 400_000 bytes = 3_200_000 bits.
    let down_ms = if q.down_kbps > 0 {
        3_200_000.0 / q.down_kbps as f64
    } else {
        500_000.0
    };
    let up_ms = if q.up_kbps > 0 {
        2_000_000.0 / q.up_kbps as f64
    } else {
        2_000.0
    };
    (4.0 * rtt + 0.5 * down_ms + 0.5 * up_ms) * overhead.max(1.0)
}

/// Best candidate first; unmeasured candidates last.
pub fn rank(list: Vec<(Tactic, Option<Quality>)>) -> Vec<Tactic> {
    let mut measured: Vec<(f64, Tactic)> = vec![];
    let mut unmeasured: Vec<Tactic> = vec![];
    for (t, q) in list {
        match q {
            Some(q) => measured.push((score(&q, t.overhead()), t)),
            None => unmeasured.push(t),
        }
    }
    measured.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    measured
        .into_iter()
        .map(|(_, t)| t)
        .chain(unmeasured)
        .collect()
}

// ------------------------------------------------------------------ brain --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    IdentityDamaged,
    EchUnavailable,
    ApiBlocked,
    EngineFault,
    UdpBlocked,
    TlsInterference,
    GatewaysFiltered,
    TooSlow,
    Nothing,
}

/// Names the network's problem from what one failed attempt looked like.
pub fn diagnose(
    signals: u32,
    died: bool,
    alive_ms: u64,
    rides_udp: bool,
    has_fatal: bool,
) -> Verdict {
    let has = |bit: u32| signals & bit != 0;
    if has(S_IDENTITY) {
        Verdict::IdentityDamaged
    } else if has(S_ECH) {
        Verdict::EchUnavailable
    } else if has(S_API_BLOCKED) {
        Verdict::ApiBlocked
    } else if died && alive_ms < FAST_DEATH_MS && has_fatal {
        Verdict::EngineFault
    } else if has(S_TLS_RESET) && !rides_udp {
        Verdict::TlsInterference
    } else if rides_udp && (has(S_UDP_SILENT) || has(S_SCAN_EMPTY)) {
        Verdict::UdpBlocked
    } else if has(S_SCAN_EMPTY) || has(S_TCP_BLOCKED) {
        Verdict::GatewaysFiltered
    } else if has(S_TLS_RESET) {
        Verdict::TlsInterference
    } else if !died {
        Verdict::TooSlow
    } else {
        Verdict::Nothing
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Knowledge {
    pub udp_strikes: u32,
    pub tls_strikes: u32,
    pub filtered_strikes: u32,
    pub api_blocked: bool,
    pub udp_weak_hint: bool,
}

impl Knowledge {
    pub fn udp_blocked(&self) -> bool {
        self.udp_strikes >= 2 || (self.udp_strikes >= 1 && self.udp_weak_hint)
    }
    pub fn tls_interference(&self) -> bool {
        self.tls_strikes >= 1
    }
    pub fn gateways_filtered(&self) -> bool {
        self.filtered_strikes >= 1
    }
    pub fn learn(mut self, v: Verdict) -> Self {
        match v {
            Verdict::UdpBlocked => self.udp_strikes += 1,
            Verdict::TlsInterference => self.tls_strikes += 1,
            Verdict::GatewaysFiltered => self.filtered_strikes += 1,
            Verdict::ApiBlocked => self.api_blocked = true,
            _ => {}
        }
        self
    }
    pub fn describe(&self) -> String {
        format!(
            "udp={}({}) tls={} gateways={}{}",
            if self.udp_blocked() { "blocked" } else { "ok?" },
            self.udp_strikes,
            if self.tls_interference() {
                "interfered"
            } else {
                "ok?"
            },
            if self.gateways_filtered() {
                "filtered"
            } else {
                "ok?"
            },
            if self.api_blocked { " api=blocked" } else { "" }
        )
    }
    pub fn initial(udp_ok: bool, quic_reachable: Option<bool>) -> Self {
        Knowledge {
            udp_weak_hint: !udp_ok || quic_reachable == Some(false),
            ..Default::default()
        }
    }
}

/// Does this tactic travel over UDP?
pub fn rides_udp(t: &Tactic) -> bool {
    match t.protocol {
        Proto::Wireguard => true,
        Proto::Gool => t.family == Family::Warp || !t.h2,
        Proto::Masque | Proto::Mim => !t.h2,
    }
}

fn at_least(cur: Hardness, floor: Hardness) -> Hardness {
    if cur >= floor {
        cur
    } else {
        floor
    }
}

/// Strengthen a tactic according to what the network has shown.
pub fn boost(t: &Tactic, k: &Knowledge) -> Tactic {
    let mut out = t.clone();
    if !rides_udp(t) {
        if k.tls_interference() || k.gateways_filtered() {
            // TLS reset → fragment the ClientHello automatically.
            out.fragment = true;
            out.noize = at_least(out.noize, Hardness::Firewall);
        }
    } else if k.gateways_filtered() || k.udp_blocked() {
        out.noize = at_least(out.noize, Hardness::Gfw);
    }
    if out != *t {
        out.budget_ms = out.budget_ms.max(HARDENED_MS);
        out.overhead_milli = out.overhead_milli.saturating_add(30);
    }
    out
}

fn signature(t: &Tactic) -> (Family, Proto, Hardness, bool, bool) {
    (t.family, t.protocol, t.noize, t.h2, t.fragment)
}

/// Re-plan the remaining tactics: boost, push UDP carriers last when UDP is
/// closed (MASQUE over HTTP/2 first), and drop duplicates.
pub fn adapt(remaining: Vec<Tactic>, k: &Knowledge) -> Vec<Tactic> {
    let boosted: Vec<Tactic> = remaining.iter().map(|t| boost(t, k)).collect();
    let ordered: Vec<Tactic> = if k.udp_blocked() {
        let (udp, tcp): (Vec<_>, Vec<_>) = boosted.into_iter().partition(rides_udp);
        tcp.into_iter().chain(udp).collect()
    } else {
        boosted
    };
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for t in ordered {
        let sig = signature(&t);
        if !seen.contains(&sig) {
            seen.push(sig);
            out.push(t);
        }
    }
    out
}

/// Give up on a silent UDP carrier after ~7 s once UDP is known to be blocked.
pub fn should_abandon(t: &Tactic, k: &Knowledge, elapsed_ms: u64, serving: bool) -> bool {
    !serving && rides_udp(t) && k.udp_blocked() && elapsed_ms >= EARLY_ABANDON_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masque() -> Vec<Tactic> {
        tactics(Family::Masque, Context::new(Dpi::Open))
    }

    #[test]
    fn utf8_death_is_a_damaged_identity() {
        let bits = signals_of("Error: stream did not contain valid UTF-8");
        assert_eq!(
            diagnose(bits, true, 400, true, true),
            Verdict::IdentityDamaged
        );
    }

    #[test]
    fn silent_udp_and_reset_tls_are_told_apart() {
        let silent = signals_of("wireguard handshake timed out");
        assert_eq!(
            diagnose(silent, false, 20_000, true, false),
            Verdict::UdpBlocked
        );
        // Slow timeout/provisioning without explicit UDP silence must not strike UDP.
        assert_eq!(diagnose(0, false, 20_000, true, false), Verdict::TooSlow);
        let reset = signals_of("[h2] tls handshake failure: connection reset by peer");
        assert_eq!(
            diagnose(reset, false, 20_000, false, false),
            Verdict::TlsInterference
        );
    }

    #[test]
    fn zero_download_loses_to_slow_working_lane() {
        let slow_ok = Quality {
            rtt_ms: 400,
            down_kbps: 100,
            up_kbps: 0,
        };
        let zero_dl = Quality {
            rtt_ms: 50,
            down_kbps: 0,
            up_kbps: 0,
        };
        assert!(score(&slow_ok, 1.15) < score(&zero_dl, 1.0));
        // 400 KB = 3_200_000 bits -> 160 ms at 20 Mbps.
        let fast = Quality {
            rtt_ms: 100,
            down_kbps: 20_000,
            up_kbps: 0,
        };
        let expected = (4.0 * 100.0 + 0.5 * (3_200_000.0 / 20_000.0) + 0.5 * 2_000.0) * 1.0;
        assert!((score(&fast, 1.0) - expected).abs() < 1e-6);
    }

    #[test]
    fn h2_frag_precedes_h3_when_udp_throttled() {
        let ids: Vec<&str> = tactics(Family::Masque, Context::new(Dpi::UdpThrottled))
            .into_iter()
            .map(|t| t.id)
            .collect();
        let frag_pos = ids.iter().position(|id| *id == "masque.h2.frag").unwrap();
        let h3_pos = ids.iter().position(|id| *id == "masque.h3").unwrap();
        assert!(frag_pos < h3_pos, "{ids:?}");
    }

    #[test]
    fn memory_key_encodes_and_restores_boosted_tactic() {
        let base = tactics(Family::Masque, Context::new(Dpi::Open))
            .into_iter()
            .find(|t| t.id == "masque.h2")
            .unwrap();
        let k = Knowledge {
            tls_strikes: 1,
            ..Default::default()
        };
        let boosted = boost(&base, &k);
        let key = memory_key(&boosted);
        assert_eq!(key, "masque.h2:firewall:frag");
        let entry = Entry {
            tactic_id: Some(key),
            proven_at: 100,
            failures: Default::default(),
        };
        let lanes = plan(Context::new(Dpi::Open), Some(&entry), 101);
        let lead = &lanes[0].tactics[0];
        assert_eq!(lead.id, "masque.h2");
        assert!(lead.fragment);
        assert_eq!(lead.noize, Hardness::Firewall);
    }

    #[test]
    fn two_udp_strikes_make_http2_lead() {
        let k = Knowledge::default().learn(Verdict::UdpBlocked);
        assert!(!k.udp_blocked());
        let k = k.learn(Verdict::UdpBlocked);
        assert!(k.udp_blocked());
        let adapted = adapt(masque(), &k);
        assert!(!rides_udp(&adapted[0]));
        assert_eq!(adapted[0].id, "masque.h2");
    }

    #[test]
    fn tls_interference_fragments_every_tcp_carrier() {
        let k = Knowledge {
            tls_strikes: 1,
            ..Default::default()
        };
        for t in adapt(masque(), &k).iter().filter(|t| !rides_udp(t)) {
            assert!(t.fragment, "{}", t.id);
            assert!(t.noize >= Hardness::Firewall);
        }
    }

    #[test]
    fn wireguard_gets_heaviest_disguise_when_udp_dropped() {
        let k = Knowledge {
            udp_strikes: 2,
            ..Default::default()
        };
        for t in adapt(tactics(Family::Warp, Context::new(Dpi::Open)), &k) {
            assert!(t.noize >= Hardness::Gfw, "{}", t.id);
        }
    }

    #[test]
    fn early_abandon_only_when_udp_blocked_and_silent() {
        let udp = &tactics(Family::Warp, Context::new(Dpi::Open))[0];
        let blocked = Knowledge {
            udp_strikes: 2,
            ..Default::default()
        };
        assert!(should_abandon(udp, &blocked, 7_000, false));
        assert!(!should_abandon(udp, &blocked, 6_000, false));
        assert!(!should_abandon(udp, &blocked, 9_000, true));
        assert!(!should_abandon(udp, &Knowledge::default(), 9_000, false));
    }

    #[test]
    fn plan_has_two_lanes_and_scoring_prefers_low_latency() {
        let lanes = plan(Context::new(Dpi::Open), None, 0);
        assert_eq!(lanes.len(), 2);
        assert_ne!(lanes[0].family, lanes[1].family);
        let fast = Quality {
            rtt_ms: 80,
            down_kbps: 20_000,
            up_kbps: 5_000,
        };
        let slow = Quality {
            rtt_ms: 400,
            down_kbps: 20_000,
            up_kbps: 5_000,
        };
        let a = tactics(Family::Masque, Context::new(Dpi::Open))[0].clone();
        let b = tactics(Family::Warp, Context::new(Dpi::Open))[0].clone();
        let ranked = rank(vec![(a.clone(), Some(slow)), (b.clone(), Some(fast))]);
        assert_eq!(ranked[0].id, b.id);
    }

    #[test]
    fn args_never_enable_ech_unprompted() {
        for t in masque() {
            assert!(!t.args(None).contains(&"--ech".to_string()));
        }
        let t = &masque()[1];
        assert!(t.args(Some("auto")).contains(&"--ech".to_string()));
    }

    #[test]
    fn fragment_tactic_has_fragment_flags() {
        let f = masque()
            .into_iter()
            .find(|t| t.id == "masque.h2.frag")
            .unwrap();
        let a = f.args(None);
        for k in ["--h2", "--fragment", "--fragment-size", "--fragment-delay"] {
            assert!(a.contains(&k.to_string()), "{k}");
        }
    }

    #[test]
    fn emergency_avoids_raw_wireguard_and_a_bridge_stays_on_tcp() {
        let e = special_tactics(true, false, true);
        assert!(e.iter().all(|t| t.protocol != Proto::Wireguard));
        assert!(e.iter().any(|t| t.id == MASQUE_VIA && !t.h2));
        assert_eq!(
            e.last().map(|t| t.args(None)),
            Some(vec!["--psiphon-only".to_string()])
        );
        for emergency in [false, true] {
            let b = special_tactics(emergency, true, true);
            assert!(b
                .iter()
                .all(|t| t.id == PSIPHON_DIRECT || t.args(None).contains(&"--h2".to_string())));
        }
    }
}

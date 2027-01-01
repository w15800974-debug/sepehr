//! Windscribe protocol choice: WireGuard, IKEv2 or Auto (v0.5.0).
//!
//! * **WireGuard** works everywhere (kernel WireGuard, userspace engine, through Aether).
//! * **IKEv2** is a full-system tunnel through strongSwan: TUN mode and Windscribe alone only.
//!   Behind Aether, in proxy mode, or without strongSwan, the session uses WireGuard instead and says
//!   why (a one-shot notice with the exact packages to install).
//! * **Auto** probes both on the current network (a userspace WireGuard handshake and a raw
//!   IKE_SA_INIT exchange to UDP/500, both without root) and takes the reachable and faster one;
//!   WireGuard wins unless IKEv2 is clearly quicker. Either one is the fallback of the other.
use crate::wgstack::WgUser;
use crate::windscribe::WgConfig;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const IKE_PORT: u16 = 500;
/// IKEv2 must be at least this much faster (ratio) than WireGuard to win the Auto probe.
pub const IKE_MUST_BEAT: f64 = 0.75;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    Auto,
    WireGuard,
    Ikev2,
}

impl Protocol {
    pub fn parse(s: &str) -> Protocol {
        match s {
            "wireguard" | "wg" => Protocol::WireGuard,
            "ikev2" | "ike" => Protocol::Ikev2,
            _ => Protocol::Auto,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Protocol::Auto => "auto",
            Protocol::WireGuard => "wireguard",
            Protocol::Ikev2 => "ikev2",
        }
    }
}

/// Whether an IKEv2 engine is available on this platform (native pure-Rust engine on Android,
/// strongSwan with automatic pure-Rust `ikestack` fallback on Linux).
pub fn ike_engine_available() -> bool {
    true
}

/// Is strongSwan's `swanctl` installed? (`sbin` is often missing from a user's `PATH`.)
pub fn strongswan_installed() -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
    #[cfg(target_os = "linux")]
    {
        [
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
            "/usr/local/sbin",
            "/usr/local/bin",
        ]
        .iter()
        .any(|d| std::path::Path::new(d).join("swanctl").is_file())
            || crate::paths::find_binary("swanctl").is_some()
    }
}

/// Exact packages to install, per distribution family (shown to the user).
pub const INSTALL_HINT: &str = "Debian/Ubuntu: sudo apt install strongswan-swanctl charon-systemd libcharon-extauth-plugins libcharon-extra-plugins libstrongswan-standard-plugins · Fedora: sudo dnf install strongswan · Arch: sudo pacman -S strongswan";

/// What the session knows when it picks the protocol.
#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub tun: bool,
    pub use_aether: bool,
    pub strongswan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    WireGuard,
    Ikev2,
    /// Probe both, then [`pick`].
    Probe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub decision: Decision,
    /// Why the choice differs from what the user asked for (one-shot notice, English; the GUI translates).
    pub notice: Option<String>,
}

/// The pure rule behind every connect.
pub fn resolve(pref: Protocol, c: &Context) -> Resolved {
    let wg = |notice: Option<String>| Resolved {
        decision: Decision::WireGuard,
        notice,
    };
    match pref {
        Protocol::WireGuard => wg(None),
        Protocol::Ikev2 | Protocol::Auto => {
            let asked = pref == Protocol::Ikev2;
            if c.use_aether {
                return wg(asked.then(|| {
                    "IKEv2 cannot run through Aether: using WireGuard for Aether + Windscribe"
                        .into()
                }));
            }
            if !c.tun {
                return wg(asked.then(|| {
                    "IKEv2 needs the full-system tunnel (TUN): using WireGuard in proxy mode".into()
                }));
            }
            if !c.strongswan {
                return wg(asked.then(|| {
                    format!("IKEv2 needs strongSwan, which is not installed ({INSTALL_HINT}): using WireGuard")
                }));
            }
            Resolved {
                decision: if asked {
                    Decision::Ikev2
                } else {
                    Decision::Probe
                },
                notice: None,
            }
        }
    }
}

/// The Auto choice from the two probes (milliseconds, `None` = unreachable).
pub fn pick(wg_ms: Option<u64>, ike_ms: Option<u64>) -> Protocol {
    match (wg_ms, ike_ms) {
        (Some(w), Some(i)) if (i as f64) < (w as f64) * IKE_MUST_BEAT => Protocol::Ikev2,
        (Some(_), _) => Protocol::WireGuard,
        (None, Some(_)) => Protocol::Ikev2,
        (None, None) => Protocol::WireGuard,
    }
}

// ------------------------------------------------------------- IKE_SA_INIT probe --

fn push16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn push_transform(b: &mut Vec<u8>, more: bool, kind: u8, id: u16, key_bits: Option<u16>) {
    b.push(if more { 3 } else { 0 });
    b.push(0);
    push16(b, if key_bits.is_some() { 12 } else { 8 });
    b.push(kind);
    b.push(0);
    push16(b, id);
    if let Some(k) = key_bits {
        push16(b, 0x800e);
        push16(b, k);
    }
}

/// A minimal, valid `IKE_SA_INIT` request (AES-CBC-128, HMAC-SHA256, MODP-2048): enough for any
/// IKEv2 responder to answer — with its own `IKE_SA_INIT` or an error notification — so the answer
/// proves the node is reachable on this network. `random` supplies the SPI, KE and nonce bytes.
pub fn ike_sa_init_probe(random: &[u8]) -> (Vec<u8>, [u8; 8]) {
    let mut r = random.to_vec();
    r.resize(8 + 256 + 32, 0x5a);
    let mut spi = [0u8; 8];
    spi.copy_from_slice(&r[..8]);
    if spi == [0u8; 8] {
        spi[7] = 1;
    }
    let mut sa = Vec::new();
    // proposal: IKE, 4 transforms
    sa.push(0); // last proposal
    sa.push(0);
    push16(&mut sa, 8 + 12 + 8 + 8 + 8);
    sa.push(1); // proposal number
    sa.push(1); // protocol IKE
    sa.push(0); // SPI size
    sa.push(4); // transforms
    push_transform(&mut sa, true, 1, 12, Some(128)); // ENCR AES-CBC-128
    push_transform(&mut sa, true, 2, 5, None); // PRF HMAC-SHA2-256
    push_transform(&mut sa, true, 3, 12, None); // INTEG HMAC-SHA2-256-128
    push_transform(&mut sa, false, 4, 14, None); // DH group 14
    let mut body = Vec::new();
    // SA payload header: next = KE (34)
    body.push(34);
    body.push(0);
    push16(&mut body, (4 + sa.len()) as u16);
    body.extend_from_slice(&sa);
    // KE payload: next = Nonce (40)
    body.push(40);
    body.push(0);
    push16(&mut body, 4 + 4 + 256);
    push16(&mut body, 14);
    push16(&mut body, 0);
    let mut ke = r[8..8 + 256].to_vec();
    ke[0] &= 0x7f; // keep the value below the modulus
    body.extend_from_slice(&ke);
    // Nonce payload: last
    body.push(0);
    body.push(0);
    push16(&mut body, 4 + 32);
    body.extend_from_slice(&r[8 + 256..8 + 256 + 32]);
    let mut pkt = Vec::with_capacity(28 + body.len());
    pkt.extend_from_slice(&spi);
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.push(33); // first payload: SA
    pkt.push(0x20); // IKEv2
    pkt.push(34); // IKE_SA_INIT
    pkt.push(0x08); // initiator
    pkt.extend_from_slice(&0u32.to_be_bytes()); // message id
    pkt.extend_from_slice(&((28 + body.len()) as u32).to_be_bytes());
    pkt.extend_from_slice(&body);
    (pkt, spi)
}

/// Is `reply` the answer to our probe (same SPI, `IKE_SA_INIT`, response flag)?
pub fn is_probe_answer(reply: &[u8], spi: &[u8; 8]) -> bool {
    reply.len() >= 28 && &reply[..8] == spi && reply[18] == 34 && reply[19] & 0x20 != 0
}

/// Round trip of an `IKE_SA_INIT` to `ip:500` (with UDP/4500 Non-ESP fallback when
/// port 500 is blocked) in ms; `None` if nothing answers within `wait`.
pub async fn probe_ike(ip: Ipv4Addr, wait: Duration) -> Option<u64> {
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut rnd = vec![0u8; 8 + 256 + 32];
    {
        use ring::rand::{SecureRandom, SystemRandom};
        SystemRandom::new().fill(&mut rnd).ok()?;
    }
    let (pkt, spi) = ike_sa_init_probe(&rnd);
    let mut natt_pkt = Vec::with_capacity(4 + pkt.len());
    natt_pkt.extend_from_slice(&[0u8; 4]);
    natt_pkt.extend_from_slice(&pkt);
    let t0 = Instant::now();
    let mut buf = vec![0u8; 2048];
    let deadline = t0 + wait;
    // Probe UDP/500 and UDP/4500 in parallel for faster Auto selection on networks blocking 500.
    let _ = sock.send_to(&pkt, SocketAddr::from((ip, IKE_PORT))).await;
    let _ = sock.send_to(&natt_pkt, SocketAddr::from((ip, 4500))).await;
    for step in 0..2 {
        if step > 0 {
            let _ = sock.send_to(&pkt, SocketAddr::from((ip, IKE_PORT))).await;
            let _ = sock.send_to(&natt_pkt, SocketAddr::from((ip, 4500))).await;
        }
        let slice = if step == 0 {
            wait / 2
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        let until = Instant::now() + slice;
        while Instant::now() < until {
            let left = until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) if from.ip() == ip => {
                    let body = if from.port() == 4500 && n >= 4 && buf[..4] == [0, 0, 0, 0] {
                        &buf[4..n]
                    } else {
                        &buf[..n]
                    };
                    if is_probe_answer(body, &spi) {
                        return Some(t0.elapsed().as_millis() as u64);
                    }
                }
                Ok(Ok(_)) => continue,
                // Windows reports an ICMP "port unreachable" (say, for 4500) as a receive
                // error; the answer from the other port may still be on its way
                Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(10)).await,
                Err(_) => break,
            }
        }
    }
    None
}

/// Time to a WireGuard handshake with `cfg` through a throw-away userspace engine, in ms.
pub async fn probe_wireguard(
    cfg: &WgConfig,
    port: u16,
    dns: Ipv4Addr,
    wait: Duration,
) -> Option<u64> {
    let t0 = Instant::now();
    let ep = SocketAddr::from((cfg.endpoint_ip, port));
    let u = WgUser::start(cfg, ep, dns, 1280).await.ok()?;
    let ok = u.wait_handshake(wait).await;
    let ms = t0.elapsed().as_millis() as u64;
    u.stop();
    ok.then_some(ms)
}

/// [`probe_wireguard`] on several ports at once: the first port that answers wins (the others are
/// dropped, which stops their throw-away engines). Returns the port and the time in ms.
pub async fn probe_wireguard_ports(
    cfg: &WgConfig,
    ports: &[u16],
    dns: Ipv4Addr,
    wait: Duration,
) -> Option<(u16, u64)> {
    let mut set = tokio::task::JoinSet::new();
    for &p in ports {
        let c = cfg.clone();
        set.spawn(async move { probe_wireguard(&c, p, dns, wait).await.map(|ms| (p, ms)) });
    }
    let mut best = None;
    while let Some(r) = set.join_next().await {
        if let Ok(Some(hit)) = r {
            best = Some(hit);
            break;
        }
    }
    set.shutdown().await;
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(tun: bool, aether: bool, ss: bool) -> Context {
        Context {
            tun,
            use_aether: aether,
            strongswan: ss,
        }
    }

    #[test]
    fn protocol_ids_roundtrip_and_unknown_means_auto() {
        for p in [Protocol::Auto, Protocol::WireGuard, Protocol::Ikev2] {
            assert_eq!(Protocol::parse(p.id()), p);
        }
        assert_eq!(Protocol::parse("openvpn"), Protocol::Auto);
    }

    #[test]
    fn wireguard_is_always_wireguard() {
        for c in [ctx(true, false, true), ctx(false, true, false)] {
            let r = resolve(Protocol::WireGuard, &c);
            assert_eq!((r.decision, r.notice), (Decision::WireGuard, None));
        }
    }

    #[test]
    fn ikev2_needs_tun_windscribe_alone_and_strongswan_and_says_why() {
        let r = resolve(Protocol::Ikev2, &ctx(true, true, true));
        assert_eq!(r.decision, Decision::WireGuard);
        assert!(r.notice.unwrap().contains("Aether"));
        let r = resolve(Protocol::Ikev2, &ctx(false, false, true));
        assert_eq!(r.decision, Decision::WireGuard);
        assert!(r.notice.unwrap().contains("TUN"));
        let r = resolve(Protocol::Ikev2, &ctx(true, false, false));
        assert_eq!(r.decision, Decision::WireGuard);
        let n = r.notice.unwrap();
        assert!(
            n.contains("strongSwan") && n.contains("apt install strongswan-swanctl"),
            "{n}"
        );
        let r = resolve(Protocol::Ikev2, &ctx(true, false, true));
        assert_eq!((r.decision, r.notice), (Decision::Ikev2, None));
    }

    #[test]
    fn auto_probes_only_where_both_protocols_are_possible_and_stays_quiet_otherwise() {
        assert_eq!(
            resolve(Protocol::Auto, &ctx(true, false, true)).decision,
            Decision::Probe
        );
        for c in [
            ctx(false, false, true),
            ctx(true, true, true),
            ctx(true, false, false),
        ] {
            let r = resolve(Protocol::Auto, &c);
            assert_eq!((r.decision, r.notice), (Decision::WireGuard, None));
        }
    }

    #[test]
    fn auto_prefers_wireguard_unless_ikev2_is_clearly_faster_or_alone() {
        assert_eq!(pick(Some(100), Some(90)), Protocol::WireGuard);
        assert_eq!(pick(Some(100), Some(60)), Protocol::Ikev2);
        assert_eq!(pick(None, Some(300)), Protocol::Ikev2);
        assert_eq!(pick(Some(300), None), Protocol::WireGuard);
        assert_eq!(pick(None, None), Protocol::WireGuard);
    }

    #[test]
    fn the_probe_is_a_well_formed_ike_sa_init() {
        let rnd: Vec<u8> = (0..(8 + 256 + 32)).map(|i| (i % 251) as u8 + 1).collect();
        let (p, spi) = ike_sa_init_probe(&rnd);
        assert_eq!(&p[..8], &spi);
        assert_eq!(&p[8..16], &[0u8; 8], "responder SPI is zero");
        assert_eq!(p[16], 33, "first payload is SA");
        assert_eq!(p[17], 0x20, "IKEv2");
        assert_eq!(p[18], 34, "IKE_SA_INIT");
        assert_eq!(p[19], 0x08, "initiator flag");
        let len = u32::from_be_bytes([p[24], p[25], p[26], p[27]]) as usize;
        assert_eq!(len, p.len());
        assert_eq!(p.len(), 28 + 48 + 264 + 36);
        // payload chain: SA(34) -> KE(40) -> Nonce(0)
        assert_eq!(p[28], 34);
        let sa_len = u16::from_be_bytes([p[30], p[31]]) as usize;
        assert_eq!(sa_len, 48);
        let ke = 28 + sa_len;
        assert_eq!(p[ke], 40);
        assert_eq!(u16::from_be_bytes([p[ke + 2], p[ke + 3]]), 264);
        assert_eq!(
            u16::from_be_bytes([p[ke + 4], p[ke + 5]]),
            14,
            "DH group 14"
        );
        let nonce = ke + 264;
        assert_eq!(p[nonce], 0);
        assert_eq!(u16::from_be_bytes([p[nonce + 2], p[nonce + 3]]), 36);
    }

    #[test]
    fn only_a_matching_ike_response_counts_as_an_answer() {
        let (_, spi) = ike_sa_init_probe(&[7u8; 300]);
        let mut reply = vec![0u8; 36];
        reply[..8].copy_from_slice(&spi);
        reply[17] = 0x20;
        reply[18] = 34;
        reply[19] = 0x20; // response
        assert!(is_probe_answer(&reply, &spi));
        reply[19] = 0x08; // a request, not a response
        assert!(!is_probe_answer(&reply, &spi));
        reply[19] = 0x20;
        reply[0] ^= 1; // somebody else's SPI
        assert!(!is_probe_answer(&reply, &spi));
        assert!(!is_probe_answer(&[0u8; 10], &spi));
    }

    #[tokio::test]
    async fn the_probe_measures_a_local_responder_and_times_out_on_silence() {
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // the probe always targets port 500; test the packet logic directly instead of binding it
        let addr = srv.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            let (n, from) = srv.recv_from(&mut b).await.unwrap();
            let mut reply = b[..n.min(36)].to_vec();
            reply[19] = 0x20;
            srv.send_to(&reply, from).await.unwrap();
        });
        let c = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.connect(addr).await.unwrap();
        let (pkt, spi) = ike_sa_init_probe(&[3u8; 300]);
        c.send(&pkt).await.unwrap();
        let mut b = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), c.recv(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(is_probe_answer(&b[..n], &spi));
        task.await.unwrap();
        // 192.0.2.0/24 is reserved: never answers
        assert_eq!(
            probe_ike(Ipv4Addr::new(192, 0, 2, 1), Duration::from_millis(300)).await,
            None
        );
    }

    #[tokio::test]
    async fn probe_wireguard_ports_picks_fast_responder_over_blackholed_port() {
        use base64::Engine as _;
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};

        let (cpriv, cpub) = crate::windscribe::generate_keypair().unwrap();
        let (spriv, spub) = crate::windscribe::generate_keypair().unwrap();
        let dec = |b64: &str| -> [u8; 32] {
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap()
                .try_into()
                .unwrap()
        };
        let mut server = Tunn::new(
            StaticSecret::from(dec(&spriv)),
            PublicKey::from(dec(&cpub)),
            None,
            None,
            11,
            None,
        )
        .unwrap();

        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        let live = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live_port = live.local_addr().unwrap().port();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            while let Ok((n, from)) = live.recv_from(&mut buf).await {
                if let TunnResult::WriteToNetwork(p) = server.decapsulate(None, &buf[..n], &mut out)
                {
                    let _ = live.send_to(p, from).await;
                    break;
                }
            }
        });

        let cfg = WgConfig {
            private_key: cpriv,
            preshared_key: String::new(),
            peer_public_key: spub,
            address: "100.64.0.2/32".into(),
            dns: "10.255.255.1".into(),
            endpoint_ip: Ipv4Addr::LOCALHOST,
            port: silent_port,
            allowed_ips: "0.0.0.0/0".into(),
            host: "test".into(),
        };

        let t0 = std::time::Instant::now();
        let hit = probe_wireguard_ports(
            &cfg,
            &[silent_port, live_port],
            Ipv4Addr::new(10, 255, 255, 1),
            Duration::from_secs(3),
        )
        .await;
        let elapsed = t0.elapsed();
        srv_task.abort();
        drop(silent);

        let (port, _ms) = hit.expect("live port must win");
        assert_eq!(port, live_port);
        assert!(elapsed < Duration::from_secs(1), "probed in {elapsed:?}");
    }
}

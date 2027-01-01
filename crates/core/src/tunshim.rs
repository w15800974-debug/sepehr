//! The "middle layer" between the TUN relay (hev-socks5-tunnel) and Psiphon.
//!
//! hev-socks5-tunnel carries *all* UDP — hence all DNS — with SOCKS5
//! `UDP ASSOCIATE` (0x03), but psiphon-tunnel-core only understands `CONNECT`
//! (0x01). This shim speaks the UDP side itself:
//!
//! * UDP :53  → resolved as DNS-over-TCP *inside* the tunnel (zero DNS leak)
//! * AAAA     → answered with NODATA (the chain has no IPv6 exit)
//! * ads      → NXDOMAIN
//! * UDP :443 → dropped at once (QUIC), so browsers fall back to TCP/HTTPS
//! * other UDP→ dropped (Psiphon cannot carry it) — or, in Aether-only mode,
//!   relayed untouched to Aether's own SOCKS5 UDP ASSOCIATE
//!
//! The shim sits in the path in *both* modes: the virtual resolver 198.18.0.2
//! lives inside the TUN subnet, so somebody has to answer it. Without the shim
//! in Aether-only mode every DNS query of the system would die in a black hole.
//!
//! TCP flows keep using plain `CONNECT` through the bridge unchanged.
use crate::dns;
use crate::dnsup;
use crate::routes::{RouteIndex, Verdict};
use crate::socks::{self, Target};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{oneshot, Semaphore};

/// The address given to the system resolver while the TUN is up. It lives in
/// the TUN subnet, so resolver traffic is routed into the tunnel.
pub const VIRTUAL_DNS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Addresses of a "direct" domain + an acknowledgement sent once the kernel
/// set has them (so the app's first packet already takes the direct route).
pub type BypassMsg = (Vec<Ipv4Addr>, oneshot::Sender<()>);

/// Hand addresses to the pump that feeds the kernel's `@dyn_bypass4` set and wait (at most
/// 400 ms) until they are in, so the application's first packet already goes direct.
pub async fn inject_direct(tx: &UnboundedSender<BypassMsg>, ips: Vec<Ipv4Addr>) {
    if ips.is_empty() {
        return;
    }
    let (ack_tx, ack_rx) = oneshot::channel();
    if tx.send((ips, ack_tx)).is_ok() {
        let _ = tokio::time::timeout(Duration::from_millis(400), ack_rx).await;
    }
}

#[derive(Debug, Default)]
pub struct ShimStats {
    pub dns_answered: AtomicU64,
    pub aaaa_suppressed: AtomicU64,
    pub ads_blocked: AtomicU64,
    pub quic_rejected: AtomicU64,
    pub udp_dropped: AtomicU64,
}

pub struct Shim {
    /// Egress SOCKS5 (stage 2 in chain mode). Follows port changes.
    pub egress: Arc<RwLock<SocketAddr>>,
    pub resolvers: Vec<SocketAddr>,
    pub drop_aaaa: bool,
    pub routes: Arc<RouteIndex>,
    pub cache: dns::Cache,
    /// Kept resolver connections (see [`dnsup`]).
    pool: Arc<dnsup::Pool>,
    /// Stale answers that are being fetched again.
    refreshing: Mutex<HashSet<(String, u16, u16)>>,
    pub stats: ShimStats,
    /// Aether-only mode: non-DNS UDP is relayed to this SOCKS5 server.
    udp_upstream: RwLock<Option<SocketAddr>>,
    /// Addresses of Iranian domains are reported here so the helper can add
    /// them to the kernel's direct-route set (DNS-aware bypass).
    pub bypass_tx: Option<UnboundedSender<BypassMsg>>,
    /// v0.6.0: Aether's SOCKS5 while two engines run. With a smart default (AI Mode / Clean-IP
    /// rules) name resolution goes out through it first, so DNS never spends the clean engine's quota.
    aether: std::sync::OnceLock<Arc<RwLock<Option<SocketAddr>>>>,
}

impl Shim {
    pub fn new(
        egress: Arc<RwLock<SocketAddr>>,
        routes: Arc<RouteIndex>,
        drop_aaaa: bool,
    ) -> Arc<Self> {
        Self::build(egress, routes, drop_aaaa, None, None)
    }

    pub fn build(
        egress: Arc<RwLock<SocketAddr>>,
        routes: Arc<RouteIndex>,
        drop_aaaa: bool,
        udp_upstream: Option<SocketAddr>,
        bypass_tx: Option<UnboundedSender<BypassMsg>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            egress,
            resolvers: vec![
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
                "9.9.9.9:53".parse().unwrap(),
            ],
            drop_aaaa,
            routes,
            cache: dns::Cache::default(),
            pool: Arc::default(),
            refreshing: Mutex::default(),
            stats: ShimStats::default(),
            udp_upstream: RwLock::new(udp_upstream),
            bypass_tx,
            aether: std::sync::OnceLock::new(),
        })
    }

    /// Share the session's Aether lane with the shim (v0.6.0). Call once, right after building it.
    pub fn set_aether_lane(&self, lane: Arc<RwLock<Option<SocketAddr>>>) {
        let _ = self.aether.set(lane);
    }

    /// The SOCKS5 hops a DNS query may use, best first: Aether (two engines + smart default), then
    /// the egress.
    fn dns_hops(&self) -> Vec<SocketAddr> {
        let mut hops = Vec::with_capacity(2);
        if self.routes.default_aether {
            if let Some(a) = self
                .aether
                .get()
                .and_then(|l| *l.read().unwrap_or_else(|e| e.into_inner()))
            {
                hops.push(a);
            }
        }
        hops.push(self.egress_addr());
        hops
    }

    /// Lane learning on a DNS answer (v0.6.0): see [`RouteIndex::learn_answer`].
    fn learn_lanes(&self, name: &str, qtype: u16, answer: &[u8]) {
        if qtype != dns::TYPE_A {
            return;
        }
        self.routes.learn_answer(
            name,
            &dns::answer_cnames(answer),
            &dns::answer_ipv4s(answer),
        );
    }

    /// Same as [`Shim::build`] with user-chosen resolvers (empty = built-in).
    pub fn build_with_resolvers(
        egress: Arc<RwLock<SocketAddr>>,
        routes: Arc<RouteIndex>,
        drop_aaaa: bool,
        udp_upstream: Option<SocketAddr>,
        bypass_tx: Option<UnboundedSender<BypassMsg>>,
        resolvers: Vec<SocketAddr>,
    ) -> Arc<Self> {
        let mut s = Self::build(egress, routes, drop_aaaa, udp_upstream, bypass_tx);
        if !resolvers.is_empty() {
            if let Some(m) = Arc::get_mut(&mut s) {
                m.resolvers = resolvers;
            }
        }
        s
    }

    /// Where non-DNS UDP goes right now (`None` in chain mode: Psiphon has no UDP).
    pub fn udp_upstream(&self) -> Option<SocketAddr> {
        *self.udp_upstream.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Live switch of the UDP relay (hot-switch Aether ↔ Aether + Psiphon).
    pub fn set_udp_upstream(&self, up: Option<SocketAddr>) {
        *self.udp_upstream.write().unwrap_or_else(|e| e.into_inner()) = up;
    }

    /// DNS-aware bypass: remember where a "direct" domain lives. Smart detection
    /// ([`RouteIndex::direct_ips`]): a direct *name* (also behind a CDN or a CNAME) donates all its
    /// addresses, any other name only the addresses that fall inside the Iranian ranges.
    async fn note_direct(&self, name: &str, qtype: u16, answer: &[u8]) {
        let Some(tx) = &self.bypass_tx else { return };
        if qtype != dns::TYPE_A {
            return;
        }
        let ips = self.routes.direct_ips(
            name,
            &dns::answer_cnames(answer),
            &dns::answer_ipv4s(answer),
        );
        inject_direct(tx, ips).await;
    }

    fn egress_addr(&self) -> SocketAddr {
        *self.egress.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask upstream through the tunnel, bounded to 10 s in total.
    async fn lookup_upstream(&self, query: &[u8]) -> Option<Vec<u8>> {
        let hops = self.dns_hops();
        let routes: Vec<dnsup::Route> = self
            .resolvers
            .iter()
            .flat_map(|r| hops.iter().map(move |hop| (*hop, *r)))
            .collect();
        tokio::time::timeout(
            Duration::from_secs(10),
            dnsup::resolve(&self.pool, &routes, query, dnsup::HEDGE_DELAY),
        )
        .await
        .ok()
        .flatten()
    }

    /// Fetch an expired answer again in the background (once at a time per name).
    fn refresh(self: &Arc<Self>, q: &dns::Question, query: &[u8]) {
        let key = (q.name.clone(), q.qtype, q.qclass);
        let first = self
            .refreshing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone());
        if !first {
            return;
        }
        let (shim, query) = (self.clone(), query.to_vec());
        tokio::spawn(async move {
            let (name, qtype, qclass) = &key;
            if let Some(ans) = shim.lookup_upstream(&query).await {
                if shim.routes.blocked_alias(&dns::answer_cnames(&ans)) {
                    shim.cache.remove_q(name, *qtype, *qclass);
                } else {
                    shim.cache.put_q(name, *qtype, *qclass, &ans);
                    shim.learn_lanes(name, *qtype, &ans);
                    shim.note_direct(name, *qtype, &ans).await;
                }
            }
            shim.refreshing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        });
    }

    /// Answer one DNS query (bounded to ~10 s total; returns SERVFAIL when all upstreams fail).
    pub async fn answer_dns(self: &Arc<Self>, query: &[u8]) -> Option<Vec<u8>> {
        let q = dns::parse_question(query)?;
        let verdict = self.routes.judge_host(&q.name);
        if verdict == Verdict::Block {
            self.stats.ads_blocked.fetch_add(1, Ordering::Relaxed);
            return dns::nxdomain(query);
        }
        if (q.qtype == dns::TYPE_AAAA && self.drop_aaaa)
            || (verdict == Verdict::Direct
                && (q.qtype == dns::TYPE_HTTPS || q.qtype == dns::TYPE_SVCB))
        {
            self.stats.aaaa_suppressed.fetch_add(1, Ordering::Relaxed);
            return dns::nodata(query);
        }
        if let Some((hit, stale)) =
            self.cache
                .get_stale_q(&q.name, q.qtype, q.qclass, [query[0], query[1]])
        {
            if stale {
                self.refresh(&q, query);
            }
            self.learn_lanes(&q.name, q.qtype, &hit);
            self.note_direct(&q.name, q.qtype, &hit).await;
            return Some(hit);
        }
        if let Some(ans) = self.lookup_upstream(query).await {
            if self.routes.blocked_alias(&dns::answer_cnames(&ans)) {
                self.stats.ads_blocked.fetch_add(1, Ordering::Relaxed);
                return dns::nxdomain(query);
            }
            self.cache.put_q(&q.name, q.qtype, q.qclass, &ans);
            self.learn_lanes(&q.name, q.qtype, &ans);
            self.note_direct(&q.name, q.qtype, &ans).await;
            self.stats.dns_answered.fetch_add(1, Ordering::Relaxed);
            return Some(ans);
        }
        dns::servfail(query)
    }
}

fn udp_reply_header(src: &Target) -> Vec<u8> {
    let mut h = vec![0, 0, 0];
    src.encode(&mut h);
    h
}

/// A UDP ASSOCIATE we hold open at Aether (Aether-only mode).
struct Upstream {
    /// The TCP control connection: the association dies with it.
    ctl: TcpStream,
    sock: Arc<UdpSocket>,
    server: SocketAddr,
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const UPSTREAM_RETRY_BACKOFF: Duration = Duration::from_secs(3);
const MAX_DNS_CONCURRENCY: usize = 64;
const MAX_PENDING_UDP: usize = 16;

async fn open_upstream(server: SocketAddr) -> Option<Upstream> {
    let fut = async {
        let mut c = TcpStream::connect(server).await.ok()?;
        c.write_all(&[5, 1, 0]).await.ok()?;
        let mut r = [0u8; 2];
        c.read_exact(&mut r).await.ok()?;
        if r != [5, 0] {
            return None;
        }
        c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
        let mut h = [0u8; 3];
        c.read_exact(&mut h).await.ok()?;
        if h[0] != 5 || h[1] != 0 {
            return None;
        }
        let relay = match socks::read_target(&mut c).await.ok()? {
            Target::Ip(SocketAddr::V4(a)) => {
                let ip = if a.ip().is_unspecified() {
                    server.ip()
                } else {
                    IpAddr::V4(*a.ip())
                };
                SocketAddr::new(ip, a.port())
            }
            _ => return None,
        };
        let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
        sock.connect(relay).await.ok()?;
        Some(Upstream {
            ctl: c,
            sock: Arc::new(sock),
            server,
        })
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .ok()
        .flatten()
}

/// Serve one SOCKS5 UDP ASSOCIATE. `ctl` is the TCP control connection; the
/// association lives exactly as long as it stays open.
pub async fn serve_udp_associate(mut ctl: TcpStream, shim: Arc<Shim>) {
    let sock = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => Arc::new(s),
        Err(_) => {
            let _ = ctl.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return;
        }
    };
    let local = match sock.local_addr() {
        Ok(SocketAddr::V4(a)) => a,
        _ => return,
    };
    let mut reply = vec![5, 0, 0, 1];
    reply.extend_from_slice(&local.ip().octets());
    reply.extend_from_slice(&local.port().to_be_bytes());
    if ctl.write_all(&reply).await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 65_535];
    let mut ubuf = vec![0u8; 65_535];
    let mut ctl_buf = [0u8; 64];
    let mut up_ctl_buf = [0u8; 64];
    let mut upstream: Option<Upstream> = None;
    let mut opening: Option<(SocketAddr, AbortOnDrop<Option<Upstream>>)> = None;
    let mut pending_udp: VecDeque<Vec<u8>> = VecDeque::new();
    let mut next_upstream_try: Option<Instant> = None;
    let mut client: Option<SocketAddr> = None;
    let dns_gate = Arc::new(Semaphore::new(MAX_DNS_CONCURRENCY));
    loop {
        // Immediately release any upstream relay if switched to chain mode or a new server.
        let wanted = shim.udp_upstream();
        if let Some(u) = &upstream {
            if wanted != Some(u.server) {
                upstream = None;
                next_upstream_try = None;
            }
        }
        if let Some((srv, _)) = &opening {
            if wanted != Some(*srv) {
                opening = None;
                let dropped = pending_udp.len() as u64;
                pending_udp.clear();
                if dropped > 0 {
                    shim.stats.udp_dropped.fetch_add(dropped, Ordering::Relaxed);
                }
            }
        }

        let up_sock = upstream.as_ref().map(|u| u.sock.clone());
        let watch_mode = upstream.is_some() || opening.is_some();
        tokio::select! {
            r = ctl.read(&mut ctl_buf) => {
                match r { Ok(0) | Err(_) => return, Ok(_) => {} }
            }
            _ = tokio::time::sleep(Duration::from_secs(1)), if watch_mode => {}
            r = async {
                match &mut upstream {
                    Some(u) => u.ctl.read(&mut up_ctl_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if matches!(r, Ok(0) | Err(_)) {
                    upstream = None;
                    next_upstream_try = Some(Instant::now() + UPSTREAM_RETRY_BACKOFF);
                }
            }
            res = async {
                match &mut opening {
                    Some((_, task)) => (&mut task.0).await,
                    None => std::future::pending().await,
                }
            } => {
                opening = None;
                match res {
                    Ok(Some(u)) if shim.udp_upstream() == Some(u.server) => {
                        let mut failed = false;
                        while let Some(pkt) = pending_udp.pop_front() {
                            if u.sock.send(&pkt).await.is_err() {
                                failed = true;
                                shim.stats.udp_dropped.fetch_add(1 + pending_udp.len() as u64, Ordering::Relaxed);
                                pending_udp.clear();
                                break;
                            }
                        }
                        if failed {
                            next_upstream_try = Some(Instant::now() + UPSTREAM_RETRY_BACKOFF);
                        } else {
                            upstream = Some(u);
                            next_upstream_try = None;
                        }
                    }
                    _ => {
                        let dropped = pending_udp.len() as u64;
                        pending_udp.clear();
                        if dropped > 0 {
                            shim.stats.udp_dropped.fetch_add(dropped, Ordering::Relaxed);
                        }
                        if shim.udp_upstream().is_some() {
                            next_upstream_try = Some(Instant::now() + UPSTREAM_RETRY_BACKOFF);
                        } else {
                            next_upstream_try = None;
                        }
                    }
                }
            }
            r = async {
                match &up_sock {
                    Some(s) => s.recv(&mut ubuf).await,
                    None => std::future::pending().await,
                }
            } => {
                // a datagram coming back from Aether is already SOCKS5-framed
                if shim.udp_upstream().is_none() {
                    upstream = None;
                    continue;
                }
                match r {
                    Ok(n) => {
                        if let Some(to) = client {
                            let _ = sock.send_to(&ubuf[..n], to).await;
                        }
                    }
                    Err(_) => {
                        upstream = None;
                        next_upstream_try = Some(Instant::now() + UPSTREAM_RETRY_BACKOFF);
                    }
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(v) => v,
                    // Windows reports a reply to an already closed client port here: one lost
                    // datagram, not the end of the association (and of all DNS with it)
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                if !from.ip().is_loopback() {
                    continue;
                }
                client = Some(from);
                if n < 10 || buf[2] != 0 { continue; } // fragments are not supported
                let Some((dst, used)) = socks::parse_target(&buf[3..n]) else { continue };
                if dst.port() == 53 {
                    let Ok(permit) = dns_gate.clone().try_acquire_owned() else {
                        continue;
                    };
                    let payload = buf[3 + used..n].to_vec();
                    let shim = shim.clone();
                    let sock = sock.clone();
                    tokio::spawn(async move {
                        let ans = shim
                            .answer_dns(&payload)
                            .await
                            .or_else(|| dns::servfail(&payload));
                        if let Some(ans) = ans {
                            let safe = dns::shrink_for_udp(&ans);
                            let mut pkt = udp_reply_header(&dst);
                            pkt.extend_from_slice(&safe);
                            let _ = sock.send_to(&pkt, from).await;
                        }
                        drop(permit);
                    });
                } else if let Some(server) = shim.udp_upstream() {
                    if let Some(u) = &upstream {
                        if u.server == server {
                            if u.sock.send(&buf[..n]).await.is_err() {
                                upstream = None;
                                next_upstream_try = Some(Instant::now() + UPSTREAM_RETRY_BACKOFF);
                                shim.stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        upstream = None;
                    }
                    if let Some((srv, _)) = &opening {
                        if *srv == server {
                            if pending_udp.len() < MAX_PENDING_UDP {
                                pending_udp.push_back(buf[..n].to_vec());
                            } else {
                                shim.stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        opening = None;
                    }
                    let ready_to_try = next_upstream_try
                        .map(|t| Instant::now() >= t)
                        .unwrap_or(true);
                    if ready_to_try {
                        if pending_udp.len() < MAX_PENDING_UDP {
                            pending_udp.push_back(buf[..n].to_vec());
                        }
                        let handle = tokio::spawn(open_upstream(server));
                        opening = Some((server, AbortOnDrop(handle)));
                    } else {
                        shim.stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    upstream = None;
                    opening = None;
                    pending_udp.clear();
                    next_upstream_try = None;
                    if dst.port() == 443 {
                        shim.stats.quic_rejected.fetch_add(1, Ordering::Relaxed);
                    } else {
                        shim.stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{build_query, TYPE_A, TYPE_AAAA};

    fn shim_with_dead_egress() -> Arc<Shim> {
        let egress = Arc::new(RwLock::new("127.0.0.1:9".parse().unwrap()));
        Shim::new(egress, Arc::new(RouteIndex::load(false, true)), true)
    }

    #[tokio::test]
    async fn aaaa_is_suppressed_without_touching_the_network() {
        let s = shim_with_dead_egress();
        let ans = s
            .answer_dns(&build_query(5, "example.com", TYPE_AAAA))
            .await
            .unwrap();
        assert_eq!(ans[3] & 0x0F, 0);
        assert_eq!(&ans[6..8], &[0, 0]);
        assert_eq!(s.stats.aaaa_suppressed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn ads_get_nxdomain() {
        let s = shim_with_dead_egress();
        let ad = s.routes.ads.matches("doubleclick.net");
        if ad {
            let ans = s
                .answer_dns(&build_query(5, "ads.doubleclick.net", TYPE_A))
                .await
                .unwrap();
            assert_eq!(ans[3] & 0x0F, 3);
        }
    }

    #[tokio::test]
    async fn udp_associate_drops_quic_and_answers_aaaa() {
        let shim = shim_with_dead_egress();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sh = shim.clone();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            serve_udp_associate(s, sh).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        let relay = SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            u16::from_be_bytes([rep[8], rep[9]]),
        );
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // QUIC → silently dropped, counted
        let mut p = vec![0, 0, 0, 1, 1, 1, 1, 1, 0x01, 0xBB];
        p.extend_from_slice(b"quic-initial");
        u.send_to(&p, relay).await.unwrap();
        // DNS AAAA → synthesised answer
        let mut d = vec![0, 0, 0, 1, 198, 18, 0, 2, 0, 53];
        d.extend_from_slice(&build_query(0x1234, "example.com", TYPE_AAAA));
        u.send_to(&d, relay).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), u.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 10 + 12);
        assert_eq!(&buf[10..12], &[0x12, 0x34]);
        assert_eq!(shim.stats.quic_rejected.load(Ordering::Relaxed), 1);
    }

    /// A fake Aether: SOCKS5 UDP ASSOCIATE that echoes every datagram.
    async fn fake_aether() -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    c.read_exact(&mut g).await.unwrap();
                    c.write_all(&[5, 0]).await.unwrap();
                    let mut rq = [0u8; 10];
                    c.read_exact(&mut rq).await.unwrap();
                    assert_eq!(rq[1], 3, "UDP ASSOCIATE expected");
                    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let port = relay.local_addr().unwrap().port().to_be_bytes();
                    c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
                        .await
                        .unwrap();
                    let mut b = [0u8; 2048];
                    loop {
                        tokio::select! {
                            r = relay.recv_from(&mut b) => {
                                let (n, from) = r.unwrap();
                                relay.send_to(&b[..n], from).await.unwrap();
                            }
                            r = c.read(&mut g) => { if matches!(r, Ok(0) | Err(_)) { return; } }
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn aether_only_relays_non_dns_udp_and_still_answers_dns() {
        // regression: Aether-only + TUN sent 198.18.0.2:53 straight to Aether (DNS black hole)
        let aether = fake_aether().await;
        let egress = Arc::new(RwLock::new(aether));
        let shim = Shim::build(
            egress,
            Arc::new(RouteIndex::load(false, true)),
            true,
            Some(aether),
            None,
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sh = shim.clone();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            serve_udp_associate(s, sh).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        let relay = SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            u16::from_be_bytes([rep[8], rep[9]]),
        );
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // QUIC is carried by Aether in this mode, not rejected
        let mut p = vec![0, 0, 0, 1, 1, 1, 1, 1, 0x01, 0xBB];
        p.extend_from_slice(b"quic-initial");
        u.send_to(&p, relay).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), u.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &p[..], "echoed through the upstream association");
        assert_eq!(shim.stats.quic_rejected.load(Ordering::Relaxed), 0);
        // the virtual resolver is answered locally (AAAA needs no network)
        let mut d = vec![0, 0, 0, 1, 198, 18, 0, 2, 0, 53];
        d.extend_from_slice(&build_query(0x4321, "example.com", TYPE_AAAA));
        u.send_to(&d, relay).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), u.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 22);
        assert_eq!(&buf[10..12], &[0x43, 0x21]);
    }

    #[tokio::test]
    async fn direct_domains_are_reported_for_the_kernel_bypass_set() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BypassMsg>();
        let egress = Arc::new(RwLock::new("127.0.0.1:9".parse().unwrap()));
        let shim = Shim::build(
            egress,
            Arc::new(RouteIndex::load(true, false)),
            true,
            None,
            Some(tx),
        );
        let mut r = build_query(1, "digikala.ir", TYPE_A);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8]);
        shim.note_direct("example.org", TYPE_A, &r).await;
        assert!(rx.try_recv().is_err(), "foreign domains are never bypassed");
        let helper = tokio::spawn(async move {
            let (ips, ack) = rx.recv().await.unwrap();
            ack.send(()).unwrap();
            ips
        });
        shim.note_direct("digikala.ir", TYPE_A, &r).await;
        assert_eq!(helper.await.unwrap(), vec![Ipv4Addr::new(5, 6, 7, 8)]);
    }

    // ------------------------------------------------ v0.6.0: lanes in TUN mode --

    /// A fake hop: SOCKS5 server whose "resolver" answers every A query with `ip`; counts queries.
    async fn fake_dns_hop(ip: [u8; 4], seen: Arc<std::sync::atomic::AtomicU64>) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if c.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    c.write_all(&[5, 0]).await.ok();
                    let mut h = [0u8; 3];
                    c.read_exact(&mut h).await.ok();
                    let _ = socks::read_target(&mut c).await;
                    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
                    let mut len = [0u8; 2];
                    if c.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                    c.read_exact(&mut q).await.ok();
                    seen.fetch_add(1, Ordering::Relaxed);
                    q[2] = 0x81;
                    q[3] = 0x80;
                    q[7] = 1;
                    q.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    q.extend_from_slice(&ip);
                    let mut out = (q.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&q);
                    c.write_all(&out).await.ok();
                });
            }
        });
        addr
    }

    fn lane_routes(f: impl FnOnce(&mut crate::config::Settings)) -> Arc<RouteIndex> {
        let mut s = crate::config::Settings::default();
        f(&mut s);
        Arc::new(RouteIndex::from_settings(&s.sanitize()))
    }

    #[tokio::test]
    async fn tun_dns_teaches_the_lane_and_uses_aether_so_dns_costs_no_clean_quota() {
        let aether_q = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clean_q = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let aether = fake_dns_hop([104, 18, 33, 45], aether_q.clone()).await;
        let clean = fake_dns_hop([104, 18, 33, 45], clean_q.clone()).await;
        let routes = lane_routes(|s| {
            s.mode = crate::config::Mode::AetherWindscribe;
            s.ai_mode = true;
        });
        let shim = Shim::build(
            Arc::new(RwLock::new(clean)),
            routes.clone(),
            true,
            None,
            None,
        );
        shim.set_aether_lane(Arc::new(RwLock::new(Some(aether))));
        let ip = std::net::IpAddr::from([104, 18, 33, 45]);
        assert_eq!(
            routes.judge_ip(ip),
            Verdict::Proxy,
            "unknown before the DNS answer"
        );
        let ans = shim
            .answer_dns(&build_query(7, "api.openai.com", TYPE_A))
            .await
            .unwrap();
        assert_eq!(&ans[0..2], &[0, 7]);
        // the AI name's address now takes the Clean-IP lane (the bridge only sees the address)
        assert_eq!(routes.judge_ip(ip), Verdict::Clean);
        assert_eq!(
            aether_q.load(Ordering::Relaxed),
            1,
            "the query left through Aether"
        );
        assert_eq!(
            clean_q.load(Ordering::Relaxed),
            0,
            "no clean-engine quota for DNS"
        );
        // the second answer comes from the DNS cache: no new query leaves
        let hit = shim
            .answer_dns(&build_query(8, "api.openai.com", TYPE_A))
            .await
            .unwrap();
        assert_eq!(&hit[0..2], &[0, 8]);
        assert_eq!(
            aether_q.load(Ordering::Relaxed),
            1,
            "second answer came from the cache"
        );
    }

    #[tokio::test]
    async fn tun_dns_with_one_engine_goes_through_the_egress_and_never_fails() {
        let q = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let only = fake_dns_hop([93, 184, 216, 34], q.clone()).await;
        let routes = lane_routes(|s| {
            s.ai_mode = true;
            s.route_aether_defaults = true;
        });
        let shim = Shim::build(
            Arc::new(RwLock::new(only)),
            routes.clone(),
            true,
            None,
            None,
        );
        // an Aether lane object exists but is empty (single engine)
        shim.set_aether_lane(Arc::new(RwLock::new(None)));
        let ans = shim
            .answer_dns(&build_query(9, "claude.ai", TYPE_A))
            .await
            .unwrap();
        assert_eq!(&ans[0..2], &[0, 9]);
        assert_eq!(q.load(Ordering::Relaxed), 1);
        // learned, and resolved to the one lane anyway
        let ip = std::net::IpAddr::from([93, 184, 216, 34]);
        assert_eq!(routes.judge_ip(ip), Verdict::Clean);
        assert_eq!(
            routes.lane_for(routes.judge_ip(ip), false),
            crate::routes::Lane::Clean
        );
    }

    #[tokio::test]
    async fn a_dead_aether_hop_does_not_break_dns() {
        let q = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clean = fake_dns_hop([1, 2, 3, 4], q.clone()).await;
        let routes = lane_routes(|s| s.ai_mode = true);
        let shim = Shim::build(Arc::new(RwLock::new(clean)), routes, true, None, None);
        shim.set_aether_lane(Arc::new(RwLock::new(Some("127.0.0.1:1".parse().unwrap()))));
        let ans = shim
            .answer_dns(&build_query(3, "example.org", TYPE_A))
            .await
            .unwrap();
        assert_eq!(&ans[0..2], &[0, 3]);
        assert_eq!(q.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn https_and_svcb_for_direct_domains_return_nodata_without_network() {
        let egress = Arc::new(RwLock::new("127.0.0.1:9".parse().unwrap()));
        let s = Shim::new(egress, Arc::new(RouteIndex::load(true, true)), true);
        for qtype in [crate::dns::TYPE_HTTPS, crate::dns::TYPE_SVCB] {
            let ans = s
                .answer_dns(&build_query(11, "digikala.ir", qtype))
                .await
                .unwrap();
            assert_eq!(ans[3] & 0x0F, 0);
            assert_eq!(&ans[6..8], &[0, 0]);
        }
        assert_eq!(s.stats.aaaa_suppressed.load(Ordering::Relaxed), 2);
    }
}

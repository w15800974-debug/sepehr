//! DNS-only resolver for the kernel tunnels (`sepehrwg0` / `sepehrike0`), v0.5.7.
//!
//! With Windscribe alone on the kernel tunnel there is no bridge and no shim on the data path: the
//! traffic goes from the application straight into the kernel interface, at full speed. That used
//! to leave the system resolver talking to Windscribe's server directly, so nothing could look at
//! a DNS name: ad blocking, `split_block_domains`, `split_direct_domains` and the Iranian bypass of
//! names (as opposed to addresses) were dead there.
//!
//! This module is the small piece that fixes exactly that, **for DNS only**:
//!
//! ```text
//!   app ──DNS──► 198.18.0.2:53 ──(helper's nft nat `redirect`)──► 127.0.0.1:LOCAL_DNS_PORT
//!                                                                      │  this resolver
//!   app ──data─► kernel ─► sepehrwg0 (never through userspace)         ▼
//!                                              tunnel resolver (10.255.255.x) *through the tunnel*
//! ```
//!
//! * a blocked name (ads/trackers, `split_block_domains`, or a CNAME-cloaked tracker) is answered
//!   with NXDOMAIN at once and never leaves the machine;
//! * every other name is forwarded to the tunnel's own resolver. That resolver is inside the
//!   tunnel (the helper keeps its range out of every bypass set), so a non-direct name can never
//!   leak to the ISP: the helper's DNS guard rejects anything else on port 53;
//! * the answer is inspected ([`RouteIndex::direct_ips`]): addresses of Iranian / `split_direct`
//!   names, and any address inside `iran_cidr`, are pushed into the kernel's `@dyn_bypass4` set
//!   (waiting for the acknowledgement) *before* the reply reaches the application;
//! * AAAA gets NODATA (the tunnel carries no IPv6, the helper rejects it) and HTTPS/SVCB of a direct
//!   name gets NODATA (their address hints would skip the A answer we inject).
//!
//! Loop safety: the redirect only matches the virtual address `198.18.0.2`; this resolver talks to
//! the tunnel's real resolver, which is never `198.18.0.2` (the helper and
//! [`crate::wsmode::local_dns_port`] refuse that combination).
use crate::dns;
use crate::routes::{RouteIndex, Verdict};
use crate::tunshim::BypassMsg;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::JoinSet;

/// A lost datagram is asked again this soon; the socket stays, so a late first answer still counts.
const UPSTREAM_TIMEOUT_FIRST: Duration = Duration::from_millis(700);
const UPSTREAM_TIMEOUT_LAST: Duration = Duration::from_millis(3300);
const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(2500);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const DIRECT_ACK_TIMEOUT: Duration = Duration::from_millis(150);
const DIRECT_RECENT_TTL: Duration = Duration::from_secs(30);
const DIRECT_CACHE_MAX: usize = 4096;
const UPSTREAM_TRIES: usize = 2;
const MAX_INFLIGHT: usize = 256;

#[derive(Debug, Default)]
pub struct LocalDnsStats {
    pub dns_answered: AtomicU64,
    pub ads_blocked: AtomicU64,
    pub forwarded: AtomicU64,
    pub blocked: AtomicU64,
    pub aaaa_suppressed: AtomicU64,
    pub cache_hits: AtomicU64,
    pub failed: AtomicU64,
}

/// Backwards-compatible alias for [`LocalDnsStats`].
pub type ResolverStats = LocalDnsStats;

#[derive(Clone)]
enum FlightOutcome {
    Answered(Vec<u8>),
    Blocked(Vec<u8>),
    Failed,
}

type FlightKey = (String, u16, u16);
type FlightTx = watch::Sender<Option<FlightOutcome>>;
type FlightRx = watch::Receiver<Option<FlightOutcome>>;
type FlightMap = Mutex<HashMap<FlightKey, FlightRx>>;

struct FlightGuard<'a> {
    map: &'a FlightMap,
    key: FlightKey,
    tx: Option<FlightTx>,
}

impl<'a> FlightGuard<'a> {
    fn finish(mut self, outcome: FlightOutcome) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(outcome));
        }
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(FlightOutcome::Failed));
        }
    }
}

pub struct LocalResolver {
    routes: Arc<RouteIndex>,
    /// The resolver inside the tunnel.
    upstream: SocketAddr,
    cache: dns::Cache,
    bypass_tx: Option<UnboundedSender<BypassMsg>>,
    notified_direct: Mutex<HashMap<Ipv4Addr, Instant>>,
    inflight: FlightMap,
    pub stats: Arc<LocalDnsStats>,
}

impl LocalResolver {
    pub fn new(
        routes: Arc<RouteIndex>,
        upstream: SocketAddr,
        bypass_tx: Option<UnboundedSender<BypassMsg>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            routes,
            upstream,
            cache: dns::Cache::default(),
            bypass_tx,
            notified_direct: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            stats: Arc::new(LocalDnsStats::default()),
        })
    }

    pub fn stats(&self) -> Arc<LocalDnsStats> {
        self.stats.clone()
    }

    /// Feed the kernel set from a (checked) answer.
    /// Waits up to 150 ms for acknowledgement on new entries; on cache hits where every IP was
    /// already acknowledged recently, sends a non-blocking refresh without stalling.
    async fn note_direct(&self, name: &str, answer: &[u8], cache_hit: bool) {
        let Some(tx) = &self.bypass_tx else { return };
        let ips: Vec<Ipv4Addr> = self.routes.direct_ips(
            name,
            &dns::answer_cnames(answer),
            &dns::answer_ipv4s(answer),
        );
        if ips.is_empty() {
            return;
        }
        let now = Instant::now();
        let all_recent = cache_hit && {
            let g = self
                .notified_direct
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            ips.iter().all(|ip| {
                g.get(ip)
                    .is_some_and(|at| now.duration_since(*at) < DIRECT_RECENT_TTL)
            })
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        if tx.send((ips.clone(), ack_tx)).is_err() {
            return;
        }
        if all_recent {
            return;
        }
        let _ = tokio::time::timeout(DIRECT_ACK_TIMEOUT, ack_rx).await;
        let mut g = self
            .notified_direct
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if g.len() >= DIRECT_CACHE_MAX {
            g.retain(|_, at| now.duration_since(*at) < DIRECT_RECENT_TTL);
            if g.len() >= DIRECT_CACHE_MAX {
                g.clear();
            }
        }
        for ip in ips {
            g.insert(ip, now);
        }
    }

    fn patch_id(mut pkt: Vec<u8>, id: [u8; 2]) -> Option<Vec<u8>> {
        if pkt.len() < 12 {
            return None;
        }
        pkt[0] = id[0];
        pkt[1] = id[1];
        Some(pkt)
    }

    /// Answer one query. `None` only for packets that are not DNS queries at all.
    pub async fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = dns::parse_question(query)?;
        let verdict = self.routes.judge_host(&q.name);
        if verdict == Verdict::Block {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            self.stats.ads_blocked.fetch_add(1, Ordering::Relaxed);
            return dns::nxdomain(query);
        }
        if q.qtype == dns::TYPE_AAAA
            || (verdict == Verdict::Direct
                && (q.qtype == dns::TYPE_HTTPS || q.qtype == dns::TYPE_SVCB))
        {
            self.stats.aaaa_suppressed.fetch_add(1, Ordering::Relaxed);
            return dns::nodata(query);
        }
        let id = [query[0], query[1]];
        if let Some(hit) = self.cache.get_q(&q.name, q.qtype, q.qclass, id) {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            self.stats.dns_answered.fetch_add(1, Ordering::Relaxed);
            if q.qtype == dns::TYPE_A {
                self.note_direct(&q.name, &hit, true).await;
            }
            return Some(hit);
        }

        let key = (q.name.clone(), q.qtype, q.qclass);
        enum Flight {
            Leader(FlightTx),
            Follower(FlightRx),
        }
        let flight = {
            let mut g = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = g.get(&key) {
                Flight::Follower(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                g.insert(key.clone(), rx);
                Flight::Leader(tx)
            }
        };
        let tx = match flight {
            Flight::Follower(mut rx) => loop {
                if let Some(outcome) = rx.borrow().clone() {
                    return match outcome {
                        FlightOutcome::Answered(ans) => {
                            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                            self.stats.dns_answered.fetch_add(1, Ordering::Relaxed);
                            Self::patch_id(ans, id).or_else(|| dns::servfail(query))
                        }
                        FlightOutcome::Blocked(nx) => {
                            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                            self.stats.ads_blocked.fetch_add(1, Ordering::Relaxed);
                            Self::patch_id(nx, id).or_else(|| dns::nxdomain(query))
                        }
                        FlightOutcome::Failed => {
                            self.stats.failed.fetch_add(1, Ordering::Relaxed);
                            dns::servfail(query)
                        }
                    };
                }
                if rx.changed().await.is_err() {
                    self.stats.failed.fetch_add(1, Ordering::Relaxed);
                    return dns::servfail(query);
                }
            },
            Flight::Leader(tx) => tx,
        };
        let guard = FlightGuard {
            map: &self.inflight,
            key,
            tx: Some(tx),
        };

        let Some(ans) = self.forward(query).await else {
            self.stats.failed.fetch_add(1, Ordering::Relaxed);
            guard.finish(FlightOutcome::Failed);
            return dns::servfail(query);
        };
        // a tracker hiding behind a first-party CNAME
        if self.routes.blocked_alias(&dns::answer_cnames(&ans)) {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            self.stats.ads_blocked.fetch_add(1, Ordering::Relaxed);
            let nx = dns::nxdomain(query)?;
            guard.finish(FlightOutcome::Blocked(nx.clone()));
            return Some(nx);
        }
        self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
        self.stats.dns_answered.fetch_add(1, Ordering::Relaxed);
        self.cache.put_q(&q.name, q.qtype, q.qclass, &ans);
        if q.qtype == dns::TYPE_A {
            self.note_direct(&q.name, &ans, false).await;
        }
        guard.finish(FlightOutcome::Answered(ans.clone()));
        Some(ans)
    }

    /// UDP to the tunnel's resolver, TCP if the answer is truncated.
    async fn forward(&self, query: &[u8]) -> Option<Vec<u8>> {
        let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
        sock.connect(self.upstream).await.ok()?;
        let mut buf = vec![0u8; 4096];
        for attempt in 0..UPSTREAM_TRIES {
            if sock.send(query).await.is_err() {
                return None;
            }
            let wait = if attempt == 0 {
                UPSTREAM_TIMEOUT_FIRST
            } else {
                UPSTREAM_TIMEOUT_LAST
            };
            let got = tokio::time::timeout(wait, async {
                loop {
                    let n = sock.recv(&mut buf).await.ok()?;
                    // only the answer to *this* query (id + QR bit)
                    if dns::reply_matches(query, &buf[..n]) {
                        return Some(n);
                    }
                }
            })
            .await;
            if let Ok(Some(n)) = got {
                let ans = buf[..n].to_vec();
                if ans[2] & 0x02 != 0 {
                    // TC: ask again over TCP (still inside the tunnel)
                    if let Some(full) = self.forward_tcp(query).await {
                        return Some(full);
                    }
                }
                return Some(ans);
            }
        }
        None
    }

    async fn forward_tcp(&self, query: &[u8]) -> Option<Vec<u8>> {
        let mut s = tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(self.upstream))
            .await
            .ok()?
            .ok()?;
        let ans = tokio::time::timeout(UPSTREAM_TIMEOUT * 2, dns::tcp_exchange(&mut s, query))
            .await
            .ok()?
            .ok()?;
        dns::reply_matches(query, &ans).then_some(ans)
    }
}

/// Bind UDP and TCP on `addr` (port 0 = any) and serve until `stop` fires or its sender is dropped.
/// Returns the address that was bound. Both sockets share the port, which is what the helper's
/// `redirect` needs.
pub async fn serve(
    resolver: Arc<LocalResolver>,
    addr: SocketAddr,
    stop: watch::Receiver<bool>,
) -> std::io::Result<SocketAddr> {
    let (bound, _) = serve_with_stats(resolver, addr, stop).await?;
    Ok(bound)
}

/// Same as [`serve`], also returning the shared [`LocalDnsStats`] handle.
pub async fn serve_with_stats(
    resolver: Arc<LocalResolver>,
    addr: SocketAddr,
    stop: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, Arc<LocalDnsStats>)> {
    // a previous session on the same port may still be shutting down
    let mut udp = UdpSocket::bind(addr).await;
    for _ in 0..10 {
        if udp.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        udp = UdpSocket::bind(addr).await;
    }
    let udp = Arc::new(udp?);
    let bound = udp.local_addr()?;
    let tcp = TcpListener::bind(bound).await?;
    let gate = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let stats = resolver.stats();

    {
        let (r, udp, gate, mut stop) = (resolver.clone(), udp.clone(), gate.clone(), stop.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut tasks = JoinSet::new();
            let loopback_only = bound.ip().is_loopback();
            loop {
                tokio::select! {
                    _ = stopped(&mut stop) => {
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        return;
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    got = udp.recv_from(&mut buf) => {
                        let Ok((n, from)) = got else { continue };
                        if loopback_only && !from.ip().is_loopback() {
                            continue;
                        }
                        let Ok(permit) = gate.clone().try_acquire_owned() else { continue };
                        let query = buf[..n].to_vec();
                        let (r, udp) = (r.clone(), udp.clone());
                        tasks.spawn(async move {
                            if let Some(ans) = r.answer(&query).await {
                                let _ = udp.send_to(&dns::shrink_for_udp(&ans), from).await;
                            }
                            drop(permit);
                        });
                    }
                }
            }
        });
    }
    {
        let mut stop = stop;
        tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = stopped(&mut stop) => {
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        return;
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    got = tcp.accept() => {
                        let Ok((s, _)) = got else {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let (r, gate, stop) = (resolver.clone(), gate.clone(), stop.clone());
                        tasks.spawn(serve_tcp(s, r, gate, stop));
                    }
                }
            }
        });
    }
    Ok((bound, stats))
}

/// Resolves when the stop flag turns true or the sender is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

async fn serve_tcp(
    mut s: TcpStream,
    r: Arc<LocalResolver>,
    gate: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let len = tokio::select! {
            _ = stopped(&mut stop) => return,
            l = tokio::time::timeout(TCP_IO_TIMEOUT, s.read_u16()) => match l {
                Ok(Ok(n)) => n as usize,
                _ => return,
            },
        };
        if !(12..=4096).contains(&len) {
            return;
        }
        let mut q = vec![0u8; len];
        let read_ok = tokio::select! {
            _ = stopped(&mut stop) => return,
            res = tokio::time::timeout(TCP_IO_TIMEOUT, s.read_exact(&mut q)) => {
                matches!(res, Ok(Ok(_)))
            }
        };
        if !read_ok {
            return;
        }
        let Ok(_permit) = gate.clone().acquire_owned().await else {
            return;
        };
        let Some(ans) = r.answer(&q).await else {
            return;
        };
        let mut out = Vec::with_capacity(ans.len() + 2);
        out.extend_from_slice(&(ans.len() as u16).to_be_bytes());
        out.extend_from_slice(&ans);
        let write_ok = tokio::select! {
            _ = stopped(&mut stop) => return,
            res = tokio::time::timeout(TCP_IO_TIMEOUT, s.write_all(&out)) => {
                matches!(res, Ok(Ok(())))
            }
        };
        if !write_ok {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{build_query, TYPE_A, TYPE_AAAA, TYPE_HTTPS};
    use tokio::sync::mpsc::unbounded_channel;

    type Seen = Arc<std::sync::Mutex<Vec<Ipv4Addr>>>;

    /// A fake tunnel resolver: answers every query with `ips` (after an optional CNAME) and
    /// counts how many queries reached it.
    struct Fake {
        addr: SocketAddr,
        hits: Arc<AtomicU64>,
    }

    fn reply(query: &[u8], cname: Option<&str>, ips: &[[u8; 4]]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        let n = ips.len() + usize::from(cname.is_some());
        r[6..8].copy_from_slice(&(n as u16).to_be_bytes());
        if let Some(c) = cname {
            let mut name = vec![];
            for l in c.split('.') {
                name.push(l.len() as u8);
                name.extend_from_slice(l.as_bytes());
            }
            name.push(0);
            r.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, name.len() as u8]);
            r.extend_from_slice(&name);
        }
        for ip in ips {
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(ip);
        }
        r
    }

    async fn fake(cname: Option<&'static str>, ips: Vec<[u8; 4]>) -> Fake {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut b).await {
                h.fetch_add(1, Ordering::Relaxed);
                let _ = sock.send_to(&reply(&b[..n], cname, &ips), from).await;
            }
        });
        Fake { addr, hits }
    }

    /// Everything the resolver pushed towards `@dyn_bypass4` (acknowledging each message).
    fn collector() -> (UnboundedSender<BypassMsg>, Seen) {
        let (tx, mut rx) = unbounded_channel::<BypassMsg>();
        let seen: Seen = Arc::new(std::sync::Mutex::new(vec![]));
        let s = seen.clone();
        tokio::spawn(async move {
            while let Some((ips, ack)) = rx.recv().await {
                s.lock().unwrap().extend(ips);
                let _ = ack.send(());
            }
        });
        (tx, seen)
    }

    fn index(iran: bool, ads: bool) -> RouteIndex {
        let mut r = RouteIndex::load(iran, ads);
        r.user_block = crate::routes::DomainSet::parse("blocked.example.net");
        r
    }

    fn resolver(routes: RouteIndex, up: SocketAddr) -> (Arc<LocalResolver>, Seen) {
        let (tx, seen) = collector();
        (LocalResolver::new(Arc::new(routes), up, Some(tx)), seen)
    }

    fn rcode(a: &[u8]) -> u8 {
        a[3] & 0x0F
    }

    #[tokio::test]
    async fn ads_and_blocked_domains_get_nxdomain_without_leaving_the_machine() {
        let up = fake(None, vec![[93, 184, 216, 34]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        let ads = crate::routes::DomainSet::parse(include_str!(
            "../../../assets/routing/ads_domains.txt"
        ));
        let some_ad = [
            "doubleclick.net",
            "googleadservices.com",
            "adservice.google.com",
        ]
        .into_iter()
        .find(|d| ads.matches(d))
        .expect("the ad list covers a well-known ad domain");
        for name in [some_ad, "tracker.blocked.example.net"] {
            let ans = r.answer(&build_query(1, name, TYPE_A)).await.unwrap();
            assert_eq!(rcode(&ans), 3, "{name}");
            assert_eq!(&ans[6..8], &[0, 0], "no answers");
        }
        // blocked for every type, not only A
        let ans = r
            .answer(&build_query(2, "blocked.example.net", TYPE_AAAA))
            .await
            .unwrap();
        assert_eq!(rcode(&ans), 3);
        assert_eq!(up.hits.load(Ordering::Relaxed), 0, "nothing was forwarded");
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(r.stats.blocked.load(Ordering::Relaxed), 3);
        // ad blocking off: the ad name is an ordinary name again
        let (r2, _) = resolver(index(true, false), up.addr);
        let ans = r2.answer(&build_query(3, some_ad, TYPE_A)).await.unwrap();
        assert_eq!(rcode(&ans), 0);
        assert_eq!(up.hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn iranian_domain_behind_a_cdn_is_injected_into_the_direct_set() {
        // Cloudflare-looking addresses: only the NAME says "Iranian"
        let up = fake(None, vec![[104, 21, 5, 6], [172, 67, 8, 9]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        let ans = r
            .answer(&build_query(7, "www.digikala.com", TYPE_A))
            .await
            .unwrap();
        assert_eq!(rcode(&ans), 0);
        assert_eq!(&ans[0..2], &[0, 7], "the client's id is kept");
        let got = seen.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![Ipv4Addr::new(104, 21, 5, 6), Ipv4Addr::new(172, 67, 8, 9)]
        );
        // a foreign name on the same addresses stays in the tunnel
        let before = seen.lock().unwrap().len();
        r.answer(&build_query(8, "example.org", TYPE_A))
            .await
            .unwrap();
        assert_eq!(seen.lock().unwrap().len(), before);
    }

    #[tokio::test]
    async fn unknown_domain_resolving_into_iran_cidr_is_direct() {
        let up = fake(None, vec![[5, 22, 0, 9], [93, 184, 216, 34]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        r.answer(&build_query(9, "never-heard-of-it.example.com", TYPE_A))
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![Ipv4Addr::new(5, 22, 0, 9)]);
    }

    #[tokio::test]
    async fn split_direct_domains_are_injected_even_with_iran_bypass_off() {
        let up = fake(None, vec![[203, 0, 113, 7]]).await;
        let mut routes = index(false, false);
        routes.user_direct = crate::routes::DomainSet::parse("office.example.net");
        let (r, seen) = resolver(routes, up.addr);
        r.answer(&build_query(1, "vpn.office.example.net", TYPE_A))
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![Ipv4Addr::new(203, 0, 113, 7)]);
        // and an Iranian name is NOT direct while the toggle is off
        r.answer(&build_query(2, "digikala.com", TYPE_A))
            .await
            .unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cname_to_an_iranian_name_and_cname_cloaked_trackers() {
        let up = fake(Some("edge.arvancloud.com"), vec![[185, 1, 2, 3]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        r.answer(&build_query(1, "shop.example.org", TYPE_A))
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![Ipv4Addr::new(185, 1, 2, 3)]);

        let up = fake(Some("collect.blocked.example.net"), vec![[203, 0, 113, 9]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        let ans = r
            .answer(&build_query(2, "metrics.example.org", TYPE_A))
            .await
            .unwrap();
        assert_eq!(rcode(&ans), 3, "the alias is blocked, so is the name");
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn aaaa_and_https_records_of_direct_names_get_nodata() {
        let up = fake(None, vec![[1, 2, 3, 4]]).await;
        let (r, _) = resolver(index(true, true), up.addr);
        let a = r
            .answer(&build_query(1, "example.org", TYPE_AAAA))
            .await
            .unwrap();
        assert_eq!((rcode(&a), &a[6..8]), (0, &[0u8, 0][..]));
        let h = r
            .answer(&build_query(2, "torob.com", TYPE_HTTPS))
            .await
            .unwrap();
        assert_eq!((rcode(&h), &h[6..8]), (0, &[0u8, 0][..]));
        assert_eq!(up.hits.load(Ordering::Relaxed), 0);
        // HTTPS of a foreign name is forwarded untouched
        r.answer(&build_query(3, "example.org", TYPE_HTTPS))
            .await
            .unwrap();
        assert_eq!(up.hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn answers_are_cached_and_a_dead_upstream_is_servfail() {
        let up = fake(None, vec![[5, 22, 0, 9]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        r.answer(&build_query(1, "cached.example.com", TYPE_A))
            .await
            .unwrap();
        r.answer(&build_query(2, "cached.example.com", TYPE_A))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(up.hits.load(Ordering::Relaxed), 1);
        assert_eq!(r.stats.cache_hits.load(Ordering::Relaxed), 1);
        assert_eq!(r.stats.dns_answered.load(Ordering::Relaxed), 2);
        assert_eq!(
            seen.lock().unwrap().len(),
            2,
            "a cache hit still refreshes the set without stalling"
        );

        // nothing listens there: the ICMP refusal makes the failure immediate
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let (r, _) = resolver(index(true, true), dead_addr);
        let ans = r
            .answer(&build_query(3, "x.example.com", TYPE_A))
            .await
            .unwrap();
        assert_eq!(rcode(&ans), 2, "SERVFAIL");
        assert_eq!(r.stats.failed.load(Ordering::Relaxed), 1);
        assert!(
            r.answer(&[1, 2, 3]).await.is_none(),
            "garbage is not answered"
        );
    }

    #[tokio::test]
    async fn serves_udp_and_tcp_on_one_port_and_stops() {
        let up = fake(None, vec![[5, 22, 0, 9]]).await;
        let (r, seen) = resolver(index(true, true), up.addr);
        let (stop_tx, stop_rx) = watch::channel(false);
        let bound = serve(r, "127.0.0.1:0".parse().unwrap(), stop_rx)
            .await
            .unwrap();

        // UDP
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(&build_query(0x1234, "site.example.com", TYPE_A), bound)
            .await
            .unwrap();
        let mut b = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), c.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b[0..2], &[0x12, 0x34]);
        assert_eq!(dns::answer_ipv4s(&b[..n]), vec![Ipv4Addr::new(5, 22, 0, 9)]);
        // the address was already in the kernel set when the reply arrived
        assert_eq!(seen.lock().unwrap().len(), 1);

        // TCP, with the blocked name
        let mut t = TcpStream::connect(bound).await.unwrap();
        let ans = dns::tcp_exchange(&mut t, &build_query(5, "x.blocked.example.net", TYPE_A))
            .await
            .unwrap();
        assert_eq!(rcode(&ans), 3);

        // stopping releases the port
        stop_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(UdpSocket::bind(bound).await.is_ok());
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_queries() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut b).await {
                h.fetch_add(1, Ordering::Relaxed);
                let q = b[..n].to_vec();
                let sock = sock.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let _ = sock
                        .send_to(&reply(&q, None, &[[93, 184, 216, 34]]), from)
                        .await;
                });
            }
        });
        let (r, _) = resolver(index(true, true), addr);
        let q1 = build_query(10, "coalesce.example.com", TYPE_A);
        let q2 = build_query(11, "coalesce.example.com", TYPE_A);
        let q3 = build_query(12, "coalesce.example.com", TYPE_A);
        let (a, b, c) = tokio::join!(r.answer(&q1), r.answer(&q2), r.answer(&q3));
        assert_eq!(&a.unwrap()[0..2], &10u16.to_be_bytes());
        assert_eq!(&b.unwrap()[0..2], &11u16.to_be_bytes());
        assert_eq!(&c.unwrap()[0..2], &12u16.to_be_bytes());
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn oversized_udp_answers_keep_question_with_tc() {
        let q = build_query(0x5566, "big.example.com", TYPE_A);
        let mut big = q.clone();
        big[2] = 0x81;
        big[7] = 9;
        big.resize(2000, 0);
        let t = dns::shrink_for_udp(&big);
        assert_eq!(t.len(), q.len());
        assert_eq!(t[2] & 0x02, 0x02);
        assert_eq!(&t[4..6], &[0, 1]);
        assert_eq!(&t[6..12], &[0u8; 6]);
        assert_eq!(dns::parse_question(&t).unwrap().name, "big.example.com");
        assert_eq!(dns::shrink_for_udp(&[1u8; 100]).len(), 100);
    }
}

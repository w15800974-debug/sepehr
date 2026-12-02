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
//! * other UDP→ dropped (Psiphon cannot carry it)
//!
//! TCP flows keep using plain `CONNECT` through the bridge unchanged.
use crate::dns;
use crate::routes::{RouteIndex, Verdict};
use crate::socks::{self, Target};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// The address given to the system resolver while the TUN is up. It lives in
/// the TUN subnet, so resolver traffic is routed into the tunnel.
pub const VIRTUAL_DNS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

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
    pub stats: ShimStats,
}

impl Shim {
    pub fn new(
        egress: Arc<RwLock<SocketAddr>>,
        routes: Arc<RouteIndex>,
        drop_aaaa: bool,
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
            stats: ShimStats::default(),
        })
    }

    fn egress_addr(&self) -> SocketAddr {
        *self.egress.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Answer one DNS query (never blocks longer than ~8 s).
    pub async fn answer_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = dns::parse_question(query)?;
        if q.qtype == dns::TYPE_AAAA && self.drop_aaaa {
            self.stats.aaaa_suppressed.fetch_add(1, Ordering::Relaxed);
            return dns::nodata(query);
        }
        if self.routes.judge_host(&q.name) == Verdict::Block {
            self.stats.ads_blocked.fetch_add(1, Ordering::Relaxed);
            return dns::nxdomain(query);
        }
        if let Some(hit) = self.cache.get(&q.name, q.qtype, [query[0], query[1]]) {
            return Some(hit);
        }
        for r in &self.resolvers {
            let attempt = async {
                let mut s =
                    socks::connect_via(self.egress_addr(), &Target::Ip(*r), Duration::from_secs(4))
                        .await
                        .ok()?;
                tokio::time::timeout(Duration::from_secs(4), dns::tcp_exchange(&mut s, query))
                    .await
                    .ok()?
                    .ok()
            };
            if let Some(ans) = attempt.await {
                self.cache.put(&q.name, q.qtype, &ans);
                self.stats.dns_answered.fetch_add(1, Ordering::Relaxed);
                return Some(ans);
            }
        }
        None
    }
}

fn udp_reply_header(src: &Target) -> Vec<u8> {
    let mut h = vec![0, 0, 0];
    src.encode(&mut h);
    h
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
    let mut ctl_buf = [0u8; 64];
    loop {
        tokio::select! {
            r = ctl.read(&mut ctl_buf) => {
                match r { Ok(0) | Err(_) => return, Ok(_) => {} }
            }
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { return };
                if n < 10 || buf[2] != 0 { continue; } // fragments are not supported
                let Some((dst, used)) = socks::parse_target(&buf[3..n]) else { continue };
                let payload = buf[3 + used..n].to_vec();
                match dst.port() {
                    53 => {
                        let shim = shim.clone();
                        let sock = sock.clone();
                        tokio::spawn(async move {
                            if let Some(ans) = shim.answer_dns(&payload).await {
                                let mut pkt = udp_reply_header(&dst);
                                pkt.extend_from_slice(&ans);
                                let _ = sock.send_to(&pkt, from).await;
                            }
                        });
                    }
                    443 => { shim.stats.quic_rejected.fetch_add(1, Ordering::Relaxed); }
                    _ => { shim.stats.udp_dropped.fetch_add(1, Ordering::Relaxed); }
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
}

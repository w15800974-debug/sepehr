//! Upstream DNS-over-TCP through the tunnel's SOCKS5 hops, tuned for long paths.
//!
//! * **Connection reuse** (RFC 7766): a lookup on a fresh stream costs two tunnel round trips
//!   (SOCKS5 CONNECT, then the query), on a kept one a single round trip.
//! * **Hedging**: when a route has not answered after [`HEDGE_DELAY`] the next one is started
//!   alongside it and the first valid answer wins, so a lost stream or a slow resolver no longer
//!   costs whole timeouts one after the other.
//!
//! Nothing here can leak: every byte goes to a resolver through a SOCKS5 hop of the tunnel, and a
//! kept connection is only reused for the very same (hop, resolver) pair.
use crate::dns;
use crate::socks::{self, Target};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// Above the two round trips of a cold lookup on a slow path, well below a timeout.
pub const HEDGE_DELAY: Duration = Duration::from_millis(900);
/// Public resolvers close idle DNS connections after about this long.
const IDLE_TTL: Duration = Duration::from_secs(10);
const IDLE_PER_ROUTE: usize = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);
const EXCHANGE_TIMEOUT: Duration = Duration::from_millis(2500);

/// `(SOCKS5 hop, resolver)`.
pub type Route = (SocketAddr, SocketAddr);

type Idle = HashMap<Route, Vec<(TcpStream, Instant)>>;

/// Idle DNS connections, at most [`IDLE_PER_ROUTE`] per route.
#[derive(Default)]
pub struct Pool {
    idle: Mutex<Idle>,
}

/// An idle stream with nothing to read is still open; EOF, an error or stray bytes are not.
fn still_open(s: &TcpStream) -> bool {
    let mut b = [0u8; 1];
    matches!(s.try_read(&mut b), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

impl Pool {
    fn take(&self, route: &Route) -> Option<TcpStream> {
        let mut g = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = g.get_mut(route)?;
        while let Some((s, since)) = list.pop() {
            if since.elapsed() < IDLE_TTL && still_open(&s) {
                return Some(s);
            }
        }
        None
    }

    fn put(&self, route: Route, s: TcpStream) {
        let mut g = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        // old ones go now, also those of hops that no longer exist (port or mode change)
        g.retain(|_, list| {
            list.retain(|(_, since)| since.elapsed() < IDLE_TTL);
            !list.is_empty()
        });
        let list = g.entry(route).or_default();
        if list.len() < IDLE_PER_ROUTE {
            list.push((s, Instant::now()));
        }
    }

    async fn on_stream(mut s: TcpStream, query: &[u8]) -> Option<(TcpStream, Vec<u8>)> {
        let a = tokio::time::timeout(EXCHANGE_TIMEOUT, dns::tcp_exchange(&mut s, query))
            .await
            .ok()?
            .ok()?;
        dns::reply_matches(query, &a).then_some((s, a))
    }

    async fn exchange(&self, route: Route, query: &[u8]) -> Option<Vec<u8>> {
        if let Some(s) = self.take(&route) {
            if let Some((s, a)) = Self::on_stream(s, query).await {
                self.put(route, s);
                return Some(a);
            }
            // closed under our feet: one fresh connection
        }
        let (hop, resolver) = route;
        let s = socks::connect_via(hop, &Target::Ip(resolver), CONNECT_TIMEOUT)
            .await
            .ok()?;
        let (s, a) = Self::on_stream(s, query).await?;
        self.put(route, s);
        Some(a)
    }
}

/// Ask the routes, best first: the next one starts when the previous failed, or has been silent
/// for `hedge`. The first answer that matches the query wins; the others are dropped.
pub async fn resolve(
    pool: &Arc<Pool>,
    routes: &[Route],
    query: &[u8],
    hedge: Duration,
) -> Option<Vec<u8>> {
    let query: Arc<[u8]> = query.into();
    // a single route is still worth a second, independent attempt
    let again = (routes.len() == 1).then(|| routes[0]);
    let mut next = routes.iter().copied().chain(again).peekable();
    // dropping the set aborts the losers
    let mut running = JoinSet::new();
    let mut start = true;
    loop {
        if start || running.is_empty() {
            if let Some(route) = next.next() {
                let (pool, query) = (pool.clone(), query.clone());
                running.spawn(async move { pool.exchange(route, &query).await });
            }
        }
        if running.is_empty() {
            return None;
        }
        let more = next.peek().is_some();
        start = tokio::select! {
            done = running.join_next() => {
                if let Some(Ok(Some(a))) = done {
                    return Some(a);
                }
                true
            }
            _ = tokio::time::sleep(hedge), if more => true,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A SOCKS5 hop that is its own resolver: answers every DNS query on a stream after
    /// `delay`, and counts the streams. `one_shot` closes a stream after its first answer.
    async fn hop(delay: Duration, one_shot: bool) -> (SocketAddr, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let streams = Arc::new(AtomicUsize::new(0));
        let n = streams.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                n.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    s.read_exact(&mut g).await.ok()?;
                    s.write_all(&[5, 0]).await.ok()?;
                    let mut req = [0u8; 10];
                    s.read_exact(&mut req).await.ok()?;
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    loop {
                        let len = s.read_u16().await.ok()?;
                        let mut q = vec![0u8; len as usize];
                        s.read_exact(&mut q).await.ok()?;
                        tokio::time::sleep(delay).await;
                        q[2] |= 0x80;
                        s.write_u16(len).await.ok()?;
                        s.write_all(&q).await.ok()?;
                        if one_shot {
                            return Some(());
                        }
                    }
                });
            }
        });
        (addr, streams)
    }

    fn query(id: u16) -> Vec<u8> {
        dns::build_query(id, "example.com", dns::TYPE_A)
    }

    const RESOLVER: ([u8; 4], u16) = ([1, 1, 1, 1], 53);

    #[tokio::test]
    async fn lookups_share_one_connection() {
        let (h, streams) = hop(Duration::ZERO, false).await;
        let pool = Arc::new(Pool::default());
        let routes = [(h, RESOLVER.into())];
        for id in 1..=5 {
            let a = resolve(&pool, &routes, &query(id), HEDGE_DELAY)
                .await
                .unwrap();
            assert_eq!(a[..2], id.to_be_bytes());
        }
        assert_eq!(streams.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_connection_the_resolver_closed_is_replaced() {
        let (h, streams) = hop(Duration::ZERO, true).await;
        let pool = Arc::new(Pool::default());
        let routes = [(h, RESOLVER.into())];
        for id in 1..=3 {
            let t = Instant::now();
            assert!(resolve(&pool, &routes, &query(id), HEDGE_DELAY)
                .await
                .is_some());
            assert!(t.elapsed() < HEDGE_DELAY, "{:?}", t.elapsed());
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(streams.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_silent_route_is_overtaken_and_a_dead_one_skipped_at_once() {
        let (slow, _) = hop(Duration::from_secs(30), false).await;
        let (fast, _) = hop(Duration::ZERO, false).await;
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let pool = Arc::new(Pool::default());
        let hedge = Duration::from_millis(200);

        let t = Instant::now();
        let routes = [(slow, RESOLVER.into()), (fast, RESOLVER.into())];
        assert!(resolve(&pool, &routes, &query(1), hedge).await.is_some());
        assert!(t.elapsed() >= hedge && t.elapsed() < Duration::from_secs(2));

        let t = Instant::now();
        let routes = [(dead, RESOLVER.into()), (fast, RESOLVER.into())];
        let long = Duration::from_secs(5);
        assert!(resolve(&pool, &routes, &query(2), long).await.is_some());
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());

        let routes = [(dead, RESOLVER.into())];
        assert!(resolve(&pool, &routes, &query(3), hedge).await.is_none());
    }
}

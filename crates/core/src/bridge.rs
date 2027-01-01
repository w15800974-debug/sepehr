//! The local bridge: one port that speaks **both** HTTP (CONNECT / absolute-form)
//! and SOCKS5 (first byte `0x05` selects SOCKS), in front of the chain.
//!
//! * smart routes: ad block + Iran bypass + the three lanes (Direct / Aether / Clean-IP, v0.6.0)
//!   are decided here, before Psiphon or Windscribe see anything
//! * optional LAN sharing with username/password (never open without a password)
//! * counts bytes for the live status card and feeds the adaptive uplink limiter
//! * reports SOCKS5 reply codes of stage 2 to [`psiphon::Health`]
//! * SOCKS5 UDP ASSOCIATE is served by [`tunshim`] when TUN mode asks for it
use crate::psiphon::Health;
use crate::routes::{Lane, RouteIndex};
use crate::socks::{self, SocksError, Target};
use crate::tunshim::{self, Shim};
use crate::uplink::Uplink;
use base64::Engine as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_CONNS: usize = 512;
const AETHER_FAIL_THRESHOLD: u32 = 2;
const AETHER_COOLDOWN_MS: u64 = 20_000;

#[derive(Debug, Default)]
pub struct Stats {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    pub conns: AtomicU64,
    pub active: AtomicU64,
    pub blocked: AtomicU64,
    pub direct: AtomicU64,
    /// v0.6.0: connections that took the Aether lane / the Clean-IP lane (egress).
    pub via_aether: AtomicU64,
    pub via_clean: AtomicU64,
}

pub struct BridgeConfig {
    pub listen: SocketAddr,
    /// Where proxied traffic goes (stage 2 in chain mode, stage 1 otherwise).
    pub egress: Arc<RwLock<SocketAddr>>,
    /// v0.6.0: Aether's own SOCKS5, the fast lane, **only when a second engine runs** (Aether +
    /// Psiphon / Windscribe). `None` = one engine: the Aether verdicts use `egress` as well.
    pub aether: Arc<RwLock<Option<SocketAddr>>>,
    pub routes: Arc<RouteIndex>,
    /// Required (user, password) — mandatory when `listen` is not loopback.
    pub auth: Option<(String, String)>,
    pub shim: Option<Arc<Shim>>,
    pub uplink: Arc<Uplink>,
    pub stats: Arc<Stats>,
    pub health: Option<Arc<Health>>,
}

pub struct BridgeHandle {
    pub addr: SocketAddr,
    stop: tokio::sync::watch::Sender<bool>,
    stats: Arc<Stats>,
}

impl BridgeHandle {
    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
    /// The counters this bridge feeds (shared with its [`BridgeConfig`]).
    pub fn stats(&self) -> &Arc<Stats> {
        &self.stats
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Ctx {
    cfg: BridgeConfig,
    /// v0.5.5: no upstream proxy; what would go to the egress connects directly instead (the kernel
    /// tunnel of Windscribe-alone mode carries it out). Ads stay blocked, LAN guests stay out of the LAN.
    direct: bool,
    gate: Arc<Semaphore>,
    started: Instant,
    aether_fails: AtomicU32,
    /// Monotonic ms since `started` (+1; 0 = closed).
    aether_open_until_ms: AtomicU64,
}

struct ActiveGuard<'a>(&'a AtomicU64);

impl<'a> ActiveGuard<'a> {
    fn new(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Bind and serve. Refuses a non-loopback listener without a password.
pub async fn start(cfg: BridgeConfig) -> anyhow::Result<BridgeHandle> {
    start_with(cfg, false).await
}

/// A light stand-alone proxy without an upstream (v0.5.5): `cfg.egress` is not used, every connection
/// the router would send "through the tunnel" is opened directly, so it leaves through the kernel
/// tunnel (Windscribe alone on Kernel WireGuard / IKEv2, where no bridge is on the data path).
pub async fn start_direct(cfg: BridgeConfig) -> anyhow::Result<BridgeHandle> {
    start_with(cfg, true).await
}

async fn start_with(cfg: BridgeConfig, direct: bool) -> anyhow::Result<BridgeHandle> {
    if !cfg.listen.ip().is_loopback() && cfg.auth.is_none() {
        anyhow::bail!(
            "refusing to share the bridge on {} without a password",
            cfg.listen
        );
    }
    let listener = TcpListener::bind(cfg.listen).await?;
    let addr = listener.local_addr()?;
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let stats = cfg.stats.clone();
    let ctx = Arc::new(Ctx {
        cfg,
        direct,
        gate: Arc::new(Semaphore::new(MAX_CONNS)),
        started: Instant::now(),
        aether_fails: AtomicU32::new(0),
        aether_open_until_ms: AtomicU64::new(0),
    });
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => return,
                r = listener.accept() => {
                    let Ok((s, peer)) = r else {
                        // e.g. out of file descriptors: do not spin at 100% CPU
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let Ok(permit) = ctx.gate.clone().try_acquire_owned() else {
                        drop(s);
                        continue;
                    };
                    s.set_nodelay(true).ok();
                    let ctx = ctx.clone();
                    let mut stop = rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        // stopping the bridge (disconnect, sharing off) ends its connections too
                        tokio::select! {
                            _ = stop.changed() => {}
                            _ = handle(ctx, s, peer) => {}
                        }
                    });
                }
            }
        }
    });
    Ok(BridgeHandle {
        addr,
        stop: tx,
        stats,
    })
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || cgnat
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let s0 = v.segments()[0];
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s0 & 0xfe00) == 0xfc00
                || (s0 & 0xffc0) == 0xfe80
        }
    }
}

async fn handle(ctx: Arc<Ctx>, s: TcpStream, peer: SocketAddr) {
    ctx.cfg.stats.conns.fetch_add(1, Ordering::Relaxed);
    let _active = ActiveGuard::new(&ctx.cfg.stats.active);
    let mut first = [0u8; 1];
    let r = match tokio::time::timeout(Duration::from_secs(10), s.peek(&mut first)).await {
        Ok(Ok(1)) => {
            if first[0] == 0x05 {
                socks5(&ctx, s, peer).await
            } else {
                http(&ctx, s, peer).await
            }
        }
        _ => Ok(()),
    };
    let _ = r;
}

/// SOCKS5 reply codes after which the Aether lane may retry on the clean egress: Aether itself failed
/// (general failure / not allowed by the ruleset / timeout), not the destination.
fn lane_failure_is_ours(rep: u8) -> bool {
    matches!(rep, 0x01 | 0x02 | 0x06)
}

/// Decide and connect. Err(rep) is a SOCKS5 reply code.
async fn open(ctx: &Ctx, target: &Target, from_lan: bool) -> Result<TcpStream, u8> {
    // an address sent as a "domain name" (SOCKS5 ATYP 3) is still an address: the LAN guard
    // and the IP routes must see it
    let literal = match target {
        Target::Domain(d, p) => d.parse().ok().map(|ip| Target::Ip(SocketAddr::new(ip, *p))),
        Target::Ip(_) => None,
    };
    let target = literal.as_ref().unwrap_or(target);
    let routes = &ctx.cfg.routes;
    let verdict = match target {
        Target::Domain(d, _) => routes.judge_host(d),
        Target::Ip(a) => routes.judge_ip(a.ip()),
    };
    let aether = *ctx.cfg.aether.read().unwrap_or_else(|e| e.into_inner());
    let mut lane = routes.lane_for(verdict, aether.is_some());
    // Private destinations connect directly, but never on behalf of LAN guests (SSRF).
    if let Target::Ip(a) = target {
        if is_private(a.ip()) {
            if from_lan {
                return Err(0x02);
            }
            lane = Lane::Direct;
        }
    }
    if ctx.direct && matches!(lane, Lane::Clean | Lane::Aether) {
        lane = Lane::Direct;
    }
    match lane {
        Lane::Block => {
            ctx.cfg.stats.blocked.fetch_add(1, Ordering::Relaxed);
            Err(0x02)
        }
        Lane::Direct => {
            ctx.cfg.stats.direct.fetch_add(1, Ordering::Relaxed);
            let addr = match target {
                Target::Ip(a) => *a,
                Target::Domain(d, p) => {
                    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((d.as_str(), *p))
                        .await
                        .map_err(|_| 0x04u8)?
                        .collect();
                    // a name that resolves into the LAN must not let a guest reach it (DNS rebinding)
                    if from_lan && addrs.iter().any(|a| is_private(a.ip())) {
                        return Err(0x02);
                    }
                    addrs
                        .iter()
                        .copied()
                        .find(|a| a.is_ipv4())
                        .or_else(|| addrs.first().copied())
                        .ok_or(0x04u8)?
                }
            };
            if from_lan && is_private(addr.ip()) {
                return Err(0x02);
            }
            #[cfg(windows)]
            let conn = crate::winnet::connect_tcp_physical(addr, Duration::from_secs(10)).await;
            #[cfg(not(windows))]
            let conn = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"))
                .and_then(|r| r);
            match conn {
                Ok(s) => {
                    s.set_nodelay(true).ok();
                    Ok(s)
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Err(0x06),
                Err(_) => Err(0x05),
            }
        }
        Lane::Aether => {
            // `lane_for` only returns Aether when the address exists
            let Some(a) = aether else {
                return open_clean(ctx, target).await;
            };
            let now_ms = ctx.started.elapsed().as_millis() as u64 + 1;
            let open_until = ctx.aether_open_until_ms.load(Ordering::Relaxed);
            if open_until != 0 && now_ms < open_until {
                return open_clean(ctx, target).await;
            }
            match socks::connect_via(a, target, Duration::from_secs(15)).await {
                Ok(s) => {
                    ctx.aether_fails.store(0, Ordering::Relaxed);
                    ctx.aether_open_until_ms.store(0, Ordering::Relaxed);
                    ctx.cfg.stats.via_aether.fetch_add(1, Ordering::Relaxed);
                    Ok(s)
                }
                Err(e) => {
                    let rep = match e {
                        SocksError::Rep(r) => r,
                        SocksError::Timeout => 0x06,
                        _ => 0x01,
                    };
                    // a lane that cannot be reached never costs the user the connection
                    if lane_failure_is_ours(rep) {
                        let fails = ctx.aether_fails.fetch_add(1, Ordering::Relaxed) + 1;
                        if fails >= AETHER_FAIL_THRESHOLD {
                            ctx.aether_open_until_ms
                                .store(now_ms + AETHER_COOLDOWN_MS, Ordering::Relaxed);
                        }
                        open_clean(ctx, target).await
                    } else {
                        Err(rep)
                    }
                }
            }
        }
        Lane::Clean => open_clean(ctx, target).await,
    }
}

/// The clean/default lane: through the bridge's egress (stage 2, or the only engine).
async fn open_clean(ctx: &Ctx, target: &Target) -> Result<TcpStream, u8> {
    let egress = *ctx.cfg.egress.read().unwrap_or_else(|e| e.into_inner());
    match socks::connect_via(egress, target, Duration::from_secs(25)).await {
        Ok(s) => {
            ctx.cfg.stats.via_clean.fetch_add(1, Ordering::Relaxed);
            if let Some(h) = &ctx.cfg.health {
                h.on_ok();
            }
            Ok(s)
        }
        Err(SocksError::Rep(r)) => {
            if let Some(h) = &ctx.cfg.health {
                h.on_reply(r);
            }
            Err(r)
        }
        Err(SocksError::Timeout) => Err(0x06),
        Err(_) => Err(0x01),
    }
}

// ----------------------------------------------------------------- piping --

async fn copy_dir<R, W>(mut r: R, mut w: W, ctx: &Ctx, upload: bool)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if upload {
            ctx.cfg.stats.tx.fetch_add(n as u64, Ordering::Relaxed);
            ctx.cfg.uplink.account(n);
            let d = ctx.cfg.uplink.delay_for(n);
            if !d.is_zero() {
                tokio::time::sleep(d).await;
            }
        } else {
            ctx.cfg.stats.rx.fetch_add(n as u64, Ordering::Relaxed);
        }
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = w.shutdown().await;
}

async fn pipe(ctx: &Ctx, client: TcpStream, upstream: TcpStream) {
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    tokio::join!(copy_dir(cr, uw, ctx, true), copy_dir(ur, cw, ctx, false));
}

// ----------------------------------------------------------------- socks5 --

async fn socks5(ctx: &Ctx, mut s: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
    let from_lan = !peer.ip().is_loopback();
    let req = tokio::time::timeout(Duration::from_secs(10), async {
        let ver = s.read_u8().await?;
        if ver != 5 {
            return Ok::<_, std::io::Error>(None);
        }
        let n = s.read_u8().await? as usize;
        let mut methods = vec![0u8; n];
        s.read_exact(&mut methods).await?;
        match &ctx.cfg.auth {
            Some((user, pass)) => {
                if !methods.contains(&0x02) {
                    s.write_all(&[5, 0xff]).await?;
                    return Ok(None);
                }
                s.write_all(&[5, 0x02]).await?;
                let auth_ver = s.read_u8().await?;
                if auth_ver != 1 {
                    s.write_all(&[1, 1]).await?;
                    return Ok(None);
                }
                let ul = s.read_u8().await? as usize;
                let mut u = vec![0u8; ul];
                s.read_exact(&mut u).await?;
                let pl = s.read_u8().await? as usize;
                let mut p = vec![0u8; pl];
                s.read_exact(&mut p).await?;
                if u != user.as_bytes() || !ct_eq(&p, pass.as_bytes()) {
                    s.write_all(&[1, 1]).await?;
                    return Ok(None);
                }
                s.write_all(&[1, 0]).await?;
            }
            None => {
                if !methods.contains(&0x00) {
                    s.write_all(&[5, 0xff]).await?;
                    return Ok(None);
                }
                s.write_all(&[5, 0x00]).await?;
            }
        }
        let mut h = [0u8; 3];
        s.read_exact(&mut h).await?;
        if h[0] != 5 {
            return Ok(None);
        }
        let target = match socks::read_target(&mut s).await {
            Ok(t) => t,
            Err(_) => {
                s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(None);
            }
        };
        Ok(Some((h[1], target)))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks5 handshake"))??;
    let Some((cmd, target)) = req else {
        return Ok(());
    };
    match cmd {
        0x01 => match open(ctx, &target, from_lan).await {
            Ok(up) => {
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                pipe(ctx, s, up).await;
            }
            Err(rep) => {
                s.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            }
        },
        0x03 => match (&ctx.cfg.shim, from_lan) {
            (Some(shim), false) => tunshim::serve_udp_associate(s, shim.clone()).await,
            _ => {
                s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            }
        },
        _ => {
            s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        }
    }
    Ok(())
}

/// Constant-time comparison for passwords.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ------------------------------------------------------------------- http --

async fn read_head(s: &mut TcpStream) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        let n = tokio::time::timeout_at(deadline, s.read(&mut tmp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "head"))??;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let scan_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(rel) = find(&buf[scan_from..], b"\r\n\r\n") {
            let rest = buf.split_off(scan_from + rel + 4);
            return Ok((buf, rest));
        }
        if buf.len() > 32 * 1024 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn split_host_port(hp: &str, default: u16) -> Option<(String, u16)> {
    if let Some(rest) = hp.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let p = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default);
        return Some((h.to_string(), p));
    }
    match hp.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((hp.to_string(), default)),
    }
}

fn target_of(host: String, port: u16) -> Target {
    match host.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(SocketAddr::new(ip, port)),
        Err(_) => Target::Domain(host, port),
    }
}

async fn http(ctx: &Ctx, mut s: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
    let from_lan = !peer.ip().is_loopback();
    let (head, rest) = read_head(&mut s).await?;
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let req = lines.next().unwrap_or("");
    let mut parts = req.split_whitespace();
    let (method, uri, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("HTTP/1.1"),
    );
    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();

    if let Some((user, pass)) = &ctx.cfg.auth {
        let ok = headers
            .iter()
            .find_map(|h| {
                let (k, v) = h.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("proxy-authorization")
                    .then(|| v.trim().to_string())
            })
            .and_then(|v| {
                let (scheme, rest) = v.split_once(' ')?;
                scheme
                    .eq_ignore_ascii_case("basic")
                    .then(|| rest.trim().to_string())
            })
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
            .map(|d| ct_eq(&d, format!("{user}:{pass}").as_bytes()))
            .unwrap_or(false);
        if !ok {
            s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"sepehr\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            return Ok(());
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(uri, 443) else {
            s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        match open(ctx, &target_of(host, port), from_lan).await {
            Ok(mut up) => {
                s.write_all(format!("{version} 200 Connection Established\r\n\r\n").as_bytes())
                    .await?;
                if !rest.is_empty() {
                    up.write_all(&rest).await?;
                }
                pipe(ctx, s, up).await;
            }
            Err(rep) => {
                let code = if rep == 0x02 {
                    "403 Forbidden"
                } else {
                    "502 Bad Gateway"
                };
                s.write_all(
                    format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            }
        }
        return Ok(());
    }

    // plain HTTP, absolute-form
    let Some(after) = uri.strip_prefix("http://") else {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let (hostport, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, "/"),
    };
    let Some((host, port)) = split_host_port(hostport, 80) else {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    match open(ctx, &target_of(host, port), from_lan).await {
        Ok(mut up) => {
            let has_upgrade = headers.iter().any(|h| {
                h.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("upgrade") && !v.trim().is_empty()
                })
            });
            let conn_has_upgrade = headers.iter().any(|h| {
                h.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("connection")
                        && v.split(',')
                            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                })
            });
            let preserve_upgrade = has_upgrade && conn_has_upgrade;
            let mut out = format!("{method} {path} {version}\r\n");
            for h in headers {
                let k = h
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if matches!(k.as_str(), "proxy-connection" | "proxy-authorization") {
                    continue;
                }
                if k == "connection" && !preserve_upgrade {
                    continue;
                }
                out.push_str(h);
                out.push_str("\r\n");
            }
            if preserve_upgrade {
                out.push_str("\r\n");
            } else {
                out.push_str("Connection: close\r\n\r\n");
            }
            up.write_all(out.as_bytes()).await?;
            if !rest.is_empty() {
                up.write_all(&rest).await?;
            }
            pipe(ctx, s, up).await;
        }
        Err(rep) => {
            let code = if rep == 0x02 {
                "403 Forbidden"
            } else {
                "502 Bad Gateway"
            };
            s.write_all(
                format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake stage-2: SOCKS5 server that answers CONNECT with `rep`, and on
    /// success echoes bytes back.
    async fn fake_egress(rep: u8) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    s.write_all(&[5, 0]).await.ok();
                    let mut h = [0u8; 3];
                    s.read_exact(&mut h).await.ok();
                    let _ = socks::read_target(&mut s).await;
                    s.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
                    if rep == 0 {
                        let mut b = [0u8; 1024];
                        while let Ok(n) = s.read(&mut b).await {
                            if n == 0 || s.write_all(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    async fn bridge(
        egress: SocketAddr,
        auth: Option<(String, String)>,
        health: Option<Arc<Health>>,
    ) -> BridgeHandle {
        start(BridgeConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            egress: Arc::new(RwLock::new(egress)),
            aether: Default::default(),
            routes: Arc::new(RouteIndex::load(false, false)),
            auth,
            shim: None,
            uplink: Uplink::new(),
            stats: Arc::new(Stats::default()),
            health,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn socks5_and_http_connect_share_one_port() {
        let eg = fake_egress(0).await;
        let b = bridge(eg, None, None).await;
        // SOCKS5
        let mut s = socks::connect_via(
            b.addr,
            &Target::Domain("example.com".into(), 80),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut r = [0u8; 4];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ping");
        // HTTP CONNECT
        let mut h = TcpStream::connect(b.addr).await.unwrap();
        h.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 39];
        h.read_exact(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200"));
        h.write_all(b"xyz").await.unwrap();
        let mut r = [0u8; 3];
        h.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"xyz");
    }

    #[tokio::test]
    async fn rep_0x02_from_stage2_is_reported_to_health() {
        let eg = fake_egress(2).await;
        let health = Arc::new(Health::new(2, Duration::from_secs(10)));
        let b = bridge(eg, None, Some(health.clone())).await;
        for _ in 0..2 {
            let r = socks::connect_via(
                b.addr,
                &Target::Domain("example.com".into(), 80),
                Duration::from_secs(3),
            )
            .await;
            assert!(matches!(r, Err(SocksError::Rep(2))));
        }
        assert!(health.should_rotate());
    }

    #[tokio::test]
    async fn ads_are_refused_locally() {
        let eg = fake_egress(0).await;
        let mut routes = RouteIndex::load(false, true);
        routes.ads = crate::routes::DomainSet::parse("ads.example\n");
        let b = start(BridgeConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            egress: Arc::new(RwLock::new(eg)),
            aether: Default::default(),
            routes: Arc::new(routes),
            auth: None,
            shim: None,
            uplink: Uplink::new(),
            stats: Arc::new(Stats::default()),
            health: None,
        })
        .await
        .unwrap();
        let r = socks::connect_via(
            b.addr,
            &Target::Domain("x.ads.example".into(), 80),
            Duration::from_secs(3),
        )
        .await;
        assert!(matches!(r, Err(SocksError::Rep(2))));
    }

    #[tokio::test]
    async fn the_direct_bridge_has_no_upstream_but_keeps_its_guards() {
        // an echo server the bridge must reach by itself (the "egress" below is dead)
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = [0u8; 16];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut routes = RouteIndex::load(false, true);
        routes.ads = crate::routes::DomainSet::parse("ads.example\n");
        let routes = Arc::new(routes);
        let cfg = |listen: &str, auth: Option<(String, String)>| BridgeConfig {
            listen: listen.parse().unwrap(),
            egress: Arc::new(RwLock::new(dead)),
            aether: Default::default(),
            routes: routes.clone(),
            auth,
            shim: None,
            uplink: Uplink::new(),
            stats: Arc::new(Stats::default()),
            health: None,
        };
        // a name that is not private-by-address: it goes out directly, not to the dead egress
        let b = start_direct(cfg("127.0.0.1:0", None)).await.unwrap();
        let mut s = socks::connect_via(
            b.addr,
            &Target::Domain("localhost".into(), echo_port),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut r = [0u8; 4];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ping");
        // the same request through the normal bridge needs its upstream and fails without it
        let n = start(cfg("127.0.0.1:0", None)).await.unwrap();
        assert!(socks::connect_via(
            n.addr,
            &Target::Domain("localhost".into(), echo_port),
            Duration::from_secs(3),
        )
        .await
        .is_err());
        // ads stay blocked
        let r = socks::connect_via(
            b.addr,
            &Target::Domain("x.ads.example".into(), 80),
            Duration::from_secs(3),
        )
        .await;
        assert!(matches!(r, Err(SocksError::Rep(2))));
        // and a LAN listener still needs a password
        assert!(start_direct(cfg("0.0.0.0:0", None)).await.is_err());
        let lan = start_direct(cfg("0.0.0.0:0", Some(("sepehr".into(), "secret1".into()))))
            .await
            .unwrap();
        lan.stop();
    }

    #[tokio::test]
    async fn lan_listener_requires_password() {
        let eg = fake_egress(0).await;
        let r = start(BridgeConfig {
            listen: "0.0.0.0:0".parse().unwrap(),
            egress: Arc::new(RwLock::new(eg)),
            aether: Default::default(),
            routes: Arc::new(RouteIndex::default()),
            auth: None,
            shim: None,
            uplink: Uplink::new(),
            stats: Arc::new(Stats::default()),
            health: None,
        })
        .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn http_proxy_auth_is_enforced() {
        let eg = fake_egress(0).await;
        let b = bridge(eg, Some(("u".into(), "p".into())), None).await;
        let mut h = TcpStream::connect(b.addr).await.unwrap();
        h.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 64];
        let n = h.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 407"));
        let mut h = TcpStream::connect(b.addr).await.unwrap();
        let tok = base64::engine::general_purpose::STANDARD.encode("u:p");
        h.write_all(
            format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {tok}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let n = h.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn host_port_split() {
        assert_eq!(
            split_host_port("a.com:8080", 80),
            Some(("a.com".into(), 8080))
        );
        assert_eq!(split_host_port("a.com", 80), Some(("a.com".into(), 80)));
        assert_eq!(split_host_port("[::1]:99", 80), Some(("::1".into(), 99)));
    }

    // ------------------------------------------------ v0.6.0: three lanes --

    /// A fake engine that says which one it is: after a successful CONNECT it first sends `tag`,
    /// then echoes.
    async fn tagged_engine(tag: u8) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    s.write_all(&[5, 0]).await.ok();
                    let mut h = [0u8; 3];
                    s.read_exact(&mut h).await.ok();
                    let _ = socks::read_target(&mut s).await;
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
                    s.write_all(&[tag]).await.ok();
                    let mut b = [0u8; 64];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn lane_bridge(
        settings: crate::config::Settings,
        aether: Option<SocketAddr>,
        egress: SocketAddr,
    ) -> BridgeHandle {
        start(BridgeConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            egress: Arc::new(RwLock::new(egress)),
            aether: Arc::new(RwLock::new(aether)),
            routes: Arc::new(RouteIndex::from_settings(&settings.sanitize())),
            auth: None,
            shim: None,
            uplink: Uplink::new(),
            stats: Arc::new(Stats::default()),
            health: None,
        })
        .await
        .unwrap()
    }

    /// Which engine answered a CONNECT to `host`: the tag byte it sends first.
    async fn lane_of(b: &BridgeHandle, host: &str) -> Result<u8, u8> {
        match socks::connect_via(
            b.addr,
            &Target::Domain(host.into(), 443),
            Duration::from_secs(5),
        )
        .await
        {
            Ok(mut s) => {
                let mut t = [0u8; 1];
                s.read_exact(&mut t).await.unwrap();
                Ok(t[0])
            }
            Err(SocksError::Rep(r)) => Err(r),
            Err(_) => Err(0xff),
        }
    }

    #[tokio::test]
    async fn two_engines_send_each_destination_through_exactly_one_lane() {
        let aether = tagged_engine(b'A').await;
        let clean = tagged_engine(b'C').await;
        let settings = crate::config::Settings {
            mode: crate::config::Mode::AetherWindscribe,
            ai_mode: true,
            route_aether_defaults: true,
            route_aether_domains: vec!["fast.example.net".into()],
            route_clean_domains: vec!["bank.example.net".into()],
            ..Default::default()
        };
        let b = lane_bridge(settings, Some(aether), clean).await;
        // AI services and the user's clean-IP domains: the clean engine
        assert_eq!(lane_of(&b, "chatgpt.com").await, Ok(b'C'));
        assert_eq!(lane_of(&b, "api.anthropic.com").await, Ok(b'C'));
        assert_eq!(lane_of(&b, "bank.example.net").await, Ok(b'C'));
        // YouTube / Telegram, the user's Aether domain and everything else: Aether (quota safe)
        assert_eq!(lane_of(&b, "www.youtube.com").await, Ok(b'A'));
        assert_eq!(lane_of(&b, "fast.example.net").await, Ok(b'A'));
        assert_eq!(lane_of(&b, "news.example.org").await, Ok(b'A'));
        // the connection gate always measures the clean egress
        assert_eq!(lane_of(&b, "www.cloudflare.com").await, Ok(b'C'));
        let st = &b.stats();
        assert_eq!(st.via_clean.load(Ordering::Relaxed), 4);
        assert_eq!(st.via_aether.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn two_engines_without_smart_options_behave_like_v05x() {
        let aether = tagged_engine(b'A').await;
        let clean = tagged_engine(b'C').await;
        let settings = crate::config::Settings {
            mode: crate::config::Mode::AetherWindscribe,
            ..Default::default()
        };
        let b = lane_bridge(settings, Some(aether), clean).await;
        for h in ["chatgpt.com", "youtube.com", "news.example.org"] {
            assert_eq!(lane_of(&b, h).await, Ok(b'C'), "{h}");
        }
    }

    #[tokio::test]
    async fn one_engine_folds_every_lane_into_the_one_egress_without_errors() {
        let only = tagged_engine(b'C').await;
        let settings = crate::config::Settings {
            ai_mode: true,
            route_aether_defaults: true,
            route_aether_domains: vec!["fast.example.net".into()],
            route_clean_domains: vec!["bank.example.net".into()],
            ..Default::default()
        };
        let b = lane_bridge(settings, None, only).await;
        for h in [
            "chatgpt.com",
            "youtube.com",
            "fast.example.net",
            "bank.example.net",
            "news.example.org",
        ] {
            assert_eq!(lane_of(&b, h).await, Ok(b'C'), "{h}");
        }
    }

    #[tokio::test]
    async fn a_dead_aether_lane_falls_back_to_the_clean_engine() {
        let clean = tagged_engine(b'C').await;
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let settings = crate::config::Settings {
            mode: crate::config::Mode::Chain,
            route_aether_defaults: true,
            ..Default::default()
        };
        let b = lane_bridge(settings, Some(dead), clean).await;
        assert_eq!(lane_of(&b, "www.youtube.com").await, Ok(b'C'));
    }

    #[tokio::test]
    async fn the_direct_lane_and_blocking_still_work_next_to_the_other_lanes() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = [0u8; 16];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let aether = tagged_engine(b'A').await;
        let clean = tagged_engine(b'C').await;
        let settings = crate::config::Settings {
            mode: crate::config::Mode::AetherWindscribe,
            ai_mode: true,
            split_direct_domains: vec!["localhost".into()],
            split_block_domains: vec!["blocked.example.net".into()],
            ..Default::default()
        };
        let b = lane_bridge(settings, Some(aether), clean).await;
        // direct: the echo server answers by itself, no engine tag
        let mut s = socks::connect_via(
            b.addr,
            &Target::Domain("localhost".into(), echo_port),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut r = [0u8; 4];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ping");
        assert_eq!(lane_of(&b, "blocked.example.net").await, Err(2));
        assert_eq!(b.stats().direct.load(Ordering::Relaxed), 1);
        assert_eq!(b.stats().blocked.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn bridge_streams_bulk_payload_and_counts_bytes() {
        let eg = fake_egress(0).await;
        let b = bridge(eg, None, None).await;
        let s = socks::connect_via(
            b.addr,
            &Target::Domain("example.com".into(), 443),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let data: Vec<u8> = (0..(256 * 1024))
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let (mut rd, mut wr) = s.into_split();
        let send_data = data.clone();
        let wtask = tokio::spawn(async move {
            wr.write_all(&send_data).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut got = Vec::with_capacity(data.len());
        tokio::time::timeout(Duration::from_secs(5), rd.read_to_end(&mut got))
            .await
            .expect("echo completed")
            .unwrap();
        wtask.await.unwrap();
        assert_eq!(got, data);
        assert!(b.stats().tx.load(Ordering::Relaxed) >= data.len() as u64);
        assert!(b.stats().rx.load(Ordering::Relaxed) >= data.len() as u64);
    }

    #[test]
    fn is_private_covers_mapped_cgnat_link_local_multicast_broadcast() {
        for p in [
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:100.64.1.1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_private(p.parse().unwrap()), "{p} must be private");
        }
        for pub_ip in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
        ] {
            assert!(
                !is_private(pub_ip.parse().unwrap()),
                "{pub_ip} must be public"
            );
        }
    }

    #[tokio::test]
    async fn an_ip_sent_as_a_domain_name_is_guarded_like_an_ip() {
        let b = bridge(fake_egress(0).await, None, None).await;
        let ctx = Ctx {
            cfg: BridgeConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                egress: Arc::new(RwLock::new(b.addr)),
                aether: Default::default(),
                routes: Arc::new(RouteIndex::load(false, false)),
                auth: None,
                shim: None,
                uplink: Uplink::new(),
                stats: Arc::new(Stats::default()),
                health: None,
            },
            direct: false,
            gate: Arc::new(Semaphore::new(1)),
            started: Instant::now(),
            aether_fails: AtomicU32::new(0),
            aether_open_until_ms: AtomicU64::new(0),
        };
        for host in ["127.0.0.1", "192.168.1.1", "::1"] {
            let t = Target::Domain(host.into(), 80);
            assert_eq!(open(&ctx, &t, true).await.err(), Some(0x02), "{host}");
        }
    }

    #[tokio::test]
    async fn stopping_the_bridge_closes_open_connections() {
        let b = bridge(fake_egress(0).await, None, None).await;
        let t = Target::Domain("example.com".into(), 443);
        let mut c = socks::connect_via(b.addr, &t, Duration::from_secs(10))
            .await
            .unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut r = [0u8; 4];
        c.read_exact(&mut r).await.unwrap();
        b.stop();
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut r))
            .await
            .expect("the connection must be closed with the bridge");
        assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
    }
}

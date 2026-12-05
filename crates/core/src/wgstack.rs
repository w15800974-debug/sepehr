//! Userspace WireGuard for the cases where the kernel cannot be used:
//!
//! * **system-proxy mode** (no root, no TUN device at all), and
//! * the automatic **fallback** when the `wireguard` kernel module / `wg` is missing.
//!
//! `boringtun` does the Noise protocol, `smoltcp` is a small TCP/IP stack that lives
//! *inside* the tunnel, and a local SOCKS5 server (`127.0.0.1:<port>`) hands out TCP
//! connections to it. The bridge (`bridge.rs`: HTTP + SOCKS5, Iran bypass, ad blocking)
//! simply uses that SOCKS5 port as its egress, exactly like it does for Aether/Psiphon.
//! DNS names are resolved *inside* the tunnel (Windscribe's resolver), so nothing leaks.
//!
//! The WireGuard UDP socket sends to `endpoint`: the Windscribe node itself, or the
//! local [`crate::wgudp::Relay`] that carries the datagrams through Aether.
use crate::socks::{self, Target};
use crate::windscribe::WgConfig;
use anyhow::{anyhow, bail, Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Notify};

const MAX_CONNS: usize = 384;
const RX_BUF: usize = 1024 * 1024;
const TX_BUF: usize = 512 * 1024;
const CHANNEL_CAP: usize = 256;
const COPY_BUF: usize = 64 * 1024;
const UDP_BURST_MAX: usize = 256;
const TX_QUEUE_MAX: usize = 2048;
const POOL_MAX: usize = 256;
const UDP_SOCK_BUF: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct WgStats {
    /// Bytes of tunnelled payload.
    pub tx: AtomicU64,
    pub rx: AtomicU64,
    /// Milliseconds since the last completed handshake; `u64::MAX` = never.
    pub handshake_age_ms: AtomicU64,
    pub alive: AtomicBool,
}

impl Default for WgStats {
    fn default() -> Self {
        Self {
            tx: AtomicU64::new(0),
            rx: AtomicU64::new(0),
            handshake_age_ms: AtomicU64::new(u64::MAX),
            alive: AtomicBool::new(true),
        }
    }
}

pub struct WgUser {
    /// The local SOCKS5 listener (egress for the bridge).
    pub socks: SocketAddr,
    pub stats: Arc<WgStats>,
    hs_notify: Arc<Notify>,
    stop: watch::Sender<bool>,
}

impl WgUser {
    /// `endpoint`: where the WireGuard datagrams go. `dns`: the resolver inside the tunnel.
    pub async fn start(
        cfg: &WgConfig,
        endpoint: SocketAddr,
        dns: Ipv4Addr,
        mtu: usize,
    ) -> Result<WgUser> {
        let (addr, _) = cfg
            .address
            .split_once('/')
            .unwrap_or((cfg.address.as_str(), "32"));
        let addr: Ipv4Addr = addr.parse().context("invalid tunnel address")?;
        let tunn = make_tunn(cfg)?;
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        crate::wgudp::tune_udp_socket(&udp, UDP_SOCK_BUF);
        udp.connect(endpoint).await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let socks = listener.local_addr()?;
        let stats = Arc::new(WgStats::default());
        let (stop, srx) = watch::channel(false);
        let (req_tx, req_rx) = mpsc::unbounded_channel();
        let notify = Arc::new(Notify::new());
        let hs_notify = Arc::new(Notify::new());
        {
            let (n, s, mut stop) = (notify.clone(), req_tx.clone(), srx.clone());
            tokio::spawn(async move {
                let cache = Arc::new(Mutex::new(HashMap::new()));
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        r = listener.accept() => {
                            let Ok((c, _)) = r else { continue };
                            let (n, s, cache) = (n.clone(), s.clone(), cache.clone());
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(6 * 3600),
                                    socks_client(c, s, n, cache),
                                )
                                .await;
                            });
                        }
                    }
                }
            });
        }
        let st = stats.clone();
        let hs_n = hs_notify.clone();
        let hs_done = hs_notify.clone();
        tokio::spawn(async move {
            engine(Params {
                tunn,
                udp,
                addr,
                dns,
                mtu: mtu.clamp(576, 1500),
                req_rx,
                notify,
                hs_notify: hs_n,
                stats: st.clone(),
                stop: srx,
            })
            .await;
            st.alive.store(false, Ordering::Relaxed);
            hs_done.notify_waiters();
        });
        Ok(WgUser {
            socks,
            stats,
            hs_notify,
            stop,
        })
    }

    /// True once the Noise handshake completed (the node answered).
    pub fn handshaken(&self) -> bool {
        self.stats.handshake_age_ms.load(Ordering::Relaxed) != u64::MAX
    }

    pub async fn wait_handshake(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if self.handshaken() {
                return true;
            }
            if !self.is_alive() {
                return false;
            }
            let left = end.saturating_duration_since(Instant::now());
            let step = left.min(Duration::from_millis(25));
            let _ = tokio::time::timeout(step, self.hs_notify.notified()).await;
        }
        self.handshaken()
    }

    pub fn handshake_age(&self) -> Option<Duration> {
        match self.stats.handshake_age_ms.load(Ordering::Relaxed) {
            u64::MAX => None,
            ms => Some(Duration::from_millis(ms)),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.stats.alive.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for WgUser {
    fn drop(&mut self) {
        self.stop();
    }
}

fn key32(b64: &str) -> Result<[u8; 32]> {
    use base64::Engine as _;
    let v = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| anyhow!("invalid WireGuard key"))?;
    v.try_into().map_err(|_| anyhow!("invalid WireGuard key"))
}

pub fn make_tunn(cfg: &WgConfig) -> Result<Tunn> {
    let sk = StaticSecret::from(key32(&cfg.private_key)?);
    let pk = PublicKey::from(key32(&cfg.peer_public_key)?);
    let psk = if cfg.preshared_key.is_empty() {
        None
    } else {
        Some(key32(&cfg.preshared_key)?)
    };
    let index = {
        let mut b = [0u8; 4];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut b);
        }
        u32::from_le_bytes(b) & 0x00ff_ffff
    };
    Tunn::new(sk, pk, psk, Some(25), index, None).map_err(|e| anyhow!("WireGuard: {e}"))
}

// -------------------------------------------------------------- device --

struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    pool: Vec<Vec<u8>>,
    mtu: usize,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>, &'a mut Vec<Vec<u8>>);

fn take_buf(pool: &mut Vec<Vec<u8>>, len: usize) -> Vec<u8> {
    if let Some(mut b) = pool.pop() {
        b.resize(len, 0);
        b
    } else {
        vec![0u8; len]
    }
}

fn recycle_buf(pool: &mut Vec<Vec<u8>>, mut b: Vec<u8>) {
    if pool.len() < POOL_MAX && b.capacity() <= 8192 {
        b.clear();
        pool.push(b);
    }
}

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = take_buf(self.1, len);
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}
impl Device for Dev {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: SInstant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx, &mut self.pool)))
    }
    fn transmit(&mut self, _: SInstant) -> Option<Tx<'_>> {
        (self.tx.len() < TX_QUEUE_MAX).then_some(Tx(&mut self.tx, &mut self.pool))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

// ------------------------------------------------------------- engine --

struct ClientIo {
    to_remote: mpsc::Sender<Vec<u8>>,
    from_remote: mpsc::Receiver<Vec<u8>>,
}

enum Req {
    Connect {
        addr: SocketAddrV4,
        reply: oneshot::Sender<Result<ClientIo, String>>,
    },
    Resolve {
        name: String,
        reply: oneshot::Sender<Option<Ipv4Addr>>,
    },
}

struct Conn {
    h: SocketHandle,
    reply: Option<oneshot::Sender<Result<ClientIo, String>>>,
    client: Option<ClientIo>,
    to_client: Option<mpsc::Sender<Vec<u8>>>,
    from_client: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    off: usize,
    client_gone: bool,
    closing_since: Option<Instant>,
    deadline: Instant,
}

struct DnsJob {
    h: SocketHandle,
    query: Vec<u8>,
    sent: u8,
    next_try: Instant,
    deadline: Instant,
    reply: Option<oneshot::Sender<Option<Ipv4Addr>>>,
}

struct Params {
    tunn: Tunn,
    udp: UdpSocket,
    addr: Ipv4Addr,
    dns: Ipv4Addr,
    mtu: usize,
    req_rx: mpsc::UnboundedReceiver<Req>,
    notify: Arc<Notify>,
    hs_notify: Arc<Notify>,
    stats: Arc<WgStats>,
    stop: watch::Receiver<bool>,
}

fn rand_u16() -> u16 {
    let mut b = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    }
    u16::from_le_bytes(b)
}

async fn send_net(udp: &UdpSocket, p: &[u8]) {
    if udp.try_send(p).is_err() {
        let _ = udp.send(p).await;
    }
}

fn refresh_stats(tunn: &mut Tunn, stats: &WgStats, hs_notify: &Notify) {
    let (age, _, rx, _, _) = tunn.stats();
    let new_age = age.map(|d| d.as_millis() as u64).unwrap_or(u64::MAX);
    let prev = stats.handshake_age_ms.swap(new_age, Ordering::Relaxed);
    stats.rx.store(rx as u64, Ordering::Relaxed);
    if prev == u64::MAX && new_age != u64::MAX {
        hs_notify.notify_waiters();
    }
}

/// Feed one datagram from the node into boringtun; plaintext IP packets go to `dev.rx`.
async fn on_datagram(tunn: &mut Tunn, udp: &UdpSocket, data: &[u8], dev: &mut Dev, out: &mut [u8]) {
    let mut first = true;
    loop {
        let res = tunn.decapsulate(None, if first { data } else { &[] }, out);
        first = false;
        match res {
            TunnResult::WriteToNetwork(p) => send_net(udp, p).await, // and call again with an empty datagram
            TunnResult::WriteToTunnelV4(p, _) => {
                let mut b = take_buf(&mut dev.pool, p.len());
                b.copy_from_slice(p);
                dev.rx.push_back(b);
                return;
            }
            _ => return,
        }
    }
}

async fn flush_tx(tunn: &mut Tunn, udp: &UdpSocket, dev: &mut Dev, out: &mut [u8], st: &WgStats) {
    while let Some(pkt) = dev.tx.pop_front() {
        st.tx.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&pkt, out) {
            send_net(udp, p).await;
        }
        recycle_buf(&mut dev.pool, pkt);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_req(
    req: Req,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    conns: &mut Vec<Conn>,
    dnsq: &mut Vec<DnsJob>,
    port_ctr: &mut u16,
    dns_id: &mut u16,
) {
    match req {
        Req::Connect {
            addr: remote,
            reply,
        } => {
            if conns.len() >= MAX_CONNS {
                let _ = reply.send(Err("too many connections".into()));
                return;
            }
            *port_ctr = if *port_ctr >= 60000 {
                20000
            } else {
                *port_ctr + 1
            };
            let mut s = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; RX_BUF]),
                tcp::SocketBuffer::new(vec![0u8; TX_BUF]),
            );
            s.set_nagle_enabled(false);
            s.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
            s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(45)));
            match s.connect(
                iface.context(),
                (remote.ip().to_owned(), remote.port()),
                *port_ctr,
            ) {
                Err(e) => {
                    let _ = reply.send(Err(format!("{e}")));
                }
                Ok(()) => {
                    let h = sockets.add(s);
                    let (c2r_tx, c2r_rx) = mpsc::channel(CHANNEL_CAP);
                    let (r2c_tx, r2c_rx) = mpsc::channel(CHANNEL_CAP);
                    conns.push(Conn {
                        h,
                        reply: Some(reply),
                        client: Some(ClientIo {
                            to_remote: c2r_tx,
                            from_remote: r2c_rx,
                        }),
                        to_client: Some(r2c_tx),
                        from_client: c2r_rx,
                        pending: vec![],
                        off: 0,
                        client_gone: false,
                        closing_since: None,
                        deadline: Instant::now() + Duration::from_secs(20),
                    });
                }
            }
        }
        Req::Resolve { name, reply } => {
            *dns_id = dns_id.wrapping_add(1);
            *port_ctr = if *port_ctr >= 60000 {
                20000
            } else {
                *port_ctr + 1
            };
            let mut s = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
            );
            if s.bind(*port_ctr).is_err() {
                let _ = reply.send(None);
            } else {
                let h = sockets.add(s);
                dnsq.push(DnsJob {
                    h,
                    query: crate::dns::build_query(*dns_id, &name, crate::dns::TYPE_A),
                    sent: 0,
                    next_try: Instant::now(),
                    deadline: Instant::now() + Duration::from_secs(9),
                    reply: Some(reply),
                });
            }
        }
    }
}

async fn engine(p: Params) {
    let Params {
        mut tunn,
        udp,
        addr,
        dns,
        mtu,
        mut req_rx,
        notify,
        hs_notify,
        stats,
        mut stop,
    } = p;
    let t0 = Instant::now();
    let now = || SInstant::from_millis(t0.elapsed().as_millis() as i64);
    let mut dev = Dev {
        rx: VecDeque::with_capacity(256),
        tx: VecDeque::with_capacity(256),
        pool: Vec::with_capacity(POOL_MAX),
        mtu,
    };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(addr), 32));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::new(10, 255, 255, 1));
    let mut sockets = SocketSet::new(vec![]);
    let mut conns: Vec<Conn> = vec![];
    let mut dnsq: Vec<DnsJob> = vec![];
    let mut port_ctr: u16 = 20000 + rand_u16() % 30000;
    let mut ubuf = vec![0u8; 65536];
    let mut obuf = vec![0u8; 65536 + 64];
    let mut timers = tokio::time::interval(Duration::from_millis(250));
    let mut dns_id: u16 = rand_u16();

    if let TunnResult::WriteToNetwork(p) = tunn.format_handshake_initiation(&mut obuf, false) {
        send_net(&udp, p).await;
    }
    loop {
        let delay = iface
            .poll_delay(now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(250))
            .clamp(Duration::from_millis(1), Duration::from_millis(250));
        tokio::select! {
            _ = stop.changed() => break,
            r = udp.recv(&mut ubuf) => {
                match r {
                    Ok(n) => {
                        on_datagram(&mut tunn, &udp, &ubuf[..n], &mut dev, &mut obuf).await;
                        for _ in 0..UDP_BURST_MAX {
                            match udp.try_recv(&mut ubuf) {
                                Ok(n) => on_datagram(&mut tunn, &udp, &ubuf[..n], &mut dev, &mut obuf).await,
                                Err(_) => break,
                            }
                        }
                        refresh_stats(&mut tunn, &stats, &hs_notify);
                    }
                    // ICMP port unreachable etc.: the node is not (yet) there, keep trying
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
            _ = notify.notified() => {}
            req = req_rx.recv() => {
                let Some(req) = req else { break };
                handle_req(req, &mut iface, &mut sockets, &mut conns, &mut dnsq, &mut port_ctr, &mut dns_id);
                for _ in 0..32 {
                    match req_rx.try_recv() {
                        Ok(r) => handle_req(r, &mut iface, &mut sockets, &mut conns, &mut dnsq, &mut port_ctr, &mut dns_id),
                        Err(_) => break,
                    }
                }
            }
            _ = timers.tick() => {
                if let TunnResult::WriteToNetwork(p) = tunn.update_timers(&mut obuf) {
                    send_net(&udp, p).await;
                }
                refresh_stats(&mut tunn, &stats, &hs_notify);
            }
            _ = tokio::time::sleep(delay) => {}
        }

        for pass in 0..4 {
            let t = now();
            iface.poll(t, &mut dev, &mut sockets);
            service_tcp(&mut conns, &mut sockets);
            service_dns(&mut dnsq, &mut sockets, dns);
            iface.poll(t, &mut dev, &mut sockets);
            flush_tx(&mut tunn, &udp, &mut dev, &mut obuf, &stats).await;
            if pass > 0 && dev.rx.is_empty() && dev.tx.is_empty() {
                break;
            }
            if dev.rx.is_empty() && dev.tx.is_empty() {
                break;
            }
        }
    }
}

fn service_tcp(conns: &mut Vec<Conn>, sockets: &mut SocketSet<'_>) {
    conns.retain_mut(|c| {
        let s = sockets.get_mut::<tcp::Socket>(c.h);
        if c.reply.is_some() {
            match s.state() {
                tcp::State::Established => {
                    if let (Some(r), Some(io)) = (c.reply.take(), c.client.take()) {
                        let _ = r.send(Ok(io));
                    }
                }
                tcp::State::SynSent | tcp::State::SynReceived if Instant::now() < c.deadline => {
                    return true
                }
                st => {
                    let why = if matches!(st, tcp::State::SynSent | tcp::State::SynReceived) {
                        "connection timed out"
                    } else {
                        "connection refused"
                    };
                    if let Some(r) = c.reply.take() {
                        let _ = r.send(Err(why.into()));
                    }
                    s.abort();
                    sockets.remove(c.h);
                    return false;
                }
            }
        }
        // client -> remote
        loop {
            if c.off >= c.pending.len() {
                c.pending.clear();
                c.off = 0;
                if c.client_gone {
                    break;
                }
                match c.from_client.try_recv() {
                    Ok(v) => c.pending = v,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        c.client_gone = true;
                        break;
                    }
                }
            }
            if !s.can_send() {
                break;
            }
            match s.send_slice(&c.pending[c.off..]) {
                Ok(n) if n > 0 => c.off += n,
                _ => break,
            }
        }
        if c.client_gone
            && c.off >= c.pending.len()
            && c.closing_since.is_none()
            && matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
        {
            s.close();
            c.closing_since = Some(Instant::now());
        }
        // remote -> client
        if let Some(tx) = &c.to_client {
            while s.can_recv() && tx.capacity() > 0 {
                let v = s.recv(|b| {
                    let n = b.len().min(COPY_BUF);
                    (n, b[..n].to_vec())
                });
                match v {
                    Ok(v) if !v.is_empty() => {
                        if tx.try_send(v).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if !s.can_recv() && !s.may_recv() {
                c.to_client = None; // EOF reaches the client
            }
        }
        let dead = matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait) && !s.can_recv()
            || c.closing_since
                .map(|t| t.elapsed() > Duration::from_secs(30))
                .unwrap_or(false);
        if dead {
            s.abort();
            sockets.remove(c.h);
            return false;
        }
        true
    });
}

fn service_dns(jobs: &mut Vec<DnsJob>, sockets: &mut SocketSet<'_>, dns: Ipv4Addr) {
    jobs.retain_mut(|j| {
        let s = sockets.get_mut::<udp::Socket>(j.h);
        let mut answer = None;
        while let Ok((data, _)) = s.recv() {
            if let Some(ip) = crate::dns::answer_ipv4s(data).first() {
                answer = Some(*ip);
                break;
            }
        }
        let done = answer.is_some() || Instant::now() > j.deadline;
        if !done && Instant::now() >= j.next_try && j.sent < 4 && s.can_send() {
            let _ = s.send_slice(&j.query, IpEndpoint::new(IpAddress::Ipv4(dns), 53));
            j.sent += 1;
            j.next_try =
                Instant::now() + Duration::from_millis(if j.sent <= 1 { 700 } else { 1500 });
        }
        if done {
            if let Some(r) = j.reply.take() {
                let _ = r.send(answer);
            }
            sockets.remove(j.h);
            return false;
        }
        true
    });
}

// -------------------------------------------------------------- SOCKS5 --

type DnsCache = Arc<Mutex<HashMap<String, (Ipv4Addr, Instant)>>>;

async fn reply_code(s: &mut TcpStream, code: u8) {
    let _ = s
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
}

async fn socks_client(
    mut s: TcpStream,
    req_tx: mpsc::UnboundedSender<Req>,
    notify: Arc<Notify>,
    cache: DnsCache,
) -> Result<()> {
    s.set_nodelay(true).ok();
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    s.write_all(&[5, 0]).await?;
    let mut r = [0u8; 3];
    s.read_exact(&mut r).await?;
    if r[1] != 1 {
        reply_code(&mut s, 0x07).await; // only CONNECT (no UDP inside the userspace tunnel)
        return Ok(());
    }
    let target = socks::read_target(&mut s)
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    let remote = match target {
        Target::Ip(SocketAddr::V4(a)) => a,
        Target::Ip(_) => {
            reply_code(&mut s, 0x08).await;
            return Ok(());
        }
        Target::Domain(d, port) => {
            let key = d.to_ascii_lowercase();
            let hit = cache.lock().ok().and_then(|c| {
                c.get(&key)
                    .filter(|(_, t)| t.elapsed() < Duration::from_secs(120))
                    .map(|(ip, _)| *ip)
            });
            let ip = match hit {
                Some(ip) => Some(ip),
                None => {
                    let (tx, rx) = oneshot::channel();
                    req_tx
                        .send(Req::Resolve { name: d, reply: tx })
                        .map_err(|_| anyhow!("tunnel stopped"))?;
                    notify.notify_one();
                    let ip = tokio::time::timeout(Duration::from_secs(12), rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .flatten();
                    if let (Some(ip), Ok(mut c)) = (ip, cache.lock()) {
                        if c.len() > 4096 {
                            c.clear();
                        }
                        c.insert(key, (ip, Instant::now()));
                    }
                    ip
                }
            };
            match ip {
                Some(ip) => SocketAddrV4::new(ip, port),
                None => {
                    reply_code(&mut s, 0x04).await;
                    return Ok(());
                }
            }
        }
    };
    let (tx, rx) = oneshot::channel();
    req_tx
        .send(Req::Connect {
            addr: remote,
            reply: tx,
        })
        .map_err(|_| anyhow!("tunnel stopped"))?;
    notify.notify_one();
    let io = match tokio::time::timeout(Duration::from_secs(25), rx).await {
        Ok(Ok(Ok(io))) => io,
        Ok(Ok(Err(_))) => {
            reply_code(&mut s, 0x05).await;
            return Ok(());
        }
        _ => {
            reply_code(&mut s, 0x04).await;
            return Ok(());
        }
    };
    reply_code(&mut s, 0x00).await;
    let (mut rd, mut wr) = s.into_split();
    let ClientIo {
        to_remote,
        mut from_remote,
    } = io;
    let n2 = notify.clone();
    let up = async move {
        let mut buf = vec![0u8; COPY_BUF];
        loop {
            let n = rd.read(&mut buf).await.unwrap_or(0);
            if n == 0 || to_remote.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
            n2.notify_one();
        }
        drop(to_remote);
        n2.notify_one();
    };
    let down = async move {
        while let Some(v) = from_remote.recv().await {
            if wr.write_all(&v).await.is_err() {
                return;
            }
            notify.notify_one(); // window opened: the stack may deliver more
        }
        let _ = wr.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

// ---------------------------------------------------------------- tests --

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };

    fn keypair() -> (String, String) {
        crate::windscribe::generate_keypair().unwrap()
    }

    fn cfg(client_priv: &str, server_pub: &str) -> WgConfig {
        WgConfig {
            private_key: client_priv.into(),
            preshared_key: String::new(),
            peer_public_key: server_pub.into(),
            address: "100.64.0.2/32".into(),
            dns: "10.255.255.1".into(),
            endpoint_ip: Ipv4Addr::LOCALHOST,
            port: 443,
            allowed_ips: "0.0.0.0/0".into(),
            host: "test".into(),
        }
    }

    /// Build an IPv4/TCP packet from the fake node back to the client.
    fn tcp_reply(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        control: TcpControl,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let caps = ChecksumCapabilities::default();
        let tcp = TcpRepr {
            src_port: src.1,
            dst_port: dst.1,
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: Some(TcpSeqNumber(ack as i32)),
            window_len: 60000,
            window_scale: None,
            max_seg_size: if control == TcpControl::Syn {
                Some(1200)
            } else {
                None
            },
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: src.0,
            dst_addr: dst.0,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
        let mut ipp = Ipv4Packet::new_unchecked(&mut buf[..]);
        ip.emit(&mut ipp, &caps);
        let mut tp = TcpPacket::new_unchecked(&mut buf[ip.buffer_len()..]);
        tcp.emit(&mut tp, &src.0.into(), &dst.0.into(), &caps);
        buf
    }

    /// A fake Windscribe node: a boringtun peer that answers a TCP SYN with SYN-ACK and
    /// replies "pong" to the first data segment. Proves the whole path:
    /// SOCKS5 → smoltcp → boringtun → UDP → boringtun → plain IP packets, and back.
    #[tokio::test]
    async fn userspace_tunnel_completes_a_handshake_and_carries_tcp_over_socks5() {
        let (cpriv, cpub) = keypair();
        let (spriv, spub) = keypair();
        let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node_addr = node.local_addr().unwrap();
        let mut server = Tunn::new(
            StaticSecret::from(key32(&spriv).unwrap()),
            PublicKey::from(key32(&cpub).unwrap()),
            None,
            None,
            7,
            None,
        )
        .unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut out = vec![0u8; 4096];
            let isn = 5000u32;
            loop {
                let (n, from) = node.recv_from(&mut buf).await.unwrap();
                let mut plain: Vec<Vec<u8>> = vec![];
                let mut data: &[u8] = &buf[..n];
                loop {
                    match server.decapsulate(None, data, &mut out) {
                        TunnResult::WriteToNetwork(p) => {
                            node.send_to(p, from).await.unwrap();
                            data = &[];
                        }
                        TunnResult::WriteToTunnelV4(p, _) => {
                            plain.push(p.to_vec());
                            break;
                        }
                        _ => break,
                    }
                }
                for pkt in plain {
                    let ip = Ipv4Packet::new_checked(&pkt[..]).unwrap();
                    if ip.next_header() != IpProtocol::Tcp {
                        continue;
                    }
                    let t = TcpPacket::new_checked(ip.payload()).unwrap();
                    let (me, you) = ((ip.dst_addr(), t.dst_port()), (ip.src_addr(), t.src_port()));
                    let reply = if t.syn() && !t.ack() {
                        Some(tcp_reply(
                            me,
                            you,
                            TcpControl::Syn,
                            isn,
                            t.seq_number().0 as u32 + 1,
                            &[],
                        ))
                    } else if !t.payload().is_empty() {
                        assert_eq!(t.payload(), b"ping");
                        Some(tcp_reply(
                            me,
                            you,
                            TcpControl::Psh,
                            isn + 1,
                            t.seq_number().0 as u32 + t.payload().len() as u32,
                            b"pong",
                        ))
                    } else {
                        None
                    };
                    if let Some(r) = reply {
                        if let TunnResult::WriteToNetwork(p) = server.encapsulate(&r, &mut out) {
                            node.send_to(p, from).await.unwrap();
                        }
                    }
                }
            }
        });
        let w = WgUser::start(
            &cfg(&cpriv, &spub),
            node_addr,
            Ipv4Addr::new(10, 255, 255, 1),
            1280,
        )
        .await
        .unwrap();
        assert!(
            w.wait_handshake(Duration::from_secs(5)).await,
            "no handshake"
        );
        assert!(w.handshake_age().unwrap() < Duration::from_secs(5));
        // SOCKS5 CONNECT 93.184.216.34:80 through the tunnel
        let mut c = TcpStream::connect(w.socks).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [5, 0]);
        c.write_all(&[5, 1, 0, 1, 93, 184, 216, 34, 0, 80])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut rep))
            .await
            .expect("socks reply")
            .unwrap();
        assert_eq!(rep[1], 0, "CONNECT must succeed");
        c.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut got))
            .await
            .expect("pong")
            .unwrap();
        assert_eq!(&got, b"pong");
        assert!(w.is_alive());
        w.stop();
    }

    #[tokio::test]
    async fn bad_keys_and_addresses_are_rejected() {
        let (a, b) = keypair();
        let mut c = cfg(&a, &b);
        c.private_key = "nope".into();
        assert!(make_tunn(&c).is_err());
        let mut c = cfg(&a, &b);
        c.address = "x/32".into();
        let r = WgUser::start(
            &c,
            "127.0.0.1:9".parse().unwrap(),
            Ipv4Addr::LOCALHOST,
            1280,
        )
        .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn userspace_tunnel_carries_bulk_256kib_stream_without_loss() {
        let (cpriv, cpub) = keypair();
        let (spriv, spub) = keypair();
        let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node_addr = node.local_addr().unwrap();
        let mut server = Tunn::new(
            StaticSecret::from(key32(&spriv).unwrap()),
            PublicKey::from(key32(&cpub).unwrap()),
            None,
            None,
            9,
            None,
        )
        .unwrap();

        const BULK_LEN: usize = 256 * 1024;
        let expected: Vec<u8> = (0..BULK_LEN).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let payload_srv = expected.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut out = vec![0u8; 65536];
            let isn = 9000u32;
            let mut sent_bulk = false;
            loop {
                let Ok((n, from)) = node.recv_from(&mut buf).await else {
                    break;
                };
                let mut plain: Vec<Vec<u8>> = vec![];
                let mut data: &[u8] = &buf[..n];
                loop {
                    match server.decapsulate(None, data, &mut out) {
                        TunnResult::WriteToNetwork(p) => {
                            let _ = node.send_to(p, from).await;
                            data = &[];
                        }
                        TunnResult::WriteToTunnelV4(p, _) => {
                            plain.push(p.to_vec());
                            data = &[];
                        }
                        _ => break,
                    }
                }
                for pkt in plain {
                    let ip = Ipv4Packet::new_checked(&pkt[..]).unwrap();
                    if ip.next_header() != IpProtocol::Tcp {
                        continue;
                    }
                    let t = TcpPacket::new_checked(ip.payload()).unwrap();
                    let (me, you) = ((ip.dst_addr(), t.dst_port()), (ip.src_addr(), t.src_port()));
                    if t.syn() && !t.ack() {
                        let r = tcp_reply(
                            me,
                            you,
                            TcpControl::Syn,
                            isn,
                            t.seq_number().0 as u32 + 1,
                            &[],
                        );
                        if let TunnResult::WriteToNetwork(p) = server.encapsulate(&r, &mut out) {
                            let _ = node.send_to(p, from).await;
                        }
                    } else if !sent_bulk && !t.payload().is_empty() {
                        sent_bulk = true;
                        let ack_seq = t.seq_number().0 as u32 + t.payload().len() as u32;
                        let mut offset = 0usize;
                        while offset < payload_srv.len() {
                            let end = (offset + 1180).min(payload_srv.len());
                            let ctrl = if end == payload_srv.len() {
                                TcpControl::Fin
                            } else {
                                TcpControl::Psh
                            };
                            let r = tcp_reply(
                                me,
                                you,
                                ctrl,
                                isn + 1 + offset as u32,
                                ack_seq,
                                &payload_srv[offset..end],
                            );
                            if let TunnResult::WriteToNetwork(p) = server.encapsulate(&r, &mut out)
                            {
                                let _ = node.send_to(p, from).await;
                            }
                            offset = end;
                            if offset.is_multiple_of(16 * 1180) {
                                tokio::task::yield_now().await;
                            }
                        }
                    }
                }
            }
        });

        let w = WgUser::start(
            &cfg(&cpriv, &spub),
            node_addr,
            Ipv4Addr::new(10, 255, 255, 1),
            1280,
        )
        .await
        .unwrap();
        assert!(w.wait_handshake(Duration::from_secs(3)).await);

        let mut c = TcpStream::connect(w.socks).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [5, 0]);
        c.write_all(&[5, 1, 0, 1, 93, 184, 216, 34, 0, 80])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        c.write_all(b"GET /bulk HTTP/1.0\r\n\r\n").await.unwrap();

        let mut got = Vec::with_capacity(BULK_LEN);
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut chunk = [0u8; 8192];
            while got.len() < BULK_LEN {
                let n = c.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .expect("256 KiB transfer completed");
        assert_eq!(got.len(), BULK_LEN);
        assert_eq!(got, expected);
        w.stop();
    }
}

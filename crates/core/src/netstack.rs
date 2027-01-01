//! Shared userspace IP stack (`smoltcp`) + local SOCKS5/DNS bridge for unprivileged tunnels.
//!
//! Used by both [`crate::wgstack`] (WireGuard via `boringtun`) and [`crate::ikestack`]
//! (IKEv2 + ESP-in-UDP). Each tunnel engine implements [`TunnelDriver`] to translate between
//! raw IPv4 packets inside the tunnel and encrypted UDP datagrams on the network.
use crate::socks::{self, Target};
use anyhow::{anyhow, bail, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Notify};

const MAX_CONNS: usize = 384;
const MAX_DNSQ: usize = 256;
// These sockets are the real end-to-end TCP through the tunnel, so the window caps each
// connection at `buffer / RTT`: 256 KiB on a 200 ms path is only ~10 Mbit/s. The first
// [`LARGE_CONNS`] connections get big buffers. The memory is zero-allocated and smoltcp reuses
// the start of an empty ring, so pages become resident only as far as data actually queues.
const LARGE_CONNS: usize = 64;
const LARGE_RX_BUF: usize = 1024 * 1024;
const LARGE_TX_BUF: usize = 256 * 1024;
const RX_BUF: usize = 256 * 1024;
const TX_BUF: usize = 128 * 1024;
/// Chunks (each at most [`COPY_BUF`]) queued between a SOCKS client and the stack, per
/// direction. The buffers above do the windowing; a deep queue here would only hold memory.
const CHANNEL_CAP: usize = 32;
const COPY_BUF: usize = 64 * 1024;
const UDP_BURST_MAX: usize = 256;
const TX_QUEUE_MAX: usize = 2048;
const POOL_MAX: usize = 256;
const FIN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct TunnelStats {
    /// Bytes of tunnelled payload.
    pub tx: AtomicU64,
    pub rx: AtomicU64,
    /// Milliseconds since the last completed handshake/liveness check; `u64::MAX` = never.
    pub handshake_age_ms: AtomicU64,
    pub alive: AtomicBool,
}

impl Default for TunnelStats {
    fn default() -> Self {
        Self {
            tx: AtomicU64::new(0),
            rx: AtomicU64::new(0),
            handshake_age_ms: AtomicU64::new(u64::MAX),
            alive: AtomicBool::new(true),
        }
    }
}

/// Transport driver plugged into the userspace `smoltcp` TCP/IP engine.
pub trait TunnelDriver: Send + 'static {
    /// Queue initial handshake/keepalive datagrams before entering the event loop.
    fn start(&mut self, _net_out: &mut Vec<Vec<u8>>) {}

    /// Handle one incoming encrypted network datagram. Decrypted IPv4 packets should be passed
    /// to `on_ip_rx`, and control/handshake replies appended to `net_out`.
    fn on_network(
        &mut self,
        pkt: &[u8],
        on_ip_rx: &mut dyn FnMut(&[u8]),
        net_out: &mut Vec<Vec<u8>>,
    );

    /// Encapsulate one outbound plaintext IPv4 packet from `smoltcp`.
    fn encapsulate(&mut self, ip_pkt: &[u8], net_out: &mut Vec<Vec<u8>>);

    /// Periodic 250 ms timer tick for handshake retries, keepalives, or DPD.
    fn on_tick(&mut self, _net_out: &mut Vec<Vec<u8>>) {}

    /// Update live counters/handshake age and wake waiters. Return `false` to end the session.
    fn sync_stats(&mut self, stats: &TunnelStats, hs_notify: &Notify) -> bool;

    /// Optional graceful close datagram(s) sent when stopping cleanly.
    fn shutdown(&mut self, _net_out: &mut Vec<Vec<u8>>) {}
}

pub struct TunnelUser {
    /// Local SOCKS5 listener (egress for the bridge / `tunshim`).
    pub socks: SocketAddr,
    pub stats: Arc<TunnelStats>,
    hs_notify: Arc<Notify>,
    stop: watch::Sender<bool>,
}

impl TunnelUser {
    /// Spawn the `smoltcp` engine and local SOCKS5 listener over a connected `udp` socket.
    pub async fn spawn<D: TunnelDriver>(
        driver: D,
        udp: UdpSocket,
        addr: Ipv4Addr,
        dns: Ipv4Addr,
        mtu: usize,
    ) -> Result<TunnelUser> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let socks = listener.local_addr()?;
        let stats = Arc::new(TunnelStats::default());
        let (stop, srx) = watch::channel(false);
        let (req_tx, req_rx) = mpsc::unbounded_channel();
        let notify = Arc::new(Notify::new());
        let hs_notify = Arc::new(Notify::new());
        {
            let (n, s, mut stop) = (notify.clone(), req_tx, srx.clone());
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
            engine(
                driver,
                udp,
                addr,
                dns,
                mtu.clamp(576, 1500),
                req_rx,
                notify,
                hs_n,
                st.clone(),
                srx,
            )
            .await;
            st.alive.store(false, Ordering::Relaxed);
            hs_done.notify_waiters();
        });
        Ok(TunnelUser {
            socks,
            stats,
            hs_notify,
            stop,
        })
    }

    /// True once the tunnel handshake completed.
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

impl Drop for TunnelUser {
    fn drop(&mut self) {
        self.stop();
    }
}

// -------------------------------------------------------------- device --

struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    pool: Vec<Vec<u8>>,
    rx_recycled: Vec<Vec<u8>>,
    mtu: usize,
}
struct Rx<'a>(Vec<u8>, &'a mut Vec<Vec<u8>>);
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

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        let r = f(&self.0);
        recycle_buf(self.1, self.0);
        r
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
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: SInstant) -> Option<(Rx<'_>, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((
            Rx(p, &mut self.rx_recycled),
            Tx(&mut self.tx, &mut self.pool),
        ))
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
    port: u16,
    reply: Option<oneshot::Sender<Result<ClientIo, String>>>,
    client: Option<ClientIo>,
    to_client: Option<mpsc::Sender<Vec<u8>>>,
    from_client: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    off: usize,
    client_gone: bool,
    /// Last time a half-closed flow made progress; idle ones are aborted.
    closing_since: Option<Instant>,
    send_queued: usize,
    deadline: Instant,
}

struct DnsJob {
    h: SocketHandle,
    port: u16,
    query: Vec<u8>,
    sent: u8,
    next_try: Instant,
    deadline: Instant,
    reply: Option<oneshot::Sender<Option<Ipv4Addr>>>,
}

fn rand_u16() -> u16 {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 2];
    let _ = SystemRandom::new().fill(&mut b);
    u16::from_le_bytes(b)
}

fn alloc_port(port_ctr: &mut u16, used_ports: &HashSet<u16>) -> Option<u16> {
    const MIN: u16 = 20_000;
    const MAX: u16 = 60_000;
    const SPAN: u32 = (MAX - MIN + 1) as u32;
    for _ in 0..SPAN {
        *port_ctr = if *port_ctr >= MAX || *port_ctr < MIN {
            MIN
        } else {
            *port_ctr + 1
        };
        if !used_ports.contains(port_ctr) {
            return Some(*port_ctr);
        }
    }
    None
}

async fn send_net_all(udp: &UdpSocket, pkts: &mut Vec<Vec<u8>>) {
    for p in pkts.drain(..) {
        match udp.try_send(&p) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let _ = udp.send(&p).await;
            }
            Err(_) => {}
        }
    }
}

/// `(receive, send)` buffer sizes of a new connection when `open` others exist.
fn socket_buffers(open: usize) -> (usize, usize) {
    if open < LARGE_CONNS {
        (LARGE_RX_BUF, LARGE_TX_BUF)
    } else {
        (RX_BUF, TX_BUF)
    }
}

fn handle_req(
    req: Req,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    conns: &mut Vec<Conn>,
    dnsq: &mut Vec<DnsJob>,
    port_ctr: &mut u16,
    used_ports: &mut HashSet<u16>,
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
            let Some(port) = alloc_port(port_ctr, used_ports) else {
                let _ = reply.send(Err("no ephemeral ports available".into()));
                return;
            };
            let (rx_buf, tx_buf) = socket_buffers(conns.len());
            let mut s = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; rx_buf]),
                tcp::SocketBuffer::new(vec![0u8; tx_buf]),
            );
            s.set_nagle_enabled(false);
            s.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
            s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(45)));
            match s.connect(
                iface.context(),
                (remote.ip().to_owned(), remote.port()),
                port,
            ) {
                Err(e) => {
                    let _ = reply.send(Err(format!("{e}")));
                }
                Ok(()) => {
                    used_ports.insert(port);
                    let h = sockets.add(s);
                    let (c2r_tx, c2r_rx) = mpsc::channel(CHANNEL_CAP);
                    let (r2c_tx, r2c_rx) = mpsc::channel(CHANNEL_CAP);
                    conns.push(Conn {
                        h,
                        port,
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
                        send_queued: 0,
                        deadline: Instant::now() + Duration::from_secs(20),
                    });
                }
            }
        }
        Req::Resolve { name, reply } => {
            if dnsq.len() >= MAX_DNSQ {
                let _ = reply.send(None);
                return;
            }
            let Some(port) = alloc_port(port_ctr, used_ports) else {
                let _ = reply.send(None);
                return;
            };
            *dns_id = dns_id.wrapping_add(1);
            let mut s = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
            );
            if s.bind(port).is_err() {
                let _ = reply.send(None);
            } else {
                used_ports.insert(port);
                let h = sockets.add(s);
                dnsq.push(DnsJob {
                    h,
                    port,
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

async fn engine<D: TunnelDriver>(
    mut driver: D,
    udp: UdpSocket,
    addr: Ipv4Addr,
    dns: Ipv4Addr,
    mtu: usize,
    mut req_rx: mpsc::UnboundedReceiver<Req>,
    notify: Arc<Notify>,
    hs_notify: Arc<Notify>,
    stats: Arc<TunnelStats>,
    mut stop: watch::Receiver<bool>,
) {
    let t0 = Instant::now();
    let now = || SInstant::from_millis(t0.elapsed().as_millis() as i64);
    let mut dev = Dev {
        rx: VecDeque::with_capacity(256),
        tx: VecDeque::with_capacity(256),
        pool: Vec::with_capacity(POOL_MAX),
        rx_recycled: Vec::with_capacity(64),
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
    let mut used_ports: HashSet<u16> = HashSet::new();
    let mut port_ctr: u16 = 20000 + rand_u16() % 30000;
    let mut ubuf = vec![0u8; 65536];
    let mut net_out: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut timers = tokio::time::interval(Duration::from_millis(250));
    let mut dns_id: u16 = rand_u16();
    let mut udp_errs: u32 = 0;

    driver.start(&mut net_out);
    send_net_all(&udp, &mut net_out).await;
    if !driver.sync_stats(&stats, &hs_notify) {
        return;
    }

    let sleep = tokio::time::sleep(Duration::from_millis(250));
    tokio::pin!(sleep);

    loop {
        let delay = iface
            .poll_delay(now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(250))
            .clamp(Duration::from_millis(1), Duration::from_millis(250));
        sleep.as_mut().reset(tokio::time::Instant::now() + delay);
        tokio::select! {
            _ = stop.changed() => {
                driver.shutdown(&mut net_out);
                send_net_all(&udp, &mut net_out).await;
                break;
            }
            r = udp.recv(&mut ubuf) => {
                match r {
                    Ok(n) => {
                        udp_errs = 0;
                        let pool = &mut dev.pool;
                        let rxq = &mut dev.rx;
                        let mut push_ip = |ip_pkt: &[u8]| {
                            stats.rx.fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);
                            let mut b = take_buf(pool, ip_pkt.len());
                            b.copy_from_slice(ip_pkt);
                            rxq.push_back(b);
                        };
                        driver.on_network(&ubuf[..n], &mut push_ip, &mut net_out);
                        for _ in 0..UDP_BURST_MAX {
                            match udp.try_recv(&mut ubuf) {
                                Ok(n) => driver.on_network(&ubuf[..n], &mut push_ip, &mut net_out),
                                Err(_) => break,
                            }
                        }
                        send_net_all(&udp, &mut net_out).await;
                        if !driver.sync_stats(&stats, &hs_notify) {
                            break;
                        }
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => continue,
                    Err(_) => {
                        udp_errs = udp_errs.saturating_add(1);
                        if udp_errs >= 3 {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        } else {
                            tokio::task::yield_now().await;
                        }
                    }
                }
            }
            _ = notify.notified() => {}
            req = req_rx.recv() => {
                let Some(req) = req else { break };
                handle_req(req, &mut iface, &mut sockets, &mut conns, &mut dnsq, &mut port_ctr, &mut used_ports, &mut dns_id);
                for _ in 0..32 {
                    match req_rx.try_recv() {
                        Ok(r) => handle_req(r, &mut iface, &mut sockets, &mut conns, &mut dnsq, &mut port_ctr, &mut used_ports, &mut dns_id),
                        Err(_) => break,
                    }
                }
            }
            _ = timers.tick() => {
                driver.on_tick(&mut net_out);
                send_net_all(&udp, &mut net_out).await;
                if !driver.sync_stats(&stats, &hs_notify) {
                    break;
                }
            }
            _ = &mut sleep => {}
        }

        for _pass in 0..4 {
            let t = now();
            iface.poll(t, &mut dev, &mut sockets);
            for b in dev.rx_recycled.drain(..) {
                recycle_buf(&mut dev.pool, b);
            }
            service_tcp(&mut conns, &mut sockets, &mut used_ports);
            service_dns(&mut dnsq, &mut sockets, &mut used_ports, dns);
            iface.poll(t, &mut dev, &mut sockets);
            for b in dev.rx_recycled.drain(..) {
                recycle_buf(&mut dev.pool, b);
            }
            while let Some(pkt) = dev.tx.pop_front() {
                stats.tx.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                driver.encapsulate(&pkt, &mut net_out);
                recycle_buf(&mut dev.pool, pkt);
            }
            send_net_all(&udp, &mut net_out).await;
            if dev.rx.is_empty() && dev.tx.is_empty() {
                break;
            }
        }
    }
}

fn service_tcp(conns: &mut Vec<Conn>, sockets: &mut SocketSet<'_>, used_ports: &mut HashSet<u16>) {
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
                    used_ports.remove(&c.port);
                    return false;
                }
            }
        }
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
        if c.closing_since.is_none()
            && matches!(
                s.state(),
                tcp::State::FinWait1
                    | tcp::State::FinWait2
                    | tcp::State::Closing
                    | tcp::State::LastAck
            )
        {
            c.closing_since = Some(Instant::now());
        }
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
                        if let Some(t) = &mut c.closing_since {
                            *t = Instant::now();
                        }
                    }
                    _ => break,
                }
            }
            if !s.can_recv() && !s.may_recv() {
                c.to_client = None;
            }
        }
        // an upload that is still draining after the FIN is progress too
        if s.send_queue() < c.send_queued {
            if let Some(t) = &mut c.closing_since {
                *t = Instant::now();
            }
        }
        c.send_queued = s.send_queue();
        // unread data only matters while somebody can still receive it
        let unread = s.can_recv() && c.to_client.as_ref().is_some_and(|t| !t.is_closed());
        let dead = matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait) && !unread
            || c.closing_since
                .map(|t| t.elapsed() > FIN_IDLE_TIMEOUT)
                .unwrap_or(false);
        if dead {
            s.abort();
            sockets.remove(c.h);
            used_ports.remove(&c.port);
            return false;
        }
        true
    });
}

fn service_dns(
    jobs: &mut Vec<DnsJob>,
    sockets: &mut SocketSet<'_>,
    used_ports: &mut HashSet<u16>,
    dns: Ipv4Addr,
) {
    jobs.retain_mut(|j| {
        let s = sockets.get_mut::<udp::Socket>(j.h);
        let mut answer = None;
        let mut got_reply = false;
        while let Ok((data, _)) = s.recv() {
            if !crate::dns::reply_matches(&j.query, data) {
                continue;
            }
            // Fail fast on NXDOMAIN / NODATA / SERVFAIL instead of retrying 4x for 9 s.
            got_reply = true;
            if let Some(ip) = crate::dns::answer_ipv4s(data).first() {
                answer = Some(*ip);
            }
            break;
        }
        let done = got_reply
            || Instant::now() > j.deadline
            || (j.sent >= 4 && Instant::now() >= j.next_try);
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
            used_ports.remove(&j.port);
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
    let target = tokio::time::timeout(Duration::from_secs(15), async {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).await?;
        if h[0] != 5 {
            bail!("not SOCKS5");
        }
        let mut methods = vec![0u8; h[1] as usize];
        s.read_exact(&mut methods).await?;
        if !methods.contains(&0x00) {
            let _ = s.write_all(&[5, 0xff]).await;
            return Ok(None);
        }
        s.write_all(&[5, 0]).await?;
        let mut r = [0u8; 3];
        s.read_exact(&mut r).await?;
        if r[0] != 5 {
            reply_code(&mut s, 0x01).await;
            return Ok(None);
        }
        if r[1] != 1 {
            reply_code(&mut s, 0x07).await;
            return Ok(None);
        }
        let target = socks::read_target(&mut s)
            .await
            .map_err(|e| anyhow!("{e:?}"))?;
        Ok::<_, anyhow::Error>(Some(target))
    })
    .await
    .map_err(|_| anyhow!("SOCKS5 handshake timed out"))??;
    let Some(target) = target else {
        return Ok(());
    };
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
                        if c.len() >= 4096 {
                            c.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(120));
                            if c.len() >= 4096 {
                                let mut by_age: Vec<(Instant, String)> =
                                    c.iter().map(|(k, (_, t))| (*t, k.clone())).collect();
                                by_age.sort_by_key(|(t, _)| *t);
                                for (_, old_k) in by_age.into_iter().take(512) {
                                    c.remove(&old_k);
                                }
                            }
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
            notify.notify_one();
        }
        let _ = wr.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Carries the raw IP packets over loopback UDP: no encryption, always up.
    struct Plain;
    impl TunnelDriver for Plain {
        fn on_network(&mut self, p: &[u8], rx: &mut dyn FnMut(&[u8]), _: &mut Vec<Vec<u8>>) {
            rx(p)
        }
        fn encapsulate(&mut self, p: &[u8], out: &mut Vec<Vec<u8>>) {
            out.push(p.to_vec())
        }
        fn sync_stats(&mut self, _: &TunnelStats, _: &Notify) -> bool {
            true
        }
    }

    /// The far end of the tunnel: one TCP server which reads until the client's
    /// FIN, then sends `answer` bytes and closes.
    async fn remote(net: UdpSocket, answer: usize) {
        remote_with(net, answer, 65536).await
    }

    async fn remote_with(net: UdpSocket, answer: usize, tx_buf: usize) {
        let t0 = Instant::now();
        let now = || SInstant::from_millis(t0.elapsed().as_millis() as i64);
        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            pool: vec![],
            rx_recycled: vec![],
            mtu: 1400,
        };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 9, 0, 1), 24));
        });
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 65536]),
            tcp::SocketBuffer::new(vec![0u8; tx_buf]),
        );
        sock.listen(80).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let h = sockets.add(sock);
        let mut sent = 0;
        let mut buf = vec![0u8; 65536];
        loop {
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(2), net.recv(&mut buf)).await
            {
                dev.rx.push_back(buf[..n].to_vec());
            }
            iface.poll(now(), &mut dev, &mut sockets);
            let s = sockets.get_mut::<tcp::Socket>(h);
            while s.can_recv() {
                s.recv(|b| (b.len(), ())).unwrap();
            }
            if s.state() == tcp::State::CloseWait {
                if sent < answer && s.can_send() {
                    sent += s
                        .send_slice(&vec![7u8; (answer - sent).min(16384)])
                        .unwrap();
                }
                if sent == answer {
                    s.close();
                }
            }
            iface.poll(now(), &mut dev, &mut sockets);
            while let Some(p) = dev.tx.pop_front() {
                let _ = net.send(&p).await;
            }
        }
    }

    /// A long path: forwards datagrams between the two sockets `one_way` late.
    async fn long_path(a: UdpSocket, b: UdpSocket, one_way: Duration) {
        let (a, b) = (Arc::new(a), Arc::new(b));
        for (from, to) in [(a.clone(), b.clone()), (b, a)] {
            let (tx, mut rx) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = from.recv(&mut buf).await {
                    let _ = tx.send((tokio::time::Instant::now() + one_way, buf[..n].to_vec()));
                }
            });
            tokio::spawn(async move {
                while let Some((due, p)) = rx.recv().await {
                    tokio::time::sleep_until(due).await;
                    let _ = to.send(&p).await;
                }
            });
        }
    }

    async fn linked_pair() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        crate::wgudp::tune_udp_socket(&a, 4 * 1024 * 1024);
        crate::wgudp::tune_udp_socket(&b, 4 * 1024 * 1024);
        (a, b)
    }

    /// Download speed of one connection over a 200 ms path. A benchmark, not a CI check:
    /// `cargo test -p sepehr-core --release -- --ignored --nocapture long_path`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn long_path_download_speed() {
        const ANSWER: usize = 8 * 1024 * 1024;
        let (ours, near) = linked_pair().await;
        let (far, theirs) = linked_pair().await;
        long_path(near, far, Duration::from_millis(100)).await;
        tokio::spawn(remote_with(theirs, ANSWER, 2 * 1024 * 1024));
        let ip = Ipv4Addr::new(10, 9, 0, 2);
        let t = TunnelUser::spawn(Plain, ours, ip, Ipv4Addr::new(10, 9, 0, 1), 1400)
            .await
            .unwrap();
        let mut c = TcpStream::connect(t.socks).await.unwrap();
        c.write_all(&[5, 1, 0, 5, 1, 0, 1, 10, 9, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut head = [0u8; 12];
        c.read_exact(&mut head).await.unwrap();
        let start = Instant::now();
        c.shutdown().await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), ANSWER);
        let secs = start.elapsed().as_secs_f64();
        println!("{:.1} Mbit/s ({secs:.2} s)", ANSWER as f64 * 8e-6 / secs);
    }

    #[test]
    fn only_the_first_connections_get_large_windows() {
        assert_eq!(socket_buffers(0), (LARGE_RX_BUF, LARGE_TX_BUF));
        assert_eq!(
            socket_buffers(LARGE_CONNS - 1),
            (LARGE_RX_BUF, LARGE_TX_BUF)
        );
        assert_eq!(socket_buffers(LARGE_CONNS), (RX_BUF, TX_BUF));
        assert_eq!(socket_buffers(MAX_CONNS), (RX_BUF, TX_BUF));
    }

    #[tokio::test]
    async fn half_closed_upload_receives_the_whole_answer() {
        const ANSWER: usize = 2 * 1024 * 1024;
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        tokio::spawn(remote(b, ANSWER));
        let ip = Ipv4Addr::new(10, 9, 0, 2);
        let t = TunnelUser::spawn(Plain, a, ip, Ipv4Addr::new(10, 9, 0, 1), 1400)
            .await
            .unwrap();
        let run = async {
            let mut c = TcpStream::connect(t.socks).await.unwrap();
            c.write_all(&[5, 1, 0, 5, 1, 0, 1, 10, 9, 0, 1, 0, 80])
                .await
                .unwrap();
            let mut head = [0u8; 12];
            c.read_exact(&mut head).await.unwrap();
            assert_eq!(head[3], 0, "SOCKS5 connect failed");
            c.write_all(&[1u8; 100_000]).await.unwrap();
            c.shutdown().await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), ANSWER);
        };
        tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .expect("transfer stalled");
    }
}

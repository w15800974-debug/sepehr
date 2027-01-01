//! The packet relay of the Windows TUN: IPv4 packets <-> SOCKS5 through a `smoltcp` stack.
//! Independent of Wintun so it is exercised by tests on every platform.
use sepehr_core::socks::{self, Target};
use sepehr_core::wgudp;
use smoltcp::iface::{Config as SConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

pub const WINTUN_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const WINTUN_PREFIX: u8 = 15;
const MAX_TCP_FLOWS: usize = 512;
const MAX_UDP_FLOWS: usize = 256;
const TCP_BUF: usize = 128 * 1024;

struct VirtDev {
    rx: VecDeque<Vec<u8>>,
    tx_out: Vec<Vec<u8>>,
    mtu: usize,
}

struct VToken(Vec<u8>);
struct VTx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for VToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for VTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for VirtDev {
    type RxToken<'a> = VToken;
    type TxToken<'a> = VTx<'a>;

    fn receive(&mut self, _ts: SInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((VToken(p), VTx(&mut self.tx_out)))
    }

    fn transmit(&mut self, _ts: SInstant) -> Option<Self::TxToken<'_>> {
        Some(VTx(&mut self.tx_out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

struct TcpFlow {
    handle: SocketHandle,
    /// `None` once the application's FIN was passed on to the proxy.
    to_proxy: Option<mpsc::Sender<Vec<u8>>>,
    from_proxy: mpsc::Receiver<Vec<u8>>,
    pending_tx: Vec<u8>,
    eof_in: bool,
    eof_out: bool,
}

struct UdpFlow {
    tx: mpsc::Sender<(Ipv4Addr, u16, Vec<u8>)>,
    last_seen: Instant,
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    if i < hdr.len() {
        sum += (hdr[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // UDP checksum 0 is valid for IPv4.
    pkt[28..].copy_from_slice(payload);
    pkt
}

/// May this UDP datagram go to the proxy? `header` is the IPv4 header.
fn relayable_udp(header: &[u8], dst: Ipv4Addr) -> bool {
    // Fragments are not reassembled here: the first one is truncated and the others carry no
    // ports at all, so forwarding them would deliver garbage.
    let fragment = u16::from_be_bytes([header[6], header[7]]) & 0x3FFF != 0;
    // Windows sends LLMNR / SSDP / NetBIOS discovery out of every adapter: that is for the
    // local network and names this machine, not something for the far end of the tunnel.
    let local_only = dst.is_multicast()
        || dst.is_broadcast()
        || dst == Ipv4Addr::from(u32::from(WINTUN_IP) | (u32::MAX >> WINTUN_PREFIX));
    !fragment && !local_only
}

/// Where the relay writes the IPv4 packets it produces (the Wintun session, or a test double).
pub trait PacketSink: Send + Sync + 'static {
    fn send_packet(&self, pkt: &[u8]);
}

pub async fn run_relay<S: PacketSink>(
    dev: Arc<S>,
    mut tun_rx: mpsc::Receiver<Vec<u8>>,
    relay_socks: SocketAddr,
    mtu: usize,
    stop: Arc<AtomicBool>,
) {
    let mut vdev = VirtDev {
        rx: VecDeque::new(),
        tx_out: Vec::new(),
        mtu,
    };
    let mut iface = Interface::new(
        SConfig::new(HardwareAddress::Ip),
        &mut vdev,
        SInstant::now(),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(WINTUN_IP), WINTUN_PREFIX));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(WINTUN_IP);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), TcpFlow> = HashMap::new();
    let mut udp_flows: HashMap<(Ipv4Addr, u16), UdpFlow> = HashMap::new();
    let mut last_gc = Instant::now();
    // Proxy tasks wake the loop. A plain 1 ms sleep is ~15 ms on Windows, which capped every
    // connection at a couple of MB/s and kept a core busy while idle.
    let wake = Arc::new(tokio::sync::Notify::new());
    let mut woken_by: Option<Vec<u8>> = None;

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // Drain packets coming from Wintun.
        for _ in 0..256 {
            let Some(pkt) = woken_by.take().or_else(|| tun_rx.try_recv().ok()) else {
                break;
            };
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                continue;
            }
            let proto = pkt[9];
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let body = &pkt[ihl..];

            if proto == 6 && body.len() >= 20 {
                let src_port = u16::from_be_bytes([body[0], body[1]]);
                let dst_port = u16::from_be_bytes([body[2], body[3]]);
                let flags = body[13];
                let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
                let key = (src_ip, src_port, dst_ip, dst_port);
                if is_syn && !tcp_flows.contains_key(&key) && tcp_flows.len() < MAX_TCP_FLOWS {
                    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
                    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
                    let mut sock = tcp::Socket::new(rx, tx);
                    sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
                    // Windows delays its ACKs (up to 200 ms): Nagle's algorithm would hold
                    // back the tail of every response until then
                    sock.set_nagle_enabled(false);
                    // reap half-open / vanished local peers
                    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
                    let listen_ep = IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port);
                    if sock.listen(listen_ep).is_ok() {
                        let handle = sockets.add(sock);
                        let (to_proxy, mut rx_p) = mpsc::channel::<Vec<u8>>(64);
                        let (tx_p, from_proxy) = mpsc::channel::<Vec<u8>>(64);
                        let target =
                            Target::Ip(SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)));
                        let wake_up = wake.clone();
                        let wake_down = wake.clone();
                        tokio::spawn(async move {
                            // wakes the loop when `tx_p` is dropped by any exit path below
                            let _wake = WakeOnDrop(wake_down.clone());
                            let tx_p = tx_p;
                            let Ok(stream) =
                                socks::connect_via(relay_socks, &target, Duration::from_secs(8))
                                    .await
                            else {
                                return;
                            };
                            stream.set_nodelay(true).ok();
                            let (mut sr, mut sw) = stream.into_split();
                            let up = tokio::spawn(async move {
                                while let Some(chunk) = rx_p.recv().await {
                                    wake_up.notify_one();
                                    if sw.write_all(&chunk).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = sw.shutdown().await;
                            });
                            let mut buf = vec![0u8; 32 * 1024];
                            loop {
                                match sr.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if tx_p.send(buf[..n].to_vec()).await.is_err() {
                                            break;
                                        }
                                        wake_down.notify_one();
                                    }
                                }
                            }
                            // the server finished sending: the application may still upload
                            drop(tx_p);
                            wake_down.notify_one();
                            let _ = up.await;
                        });
                        tcp_flows.insert(
                            key,
                            TcpFlow {
                                handle,
                                to_proxy: Some(to_proxy),
                                from_proxy,
                                pending_tx: Vec::new(),
                                eof_in: false,
                                eof_out: false,
                            },
                        );
                    }
                }
                vdev.rx.push_back(pkt);
            } else if proto == 17 && body.len() >= 8 {
                if !relayable_udp(&pkt[..ihl], dst_ip) {
                    continue;
                }
                let src_port = u16::from_be_bytes([body[0], body[1]]);
                let dst_port = u16::from_be_bytes([body[2], body[3]]);
                let payload = body[8..].to_vec();
                let ukey = (src_ip, src_port);
                // a flow whose association failed or idled out must be rebuilt, not reused
                if udp_flows.get(&ukey).is_some_and(|f| f.tx.is_closed()) {
                    udp_flows.remove(&ukey);
                }
                // full: the longest-idle association makes room (DNS alone uses many ports)
                if !udp_flows.contains_key(&ukey) && udp_flows.len() >= MAX_UDP_FLOWS {
                    let oldest = udp_flows.iter().min_by_key(|(_, f)| f.last_seen);
                    if let Some(k) = oldest.map(|(k, _)| *k) {
                        udp_flows.remove(&k);
                    }
                }
                if !udp_flows.contains_key(&ukey) && udp_flows.len() < MAX_UDP_FLOWS {
                    let (utx, mut urx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(64);
                    let dev_u = dev.clone();
                    tokio::spawn(async move {
                        let Ok((_ctl, sock, _relay)) = wgudp::associate(relay_socks).await else {
                            return;
                        };
                        let sock = Arc::new(sock);
                        let mut frame = vec![0u8; 65536];
                        let mut rbuf = vec![0u8; 65536];
                        loop {
                            tokio::select! {
                                req = tokio::time::timeout(Duration::from_secs(60), urx.recv()) => {
                                    match req {
                                        Ok(Some((dip, dport, data))) => {
                                            if let Some(n) = wgudp::write_socks_udp(&mut frame, dip, dport, &data) {
                                                let _ = sock.send(&frame[..n]).await;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                                rep = sock.recv(&mut rbuf) => {
                                    let Ok(n) = rep else { break };
                                    if let Some((Some(from_v4), off)) = wgudp::unwrap(&rbuf[..n]) {
                                        let pkt = build_ipv4_udp(*from_v4.ip(), from_v4.port(), src_ip, src_port, &rbuf[off..n]);
                                        dev_u.send_packet(&pkt);
                                    }
                                }
                            }
                        }
                    });
                    udp_flows.insert(
                        ukey,
                        UdpFlow {
                            tx: utx,
                            last_seen: Instant::now(),
                        },
                    );
                }
                if let Some(f) = udp_flows.get_mut(&ukey) {
                    f.last_seen = Instant::now();
                    let _ = f.tx.try_send((dst_ip, dst_port, payload));
                }
            }
        }

        // Ingest first, so the pump below sees this iteration's data: the loop sleeps until the
        // next event and must not leave received bytes waiting in a socket buffer.
        iface.poll(SInstant::now(), &mut vdev, &mut sockets);

        // Pump active TCP flows between smoltcp and SOCKS5 channels.
        let mut dead_tcp = Vec::new();
        for (&key, flow) in &mut tcp_flows {
            let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
            while sock.can_recv() && !flow.eof_in {
                let Some(to_proxy) = flow.to_proxy.as_ref() else {
                    break;
                };
                let got = sock.recv(|data| {
                    let take = data.len().min(32 * 1024);
                    match to_proxy.try_send(data[..take].to_vec()) {
                        Ok(()) => (take, (take, false)),
                        Err(mpsc::error::TrySendError::Full(_)) => (0, (0, false)),
                        Err(mpsc::error::TrySendError::Closed(_)) => (take, (take, true)),
                    }
                });
                match got {
                    Ok((_, true)) => flow.eof_in = true,
                    Ok((n, false)) if n > 0 => {}
                    _ => break,
                }
            }
            // the application sent FIN and everything was forwarded: half-close upstream
            if !sock.can_recv() && sock.state() == tcp::State::CloseWait {
                flow.to_proxy = None;
            }
            if !flow.eof_out {
                while flow.pending_tx.is_empty() {
                    match flow.from_proxy.try_recv() {
                        Ok(b) => flow.pending_tx = b,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.eof_out = true;
                            sock.close();
                            flow.eof_out = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                    if sock.can_send() {
                        if let Ok(sent) = sock.send_slice(&flow.pending_tx) {
                            flow.pending_tx.drain(..sent);
                        }
                    }
                }
                if !flow.pending_tx.is_empty() && sock.can_send() {
                    if let Ok(sent) = sock.send_slice(&flow.pending_tx) {
                        flow.pending_tx.drain(..sent);
                    }
                }
            }
            if (!sock.is_active() && !sock.can_recv() && flow.eof_out && flow.pending_tx.is_empty())
                || sock.state() == tcp::State::Closed
            {
                dead_tcp.push(key);
            }
        }
        for k in dead_tcp {
            if let Some(f) = tcp_flows.remove(&k) {
                sockets.remove(f.handle);
            }
        }

        // Poll smoltcp and flush synthesized IPv4 packets back to Wintun.
        iface.poll(SInstant::now(), &mut vdev, &mut sockets);
        for out in vdev.tx_out.drain(..) {
            dev.send_packet(&out);
        }

        if last_gc.elapsed() > Duration::from_secs(15) {
            last_gc = Instant::now();
            udp_flows.retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(60));
        }
        if !tun_rx.is_empty() {
            tokio::task::yield_now().await;
            continue;
        }
        let delay = iface
            .poll_delay(SInstant::now(), &sockets)
            .map_or(50_000, |d| d.total_micros())
            .clamp(1_000, 50_000);
        tokio::select! {
            pkt = tun_rx.recv() => woken_by = pkt,
            _ = wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_micros(delay)) => {}
        }
    }
}

struct WakeOnDrop(Arc<tokio::sync::Notify>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    struct Sink(mpsc::UnboundedSender<Vec<u8>>);
    impl PacketSink for Sink {
        fn send_packet(&self, pkt: &[u8]) {
            let _ = self.0.send(pkt.to_vec());
        }
    }

    /// A SOCKS5 server that reads the whole upload (until the half-close) and only then
    /// answers with it, so the test fails if the application's FIN is not passed on.
    async fn fake_socks() -> (SocketAddr, Arc<Mutex<usize>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let got = Arc::new(Mutex::new(0));
        let got_t = got.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let got = got_t.clone();
                tokio::spawn(async move {
                    let mut hello = [0u8; 2];
                    s.read_exact(&mut hello).await.unwrap();
                    let mut methods = vec![0u8; hello[1] as usize];
                    s.read_exact(&mut methods).await.unwrap();
                    s.write_all(&[5, 0]).await.unwrap();
                    let mut req = [0u8; 10];
                    s.read_exact(&mut req).await.unwrap();
                    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();
                    let mut all = Vec::new();
                    s.read_to_end(&mut all).await.unwrap();
                    *got.lock().unwrap() = all.len();
                    s.write_all(&all).await.unwrap();
                    s.shutdown().await.unwrap();
                });
            }
        });
        (addr, got)
    }

    #[test]
    fn fragments_and_local_discovery_stay_out_of_the_proxy() {
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let mut pkt = build_ipv4_udp(WINTUN_IP, 5000, dst, 53, b"x");
        assert!(relayable_udp(&pkt[..20], dst));
        pkt[6] = 0x40; // don't fragment
        assert!(relayable_udp(&pkt[..20], dst));
        pkt[6] = 0x20; // more fragments
        assert!(!relayable_udp(&pkt[..20], dst));
        (pkt[6], pkt[7]) = (0, 185); // a later fragment
        assert!(!relayable_udp(&pkt[..20], dst));
        pkt[7] = 0;
        for local in [
            "224.0.0.252",
            "239.255.255.250",
            "255.255.255.255",
            "198.19.255.255",
        ] {
            assert!(
                !relayable_udp(&pkt[..20], local.parse().unwrap()),
                "{local}"
            );
        }
    }

    /// Windows delays ACKs by up to 200 ms: with Nagle's algorithm in the relay, a small piece
    /// of a download would sit there until the one before it is acknowledged.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn small_download_pieces_do_not_wait_for_the_applications_ack() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut hello = [0u8; 3];
            s.read_exact(&mut hello).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.write_all(&[1u8; 100]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(&[2u8; 100]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let (to_relay, relay_rx) = mpsc::channel(512);
        let (sink_tx, mut from_relay) = mpsc::unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        let relay = tokio::spawn(run_relay(
            Arc::new(Sink(sink_tx)),
            relay_rx,
            socks_addr,
            1500,
            stop.clone(),
        ));
        let mut dev = VirtDev {
            rx: VecDeque::new(),
            tx_out: Vec::new(),
            mtu: 1500,
        };
        let mut iface =
            Interface::new(SConfig::new(HardwareAddress::Ip), &mut dev, SInstant::now());
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(WINTUN_IP), WINTUN_PREFIX));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(198, 18, 0, 2))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let mut app = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 65536]),
            tcp::SocketBuffer::new(vec![0u8; 65536]),
        );
        app.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1000)));
        let handle = sockets.add(app);
        sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(
                iface.context(),
                (IpAddress::v4(93, 184, 216, 34), 80),
                40000,
            )
            .unwrap();

        let started = Instant::now();
        let mut first = None;
        let mut got = 0;
        while got < 200 {
            assert!(started.elapsed() < Duration::from_secs(5), "stalled: {got}");
            while let Ok(p) = from_relay.try_recv() {
                dev.rx.push_back(p);
            }
            iface.poll(SInstant::now(), &mut dev, &mut sockets);
            let s = sockets.get_mut::<tcp::Socket>(handle);
            while s.can_recv() {
                got += s.recv(|d| (d.len(), d.len())).unwrap();
                first.get_or_insert_with(Instant::now);
            }
            iface.poll(SInstant::now(), &mut dev, &mut sockets);
            for p in dev.tx_out.drain(..) {
                to_relay.send(p).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let gap = first.unwrap().elapsed();
        assert!(
            gap < Duration::from_millis(500),
            "second piece held back: {gap:?}"
        );
        stop.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay must stop")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_upload_half_close_and_download_complete() {
        const LEN: usize = 2 * 1024 * 1024;
        let (socks_addr, got) = fake_socks().await;
        let (to_relay, relay_rx) = mpsc::channel(512);
        let (sink_tx, mut from_relay) = mpsc::unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        let relay = tokio::spawn(run_relay(
            Arc::new(Sink(sink_tx)),
            relay_rx,
            socks_addr,
            1500,
            stop.clone(),
        ));

        // the "application": a second smoltcp stack on the other side of the tunnel
        let mut dev = VirtDev {
            rx: VecDeque::new(),
            tx_out: Vec::new(),
            mtu: 1500,
        };
        let mut iface =
            Interface::new(SConfig::new(HardwareAddress::Ip), &mut dev, SInstant::now());
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(WINTUN_IP), WINTUN_PREFIX));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(198, 18, 0, 2))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
        ));
        sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(
                iface.context(),
                (IpAddress::v4(93, 184, 216, 34), 80),
                40000,
            )
            .unwrap();

        let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let (mut sent, mut back, mut closed) = (0, Vec::new(), false);
        let started = Instant::now();
        while back.len() < LEN {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "stalled: sent {sent}, received {}",
                back.len()
            );
            while let Ok(p) = from_relay.try_recv() {
                dev.rx.push_back(p);
            }
            iface.poll(SInstant::now(), &mut dev, &mut sockets);
            let s = sockets.get_mut::<tcp::Socket>(handle);
            if s.can_send() && sent < LEN {
                sent += s.send_slice(&data[sent..]).unwrap();
            }
            if sent == LEN && !closed {
                s.close();
                closed = true;
            }
            while s.can_recv() {
                s.recv(|d| {
                    back.extend_from_slice(d);
                    (d.len(), ())
                })
                .unwrap();
            }
            iface.poll(SInstant::now(), &mut dev, &mut sockets);
            for p in dev.tx_out.drain(..) {
                to_relay.send(p).await.unwrap();
            }
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        assert_eq!(*got.lock().unwrap(), LEN);
        assert!(back == data, "payload corrupted");
        stop.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay must stop")
            .unwrap();
    }
}

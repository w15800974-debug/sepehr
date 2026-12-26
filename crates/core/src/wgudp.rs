//! Local UDP relay in front of WireGuard.
//!
//! WireGuard (kernel `sepehrwg0` or the userspace engine) is pointed at
//! `127.0.0.1:<relay>`. Every datagram is forwarded to the Windscribe node
//!
//! * **directly** (plain UDP), or
//! * **through Aether's SOCKS5 `UDP ASSOCIATE`** (stage 1, the anti-DPI hop): the
//!   WireGuard packets travel as UDP datagrams inside Aether's own carrier, so there is
//!   no TCP-over-TCP and the inner MTU is the 1280 Aether uses.
//!
//! The destination port can be changed at any time ([`Relay::set_port`]); this is how the
//! alternative Windscribe WireGuard ports (80, 53, 123, 1194, 65142) are tried when the
//! default 443 does not answer. A dropped control connection (Aether restarted its
//! carrier) is re-associated transparently.
use crate::socks::{self, Target};
use anyhow::{anyhow, bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream {
    /// Plain UDP to the node.
    Direct,
    /// SOCKS5 `UDP ASSOCIATE` at this address (Aether, stage 1).
    Socks5(SocketAddr),
}

#[derive(Default, Debug)]
pub struct RelayStats {
    /// Datagrams WireGuard → node.
    pub up: AtomicU64,
    /// Datagrams node → WireGuard.
    pub down: AtomicU64,
    /// How often the SOCKS5 association had to be rebuilt.
    pub reassoc: AtomicU64,
}

pub struct Relay {
    /// Where WireGuard must point its endpoint.
    pub local: SocketAddr,
    port: Arc<AtomicU16>,
    pub stats: Arc<RelayStats>,
    stop: watch::Sender<bool>,
}

#[cfg(unix)]
pub(crate) fn tune_udp_socket(sock: &UdpSocket, buf_bytes: usize) {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let sz = buf_bytes.min(i32::MAX as usize) as libc::c_int;
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // Best-effort OS buffer raise to reduce UDP drops under bursty WireGuard traffic.
    // SAFETY: `fd` is a valid socket owned by `sock` and `sz` points to a valid `c_int`.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&sz as *const libc::c_int).cast(),
            len,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&sz as *const libc::c_int).cast(),
            len,
        );
    }
}

#[cfg(not(unix))]
pub(crate) fn tune_udp_socket(_sock: &UdpSocket, _buf_bytes: usize) {}

const UDP_SOCK_BUF: usize = 2 * 1024 * 1024;
const UDP_BURST: usize = 64;

impl Relay {
    pub async fn start(upstream: Upstream, ip: Ipv4Addr, port: u16) -> Result<Relay> {
        let local = UdpSocket::bind("127.0.0.1:0").await?;
        tune_udp_socket(&local, UDP_SOCK_BUF);
        let addr = local.local_addr()?;
        let up = Up::open(upstream).await?;
        let port = Arc::new(AtomicU16::new(port));
        let stats = Arc::new(RelayStats::default());
        let (stop, srx) = watch::channel(false);
        tokio::spawn(run(
            local,
            up,
            upstream,
            ip,
            port.clone(),
            stats.clone(),
            srx,
        ));
        Ok(Relay {
            local: addr,
            port,
            stats,
            stop,
        })
    }

    pub fn set_port(&self, p: u16) {
        self.port.store(p, Ordering::Relaxed);
    }

    pub fn port(&self) -> u16 {
        self.port.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

// ------------------------------------------------------------ upstream --

enum Up {
    Direct(UdpSocket),
    Socks { ctl: TcpStream, sock: UdpSocket },
}

enum Event {
    /// Payload range inside the receive buffer.
    Data(usize, usize),
    Closed,
}

impl Up {
    async fn open(upstream: Upstream) -> Result<Up> {
        match upstream {
            Upstream::Direct => {
                let s = UdpSocket::bind("0.0.0.0:0").await?;
                tune_udp_socket(&s, UDP_SOCK_BUF);
                #[cfg(windows)]
                crate::winnet::bind_udp_to_physical(&s, Ipv4Addr::new(1, 1, 1, 1));
                Ok(Up::Direct(s))
            }
            Upstream::Socks5(proxy) => {
                let (ctl, sock, _relay) = associate(proxy).await?;
                Ok(Up::Socks { ctl, sock })
            }
        }
    }

    fn frame(
        &self,
        payload: &[u8],
        ip: Ipv4Addr,
        port: u16,
        scratch: &mut [u8],
    ) -> std::io::Result<usize> {
        match self {
            Up::Direct(_) => {
                if payload.len() > scratch.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "datagram too large",
                    ));
                }
                scratch[..payload.len()].copy_from_slice(payload);
                Ok(payload.len())
            }
            Up::Socks { .. } => write_socks_udp(scratch, ip, port, payload).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "datagram too large")
            }),
        }
    }

    fn try_send(
        &self,
        payload: &[u8],
        ip: Ipv4Addr,
        port: u16,
        scratch: &mut [u8],
    ) -> std::io::Result<()> {
        let len = self.frame(payload, ip, port, scratch)?;
        match self {
            Up::Direct(s) => s
                .try_send_to(&scratch[..len], SocketAddr::from((ip, port)))
                .map(|_| ()),
            Up::Socks { sock, .. } => sock.try_send(&scratch[..len]).map(|_| ()),
        }
    }

    async fn send(
        &self,
        payload: &[u8],
        ip: Ipv4Addr,
        port: u16,
        scratch: &mut [u8],
    ) -> std::io::Result<()> {
        let len = self.frame(payload, ip, port, scratch)?;
        match self {
            Up::Direct(s) => s
                .send_to(&scratch[..len], SocketAddr::from((ip, port)))
                .await
                .map(|_| ()),
            Up::Socks { sock, .. } => sock.send(&scratch[..len]).await.map(|_| ()),
        }
    }

    fn try_next(&self, buf: &mut [u8], ip: Ipv4Addr) -> Option<Event> {
        match self {
            Up::Direct(s) => loop {
                match s.try_recv_from(buf) {
                    Ok((n, from)) if from.ip() == std::net::IpAddr::V4(ip) => {
                        return Some(Event::Data(0, n));
                    }
                    Ok(_) => continue,
                    Err(_) => return None,
                }
            },
            Up::Socks { sock, .. } => loop {
                match sock.try_recv(buf) {
                    Ok(n) => {
                        if let Some((src, start)) = unwrap_src(&buf[..n]) {
                            if src.map(|a| a == IpAddr::V4(ip)).unwrap_or(true) {
                                return Some(Event::Data(start, n));
                            }
                        }
                    }
                    Err(_) => return None,
                }
            },
        }
    }

    async fn next(&mut self, buf: &mut [u8], ip: Ipv4Addr) -> Event {
        match self {
            Up::Direct(s) => loop {
                match s.recv_from(buf).await {
                    Ok((n, from)) if from.ip() == std::net::IpAddr::V4(ip) => {
                        return Event::Data(0, n)
                    }
                    Ok(_) => continue,
                    Err(_) => return Event::Closed,
                }
            },
            Up::Socks { ctl, sock, .. } => {
                let mut c = [0u8; 1];
                loop {
                    tokio::select! {
                        r = sock.recv(buf) => match r {
                            Ok(n) => {
                                if let Some((src, start)) = unwrap_src(&buf[..n]) {
                                    if src.map(|a| a == IpAddr::V4(ip)).unwrap_or(true) {
                                        return Event::Data(start, n);
                                    }
                                }
                            }
                            Err(_) => return Event::Closed,
                        },
                        r = ctl.read(&mut c) => {
                            // the control connection must stay open for the association to live
                            if matches!(r, Ok(0) | Err(_)) { return Event::Closed; }
                        }
                    }
                }
            }
        }
    }
}

async fn forward_up(
    up: &Up,
    payload: &[u8],
    ip: Ipv4Addr,
    port: u16,
    scratch: &mut [u8],
    stats: &RelayStats,
) {
    let ok = match up.try_send(payload, ip, port, scratch) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            up.send(payload, ip, port, scratch).await.is_ok()
        }
        Err(_) => false,
    };
    if ok {
        stats.up.fetch_add(1, Ordering::Relaxed);
    }
}

async fn run(
    local: UdpSocket,
    mut up: Up,
    upstream: Upstream,
    ip: Ipv4Addr,
    port: Arc<AtomicU16>,
    stats: Arc<RelayStats>,
    mut stop: watch::Receiver<bool>,
) {
    let mut peer: Option<SocketAddr> = None;
    let mut lbuf = [0u8; 4096];
    let mut ubuf = [0u8; 4096];
    let mut sbuf = [0u8; 4096];
    let mut backoff = Duration::from_millis(300);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = local.recv_from(&mut lbuf) => {
                let Ok((n, from)) = r else { continue };
                peer = Some(from);
                let p = port.load(Ordering::Relaxed);
                forward_up(&up, &lbuf[..n], ip, p, &mut sbuf, &stats).await;
                for _ in 0..UDP_BURST {
                    match local.try_recv_from(&mut lbuf) {
                        Ok((n, from)) => {
                            peer = Some(from);
                            forward_up(&up, &lbuf[..n], ip, p, &mut sbuf, &stats).await;
                        }
                        Err(_) => break,
                    }
                }
            }
            ev = up.next(&mut ubuf, ip) => match ev {
                Event::Data(a, b) => {
                    if let Some(p) = peer {
                        if local.try_send_to(&ubuf[a..b], p).is_ok()
                            || local.send_to(&ubuf[a..b], p).await.is_ok()
                        {
                            stats.down.fetch_add(1, Ordering::Relaxed);
                        }
                        for _ in 0..UDP_BURST {
                            let Some(Event::Data(a, b)) = up.try_next(&mut ubuf, ip) else { break };
                            if local.try_send_to(&ubuf[a..b], p).is_ok()
                                || local.send_to(&ubuf[a..b], p).await.is_ok()
                            {
                                stats.down.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                Event::Closed => {
                    // Aether restarted its carrier: build a new association
                    loop {
                        if *stop.borrow() {
                            return;
                        }
                        tokio::select! {
                            _ = stop.changed() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        match Up::open(upstream).await {
                            Ok(n) => {
                                up = n;
                                backoff = Duration::from_millis(300);
                                stats.reassoc.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Err(_) => backoff = (backoff * 2).min(Duration::from_secs(5)),
                        }
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------- SOCKS5 --

/// `UDP ASSOCIATE` (no auth). The TCP control connection is returned and must be kept.
pub async fn associate(proxy: SocketAddr) -> Result<(TcpStream, UdpSocket, SocketAddr)> {
    let fut = async {
        let mut s = TcpStream::connect(proxy).await?;
        s.set_nodelay(true).ok();
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await?;
        if r != [0x05, 0x00] {
            bail!("SOCKS5 method refused");
        }
        s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut h = [0u8; 3];
        s.read_exact(&mut h).await?;
        if h[0] != 0x05 {
            bail!("SOCKS5: bad version");
        }
        let bnd = socks::read_target(&mut s)
            .await
            .map_err(|e| anyhow!("SOCKS5: {e:?}"))?;
        if h[1] != 0 {
            bail!("SOCKS5 UDP ASSOCIATE refused (code {})", h[1]);
        }
        let mut relay = match bnd {
            Target::Ip(a) => a,
            Target::Domain(..) => bail!("SOCKS5: unexpected domain relay address"),
        };
        if relay.ip().is_unspecified() {
            relay.set_ip(proxy.ip());
        }
        let sock = UdpSocket::bind(if proxy.ip().is_loopback() {
            "127.0.0.1:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        tune_udp_socket(&sock, UDP_SOCK_BUF);
        sock.connect(relay).await?;
        Ok::<_, anyhow::Error>((s, sock, relay))
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .context("SOCKS5 UDP ASSOCIATE timed out")?
}

/// Write a SOCKS5 UDP request header + payload directly into `dst` (zero heap allocation).
pub fn write_socks_udp(dst: &mut [u8], ip: Ipv4Addr, port: u16, payload: &[u8]) -> Option<usize> {
    let need = 10 + payload.len();
    if dst.len() < need {
        return None;
    }
    dst[..4].copy_from_slice(&[0, 0, 0, 0x01]);
    dst[4..8].copy_from_slice(&ip.octets());
    dst[8..10].copy_from_slice(&port.to_be_bytes());
    dst[10..need].copy_from_slice(payload);
    Some(need)
}

/// SOCKS5 UDP request header + payload (`RSV RSV FRAG ATYP ADDR PORT DATA`).
pub fn wrap(ip: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 10 + payload.len()];
    let _ = write_socks_udp(&mut v, ip, port, payload);
    v
}

fn normalize_src_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Strip the SOCKS5 UDP header and extract the source IP when numeric (`ATYP=0x01`, `0x04`, or
/// numeric IP literals inside `0x03`).
fn unwrap_src(b: &[u8]) -> Option<(Option<IpAddr>, usize)> {
    if b.len() < 10 || b[2] != 0 {
        return None; // fragments are not used by WireGuard
    }
    match b[3] {
        0x01 => {
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Some((Some(IpAddr::V4(ip)), 10))
        }
        0x04 if b.len() >= 22 => {
            let oct: [u8; 16] = b[4..20].try_into().ok()?;
            let ip = normalize_src_ip(IpAddr::V6(Ipv6Addr::from(oct)));
            Some((Some(ip), 22))
        }
        0x03 => {
            let len = *b.get(4)? as usize;
            let end = 5 + len + 2;
            if b.len() < end {
                return None;
            }
            let parsed = std::str::from_utf8(&b[5..5 + len])
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(normalize_src_ip);
            Some((parsed, end))
        }
        _ => None,
    }
}

/// Strip the header: the source address (when IPv4) and the offset of the payload.
pub fn unwrap(b: &[u8]) -> Option<(Option<std::net::SocketAddrV4>, usize)> {
    if b.len() < 10 || b[2] != 0 {
        return None; // fragments are not used by WireGuard
    }
    match b[3] {
        0x01 => {
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            let port = u16::from_be_bytes([b[8], b[9]]);
            Some((Some(std::net::SocketAddrV4::new(ip, port)), 10))
        }
        0x04 if b.len() >= 22 => Some((None, 22)),
        0x03 => {
            let end = 5 + *b.get(4)? as usize + 2;
            (b.len() >= end).then_some((None, end))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn udp_header_roundtrip() {
        let w = wrap(Ipv4Addr::new(162, 159, 1, 2), 443, b"wg-packet");
        assert_eq!(&w[..4], &[0, 0, 0, 1]);
        let (src, start) = unwrap(&w).unwrap();
        assert_eq!(src.unwrap().to_string(), "162.159.1.2:443");
        assert_eq!(&w[start..], b"wg-packet");
        assert!(
            unwrap(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80]).is_none(),
            "fragments"
        );
        assert!(unwrap(&[0, 0]).is_none());
    }

    /// A fake Aether: SOCKS5 UDP ASSOCIATE whose relay echoes every datagram back
    /// (same header = same "source"). Records the destination port it was asked for.
    async fn fake_aether() -> (SocketAddr, Arc<AtomicU16>) {
        let seen = Arc::new(AtomicU16::new(0));
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uaddr = udp.local_addr().unwrap();
        let addr = tcp.local_addr().unwrap();
        let s2 = seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    r = udp.recv_from(&mut buf) => {
                        let (n, from) = r.unwrap();
                        s2.store(u16::from_be_bytes([buf[8], buf[9]]), Ordering::Relaxed);
                        udp.send_to(&buf[..n], from).await.unwrap();
                    }
                    r = tcp.accept() => {
                        let (mut s, _) = r.unwrap();
                        let mut g = [0u8; 3];
                        s.read_exact(&mut g).await.unwrap();
                        s.write_all(&[5, 0]).await.unwrap();
                        let mut rq = [0u8; 10];
                        s.read_exact(&mut rq).await.unwrap();
                        assert_eq!(rq[1], 3, "UDP ASSOCIATE expected");
                        let mut rep = vec![5, 0, 0, 1, 127, 0, 0, 1];
                        rep.extend_from_slice(&uaddr.port().to_be_bytes());
                        s.write_all(&rep).await.unwrap();
                        tokio::spawn(async move {
                            let mut b = [0u8; 1];
                            let _ = s.read(&mut b).await; // hold the association open
                        });
                    }
                }
            }
        });
        (addr, seen)
    }

    #[tokio::test]
    async fn wireguard_datagrams_travel_through_socks5_udp_associate_and_the_port_can_change() {
        let (aether, seen) = fake_aether().await;
        let relay = Relay::start(Upstream::Socks5(aether), Ipv4Addr::new(1, 2, 3, 4), 443)
            .await
            .unwrap();
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut b = [0u8; 64];
        wg.send_to(b"handshake", relay.local).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), wg.recv_from(&mut b))
            .await
            .expect("echo")
            .unwrap();
        assert_eq!(&b[..n], b"handshake");
        assert_eq!(seen.load(Ordering::Relaxed), 443);
        // alternative port (Windscribe also answers on 80, 53, 123, 1194, 65142)
        relay.set_port(123);
        wg.send_to(b"again", relay.local).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), wg.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b[..n], b"again");
        assert_eq!(seen.load(Ordering::Relaxed), 123);
        assert!(relay.stats.up.load(Ordering::Relaxed) >= 2);
        assert!(relay.stats.down.load(Ordering::Relaxed) >= 2);
    }

    #[tokio::test]
    async fn direct_relay_only_accepts_the_node_address() {
        let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let np = node.local_addr().unwrap().port();
        let relay = Relay::start(Upstream::Direct, Ipv4Addr::LOCALHOST, np)
            .await
            .unwrap();
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        wg.send_to(b"ping", relay.local).await.unwrap();
        let mut b = [0u8; 16];
        let (n, from) = node.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"ping");
        node.send_to(b"pong", from).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), wg.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b[..n], b"pong");
    }

    #[tokio::test]
    async fn associate_reports_a_refusing_proxy() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut rq = [0u8; 10];
            s.read_exact(&mut rq).await.unwrap();
            s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let e = associate(a).await.unwrap_err().to_string();
        assert!(e.contains("refused"), "{e}");
    }

    #[test]
    fn unwrap_src_checks_numeric_atyp_03_and_04() {
        let mut v6_mapped = vec![0, 0, 0, 0x04];
        v6_mapped.extend_from_slice(&Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped().octets());
        v6_mapped.extend_from_slice(&443u16.to_be_bytes());
        v6_mapped.extend_from_slice(b"ok");
        assert_eq!(
            unwrap_src(&v6_mapped),
            Some((Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))), 22))
        );

        let mut v6_other = vec![0, 0, 0, 0x04];
        v6_other.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6_other.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            unwrap_src(&v6_other),
            Some((Some("2001:db8::1".parse::<IpAddr>().unwrap()), 22))
        );

        let mut dom_ip = vec![0, 0, 0, 0x03, 7];
        dom_ip.extend_from_slice(b"9.8.7.6");
        dom_ip.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            unwrap_src(&dom_ip),
            Some((Some(IpAddr::V4(Ipv4Addr::new(9, 8, 7, 6))), 14))
        );

        let mut dom_name = vec![0, 0, 0, 0x03, 11];
        dom_name.extend_from_slice(b"example.com");
        dom_name.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(unwrap_src(&dom_name), Some((None, 18)));
    }
}

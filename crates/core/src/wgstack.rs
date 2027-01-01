//! Userspace WireGuard for environments where kernel WireGuard cannot be used
//! (Android `VpnService`, system-proxy mode, or fallback when the `wireguard` kernel module is absent).
use crate::netstack::{TunnelDriver, TunnelStats, TunnelUser};
use crate::windscribe::WgConfig;
use anyhow::{anyhow, Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

const UDP_SOCK_BUF: usize = 2 * 1024 * 1024;

pub type WgStats = TunnelStats;

pub struct WgUser(TunnelUser);

impl std::ops::Deref for WgUser {
    type Target = TunnelUser;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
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
        #[cfg(windows)]
        if let SocketAddr::V4(v4) = endpoint {
            crate::winnet::bind_udp_to_physical(&udp, *v4.ip());
        }
        udp.connect(endpoint).await?;
        let driver = WgDriver {
            tunn,
            obuf: vec![0u8; 65536 + 64],
            last_handshake: None,
        };
        let inner = TunnelUser::spawn(driver, udp, addr, dns, mtu).await?;
        Ok(WgUser(inner))
    }

    pub fn into_inner(self) -> TunnelUser {
        self.0
    }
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
        use ring::rand::{SecureRandom, SystemRandom};
        let mut b = [0u8; 4];
        SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| anyhow!("failed to generate WireGuard index"))?;
        u32::from_le_bytes(b) & 0x00ff_ffff
    };
    Tunn::new(sk, pk, psk, Some(25), index, None).map_err(|e| anyhow!("WireGuard: {e}"))
}

fn key32(b64: &str) -> Result<[u8; 32]> {
    use base64::Engine as _;
    let v = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| anyhow!("invalid WireGuard key"))?;
    v.try_into().map_err(|_| anyhow!("invalid WireGuard key"))
}

struct WgDriver {
    tunn: Tunn,
    obuf: Vec<u8>,
    last_handshake: Option<Instant>,
}

/// The age to publish. boringtun forgets an expired session and then reports no handshake at
/// all, which reads as "nothing to worry about yet": keep counting from the last one we saw,
/// so that a dead tunnel does turn stale.
fn handshake_age_ms(last: &mut Option<Instant>, reported: Option<Duration>, now: Instant) -> u64 {
    if let Some(at) = reported.and_then(|age| now.checked_sub(age)) {
        *last = Some(at);
    }
    match reported.or_else(|| last.map(|at| now.saturating_duration_since(at))) {
        Some(age) => age.as_millis() as u64,
        None => u64::MAX,
    }
}

impl TunnelDriver for WgDriver {
    fn start(&mut self, net_out: &mut Vec<Vec<u8>>) {
        if let TunnResult::WriteToNetwork(p) =
            self.tunn.format_handshake_initiation(&mut self.obuf, false)
        {
            net_out.push(p.to_vec());
        }
    }

    fn on_network(
        &mut self,
        pkt: &[u8],
        on_ip_rx: &mut dyn FnMut(&[u8]),
        net_out: &mut Vec<Vec<u8>>,
    ) {
        let mut first = true;
        loop {
            let res = self
                .tunn
                .decapsulate(None, if first { pkt } else { &[] }, &mut self.obuf);
            first = false;
            match res {
                TunnResult::WriteToNetwork(p) => net_out.push(p.to_vec()),
                TunnResult::WriteToTunnelV4(p, _) => {
                    on_ip_rx(p);
                }
                TunnResult::WriteToTunnelV6(_, _) => {}
                TunnResult::Done | TunnResult::Err(_) => return,
            }
        }
    }

    fn encapsulate(&mut self, ip_pkt: &[u8], net_out: &mut Vec<Vec<u8>>) {
        if let TunnResult::WriteToNetwork(p) = self.tunn.encapsulate(ip_pkt, &mut self.obuf) {
            net_out.push(p.to_vec());
        }
    }

    fn on_tick(&mut self, net_out: &mut Vec<Vec<u8>>) {
        if let TunnResult::WriteToNetwork(p) = self.tunn.update_timers(&mut self.obuf) {
            net_out.push(p.to_vec());
        }
    }

    fn sync_stats(&mut self, stats: &TunnelStats, hs_notify: &Notify) -> bool {
        let (age, _, _, _, _) = self.tunn.stats();
        let new_age = handshake_age_ms(&mut self.last_handshake, age, Instant::now());
        let prev = stats.handshake_age_ms.swap(new_age, Ordering::Relaxed);
        if prev == u64::MAX && new_age != u64::MAX {
            hs_notify.notify_waiters();
        }
        true
    }
}

// ---------------------------------------------------------------- tests --

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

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
    #[test]
    fn an_expired_session_keeps_ageing_instead_of_looking_new() {
        let mut last = None;
        let t0 = Instant::now() + Duration::from_secs(3600);
        assert_eq!(handshake_age_ms(&mut last, None, t0), u64::MAX);
        assert_eq!(
            handshake_age_ms(&mut last, Some(Duration::from_secs(5)), t0),
            5_000
        );
        let later = t0 + Duration::from_secs(600);
        assert_eq!(handshake_age_ms(&mut last, None, later), 605_000);
    }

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

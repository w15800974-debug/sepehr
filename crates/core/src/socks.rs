//! Minimal async SOCKS5 client + helpers.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn host(&self) -> String {
        match self {
            Target::Ip(a) => a.ip().to_string(),
            Target::Domain(d, _) => d.clone(),
        }
    }
    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(a) => a.port(),
            Target::Domain(_, p) => *p,
        }
    }
    pub fn try_encode(&self, out: &mut Vec<u8>) -> Result<(), SocksError> {
        match self {
            Target::Ip(SocketAddr::V4(a)) => {
                out.push(0x01);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_be_bytes());
            }
            Target::Ip(SocketAddr::V6(a)) => {
                out.push(0x04);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_be_bytes());
            }
            Target::Domain(d, p) => {
                if d.is_empty() {
                    return Err(SocksError::Protocol("empty domain"));
                }
                if d.len() > 255 {
                    return Err(SocksError::Protocol("domain too long"));
                }
                out.push(0x03);
                out.push(d.len() as u8);
                out.extend_from_slice(d.as_bytes());
                out.extend_from_slice(&p.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        if let Target::Domain(d, _) = self {
            assert!(
                d.len() <= 255,
                "SOCKS5 domain exceeds 255 bytes ({})",
                d.len()
            );
        }
        self.try_encode(out).expect("invalid SOCKS5 target");
    }
}

#[derive(Debug)]
pub enum SocksError {
    /// The proxy answered with a non-zero REP (0x02 = administratively prohibited).
    Rep(u8),
    Io(std::io::Error),
    Protocol(&'static str),
    Timeout,
}

impl std::fmt::Display for SocksError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocksError::Rep(r) => write!(f, "socks5 reply 0x{r:02x}"),
            SocksError::Io(e) => write!(f, "io: {e}"),
            SocksError::Protocol(p) => write!(f, "protocol: {p}"),
            SocksError::Timeout => write!(f, "timeout"),
        }
    }
}
impl std::error::Error for SocksError {}
impl From<std::io::Error> for SocksError {
    fn from(e: std::io::Error) -> Self {
        SocksError::Io(e)
    }
}

/// Read a SOCKS5 address (ATYP + addr + port) from a stream.
pub async fn read_target<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Target, SocksError> {
    let atyp = r.read_u8().await?;
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            Ok(Target::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(b)),
                port,
            )))
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            Ok(Target::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(b)),
                port,
            )))
        }
        0x03 => {
            let n = r.read_u8().await? as usize;
            if n == 0 {
                return Err(SocksError::Protocol("empty domain"));
            }
            let mut b = vec![0u8; n];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            // never lossy: replacement characters could push the name past 255 bytes
            let name = String::from_utf8(b).map_err(|_| SocksError::Protocol("bad domain"))?;
            Ok(Target::Domain(name, port))
        }
        _ => Err(SocksError::Protocol("bad ATYP")),
    }
}

/// Parse a SOCKS5 address out of a datagram; returns target and bytes used.
pub fn parse_target(b: &[u8]) -> Option<(Target, usize)> {
    match *b.first()? {
        0x01 if b.len() >= 7 => {
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            let port = u16::from_be_bytes([b[5], b[6]]);
            Some((Target::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x04 if b.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[1..17]);
            let port = u16::from_be_bytes([b[17], b[18]]);
            Some((
                Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port)),
                19,
            ))
        }
        0x03 => {
            let n = *b.get(1)? as usize;
            if n == 0 || b.len() < 2 + n + 2 {
                return None;
            }
            let d = std::str::from_utf8(&b[2..2 + n]).ok()?.to_string();
            let port = u16::from_be_bytes([b[2 + n], b[3 + n]]);
            Some((Target::Domain(d, port), 4 + n))
        }
        _ => None,
    }
}

/// Real SOCKS5 greeting (no auth). True only if the peer answers `05 00`.
pub async fn greeting_ok(addr: SocketAddr, timeout: Duration) -> bool {
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.ok()?;
        Some(r == [0x05, 0x00])
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(true)))
}

/// Connect to `target` through the SOCKS5 proxy at `proxy` (CONNECT, no auth).
pub async fn connect_via(
    proxy: SocketAddr,
    target: &Target,
    timeout: Duration,
) -> Result<TcpStream, SocksError> {
    let fut = async {
        let mut s = TcpStream::connect(proxy).await?;
        s.set_nodelay(true).ok();
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await?;
        if r != [0x05, 0x00] {
            return Err(SocksError::Protocol("method refused"));
        }
        let mut req = vec![0x05, 0x01, 0x00];
        target.try_encode(&mut req)?;
        s.write_all(&req).await?;
        let mut h = [0u8; 3];
        s.read_exact(&mut h).await?;
        if h[0] != 0x05 {
            return Err(SocksError::Protocol("bad version"));
        }
        if h[1] != 0 {
            return Err(SocksError::Rep(h[1]));
        }
        // consume BND.ADDR
        let _ = read_target(&mut s).await?;
        Ok(s)
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => Err(SocksError::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_that_is_not_utf8_is_refused_instead_of_growing_past_the_limit() {
        let mut d = vec![0x03, 255];
        d.extend(std::iter::repeat_n(0xff, 255));
        d.extend_from_slice(&53u16.to_be_bytes());
        assert!(parse_target(&d).is_none());
    }

    #[test]
    fn target_encode_parse_roundtrip() {
        for t in [
            Target::Domain("example.com".into(), 443),
            Target::Ip("1.2.3.4:80".parse().unwrap()),
            Target::Ip("[::1]:53".parse().unwrap()),
        ] {
            let mut v = vec![];
            t.encode(&mut v);
            let (p, n) = parse_target(&v).unwrap();
            assert_eq!(p, t);
            assert_eq!(n, v.len());
        }
    }

    #[tokio::test]
    async fn connect_via_reports_rep_code() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.unwrap();
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await.unwrap();
            s.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let r = connect_via(
            addr,
            &Target::Ip("1.1.1.1:80".parse().unwrap()),
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(r, Err(SocksError::Rep(2))));
    }

    #[tokio::test]
    async fn connect_via_preserves_rep_on_truncated_error_reply() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            // Truncated reply: only VER, REP, RSV (no BND.ADDR).
            s.write_all(&[5, 2, 0]).await.unwrap();
        });
        let r = connect_via(
            addr,
            &Target::Ip("1.1.1.1:80".parse().unwrap()),
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(r, Err(SocksError::Rep(2))));
    }

    #[tokio::test]
    async fn rejects_empty_and_overlong_domains() {
        let mut out = Vec::new();
        let long = Target::Domain("a".repeat(256), 80);
        assert!(matches!(
            long.try_encode(&mut out),
            Err(SocksError::Protocol("domain too long"))
        ));
        let empty = Target::Domain(String::new(), 80);
        assert!(matches!(
            empty.try_encode(&mut out),
            Err(SocksError::Protocol("empty domain"))
        ));
        let mut cur = std::io::Cursor::new(vec![0x03u8, 0x00, 0x00, 0x50]);
        assert!(matches!(
            read_target(&mut cur).await,
            Err(SocksError::Protocol("empty domain"))
        ));
        assert!(parse_target(&[0x03, 0x00, 0x00, 0x50]).is_none());
    }

    #[tokio::test]
    async fn greeting_distinguishes_real_socks() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        // a bound-but-not-serving listener never answers: the old "port open" check lied here
        assert!(!greeting_ok(addr, Duration::from_millis(300)).await);
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 3];
                if s.read_exact(&mut b).await.is_ok() {
                    let _ = s.write_all(&[5, 0]).await;
                }
            }
        });
        assert!(greeting_ok(addr, Duration::from_secs(1)).await);
    }
}

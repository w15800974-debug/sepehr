//! Emergency upstream bridge: a server of the user's own (plain SSH account, or
//! a SOCKS5 / HTTP(S) proxy) that the engines dial through when this line is
//! only half connected.
//!
//! The engines never see the server or its password. They get a loopback
//! SOCKS5 port that asks for a random per-session login (other users and
//! programs of this machine must not ride the user's server) and only knows
//! `CONNECT`: `UDP ASSOCIATE` is refused, so a
//! datagram can never slip out directly next to the bridge. Several servers may
//! be listed; when the one in use stops answering, the next connection moves
//! down the list.

use crate::{log, paths};
use anyhow::{anyhow, bail, Context as _, Result};
use base64::Engine as _;
use russh::client;
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};

const TAG: &str = "bridge-server";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// TCP + SSH handshake and login.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// A live server opening the connection to the destination. Running out is the destination's
/// fault: it must not move on to the next server.
const OPEN_TIMEOUT: Duration = if cfg!(test) {
    // above the ~2 s Windows takes to refuse a connection to a closed loopback port
    Duration::from_secs(5)
} else {
    Duration::from_secs(15)
};
/// Everything one server may take for one connection.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(40);
/// A local client gets this long for the SOCKS greeting, login and request.
const LOCAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LOCAL_CLIENTS: usize = 1024;
const LOCAL_USER: &str = "sepehr";
pub const MAX_SERVERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Ssh,
    Socks5,
    Http,
    Https,
}

impl Kind {
    pub fn default_port(self) -> u16 {
        match self {
            Kind::Ssh => 22,
            Kind::Socks5 => 1080,
            Kind::Http => 8080,
            Kind::Https => 443,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Server {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

/// The password never reaches a log through `{:?}`.
impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label())
    }
}

impl Server {
    /// What logs and errors may say about a server: never user or password.
    pub fn label(&self) -> String {
        format!("{:?} {}:{}", self.kind, self.host, self.port).to_lowercase()
    }

    fn valid(&self) -> bool {
        !self.host.is_empty()
            && self.host.len() <= 253
            && self
                .host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-:_".contains(c))
            && self.user.len() <= 255
            && self.password.len() <= 255
            && (self.kind != Kind::Ssh || !self.user.is_empty())
    }
}

/// Trim, default the ports and drop unusable entries.
pub fn sanitize(list: &[Server]) -> Vec<Server> {
    list.iter()
        .map(|s| {
            let mut s = s.clone();
            s.host = s
                .host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            s.user = s.user.trim().to_string();
            if s.port == 0 {
                s.port = s.kind.default_port();
            }
            s
        })
        .filter(Server::valid)
        .take(MAX_SERVERS)
        .collect()
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Why a connection through a server failed: only a fault of the server itself
/// moves on to the next one.
enum Fail {
    Server(anyhow::Error),
    Target(anyhow::Error),
}

// ----------------------------------------------------------------- SSH ------

struct HostCheck {
    id: String,
}

fn known_hosts_file() -> std::path::PathBuf {
    paths::data_dir().join("bridge_hosts.json")
}

impl client::Handler for HostCheck {
    type Error = russh::Error;

    /// Trust on first use. The entry is tied to the password too, so a
    /// reinstalled server (new password) starts fresh.
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let seen = key.fingerprint(HashAlg::Sha256).to_string();
        let file = known_hosts_file();
        let mut known: BTreeMap<String, String> = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        match known.get(&self.id) {
            Some(pinned) if *pinned == seen => Ok(true),
            Some(_) => {
                log::error(
                    TAG,
                    "the server's SSH host key CHANGED since the first connection; refusing to send the password (delete bridge_hosts.json if you reinstalled the server)",
                );
                Ok(false)
            }
            None => {
                known.insert(self.id.clone(), seen);
                if let Ok(bytes) = serde_json::to_vec_pretty(&known) {
                    let _ = paths::write_private(&file, &bytes);
                }
                Ok(true)
            }
        }
    }
}

fn host_id(s: &Server) -> String {
    use sha2::{Digest, Sha256};
    let tag = Sha256::digest(format!("{}\0{}", s.user, s.password).as_bytes());
    let tag: String = tag.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("{}:{}#{tag}", s.host, s.port)
}

async fn ssh_session(s: &Server, addrs: &[SocketAddr]) -> Result<client::Handle<HostCheck>> {
    let mut config = client::Config::default();
    config.keepalive_interval = Some(Duration::from_secs(15));
    config.keepalive_max = 3;
    config.nodelay = true;
    config.window_size = 4 * 1024 * 1024;
    config.channel_buffer_size = 256;
    let config = Arc::new(config);
    let tcp = tcp_connect(addrs).await?;
    let _ = tcp.set_nodelay(true);
    let mut handle = client::connect_stream(config, tcp, HostCheck { id: host_id(s) })
        .await
        .map_err(|e| anyhow!("SSH handshake failed: {e}"))?;
    let auth = handle
        .authenticate_password(s.user.clone(), s.password.clone())
        .await
        .map_err(|e| anyhow!("SSH login failed: {e}"))?;
    if !auth.success() {
        bail!("SSH login refused: wrong user name or password, or password login is disabled");
    }
    Ok(handle)
}

// --------------------------------------------------------------- shared -----

async fn tcp_connect(addrs: &[SocketAddr]) -> Result<TcpStream> {
    let mut last = anyhow!("the server name did not resolve");
    for a in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = anyhow!("cannot reach the server: {e}"),
            Err(_) => last = anyhow!("cannot reach the server: timed out"),
        }
    }
    Err(last)
}

/// SOCKS5 address field for a host name or literal.
fn socks_addr(host: &str, port: u16) -> Vec<u8> {
    let mut v = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => [&[1u8][..], &ip.octets()].concat(),
        Ok(IpAddr::V6(ip)) => [&[4u8][..], &ip.octets()].concat(),
        Err(_) => [&[3u8, host.len() as u8][..], host.as_bytes()].concat(),
    };
    v.extend_from_slice(&port.to_be_bytes());
    v
}

async fn read_socks_host<S: AsyncRead + Unpin>(
    s: &mut S,
    atyp: u8,
) -> std::io::Result<(String, u16)> {
    let host = match atyp {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let n = s.read_u8().await? as usize;
            let mut b = vec![0u8; n];
            s.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        _ => return Err(std::io::ErrorKind::InvalidData.into()),
    };
    Ok((host, s.read_u16().await?))
}

async fn socks5_dial<S: Stream>(mut c: S, s: &Server, host: &str, port: u16) -> Result<S, Fail> {
    let io = |e: std::io::Error| Fail::Server(anyhow!("SOCKS5 proxy: {e}"));
    let auth = !s.user.is_empty();
    let hello: &[u8] = if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
    c.write_all(hello).await.map_err(io)?;
    let mut r = [0u8; 2];
    c.read_exact(&mut r).await.map_err(io)?;
    match r {
        [5, 0] => {}
        [5, 2] if auth => {
            let mut m = vec![1, s.user.len() as u8];
            m.extend_from_slice(s.user.as_bytes());
            m.push(s.password.len() as u8);
            m.extend_from_slice(s.password.as_bytes());
            c.write_all(&m).await.map_err(io)?;
            c.read_exact(&mut r).await.map_err(io)?;
            if r[1] != 0 {
                return Err(Fail::Server(anyhow!("SOCKS5 proxy refused the login")));
            }
        }
        _ => return Err(Fail::Server(anyhow!("SOCKS5 proxy wants a login"))),
    }
    let mut req = vec![5, 1, 0];
    req.extend(socks_addr(host, port));
    c.write_all(&req).await.map_err(io)?;
    let mut h = [0u8; 4];
    // the greeting above proved the proxy alive: silence now means a slow destination
    tokio::time::timeout(OPEN_TIMEOUT, c.read_exact(&mut h))
        .await
        .map_err(|_| Fail::Target(anyhow!("SOCKS5 proxy: the destination did not answer")))?
        .map_err(io)?;
    if h[1] != 0 {
        return Err(Fail::Target(anyhow!("SOCKS5 proxy answered {}", h[1])));
    }
    read_socks_host(&mut c, h[3]).await.map_err(io)?;
    Ok(c)
}

async fn http_dial<S: Stream>(mut c: S, s: &Server, host: &str, port: u16) -> Result<S, Fail> {
    let io = |e: std::io::Error| Fail::Server(anyhow!("HTTP proxy: {e}"));
    // the name comes from a SOCKS request: it must not be able to add header lines
    if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Fail::Target(anyhow!(
            "HTTP proxy: invalid destination name"
        )));
    }
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if !s.user.is_empty() {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", s.user, s.password));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    c.write_all(req.as_bytes()).await.map_err(io)?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 {
            return Err(Fail::Server(anyhow!("HTTP proxy: oversized answer")));
        }
        head.push(c.read_u8().await.map_err(io)?);
    }
    let line = String::from_utf8_lossy(&head);
    match line.split_whitespace().nth(1) {
        Some("200") => Ok(c),
        Some("407") => Err(Fail::Server(anyhow!("HTTP proxy refused the login"))),
        code => Err(Fail::Target(anyhow!(
            "HTTP proxy answered {}",
            code.unwrap_or("nothing")
        ))),
    }
}

// ----------------------------------------------------------------- pool -----

struct Entry {
    server: Server,
    addrs: Vec<SocketAddr>,
    ssh: Mutex<Option<Arc<client::Handle<HostCheck>>>>,
}

pub struct Pool {
    entries: Vec<Entry>,
    active: AtomicUsize,
}

impl Pool {
    /// Resolve every server now, before a TUN device changes how names resolve.
    pub async fn new(servers: &[Server]) -> Pool {
        let mut entries = Vec::new();
        for server in sanitize(servers) {
            log::add_secret(&server.password);
            let addrs = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((server.host.as_str(), server.port)),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|a| a.collect())
            .unwrap_or_default();
            entries.push(Entry {
                server,
                addrs,
                ssh: Mutex::new(None),
            });
        }
        Pool {
            entries,
            active: AtomicUsize::new(0),
        }
    }

    /// Every address of every server: these must never be routed into the TUN.
    pub fn ips(&self) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = self
            .entries
            .iter()
            .flat_map(|e| e.addrs.iter().map(SocketAddr::ip))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    async fn via(&self, i: usize, host: &str, port: u16) -> Result<Box<dyn Stream>, Fail> {
        let e = &self.entries[i];
        let s = &e.server;
        match s.kind {
            Kind::Ssh => {
                let handle = {
                    let mut held = e.ssh.lock().await;
                    match held.as_ref() {
                        Some(h) if !h.is_closed() => h.clone(),
                        _ => {
                            let session =
                                tokio::time::timeout(HANDSHAKE_TIMEOUT, ssh_session(s, &e.addrs))
                                    .await
                                    .map_err(|_| Fail::Server(anyhow!("SSH login timed out")))?
                                    .map_err(Fail::Server)?;
                            let h = Arc::new(session);
                            *held = Some(h.clone());
                            h
                        }
                    }
                };
                let open = handle.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0);
                let Ok(opened) = tokio::time::timeout(OPEN_TIMEOUT, open).await else {
                    // a slow destination, or a session that died silently: the next connection
                    // logs in again (streams already open keep the old session)
                    *e.ssh.lock().await = None;
                    return Err(Fail::Target(anyhow!(
                        "the SSH server did not open the connection in time"
                    )));
                };
                match opened {
                    Ok(ch) => Ok(Box::new(ch.into_stream())),
                    // forwarding is switched off for this account: no destination will work
                    Err(russh::Error::ChannelOpenFailure(
                        russh::ChannelOpenFailure::AdministrativelyProhibited,
                    )) => Err(Fail::Server(anyhow!(
                        "the SSH server forbids forwarding; check AllowTcpForwarding"
                    ))),
                    Err(russh::Error::ChannelOpenFailure(r)) => Err(Fail::Target(anyhow!(
                        "the SSH server could not open the connection ({r:?})"
                    ))),
                    Err(err) => {
                        *e.ssh.lock().await = None;
                        Err(Fail::Server(anyhow!("SSH tunnel: {err}")))
                    }
                }
            }
            Kind::Socks5 => {
                let c = tcp_connect(&e.addrs).await.map_err(Fail::Server)?;
                Ok(Box::new(socks5_dial(c, s, host, port).await?))
            }
            Kind::Http => {
                let c = tcp_connect(&e.addrs).await.map_err(Fail::Server)?;
                Ok(Box::new(http_dial(c, s, host, port).await?))
            }
            Kind::Https => {
                let c = tcp_connect(&e.addrs).await.map_err(Fail::Server)?;
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| Fail::Server(e.into()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
                let name = rustls::pki_types::ServerName::try_from(s.host.clone())
                    .map_err(|e| Fail::Server(e.into()))?;
                let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                    .connect(name, c)
                    .await
                    .map_err(|e| Fail::Server(anyhow!("HTTPS proxy TLS: {e}")))?;
                Ok(Box::new(http_dial(tls, s, host, port).await?))
            }
        }
    }

    /// Find the first server that can carry a connection to `host:port`. Unlike [`Pool::open`],
    /// a refused destination also moves on: a server that cannot reach the probe is unusable.
    async fn probe(&self, host: &str, port: u16) -> Result<()> {
        let mut last = anyhow!("no bridge server is configured");
        for (i, entry) in self.entries.iter().enumerate() {
            match tokio::time::timeout(ATTEMPT_TIMEOUT, self.via(i, host, port)).await {
                Ok(Ok(_)) => {
                    self.active.store(i, Ordering::Relaxed);
                    return Ok(());
                }
                Ok(Err(Fail::Server(e) | Fail::Target(e))) => last = e,
                Err(_) => {
                    *entry.ssh.lock().await = None;
                    last = anyhow!("timed out");
                }
            }
            log::warn(TAG, &format!("{}: {last:#}", entry.server.label()));
        }
        Err(last)
    }

    /// `CONNECT host:port` through the server in use, falling back down the list.
    pub async fn open(&self, host: &str, port: u16) -> Result<Box<dyn Stream>> {
        let n = self.entries.len();
        let start = self.active.load(Ordering::Relaxed);
        let mut last = anyhow!("no bridge server is configured");
        for k in 0..n {
            let i = (start + k) % n;
            let attempt = tokio::time::timeout(ATTEMPT_TIMEOUT, self.via(i, host, port)).await;
            match attempt {
                Ok(Ok(stream)) => {
                    if self.active.swap(i, Ordering::Relaxed) != i {
                        log::warn(TAG, &format!("switched to bridge {} of {n}", i + 1));
                    }
                    return Ok(stream);
                }
                Ok(Err(Fail::Target(e))) => return Err(e),
                Ok(Err(Fail::Server(e))) => {
                    log::warn(TAG, &format!("{}: {e:#}", self.entries[i].server.label()));
                    last = e;
                }
                Err(_) => {
                    *self.entries[i].ssh.lock().await = None;
                    last = anyhow!("{}: timed out", self.entries[i].server.label());
                    log::warn(TAG, &format!("{last}"));
                }
            }
        }
        Err(last)
    }
}

// ------------------------------------------------------------ forwarder -----

/// The loopback SOCKS5 port the engines dial through. Dropping it closes it.
pub struct Forwarder {
    pub addr: SocketAddr,
    pub ips: Vec<IpAddr>,
    secret: String,
    _stop: watch::Sender<bool>,
}

impl Forwarder {
    /// The proxy URL with its login. Hand it to an engine through the environment only: a
    /// command line is readable by every user of the machine.
    pub fn url(&self) -> String {
        format!("socks5://{LOCAL_USER}:{}@{}", self.secret, self.addr)
    }
}

fn new_secret() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 24];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow!("no random numbers from the system"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Equal without an early exit at the first differing byte (the length is not secret).
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// SOCKS5 greeting, username/password login (RFC 1929) and the request line.
/// `None`: the client was turned away.
async fn local_request(c: &mut TcpStream, secret: &str) -> Result<Option<(u8, String, u16)>> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await?;
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await?;
    if h[0] != 5 {
        bail!("not SOCKS5");
    }
    if !methods.contains(&2) {
        c.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }
    c.write_all(&[5, 2]).await?;
    let mut field = [[0u8; 255]; 2];
    let mut len = [0usize; 2];
    if c.read_u8().await? != 1 {
        bail!("unknown login version");
    }
    for i in 0..2 {
        len[i] = usize::from(c.read_u8().await?);
        c.read_exact(&mut field[i][..len[i]]).await?;
    }
    let user_ok = same_secret(&field[0][..len[0]], LOCAL_USER.as_bytes());
    if !(same_secret(&field[1][..len[1]], secret.as_bytes()) & user_ok) {
        c.write_all(&[1, 1]).await?;
        return Ok(None);
    }
    c.write_all(&[1, 0]).await?;
    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    let (host, port) = read_socks_host(c, req[3]).await?;
    Ok(Some((req[1], host, port)))
}

async fn serve_client(mut c: TcpStream, pool: Arc<Pool>, secret: Arc<str>) -> Result<()> {
    let Some((cmd, host, port)) =
        tokio::time::timeout(LOCAL_TIMEOUT, local_request(&mut c, &secret)).await??
    else {
        return Ok(());
    };
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    if cmd != 1 {
        // no UDP through a bridge, ever
        c.write_all(&reply(7)).await?;
        return Ok(());
    }
    match pool.open(&host, port).await {
        Ok(mut far) => {
            c.write_all(&reply(0)).await?;
            let _ = tokio::io::copy_bidirectional(&mut c, &mut far).await;
        }
        Err(_) => c.write_all(&reply(5)).await?,
    }
    Ok(())
}

async fn listen(pool: Arc<Pool>) -> Result<Forwarder> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("cannot open the local bridge port")?;
    let addr = listener.local_addr()?;
    let ips = pool.ips();
    let secret = new_secret()?;
    log::add_secret(&secret);
    let login: Arc<str> = secret.as_str().into();
    let (stop, mut stopped) = watch::channel(false);
    tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopped.changed() => break,
                r = listener.accept() => match r {
                    Ok((c, _)) if tasks.len() < MAX_LOCAL_CLIENTS => {
                        tasks.spawn(serve_client(c, pool.clone(), login.clone()));
                    }
                    Ok(_) => {}
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    Ok(Forwarder {
        addr,
        ips,
        secret,
        _stop: stop,
    })
}

/// Open the bridge: at least one server has to carry a connection.
pub async fn start(servers: &[Server]) -> Result<Forwarder> {
    let pool = Arc::new(Pool::new(servers).await);
    pool.probe("1.1.1.1", 443)
        .await
        .map_err(|e| anyhow!("no bridge server could be used: {e:#}"))?;
    let server = &pool.entries[pool.active.load(Ordering::Relaxed)].server;
    log::info(TAG, &format!("bridge ready through {}", server.label()));
    listen(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(kind: Kind, port: u16) -> Server {
        Server {
            kind,
            host: "127.0.0.1".into(),
            port,
            user: "u".into(),
            password: "s3cret-pass".into(),
        }
    }

    /// A SOCKS5 proxy without a login that answers CONNECT with `code`, or never (`None`).
    async fn stub_socks(code: Option<u8>) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 3];
                    c.read_exact(&mut b).await.unwrap();
                    c.write_all(&[5, 0]).await.unwrap();
                    let mut req = [0u8; 10];
                    c.read_exact(&mut req).await.unwrap();
                    if let Some(code) = code {
                        let _ = c.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        port
    }

    fn open_proxy(port: u16) -> Server {
        Server {
            user: String::new(),
            password: String::new(),
            ..server(Kind::Socks5, port)
        }
    }

    #[tokio::test]
    async fn slow_destination_does_not_switch_servers() {
        let list = [
            open_proxy(stub_socks(None).await),
            open_proxy(stub_socks(Some(0)).await),
        ];
        let pool = Pool::new(&list).await;
        assert!(pool.open("1.2.3.4", 443).await.is_err());
        assert_eq!(pool.active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn probe_skips_a_server_that_cannot_forward() {
        let list = [
            open_proxy(stub_socks(Some(2)).await),
            open_proxy(stub_socks(Some(0)).await),
        ];
        let pool = Pool::new(&list).await;
        pool.probe("1.2.3.4", 443).await.unwrap();
        assert_eq!(pool.active.load(Ordering::Relaxed), 1);
    }

    /// A SOCKS5 proxy with a login that answers every CONNECT with an echo.
    async fn fake_socks() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    c.read_exact(&mut b).await.unwrap();
                    c.write_all(&[5, 2]).await.unwrap();
                    let mut auth = [0u8; 3 + 1 + 11];
                    c.read_exact(&mut auth[..4 + 11]).await.unwrap();
                    c.write_all(&[1, 0]).await.unwrap();
                    let mut req = [0u8; 4];
                    c.read_exact(&mut req).await.unwrap();
                    read_socks_host(&mut c, req[3]).await.unwrap();
                    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        port
    }

    #[test]
    fn sanitize_defaults_ports_and_hides_the_password() {
        let mut ssh = server(Kind::Ssh, 0);
        ssh.host = " example.ir ".into();
        let mut bad = server(Kind::Socks5, 1);
        bad.host = "a b".into();
        let list = sanitize(&[ssh, bad]);
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].host.as_str(), list[0].port), ("example.ir", 22));
        assert!(!format!("{list:?}").contains("s3cret"));
    }

    #[tokio::test]
    async fn a_dead_server_falls_back_and_udp_is_refused() {
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let live = fake_socks().await;
        let pool =
            Arc::new(Pool::new(&[server(Kind::Socks5, dead), server(Kind::Socks5, live)]).await);
        let fwd = listen(pool).await.unwrap();

        let c = TcpStream::connect(fwd.addr).await.unwrap();
        let plain = Server {
            user: LOCAL_USER.into(),
            password: fwd.secret.clone(),
            ..Server::default()
        };
        let mut c = socks5_dial(c, &plain, "example.com", 80)
            .await
            .unwrap_or_else(|_| panic!("CONNECT through the fallback failed"));
        c.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");

        let mut u = TcpStream::connect(fwd.addr).await.unwrap();
        let mut hello = vec![5, 1, 2, 1, 6];
        hello.extend_from_slice(LOCAL_USER.as_bytes());
        hello.push(fwd.secret.len() as u8);
        hello.extend_from_slice(fwd.secret.as_bytes());
        hello.extend_from_slice(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        u.write_all(&hello).await.unwrap();
        let mut r = [0u8; 6];
        u.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [5, 2, 1, 0, 5, 7]);

        // without the login, or with a wrong one, nothing is forwarded
        let mut anon = TcpStream::connect(fwd.addr).await.unwrap();
        anon.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        anon.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [5, 0xff]);
        let c = TcpStream::connect(fwd.addr).await.unwrap();
        let guess = Server {
            user: LOCAL_USER.into(),
            password: "0".repeat(48),
            ..Server::default()
        };
        assert!(socks5_dial(c, &guess, "example.com", 80).await.is_err());
        assert!(fwd.url().starts_with("socks5://sepehr:"));
    }
}

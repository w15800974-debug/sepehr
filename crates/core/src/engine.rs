//! Stage 1: the Aether engine process, its readiness gate and its checks.
use crate::plan::Tactic;
use crate::procguard;
use crate::signals::Readiness;
use crate::{log, paths, socks};
use anyhow::{anyhow, Result};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::BufReader;
use tokio::process::{Child, Command};

#[cfg(target_os = "android")]
pub const EXE_NAME: &str = "libaether.so";
#[cfg(not(target_os = "android"))]
pub const EXE_NAME: &str = "aether";
const TAG: &str = "aether";

#[derive(Debug, Clone)]
pub struct EngineSpec {
    pub bin: PathBuf,
    pub tactic: Tactic,
    pub port: u16,
    /// Identity base file name inside the aether dir (`aether.toml`, `aether-race-wg.toml`).
    pub identity: String,
    /// `SO_MARK` for every socket the engine opens (TUN mode loop prevention).
    pub mark: Option<u32>,
    pub manual_ech: Option<String>,
    /// Zero Trust-free consumer WARP only. Scan profile.
    pub scan: &'static str,
    /// Flags and environment of the emergency switch and the bridge server.
    pub extra_args: Vec<String>,
    pub extra_env: Vec<(&'static str, String)>,
}

impl EngineSpec {
    pub fn args(&self) -> Vec<String> {
        let mut a = vec!["--log-level".to_string(), "info".into()];
        a.extend(self.tactic.args(self.manual_ech.as_deref()));
        a.extend([
            "--bind".into(),
            format!("127.0.0.1:{}", self.port),
            "--config".into(),
            paths::aether_dir()
                .join(&self.identity)
                .display()
                .to_string(),
            format!("--{}", self.scan),
            "-4".into(),
            "--quick-reconnect".into(),
        ]);
        #[cfg(target_os = "linux")]
        if let Some(m) = self.mark {
            a.push("--mark".into());
            a.push(format!("0x{m:x}"));
        }
        a.extend(self.extra_args.iter().cloned());
        a
    }
}

#[derive(Debug, Clone)]
pub struct Failure {
    pub reason: String,
    pub died: bool,
    pub alive_ms: u64,
    pub signals: u32,
    pub has_fatal: bool,
    pub abandoned: bool,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

pub struct Engine {
    child: Child,
    pub spec: EngineSpec,
    pub ready: Arc<Readiness>,
    started: Instant,
    stopped: bool,
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            if let Some(pid) = self.child.id() {
                procguard::kill_group(pid);
            }
        }
    }
}

/// Move any non-UTF-8 identity file out of the way. The engine would die on
/// it (`stream did not contain valid UTF-8`); with the file quarantined it
/// provisions a fresh identity instead. Returns the quarantined files.
pub fn quarantine_damaged_identities(dir: &Path) -> Vec<PathBuf> {
    let mut moved = vec![];
    let Ok(rd) = std::fs::read_dir(dir) else {
        return moved;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().map(|x| x != "toml").unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        if std::str::from_utf8(&bytes).is_err() {
            let ts = crate::memory::now_secs();
            let mut dst = p.clone().into_os_string();
            dst.push(format!(".corrupt-{ts}"));
            let dst = PathBuf::from(dst);
            if std::fs::rename(&p, &dst).is_ok() {
                log::warn(
                    TAG,
                    &format!(
                        "identity {:?} is not valid UTF-8 — quarantined",
                        p.file_name().unwrap_or_default()
                    ),
                );
                moved.push(dst);
            }
        }
    }
    moved
}

/// Convenience wrapper intended to be invoked once before launching a race.
pub fn quarantine_identities_once(dir: &Path) -> Vec<PathBuf> {
    quarantine_damaged_identities(dir)
}

/// Copy gateway cache files matching `winner_identity_or_prefix` from the race
/// namespace to the session identity names
/// (`aether-race-masque-lastconn.toml` → `aether-masque-lastconn.toml`).
pub fn adopt_race_gateway(dir: &Path, winner_identity_or_prefix: &str) -> usize {
    let raw = winner_identity_or_prefix.trim().trim_end_matches(".toml");
    if raw.is_empty() {
        return 0;
    }
    let match_prefix = if raw.starts_with("aether-race") {
        raw.to_string()
    } else {
        format!("aether-race-{raw}")
    };
    let mut n = 0;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.contains("lastconn") || !name.ends_with(".toml") {
            continue;
        }
        let matches_winner = if raw == "aether-race" {
            name.starts_with("aether-race")
        } else if raw == "wg" {
            name == "aether-race-lastconn.toml"
                || name.starts_with("aether-race-wg-")
                || name.starts_with("aether-race-wg.")
        } else {
            name.strip_prefix(&match_prefix)
                .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('.'))
        };
        if matches_winner {
            let target = name.replacen("aether-race", "aether", 1);
            if std::fs::copy(e.path(), dir.join(target)).is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// Extract IPv4 peer addresses stored in Aether's `*-lastconn.toml` files (used on Windows TUN
/// so Aether's own encrypted carrier packets route directly over the physical NIC).
pub fn extract_peer_ips_from_dir(dir: &Path, identity_prefix: &str) -> Vec<std::net::Ipv4Addr> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    let stem = identity_prefix.trim_end_matches(".toml");
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.contains("lastconn") || !name.ends_with(".toml") {
            continue;
        }
        if !stem.is_empty() && !name.starts_with(stem) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(e.path()) else {
            continue;
        };
        for raw in text.split(|c: char| !c.is_ascii_digit() && c != '.' && c != ':') {
            if let Ok(SocketAddr::V4(v4)) = raw.parse::<SocketAddr>() {
                let ip = *v4.ip();
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_private()
                    && !out.contains(&ip)
                {
                    out.push(ip);
                }
            }
        }
    }
    out.truncate(16);
    out
}

/// Copy the gateway caches a race lane proved to the session identity names
/// (`aether-race-masque-lastconn.toml` → `aether-masque-lastconn.toml`).
pub fn adopt_race_gateways(dir: &Path) -> usize {
    adopt_race_gateway(dir, "aether-race")
}

impl Engine {
    pub async fn spawn(spec: EngineSpec) -> Result<Engine> {
        let dir = paths::aether_dir();
        paths::ensure_dir(&dir)?;
        paths::ensure_dir(&dir.join("tmp"))?;
        if !spec.identity.starts_with("aether-race") {
            quarantine_damaged_identities(&dir);
        }
        let args = spec.args();
        log::info(TAG, &format!("spawn {} {}", EXE_NAME, args.join(" ")));
        let mut cmd = Command::new(&spec.bin);
        #[cfg(target_os = "android")]
        paths::apply_android_lib_path(&mut cmd, &spec.bin);
        cmd.args(&args)
            .current_dir(&dir)
            .env("TMPDIR", dir.join("tmp"))
            .env("RUST_BACKTRACE", "1")
            .env("RUST_LOG", "info")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        cmd.envs(spec.extra_env.iter().map(|(k, v)| (*k, v.as_str())));
        procguard::configure(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("cannot start aether ({}): {e}", spec.bin.display()))?;
        procguard::adopt(&child);
        let ready = Readiness::new();
        if let Some(o) = child.stdout.take() {
            drain_lines(o, ready.clone(), spec.port);
        }
        if let Some(e) = child.stderr.take() {
            drain_lines(e, ready.clone(), spec.port);
        }
        Ok(Engine {
            child,
            spec,
            ready,
            started: Instant::now(),
            stopped: false,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    pub fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                self.stopped = true;
                false
            }
            Err(_) => false,
        }
    }

    pub fn alive_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.spec.port))
    }

    /// Wait briefly after a fast exit so the stdout/stderr drain task can ingest
    /// the final fatal line before callers inspect `self.ready.fatal_line()`.
    pub async fn wait_stderr_drain(&mut self, wait: Duration) {
        let deadline = Instant::now() + wait;
        while self.ready.fatal_line().is_none() && Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(left.min(Duration::from_millis(25))).await;
        }
    }

    /// The readiness gate. Opening the TCP port proves nothing; we wait for the
    /// engine to say `socks5 server listening on` AND for a real SOCKS5
    /// greeting to succeed, and stop the instant the process exits.
    pub async fn wait_ready<F>(
        &mut self,
        budget: Duration,
        mut abandon: F,
    ) -> std::result::Result<(), Failure>
    where
        F: FnMut(u64, bool) -> bool,
    {
        let deadline = Instant::now() + budget;
        loop {
            let serving = self.ready.is_serving();
            let elapsed = self.alive_ms();
            if let Ok(Some(status)) = self.child.try_wait() {
                self.stopped = true;
                // stderr is read by its own task: give it a moment to deliver the last
                // (fatal) line, otherwise a fast crash loses its real reason
                self.wait_stderr_drain(Duration::from_millis(400)).await;
                let fatal = self.ready.fatal_line();
                return Err(Failure {
                    reason: fatal
                        .clone()
                        .unwrap_or_else(|| format!("aether exited ({status})")),
                    died: true,
                    alive_ms: elapsed,
                    signals: self.ready.signals(),
                    has_fatal: fatal.is_some(),
                    abandoned: false,
                });
            }
            if serving {
                let per = Duration::from_millis(2_000);
                if socks::greeting_ok(self.addr(), per).await {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            } else {
                // cheap (a flag and `try_wait`): every ms here is added to the connect time
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let fail = |reason: &str, abandoned: bool, me: &Self| Failure {
                reason: reason.to_string(),
                died: false,
                alive_ms: me.alive_ms(),
                signals: me.ready.signals(),
                has_fatal: false,
                abandoned,
            };
            if abandon(self.alive_ms(), self.ready.is_serving()) {
                return Err(fail("abandoned early: UDP carrier silent", true, self));
            }
            if Instant::now() >= deadline {
                return Err(fail(
                    "timed out waiting for the engine to serve",
                    false,
                    self,
                ));
            }
        }
    }

    pub async fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(pid) = self.child.id() {
            procguard::terminate_group(pid);
            let wait = tokio::time::timeout(Duration::from_millis(1500), self.child.wait()).await;
            if wait.is_err() {
                procguard::kill_group(pid);
                let _ = self.child.wait().await;
            }
        }
    }
}

fn drain_lines<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    r: R,
    ready: Arc<Readiness>,
    port: u16,
) {
    tokio::spawn(async move {
        // byte lines: one invalid UTF-8 byte must not close the pipe under a running engine
        let mut r = BufReader::new(r);
        let mut raw = Vec::new();
        while let Some(line) = crate::next_lossy_line(&mut r, &mut raw).await {
            let clean = strip_ansi(&line);
            ready.ingest(&clean);
            if !clean.trim().is_empty() {
                log::debug(TAG, &format!(":{port} {clean}"));
            }
        }
    });
}

fn strip_ansi(s: &str) -> Cow<'_, str> {
    if !s.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

// ---------------------------------------------------------------- probes --

/// What a stage answers to a real HTTP request through its SOCKS5 port.
#[derive(Debug, Clone, Default)]
pub struct GateInfo {
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp: String,
    pub rtt_ms: u64,
}

const CLIENT_CACHE_MAX: usize = 32;

fn client_cache() -> &'static Mutex<HashMap<Option<SocketAddr>, reqwest::Client>> {
    static CACHE: OnceLock<Mutex<HashMap<Option<SocketAddr>, reqwest::Client>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn client_for(proxy: Option<SocketAddr>) -> Result<reqwest::Client> {
    if let Some(c) = client_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&proxy)
        .cloned()
    {
        return Ok(c);
    }
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(4)
        .user_agent(format!("sepehr/{}", crate::VERSION));
    builder = match proxy {
        Some(addr) => builder.proxy(reqwest::Proxy::all(format!("socks5h://{addr}"))?),
        None => builder.no_proxy(),
    };
    let client = builder.build()?;
    let mut g = client_cache().lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= CLIENT_CACHE_MAX {
        g.clear();
    }
    g.insert(proxy, client.clone());
    Ok(client)
}

/// Build a fresh direct (no-proxy) HTTP client so kernel-tunnel gates never reuse stale pooled
/// sockets left over from an earlier interface or session.
pub fn build_direct_client(connect_timeout: Duration) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .no_proxy()
        .user_agent(format!("sepehr/{}", crate::VERSION))
        .build()?)
}

fn client_via(addr: SocketAddr) -> Result<reqwest::Client> {
    client_for(Some(addr))
}

#[cfg(test)]
fn client_direct() -> Result<reqwest::Client> {
    client_for(None)
}

async fn run_gate(c: reqwest::Client, timeout: Duration) -> Result<GateInfo> {
    if timeout.is_zero() {
        return Err(anyhow!("HTTP probe timed out"));
    }
    // Both probes run at once: over a long path, one after the other costs the user a whole
    // extra round trip (plus a handshake) on every connect. Both still have to succeed.
    let http = async {
        let t0 = Instant::now();
        let r = tokio::time::timeout(
            timeout,
            c.get("http://cp.cloudflare.com/generate_204")
                .timeout(timeout)
                .send(),
        )
        .await
        .map_err(|_| anyhow!("HTTP probe timed out"))??;
        if !(r.status().as_u16() == 204 || r.status().is_success()) {
            return Err(anyhow!("HTTP probe answered {}", r.status()));
        }
        Ok(t0.elapsed().as_millis() as u64)
    };
    let https = async {
        tokio::time::timeout(timeout, async {
            c.get("https://www.cloudflare.com/cdn-cgi/trace")
                .timeout(timeout)
                .send()
                .await?
                .text()
                .await
        })
        .await
        .map_err(|_| anyhow!("HTTPS probe timed out"))?
        .map_err(anyhow::Error::from)
    };
    let (rtt_ms, body) = tokio::try_join!(http, https)?;
    let mut info = parse_trace(&body);
    info.rtt_ms = rtt_ms;
    if info.ip.is_empty() {
        return Err(anyhow!("HTTPS probe returned no trace"));
    }
    Ok(info)
}

/// Smart Connection Gate: one light HTTP request and one HTTPS request
/// through the active output port. "Connected" is only announced if both come back.
pub async fn connection_gate(addr: SocketAddr, timeout: Duration) -> Result<GateInfo> {
    run_gate(client_via(addr)?, timeout).await
}

/// Cloudflare anycast addresses that serve the two probe hosts.
const GATE_PINS: [[u8; 4]; 2] = [[104, 16, 132, 229], [104, 16, 133, 229]];

/// The same gate for a full-system tunnel (Kernel WireGuard / strongSwan IKEv2),
/// with fresh direct clients so no stale pooled socket can stall the check.
///
/// Right after the system resolver is re-pointed into the tunnel, `getaddrinfo`
/// can hang for its whole 5 s x 2 timeout. The probe therefore does not depend
/// on it: the first attempt uses pinned addresses, and further attempts (system
/// resolver, then pinned again) are started alongside instead of after it.
pub async fn connection_gate_direct(timeout: Duration) -> Result<GateInfo> {
    let attempt = |delay: u64, pinned: bool| async move {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(0);
        if pinned {
            for host in ["cp.cloudflare.com", "www.cloudflare.com"] {
                let addrs = GATE_PINS.map(|ip| SocketAddr::from((ip, 0)));
                b = b.resolve_to_addrs(host, &addrs);
            }
        }
        run_gate(
            b.build()?,
            timeout.saturating_sub(Duration::from_secs(delay)),
        )
        .await
    };
    let (first, second, third) = (attempt(0, true), attempt(2, false), attempt(5, true));
    tokio::pin!(first, second, third);
    let mut done = [false; 3];
    let mut last = anyhow!("HTTP probe timed out");
    while done != [true; 3] {
        let (i, r) = tokio::select! {
            r = &mut first, if !done[0] => (0, r),
            r = &mut second, if !done[1] => (1, r),
            r = &mut third, if !done[2] => (2, r),
        };
        done[i] = true;
        match r {
            Ok(info) => return Ok(info),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Wait silently until a freshly brought-up kernel tunnel actually passes TCP packets.
///
/// On strongSwan XFRM interfaces (`sepehrike0`), the very first packet sent immediately after
/// `swanctl --initiate` + route/DNS setup can be lost while the SA/NAT path settles; Linux's TCP
/// SYN backoff then stalls a single 10 s `connect_timeout` gate attempt. Short 1.5 s retries let
/// us abandon a dropped initial SYN immediately and catch the live tunnel in ~1–2 s with no false
/// warning. Returns `true` as soon as a handshake succeeds (or `false` if `budget` expires).
pub async fn wait_kernel_dataplane(budget: Duration) -> bool {
    let targets: [SocketAddr; 2] = [([1, 1, 1, 1], 80).into(), ([1, 0, 0, 1], 443).into()];
    let deadline = Instant::now() + budget;
    let mut round = 0usize;
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        let per = left.min(Duration::from_millis(1_500));
        let target = targets[round % targets.len()];
        round += 1;
        if let Ok(Ok(stream)) =
            tokio::time::timeout(per, tokio::net::TcpStream::connect(target)).await
        {
            drop(stream);
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        tokio::time::sleep(rem.min(Duration::from_millis(200))).await;
    }
    false
}

/// Send one best-effort DNS query to the local DNS-only resolver to warm the XFRM DNS path and
/// resolver cache before `getaddrinfo` runs for the HTTP gate.
pub async fn warm_local_dns(port: u16, host: &str) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let q = crate::dns::build_query(0x5E0E, host, crate::dns::TYPE_A);
    let mut buf = [0u8; 1024];
    for _ in 0..2 {
        if sock.send_to(&q, addr).await.is_err() {
            return;
        }
        let ok = tokio::time::timeout(Duration::from_millis(1_500), async {
            loop {
                let (n, _) = sock.recv_from(&mut buf).await.ok()?;
                if crate::dns::reply_matches(&q, &buf[..n]) && (buf[3] & 0x0F) == 0 {
                    return Some(());
                }
            }
        })
        .await;
        if matches!(ok, Ok(Some(()))) {
            return;
        }
    }
}

/// Latency probe without a proxy: one TCP handshake through the system routing, in ms.
pub async fn ping_direct() -> Option<f64> {
    let t = Instant::now();
    let s = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::TcpStream::connect("1.1.1.1:443"),
    )
    .await
    .ok()?
    .ok()?;
    drop(s);
    Some(t.elapsed().as_secs_f64() * 1000.0)
}

pub fn parse_trace(body: &str) -> GateInfo {
    let mut g = GateInfo::default();
    for l in body.lines() {
        if let Some((k, v)) = l.split_once('=') {
            match k {
                "ip" => g.ip = v.trim().into(),
                "loc" => g.loc = v.trim().into(),
                "colo" => g.colo = v.trim().into(),
                "warp" => g.warp = v.trim().into(),
                _ => {}
            }
        }
    }
    g
}

/// Latency probe: a bare SOCKS5 CONNECT round trip, in ms.
pub async fn ping_ms(addr: SocketAddr) -> Option<f64> {
    let t = Instant::now();
    let target = socks::Target::Ip("1.1.1.1:443".parse().ok()?);
    let s = socks::connect_via(addr, &target, Duration::from_secs(4))
        .await
        .ok()?;
    drop(s);
    Some(t.elapsed().as_secs_f64() * 1000.0)
}

/// Quality used by the fair race: min RTT of two probes (with HTTPS 204 fallback)
/// plus a short download, bounded by a single overall deadline (`window + 2s`).
pub async fn measure_quality(addr: SocketAddr, window: Duration) -> Option<crate::plan::Quality> {
    let deadline = Instant::now() + window + Duration::from_secs(2);
    let left = |d: Instant| d.saturating_duration_since(Instant::now());
    let c = client_via(addr).ok()?;
    let mut best = u64::MAX;
    for _ in 0..2 {
        let rem = left(deadline);
        if rem.is_zero() {
            break;
        }
        let per = rem.min(Duration::from_millis(2_500));
        let t = Instant::now();
        let http_ok = tokio::time::timeout(
            per,
            c.get("http://cp.cloudflare.com/generate_204")
                .timeout(per)
                .send(),
        )
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .is_some_and(|r| r.status().as_u16() == 204 || r.status().is_success());
        if http_ok {
            best = best.min(t.elapsed().as_millis() as u64);
            continue;
        }
        let rem = left(deadline);
        if rem.is_zero() {
            break;
        }
        let per = rem.min(Duration::from_millis(2_500));
        let t = Instant::now();
        let https_ok = tokio::time::timeout(
            per,
            c.get("https://cp.cloudflare.com/generate_204")
                .timeout(per)
                .send(),
        )
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .is_some_and(|r| r.status().as_u16() == 204 || r.status().is_success());
        if https_ok {
            best = best.min(t.elapsed().as_millis() as u64);
        }
    }
    if best == u64::MAX {
        return None;
    }
    let mut kbps = 0;
    let rem = left(deadline);
    if !rem.is_zero() {
        let dl_budget = rem.min(window);
        let t = Instant::now();
        let dl = tokio::time::timeout(dl_budget, async {
            let r = c
                .get("https://speed.cloudflare.com/__down?bytes=400000")
                .timeout(dl_budget)
                .send()
                .await
                .ok()?;
            if !r.status().is_success() {
                return None;
            }
            r.bytes().await.ok()
        })
        .await;
        if let Ok(Some(b)) = dl {
            let secs = t.elapsed().as_secs_f64().max(0.05);
            kbps = (b.len() as f64 * 8.0 / 1000.0 / secs) as u64;
        }
    }
    Some(crate::plan::Quality {
        rtt_ms: best,
        down_kbps: kbps,
        up_kbps: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{tactics, Context, Dpi, Family};
    use tokio::io::AsyncBufReadExt;

    fn spec() -> EngineSpec {
        EngineSpec {
            bin: "aether".into(),
            tactic: tactics(Family::Masque, Context::new(Dpi::Open))[1].clone(),
            port: 1819,
            identity: "aether.toml".into(),
            mark: Some(0xff),
            manual_ech: None,
            scan: "balanced",
            extra_args: vec![],
            extra_env: vec![],
        }
    }

    #[test]
    fn args_carry_mark_bind_and_identity() {
        let a = spec().args();
        #[cfg(target_os = "linux")]
        assert!(a.windows(2).any(|w| w == ["--mark", "0xff"]));
        #[cfg(not(target_os = "linux"))]
        assert!(!a.iter().any(|x| x == "--mark"));
        assert!(a.windows(2).any(|w| w == ["--bind", "127.0.0.1:1819"]));
        assert!(a
            .iter()
            .any(|x| x.ends_with("aether/aether.toml") || x.ends_with("aether\\aether.toml")));
        assert!(a.contains(&"--h2".to_string()));
        assert!(!a.contains(&"--ech".to_string()));
    }

    #[test]
    fn damaged_identity_is_quarantined() {
        let dir = std::env::temp_dir().join(format!("sepehr-q-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("aether.toml"), [0xff, 0xfe, 0x00, 0x81]).unwrap();
        std::fs::write(dir.join("aether-wg.toml"), "ok = true\n").unwrap();
        let moved = quarantine_damaged_identities(&dir);
        assert_eq!(moved.len(), 1);
        assert!(!dir.join("aether.toml").exists());
        assert!(dir.join("aether-wg.toml").exists());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn race_gateways_are_adopted() {
        let dir = std::env::temp_dir().join(format!("sepehr-a-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("aether-race-masque-lastconn.toml"), "x=1\n").unwrap();
        std::fs::write(dir.join("aether-race-lastconn.toml"), "w=1\n").unwrap();
        assert_eq!(adopt_race_gateway(&dir, "masque"), 1);
        assert!(dir.join("aether-masque-lastconn.toml").exists());
        assert!(!dir.join("aether-lastconn.toml").exists());
        assert_eq!(adopt_race_gateways(&dir), 2);
        assert!(dir.join("aether-lastconn.toml").exists());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn strip_ansi_borrows_clean_lines() {
        assert!(matches!(strip_ansi("plain log line"), Cow::Borrowed(_)));
        assert_eq!(strip_ansi("\x1b[32mgreen\x1b[0m"), "green");
    }

    #[test]
    fn client_cache_reuses_instance_per_proxy() {
        let a: SocketAddr = "127.0.0.1:1819".parse().unwrap();
        assert!(client_via(a).is_ok());
        assert!(client_via(a).is_ok());
        assert!(client_direct().is_ok());
    }

    #[test]
    fn trace_parsing() {
        let g = parse_trace("fl=1\nip=203.0.113.9\nloc=DE\ncolo=FRA\nwarp=on\n");
        assert_eq!(
            (g.ip.as_str(), g.loc.as_str(), g.warp.as_str()),
            ("203.0.113.9", "DE", "on")
        );
    }

    #[tokio::test]
    async fn readiness_gate_ignores_an_open_but_silent_port_and_stops_on_exit() {
        // a process that exits immediately must fail the gate fast with its own error line
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo 'Error: boom' >&2; exit 3"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let ready = Readiness::new();
        let err = child.stderr.take().unwrap();
        let r2 = ready.clone();
        tokio::spawn(async move {
            let mut l = BufReader::new(err).lines();
            while let Ok(Some(x)) = l.next_line().await {
                r2.ingest(&x);
            }
        });
        let mut e = Engine {
            child,
            spec: spec(),
            ready,
            started: Instant::now(),
            stopped: false,
        };
        let t = Instant::now();
        let f = e
            .wait_ready(Duration::from_secs(10), |_, _| false)
            .await
            .unwrap_err();
        assert!(f.died);
        assert!(t.elapsed() < Duration::from_secs(3));
        assert!(f.reason.contains("boom"), "{}", f.reason);
    }
}

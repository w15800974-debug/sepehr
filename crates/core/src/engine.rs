//! Stage 1: the Aether engine process, its readiness gate and its checks.
use crate::plan::Tactic;
use crate::procguard;
use crate::signals::Readiness;
use crate::{log, paths, socks};
use anyhow::{anyhow, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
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
        #[cfg(not(target_os = "android"))]
        if let Some(m) = self.mark {
            a.push("--mark".into());
            a.push(format!("0x{m:x}"));
        }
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

/// Copy the gateway caches a race lane proved to the session identity names
/// (`aether-race-masque-lastconn.toml` → `aether-masque-lastconn.toml`).
pub fn adopt_race_gateways(dir: &Path) -> usize {
    let mut n = 0;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("aether-race") && name.contains("lastconn") && name.ends_with(".toml") {
            let target = name.replacen("aether-race", "aether", 1);
            if std::fs::copy(e.path(), dir.join(target)).is_ok() {
                n += 1;
            }
        }
    }
    n
}

impl Engine {
    pub async fn spawn(spec: EngineSpec) -> Result<Engine> {
        let dir = paths::aether_dir();
        paths::ensure_dir(&dir)?;
        paths::ensure_dir(&dir.join("tmp"))?;
        quarantine_damaged_identities(&dir);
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
        procguard::configure(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("cannot start aether ({}): {e}", spec.bin.display()))?;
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
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn alive_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.spec.port))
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
                // stderr is read by its own task: give it a moment to deliver the last
                // (fatal) line, otherwise a fast crash loses its real reason
                let mut fatal = self.ready.fatal_line();
                for _ in 0..8 {
                    if fatal.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    fatal = self.ready.fatal_line();
                }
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
                tokio::time::sleep(Duration::from_millis(300)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(250)).await;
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
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let clean = strip_ansi(&line);
            ready.ingest(&clean);
            if !clean.trim().is_empty() {
                log::debug(TAG, &format!(":{port} {clean}"));
            }
        }
    });
}

fn strip_ansi(s: &str) -> String {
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
    out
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

fn client_via(addr: SocketAddr, timeout: Duration) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("socks5h://{addr}"))?)
        .timeout(timeout)
        .connect_timeout(timeout)
        .user_agent("sepehr/0.1")
        .build()?)
}

/// Smart Connection Gate: one light HTTP request and one HTTPS request
/// through the active output port. "Connected" is only announced if both come back.
pub async fn connection_gate(addr: SocketAddr, timeout: Duration) -> Result<GateInfo> {
    let c = client_via(addr, timeout)?;
    let t0 = Instant::now();
    let r = c
        .get("http://cp.cloudflare.com/generate_204")
        .send()
        .await?;
    if !(r.status().as_u16() == 204 || r.status().is_success()) {
        return Err(anyhow!("HTTP probe answered {}", r.status()));
    }
    let rtt_ms = t0.elapsed().as_millis() as u64;
    let body = c
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await?
        .text()
        .await?;
    let mut info = parse_trace(&body);
    info.rtt_ms = rtt_ms;
    if info.ip.is_empty() {
        return Err(anyhow!("HTTPS probe returned no trace"));
    }
    Ok(info)
}

/// The same gate for a full-system tunnel (Kernel WireGuard): the request simply uses the
/// system routing, which now points into the tunnel. No proxy is involved.
pub async fn connection_gate_direct(timeout: Duration) -> Result<GateInfo> {
    let c = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .build()?;
    let t0 = Instant::now();
    let r = c
        .get("http://cp.cloudflare.com/generate_204")
        .send()
        .await?;
    if !(r.status().as_u16() == 204 || r.status().is_success()) {
        return Err(anyhow!("HTTP probe answered {}", r.status()));
    }
    let rtt_ms = t0.elapsed().as_millis() as u64;
    let body = c
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await?
        .text()
        .await?;
    let mut info = parse_trace(&body);
    info.rtt_ms = rtt_ms;
    if info.ip.is_empty() {
        return Err(anyhow!("HTTPS probe returned no trace"));
    }
    Ok(info)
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

/// Quality used by the fair race: min RTT of two probes + a short download.
pub async fn measure_quality(addr: SocketAddr, window: Duration) -> Option<crate::plan::Quality> {
    let c = client_via(addr, window + Duration::from_secs(3)).ok()?;
    let mut best = u64::MAX;
    for _ in 0..2 {
        let t = Instant::now();
        if c.get("http://cp.cloudflare.com/generate_204")
            .send()
            .await
            .is_ok()
        {
            best = best.min(t.elapsed().as_millis() as u64);
        }
    }
    if best == u64::MAX {
        return None;
    }
    let t = Instant::now();
    let mut kbps = 0;
    if let Ok(Ok(r)) = tokio::time::timeout(
        window,
        c.get("https://speed.cloudflare.com/__down?bytes=400000")
            .send(),
    )
    .await
    {
        if let Ok(Ok(b)) = tokio::time::timeout(window, r.bytes()).await {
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

    fn spec() -> EngineSpec {
        EngineSpec {
            bin: "aether".into(),
            tactic: tactics(Family::Masque, Context::new(Dpi::Open))[1].clone(),
            port: 1819,
            identity: "aether.toml".into(),
            mark: Some(0xff),
            manual_ech: None,
            scan: "balanced",
        }
    }

    #[test]
    fn args_carry_mark_bind_and_identity() {
        let a = spec().args();
        assert!(a.windows(2).any(|w| w == ["--mark", "0xff"]));
        assert!(a.windows(2).any(|w| w == ["--bind", "127.0.0.1:1819"]));
        assert!(a.iter().any(|x| x.ends_with("aether/aether.toml")));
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
        assert_eq!(adopt_race_gateways(&dir), 1);
        assert!(dir.join("aether-masque-lastconn.toml").exists());
        std::fs::remove_dir_all(dir).ok();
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

//! Stage 2: psiphon-tunnel-core (ConsoleClient) chained *behind* Aether.
//!
//! Hard rules, each learnt the painful way upstream:
//! * `UpstreamProxyUrl = socks5://127.0.0.1:1819` always — every connection
//!   Psiphon makes (server-list fetch included) goes through stage 1: zero leak.
//! * never pass `-listenInterface 127.0.0.1` (it is an interface *name*; empty = loopback).
//! * the real SOCKS port comes from the `ListeningSocksProxyPort` notice.
//! * `psiphon.config` lives OUTSIDE the datastore dir so wiping the datastore keeps it.
//! * an unreachable egress country falls back to Automatic: the `EgressRegion`
//!   key is dropped from the JSON and the datastore is recreated.
//! * `PsiphonHealth`: REP 0x02 on the local bridge ⇒ rotate *only* stage 2
//!   (`DisableReplay`, affinity grace 0) while stage 1 stays up.
use crate::{log, paths, procguard, regions};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};

#[cfg(target_os = "android")]
pub const EXE_NAME: &str = "libpsiphon.so";
#[cfg(not(target_os = "android"))]
pub const EXE_NAME: &str = "psiphon-tunnel-core";
const TAG: &str = "psiphon";
const SERVER_ENTRIES: &[u8] = include_bytes!("../../../assets/psiphon/server_entries.txt");

pub const ESTABLISH_TIMEOUT_SECONDS: u64 = 180;
/// Budget of the first pass when an exit country is demanded.
pub const REGION_PASS: Duration = Duration::from_secs(60);
pub const AUTO_PASS: Duration = Duration::from_secs(150);
/// While rotating, `Tunnels: 0` is not "death" for this long.
pub const ROTATION_GRACE_MS: u64 = 90_000;

const REMOTE_SERVER_LIST_PUBLIC_KEY: &str = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=";
const SERVER_ENTRY_SIGNATURE_PUBLIC_KEY: &str = "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=";
const EXCHANGE_OBFUSCATION_KEY: &str = "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=";

// ---------------------------------------------------------------- health --

/// PsiphonHealth: watches SOCKS5 replies the local bridge gets from stage 2.
///
/// A Psiphon server that refuses port forwards answers every CONNECT with
/// REP = 0x02 (*connection not allowed by ruleset* / administratively
/// prohibited). A burst of those with no success in between condemns the
/// current server.
#[derive(Debug)]
pub struct Health {
    window: Mutex<VecDeque<Instant>>,
    last_ok: Mutex<Option<Instant>>,
    pub rep2_total: AtomicU64,
    pub threshold: usize,
    pub span: Duration,
}

impl Default for Health {
    fn default() -> Self {
        Self::new(6, Duration::from_secs(20))
    }
}

impl Health {
    pub fn new(threshold: usize, span: Duration) -> Self {
        Self {
            window: Mutex::new(VecDeque::new()),
            last_ok: Mutex::new(None),
            rep2_total: AtomicU64::new(0),
            threshold,
            span,
        }
    }

    pub fn on_reply(&self, rep: u8) {
        if rep == 0x02 {
            self.rep2_total.fetch_add(1, Ordering::Relaxed);
            let mut w = self.window.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            w.push_back(now);
            while w
                .front()
                .map(|t| now.duration_since(*t) > self.span)
                .unwrap_or(false)
            {
                w.pop_front();
            }
        }
    }

    pub fn on_ok(&self) {
        *self.last_ok.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        self.window
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// `true` when enough 0x02 replies piled up inside the window.
    pub fn should_rotate(&self) -> bool {
        let mut w = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while w
            .front()
            .map(|t| now.duration_since(*t) > self.span)
            .unwrap_or(false)
        {
            w.pop_front();
        }
        w.len() >= self.threshold
    }

    pub fn reset(&self) {
        self.window
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

// ---------------------------------------------------------------- config --

/// The Psiphon JSON config. Pure, so tests can lock every rule down.
pub fn build_config(
    data_dir: &Path,
    socks_port: u16,
    egress: &str,
    upstream: &str,
    avoid_replay: bool,
) -> String {
    let mut cfg = json!({
        "PropagationChannelId": "FFFFFFFFFFFFFFFF",
        "SponsorId": "1111111111111111",
        "EstablishTunnelTimeoutSeconds": ESTABLISH_TIMEOUT_SECONDS,
        "DataRootDirectory": data_dir.to_string_lossy(),
        "ClientVersion": "127",
        "LocalSocksProxyPort": socks_port,
        "DisableLocalHTTPProxy": true,
        "RemoteServerListSignaturePublicKey": REMOTE_SERVER_LIST_PUBLIC_KEY,
        "ServerEntrySignaturePublicKey": SERVER_ENTRY_SIGNATURE_PUBLIC_KEY,
        "ExchangeObfuscationKey": EXCHANGE_OBFUSCATION_KEY,
        "EmitBytesTransferred": false,
        "EmitDiagnosticNotices": true,
        "DeviceRegion": "IR",
        "ConnectionWorkerPoolSize": 12,
        "DNSResolverPreferredAlternateServers": ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"],
        "DNSResolverPreferAlternateServerProbability": 1.0,
    });
    let map = cfg.as_object_mut().expect("object");
    let egress = regions::normalize(egress);
    // Automatic = the key is ABSENT (not an empty string).
    if !egress.is_empty() {
        map.insert("EgressRegion".into(), json!(egress));
    }
    if avoid_replay {
        map.insert("DisableReplay".into(), json!(true));
        map.insert(
            "EstablishTunnelServerAffinityGracePeriodMilliseconds".into(),
            json!(0),
        );
    }
    if !upstream.is_empty() {
        map.insert("UpstreamProxyUrl".into(), json!(upstream));
    }
    cfg.to_string()
}

/// Command line of the ConsoleClient. `-listenInterface` is deliberately absent.
pub fn child_args(config: &Path, server_list: &Path, data_dir: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "-config".into(),
        config.as_os_str().to_os_string(),
        "-serverList".into(),
        server_list.as_os_str().to_os_string(),
        "-dataRootDirectory".into(),
        data_dir.as_os_str().to_os_string(),
    ]
}

/// Parsed Psiphon notice line.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub kind: String,
    pub data: Value,
}

pub fn parse_notice(line: &str) -> Option<Notice> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let kind = v.get("noticeType")?.as_str()?.to_string();
    Some(Notice {
        kind,
        data: v.get("data").cloned().unwrap_or(Value::Null),
    })
}

// -------------------------------------------------------------- transport --

#[derive(Default)]
struct Shared {
    socks_port: AtomicU16,
    connected: AtomicBool,
    exiting: AtomicBool,
    rotation_deadline: AtomicU64,
    available: Mutex<Vec<String>>,
    connected_region: Mutex<String>,
    config_fault: Mutex<String>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

impl Shared {
    fn rotating(&self) -> bool {
        let d = self.rotation_deadline.load(Ordering::Relaxed);
        d != 0 && now_ms() < d
    }

    fn handle(&self, line: &str) {
        let Some(n) = parse_notice(line) else { return };
        match n.kind.as_str() {
            "ListeningSocksProxyPort" => {
                if let Some(p) = n.data.get("port").and_then(|p| p.as_u64()) {
                    self.socks_port.store(p as u16, Ordering::Relaxed);
                }
            }
            "Tunnels" => {
                let count = n.data.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                if count >= 1 {
                    self.connected.store(true, Ordering::Relaxed);
                    if self.rotation_deadline.swap(0, Ordering::Relaxed) != 0 {
                        log::info(TAG, "rotation complete — stage 2 is on a new server");
                    }
                } else if !self.rotating() {
                    self.connected.store(false, Ordering::Relaxed);
                }
            }
            "Exiting" => {
                self.exiting.store(true, Ordering::Relaxed);
                self.connected.store(false, Ordering::Relaxed);
            }
            "AvailableEgressRegions" => {
                let list: Vec<String> = n
                    .data
                    .get("regions")
                    .and_then(|r| r.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_ascii_uppercase()))
                            .collect()
                    })
                    .unwrap_or_default();
                if !list.is_empty() {
                    log::info(
                        TAG,
                        &format!("egress regions available: {}", list.join(",")),
                    );
                    *self.available.lock().unwrap_or_else(|e| e.into_inner()) = list;
                }
            }
            "ConnectedServerRegion" => {
                for k in ["serverRegion", "regionCode", "region"] {
                    if let Some(r) = n.data.get(k).and_then(|r| r.as_str()) {
                        *self
                            .connected_region
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = r.to_ascii_uppercase();
                        break;
                    }
                }
            }
            "Error" | "Alert" => {
                let msg = n.data.get("message").and_then(|m| m.as_str()).unwrap_or("");
                if msg.contains("error getting listener IP")
                    || msg.contains("no such network interface")
                {
                    *self.config_fault.lock().unwrap_or_else(|e| e.into_inner()) = msg.to_string();
                    self.exiting.store(true, Ordering::Relaxed);
                }
                log::warn(TAG, &format!("{}: {}", n.kind, msg));
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub struct PsiphonSpec {
    pub bin: PathBuf,
    /// e.g. `socks5://127.0.0.1:1819`
    pub upstream: String,
    pub local_port: u16,
}

pub struct Psiphon {
    spec: PsiphonSpec,
    child: Option<Child>,
    shared: Arc<Shared>,
    region: String,
    pub health: Arc<Health>,
}

fn drain<R: AsyncRead + Unpin + Send + 'static>(r: R, shared: Arc<Shared>) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            shared.handle(&l);
        }
    });
}

impl Psiphon {
    pub fn new(spec: PsiphonSpec) -> Self {
        Self {
            spec,
            child: None,
            shared: Arc::new(Shared::default()),
            region: String::new(),
            health: Arc::new(Health::default()),
        }
    }

    /// Use a `Health` that is shared with the bridges (needed for the live
    /// Aether → Aether + Psiphon switch, where the bridges already exist).
    pub fn with_health(mut self, health: Arc<Health>) -> Self {
        self.health = health;
        self
    }

    pub fn socks_port(&self) -> u16 {
        self.shared.socks_port.load(Ordering::Relaxed)
    }
    pub fn connected_region(&self) -> String {
        self.shared
            .connected_region
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn selected_region(&self) -> &str {
        &self.region
    }
    pub fn is_connected(&self) -> bool {
        self.shared.connected.load(Ordering::Relaxed)
    }

    pub fn is_alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => {
                matches!(c.try_wait(), Ok(None)) && !self.shared.exiting.load(Ordering::Relaxed)
            }
            None => false,
        }
    }

    fn write_support_files(&self, cfg: &str) -> Result<(PathBuf, PathBuf)> {
        paths::ensure_dir(&paths::data_dir())?;
        paths::ensure_dir(&paths::psiphon_data_dir())?;
        let server_list = paths::server_entries_file();
        if std::fs::metadata(&server_list)
            .map(|m| m.len() as usize != SERVER_ENTRIES.len())
            .unwrap_or(true)
        {
            std::fs::write(&server_list, SERVER_ENTRIES)?;
        }
        let cfg_path = paths::psiphon_config_file();
        std::fs::write(&cfg_path, cfg)?;
        Ok((cfg_path, server_list))
    }

    async fn spawn(&mut self, egress: &str, avoid_replay: bool) -> Result<()> {
        self.kill().await;
        let data = paths::psiphon_data_dir();
        let cfg = build_config(
            &data,
            self.spec.local_port,
            egress,
            &self.spec.upstream,
            avoid_replay,
        );
        let (cfg_path, list) = self.write_support_files(&cfg)?;
        self.shared = Arc::new(Shared::default());
        let mut cmd = Command::new(&self.spec.bin);
        #[cfg(target_os = "android")]
        paths::apply_android_lib_path(&mut cmd, &self.spec.bin);
        cmd.args(child_args(&cfg_path, &list, &data))
            .current_dir(paths::data_dir())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        procguard::configure(&mut cmd);
        log::info(
            TAG,
            &format!(
                "spawn psiphon region={} upstream={}",
                if egress.is_empty() { "auto" } else { egress },
                self.spec.upstream
            ),
        );
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("cannot start psiphon ({}): {e}", self.spec.bin.display()))?;
        if let Some(o) = child.stdout.take() {
            drain(o, self.shared.clone());
        }
        if let Some(e) = child.stderr.take() {
            drain(e, self.shared.clone());
        }
        self.child = Some(child);
        Ok(())
    }

    /// Wait until a tunnel is up and the listening port is known.
    async fn establish(&mut self, budget: Duration, region: &str) -> Result<u16> {
        let deadline = Instant::now() + budget;
        loop {
            if self.shared.connected.load(Ordering::Relaxed) && self.socks_port() != 0 {
                let port = self.socks_port();
                if crate::socks::greeting_ok(([127, 0, 0, 1], port).into(), Duration::from_secs(2))
                    .await
                {
                    return Ok(port);
                }
            }
            if !self
                .shared
                .config_fault
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                let m = self
                    .shared
                    .config_fault
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                return Err(anyhow!("psiphon rejected its own launch settings: {m}"));
            }
            if !self.is_alive() {
                return Err(anyhow!("psiphon exited before a tunnel was established"));
            }
            // A hard-filtered country that Psiphon says it cannot reach: give up at once.
            if !region.is_empty() {
                let avail = self
                    .shared
                    .available
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if !avail.is_empty() && !avail.iter().any(|r| r == region) {
                    return Err(anyhow!("egress region {region} is not available"));
                }
            }
            if Instant::now() >= deadline {
                return Err(anyhow!(
                    "psiphon did not establish a tunnel in {}s",
                    budget.as_secs()
                ));
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    /// Start stage 2. With a country selected the first pass is a hard filter;
    /// when it fails the second pass is *Automatic* with a fresh datastore.
    pub async fn start(&mut self, region: &str) -> Result<u16> {
        procguard::reclaim_port(self.spec.local_port, &[EXE_NAME]);
        let region = regions::normalize(region);
        self.region = region.clone();
        if !region.is_empty() {
            log::info(
                TAG,
                &format!("exit country {} ({})", region, regions::name(&region)),
            );
            self.spawn(&region, false).await?;
            match self.establish(REGION_PASS, &region).await {
                Ok(p) => return Ok(p),
                Err(e) => {
                    log::warn(
                        TAG,
                        &format!("{e} — falling back to Automatic with a fresh datastore"),
                    );
                    self.kill().await;
                    self.reset_datastore();
                    self.region = String::new();
                }
            }
        }
        self.spawn("", false).await?;
        self.establish(AUTO_PASS, "").await
    }

    /// Replace only stage 2 with a different server (no replay, no affinity).
    /// Stage 1 is untouched; `Tunnels: 0` during the swap is not a death.
    pub async fn rotate(&mut self) -> Result<u16> {
        log::warn(TAG, "PsiphonHealth: REP 0x02 burst — rotating stage 2 only");
        let region = self.region.clone();
        self.spawn(&region, true).await?;
        self.shared
            .rotation_deadline
            .store(now_ms() + ROTATION_GRACE_MS, Ordering::Relaxed);
        self.health.reset();
        let r = self
            .establish(Duration::from_millis(ROTATION_GRACE_MS), &region)
            .await;
        match r {
            Ok(p) => Ok(p),
            Err(e) if !region.is_empty() => {
                log::warn(
                    TAG,
                    &format!("rotation in {region} failed ({e}); retrying on Automatic"),
                );
                self.kill().await;
                self.reset_datastore();
                self.region = String::new();
                self.spawn("", true).await?;
                self.establish(AUTO_PASS, "").await
            }
            Err(e) => Err(e),
        }
    }

    fn reset_datastore(&self) {
        let _ = std::fs::remove_dir_all(paths::psiphon_data_dir());
        let _ = paths::ensure_dir(&paths::psiphon_data_dir());
    }

    async fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            if let Some(pid) = c.id() {
                procguard::terminate_group(pid);
                if tokio::time::timeout(Duration::from_millis(1500), c.wait())
                    .await
                    .is_err()
                {
                    procguard::kill_group(pid);
                    let _ = c.wait().await;
                }
            }
        }
        self.shared.connected.store(false, Ordering::Relaxed);
    }

    pub async fn stop(&mut self) {
        self.kill().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(egress: &str, avoid: bool, upstream: &str) -> Value {
        serde_json::from_str(&build_config(
            Path::new("/d"),
            18270,
            egress,
            upstream,
            avoid,
        ))
        .unwrap()
    }

    #[test]
    fn upstream_proxy_is_always_set_in_chain() {
        let c = cfg("", false, "socks5://127.0.0.1:1819");
        assert_eq!(c["UpstreamProxyUrl"], "socks5://127.0.0.1:1819");
    }

    #[test]
    fn automatic_removes_egress_region_key() {
        assert!(cfg("", false, "x").get("EgressRegion").is_none());
        assert!(
            cfg("zz", false, "x").get("EgressRegion").is_none(),
            "unknown code is Automatic"
        );
        assert_eq!(cfg("de", false, "x")["EgressRegion"], "DE");
    }

    #[test]
    fn rotation_disables_replay_and_affinity() {
        let c = cfg("", true, "x");
        assert_eq!(c["DisableReplay"], true);
        assert_eq!(c["EstablishTunnelServerAffinityGracePeriodMilliseconds"], 0);
        assert!(cfg("", false, "x").get("DisableReplay").is_none());
    }

    #[test]
    fn listen_interface_is_never_passed() {
        let a: Vec<String> = child_args(Path::new("/c"), Path::new("/s"), Path::new("/d"))
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(!a.iter().any(|x| x.contains("listenInterface")));
        assert!(a.contains(&"-config".to_string()));
        assert!(!cfg("", false, "x")
            .as_object()
            .unwrap()
            .contains_key("ListenInterface"));
    }

    #[test]
    fn config_file_is_outside_datastore() {
        assert!(!paths::psiphon_config_file().starts_with(paths::psiphon_data_dir()));
    }

    #[test]
    fn notices_drive_state() {
        let s = Shared::default();
        s.handle(
            r#"{"noticeType":"ListeningSocksProxyPort","data":{"port":40123},"timestamp":"x"}"#,
        );
        assert_eq!(s.socks_port.load(Ordering::Relaxed), 40123);
        s.handle(r#"{"noticeType":"Tunnels","data":{"count":1}}"#);
        assert!(s.connected.load(Ordering::Relaxed));
        s.handle(r#"{"noticeType":"AvailableEgressRegions","data":{"regions":["DE","us"]}}"#);
        assert_eq!(s.available.lock().unwrap().clone(), vec!["DE", "US"]);
        s.handle(r#"{"noticeType":"ConnectedServerRegion","data":{"serverRegion":"nl"}}"#);
        assert_eq!(*s.connected_region.lock().unwrap(), "NL");
    }

    #[test]
    fn rotation_grace_survives_tunnels_zero() {
        let s = Shared::default();
        s.handle(r#"{"noticeType":"Tunnels","data":{"count":1}}"#);
        s.rotation_deadline
            .store(now_ms() + 60_000, Ordering::Relaxed);
        s.handle(r#"{"noticeType":"Tunnels","data":{"count":0}}"#);
        assert!(
            s.connected.load(Ordering::Relaxed),
            "rotation must not look like death"
        );
        s.handle(r#"{"noticeType":"Tunnels","data":{"count":1}}"#);
        assert_eq!(s.rotation_deadline.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn listener_ip_error_is_a_config_fault() {
        let s = Shared::default();
        s.handle(r#"{"noticeType":"Error","data":{"message":"error getting listener IP: route ip+net: no such network interface"}}"#);
        assert!(!s.config_fault.lock().unwrap().is_empty());
        assert!(s.exiting.load(Ordering::Relaxed));
    }

    #[test]
    fn health_rotates_on_rep2_burst_only() {
        let h = Health::new(3, Duration::from_secs(5));
        h.on_reply(0x05);
        h.on_reply(0x02);
        h.on_reply(0x02);
        assert!(!h.should_rotate());
        h.on_reply(0x02);
        assert!(h.should_rotate());
        h.on_ok();
        assert!(!h.should_rotate(), "a success clears the burst");
    }
}

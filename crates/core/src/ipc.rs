//! Protocol and client for `sepehr-helper`, the small privileged daemon.
//!
//! * Linux: Unix domain socket (`/run/sepehr/helper.sock`, Polkit/systemd).
//! * Windows: on-demand elevated `sepehr-helper.exe` via UAC (`runas`) over an
//!   authenticated Named Pipe (`\\.\pipe\sepehr-helper-<id>`).
//!
//! The GUI/CLI never run as root/admin. The connection itself is a **lease**: when it
//! closes (clean exit *or* crash) the helper tears the TUN, routes, DNS and
//! firewall rules down again.
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(unix)]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

pub const HELPER_SOCKET: &str = "/run/sepehr/helper.sock";
pub const HELPER_BIN: &str = "sepehr-helper";
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
#[cfg(unix)]
const MAX_STDERR_TAIL: usize = 4096;

/// Warn if the running `sepehr-helper` version differs from `crate::VERSION` (or is missing).
pub fn check_version(ping_data: Option<&serde_json::Value>) -> Option<String> {
    let Some(ver) = ping_data
        .and_then(|d| d.get("version"))
        .and_then(|v| v.as_str())
    else {
        return Some(format!(
            "sepehr-helper did not report a version (app is {}) — restart or reinstall it",
            crate::VERSION
        ));
    };
    if ver.trim_start_matches('v') == crate::VERSION.trim_start_matches('v') {
        None
    } else {
        Some(format!(
            "sepehr-helper version mismatch (helper {ver}, app {}) — restart sepehr-helper or reinstall",
            crate::VERSION
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpParams {
    /// SOCKS5 endpoint the TUN relay talks to (the shim in chain mode, Aether otherwise).
    pub relay_socks: String,
    pub mark: u32,
    pub mtu: u32,
    pub tun_name: String,
    pub dns_virtual: String,
    /// Chain mode: reject IPv6 and UDP/443 (QUIC) inside the TUN.
    pub chain: bool,
    pub kill_switch: bool,
    /// Destinations that skip the tunnel (Iran CIDRs, LAN, user split rules).
    pub bypass_cidrs: Vec<String>,
    /// Users whose traffic skips the tunnel (split tunnelling).
    pub bypass_uids: Vec<u32>,
    pub hev_bin: Option<String>,
    /// IPs of the physical carrier that must never be routed into the TUN (optional).
    pub keep_direct: Vec<String>,
    /// Windscribe direct mode: bring up a Kernel WireGuard interface instead of
    /// hev-socks5-tunnel (no proxy, no local bridge on the data path).
    #[serde(default)]
    pub wg: Option<WgParams>,
    /// Windscribe IKEv2 (strongSwan + an XFRM interface) instead of WireGuard / hev (v0.5.0).
    #[serde(default)]
    pub ike: Option<IkeParams>,
    /// v0.5.7: loopback port of the session's DNS-only resolver ([`crate::localdns`]). Kernel
    /// tunnels only: the helper points the system at the virtual resolver `198.18.0.2` and
    /// `redirect`s its port 53 to this port, so DNS names can be filtered and direct names can
    /// feed `@dyn_bypass4` while the data path stays in the kernel.
    #[serde(default)]
    pub dns_local: Option<u16>,
}

/// IKEv2 (EAP-MSCHAPv2) parameters for `sepehrike0`. The password travels over the local
/// root-only Unix socket once and is never printed (`Debug` redacts it).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IkeParams {
    /// IPv4 address of the Windscribe node.
    pub server: String,
    /// The node's host name: the IKE identity the server certificate must carry.
    pub remote_id: String,
    pub username: String,
    pub password: String,
    /// Resolver inside the tunnel.
    pub dns: String,
}

impl std::fmt::Debug for IkeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IkeParams")
            .field("server", &self.server)
            .field("remote_id", &self.remote_id)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("dns", &self.dns)
            .finish()
    }
}

/// Kernel WireGuard peer for `sepehrwg0`. The private key travels over the
/// local root-only Unix socket once and is never printed (`Debug` redacts it).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgParams {
    pub private_key: String,
    pub preshared_key: String,
    pub peer_public_key: String,
    /// `ip:port` of the Windscribe node (or the local UDP relay in front of Aether).
    pub endpoint: String,
    /// Client address, `a.b.c.d/32`.
    pub address: String,
    /// Resolver inside the tunnel (Windscribe's `10.255.255.1` or the user's choice).
    pub dns: String,
    pub keepalive: u16,
}

impl std::fmt::Debug for WgParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgParams")
            .field("private_key", &"<redacted>")
            .field("preshared_key", &"<redacted>")
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("address", &self.address)
            .field("dns", &self.dns)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[allow(clippy::large_enum_variant)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Up(UpParams),
    Down,
    Status,
    BlockUdp {
        uid: u32,
    },
    UnblockUdp,
    /// `setcap cap_net_admin+ep` on a user-owned copy of the Aether binary (for `--mark`).
    GrantMarkCap {
        path: String,
    },
    /// DNS-aware bypass: addresses of Iranian domains that must go out directly.
    BypassAdd {
        ips: Vec<String>,
    },
    /// Hot-switch between Aether-only (`chain: false`) and Aether + Psiphon
    /// (`chain: true`) while the TUN stays up: only the QUIC rule changes.
    SetChain {
        chain: bool,
    },
    /// Kernel WireGuard only: point the peer at another `ip:port` (alternative
    /// Windscribe ports) without touching the interface, routes or kill switch.
    WgEndpoint {
        endpoint: String,
    },
    /// v0.5.6: install an official Sepehr `.deb`/`.rpm` that the client downloaded, without a
    /// password prompt. The helper re-validates everything itself (path, name, version) and
    /// compares the SHA-256 of its own root-owned copy with the `SHA256SUMS.txt` it fetches from
    /// the official release - nothing the client says about the hash is trusted.
    InstallUpdate {
        /// Absolute path of the downloaded package (a regular file owned by the caller).
        path: String,
        /// Official file name, e.g. `sepehr_0.5.6_amd64.deb`.
        name: String,
        /// Release tag, e.g. `v0.5.6`.
        tag: String,
        /// Local bridge (`127.0.0.1:port`) to fetch `SHA256SUMS.txt` through when connected.
        #[serde(default)]
        proxy: Option<String>,
    },
    /// Between two tunnels: tear the current one down but keep its kill switch, letting only
    /// the addresses the reconnect needs (`permit`, plain IPs) and, if asked, DNS through.
    /// Lifted by the next successful `Up`, by `Down`, or when the connection closes.
    Hold {
        permit: Vec<String>,
        dns: bool,
    },
    /// Root only (`sepehr-helper authorize` through pkexec): let `uid` use this helper.
    Authorize {
        uid: u32,
    },
    /// v0.5.6: install the strongSwan packages IKEv2 needs with the distribution's package
    /// manager (apt / dnf / pacman, detected by the helper) and restart strongSwan. Takes no
    /// parameters on purpose: the package list is fixed inside the helper.
    InstallIke,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

impl Response {
    pub fn ok() -> Self {
        Self {
            ok: true,
            ..Default::default()
        }
    }
    pub fn data(v: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            data: Some(v),
        }
    }
    pub fn err(e: impl ToString) -> Self {
        Self {
            ok: false,
            error: Some(e.to_string()),
            data: None,
        }
    }
}

#[cfg(unix)]
pub struct Client {
    r: BufReader<tokio::net::unix::OwnedReadHalf>,
    w: tokio::net::unix::OwnedWriteHalf,
    poisoned: bool,
}

#[cfg(windows)]
pub struct Client {
    r: BufReader<tokio::io::ReadHalf<tokio::net::windows::named_pipe::NamedPipeClient>>,
    w: tokio::io::WriteHalf<tokio::net::windows::named_pipe::NamedPipeClient>,
    poisoned: bool,
}

async fn read_line_limited<R: AsyncBufReadExt + Unpin>(
    r: &mut R,
    max: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(out);
        }
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "helper response exceeded size limit",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            r.consume(take);
            return Ok(out);
        }
        let len = buf.len();
        if out.len() + len > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "helper response exceeded size limit",
            ));
        }
        out.extend_from_slice(buf);
        r.consume(len);
    }
}

/// Keeps reading until the helper exits and remembers only the end. Stopping early would close
/// the pipe under the running helper: its next log line (and hev-socks5-tunnel, which inherits
/// the pipe) would die of EPIPE / SIGPIPE with the TUN still up.
#[cfg(unix)]
async fn drain_stderr_tail<R: tokio::io::AsyncRead + Unpin>(mut err: R) -> String {
    let mut tail = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match err.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                tail.extend_from_slice(&buf[..n]);
                if tail.len() > MAX_STDERR_TAIL {
                    let drop_n = tail.len() - MAX_STDERR_TAIL;
                    tail.drain(..drop_n);
                }
            }
        }
    }
    String::from_utf8_lossy(&tail).trim().to_string()
}

#[cfg(windows)]
fn rand_hex16() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Handle of the launched helper process (closed on drop).
#[cfg(windows)]
struct HelperProcess(isize);

#[cfg(windows)]
impl HelperProcess {
    /// `Some(code)` once the process has exited.
    fn exit_code(&self) -> Option<u32> {
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        if self.0 == 0 {
            return None;
        }
        let h = self.0 as windows_sys::Win32::Foundation::HANDLE;
        let mut code = 0u32;
        // SAFETY: `h` is a live process handle owned by this value.
        unsafe {
            (WaitForSingleObject(h, 0) == 0 && GetExitCodeProcess(h, &mut code) != 0)
                .then_some(code)
        }
    }
}

#[cfg(windows)]
impl Drop for HelperProcess {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle is owned and closed exactly once.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0 as _) };
        }
    }
}

#[cfg(windows)]
fn helper_exit_message(code: u32) -> String {
    // STATUS_DLL_NOT_FOUND, STATUS_ENTRYPOINT_NOT_FOUND, STATUS_INVALID_IMAGE_FORMAT
    let hint = match code {
        0xC000_0135 | 0xC000_0139 | 0xC000_007B => {
            " - a Windows system library is missing or damaged"
        }
        _ => " - an antivirus may have blocked it",
    };
    format!("sepehr-helper.exe exited before it was ready (code 0x{code:08X}){hint}")
}

#[cfg(windows)]
fn launch_elevated_helper(bin: &Path, launch_file: &Path) -> Result<HelperProcess> {
    use crate::winnet::{is_admin, to_wide};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;

    let verb = to_wide(if is_admin() { "open" } else { "runas" });
    let file = to_wide(&bin.to_string_lossy());
    let params = to_wide(&format!(
        "serve --launch \"{}\"",
        launch_file.to_string_lossy()
    ));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    // NO_UI: report failures to our own UI instead of a modal Windows error box.
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: valid null-terminated UTF-16 pointers live for the call.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        // ERROR_CANCELLED: the user answered "No" to the UAC prompt.
        if err.raw_os_error() == Some(1223) {
            return Err(anyhow!("administrator elevation (UAC) was cancelled"));
        }
        return Err(anyhow!("could not start sepehr-helper.exe: {err}"));
    }
    Ok(HelperProcess(info.hProcess as isize))
}

impl Client {
    #[cfg(unix)]
    pub async fn connect_to(path: &Path) -> Result<Client> {
        let s = UnixStream::connect(path).await?;
        let (r, w) = s.into_split();
        Ok(Client {
            r: BufReader::new(r),
            w,
            poisoned: false,
        })
    }

    #[cfg(windows)]
    async fn connect_pipe(pipe_path: &str, token: &str) -> Result<Client> {
        use tokio::net::windows::named_pipe::ClientOptions;
        let pipe = ClientOptions::new().open(pipe_path)?;
        let (r, mut w) = tokio::io::split(pipe);
        let mut auth = serde_json::json!({ "token": token })
            .to_string()
            .into_bytes();
        auth.push(b'\n');
        w.write_all(&auth).await?;
        let mut r = BufReader::new(r);
        let line = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_line_limited(&mut r, MAX_RESPONSE_BYTES),
        )
        .await??;
        let resp: Response = serde_json::from_slice(&line)?;
        if !resp.ok {
            return Err(anyhow!(resp
                .error
                .unwrap_or_else(|| "helper rejected authentication".into())));
        }
        Ok(Client {
            r,
            w,
            poisoned: false,
        })
    }

    /// Connect to a running helper (Linux systemd/pkexec) or launch an elevated
    /// `sepehr-helper.exe` via UAC (Windows).
    #[cfg(windows)]
    pub async fn connect_or_launch() -> Result<Client> {
        // only the copy next to us is ever elevated: never one found through PATH
        let bin = std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.join(format!("{HELPER_BIN}.exe"))))
            .filter(|p| p.is_file())
            .ok_or_else(|| anyhow!("sepehr-helper.exe was not found next to the app"))?;
        let pipe_id = rand_hex16();
        let token = rand_hex16();
        let pipe_path = format!(r"\\.\pipe\sepehr-helper-{pipe_id}");
        let launch_dir = crate::paths::runtime_dir();
        crate::paths::ensure_dir(&launch_dir)?;
        let launch_file = launch_dir.join(format!("helper-launch-{pipe_id}.json"));
        let payload = serde_json::json!({
            "pipe": pipe_path,
            "token": token,
            "parent_pid": std::process::id(),
        });
        crate::paths::write_private(&launch_file, &serde_json::to_vec(&payload)?)?;
        crate::log::info("helper", "starting elevated sepehr-helper.exe (UAC)");
        // ShellExecuteExW blocks while the UAC prompt is open: keep it off the async workers.
        let launched = {
            let (bin, launch_file) = (bin.clone(), launch_file.clone());
            tokio::task::spawn_blocking(move || launch_elevated_helper(&bin, &launch_file))
                .await
                .map_err(|e| anyhow!("helper launch task failed: {e}"))
                .and_then(|r| r)
        };
        let process = match launched {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_file(&launch_file);
                return Err(e);
            }
        };
        let mut failure = anyhow!("timed out waiting for sepehr-helper.exe");
        for _ in 0..240 {
            if let Ok(c) = Self::connect_pipe(&pipe_path, &token).await {
                let _ = std::fs::remove_file(&launch_file);
                return Ok(c);
            }
            if let Some(code) = process.exit_code() {
                failure = anyhow!(helper_exit_message(code));
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let _ = std::fs::remove_file(&launch_file);
        Err(failure)
    }

    /// Connect to a running helper (systemd socket activation or an earlier
    /// pkexec launch); otherwise ask Polkit to start one for this user.
    #[cfg(unix)]
    pub async fn connect_or_launch() -> Result<Client> {
        let sock = Path::new(HELPER_SOCKET);
        let mut refused = false;
        if let Ok(mut c) = Self::connect_to(sock).await {
            if !c.is_refused().await {
                // the probe used up nothing: the helper answers any number of requests
                return Ok(c);
            }
            // a helper is running but this user is not in the `sepehr` group
            refused = true;
        }
        // Polkit only authorises the installed, root-owned path - never a copy inside an AppImage
        let system = [
            "/usr/libexec/sepehr",
            "/usr/lib/sepehr",
            "/usr/local/libexec/sepehr",
            "/opt/sepehr",
        ]
        .iter()
        .map(|d| Path::new(d).join(HELPER_BIN))
        .find(|p| p.is_file());
        let bin = system.or_else(|| crate::paths::find_binary(HELPER_BIN)).ok_or_else(|| {
            anyhow!("sepehr-helper is not installed (run install.sh or install the .deb/.rpm; TUN mode needs it)")
        })?;
        let bin = std::fs::canonicalize(&bin).unwrap_or(bin);
        if refused {
            return Self::authorize_and_connect(&bin, sock).await;
        }
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        crate::log::info("helper", "starting sepehr-helper through pkexec");
        let mut cmd = tokio::process::Command::new("pkexec");
        cmd.arg(&bin)
            .arg("serve")
            .arg("--once")
            .arg("--allow-uid")
            .arg(uid.to_string());
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("pkexec is not available: {e}"))?;
        let stderr_task = child
            .stderr
            .take()
            .map(|e| tokio::spawn(drain_stderr_tail(e)));
        for _ in 0..240 {
            if let Ok(c) = Self::connect_to(sock).await {
                if let Some(t) = stderr_task {
                    t.abort();
                }
                return Ok(c);
            }
            if let Ok(Some(st)) = child.try_wait() {
                // One final check in case the helper created the socket right before exiting.
                if let Ok(c) = Self::connect_to(sock).await {
                    if let Some(t) = stderr_task {
                        t.abort();
                    }
                    return Ok(c);
                }
                let detail = match stderr_task {
                    Some(t) => tokio::time::timeout(std::time::Duration::from_millis(250), t)
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default(),
                    None => String::new(),
                };
                let detail = crate::log::redact(&detail);
                if detail.is_empty() {
                    return Err(anyhow!(
                        "authorization was refused or the helper exited before creating its socket ({st})"
                    ));
                }
                return Err(anyhow!(
                    "authorization was refused or the helper failed ({st}): {detail}"
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        if let Some(t) = stderr_task {
            t.abort();
        }
        Err(anyhow!("timed out waiting for sepehr-helper"))
    }

    /// Does the helper on the other end turn this user away? (Helpers before the
    /// `authorize` command close right after saying so, hence the request is sent and the
    /// answer read even if sending fails.)
    #[cfg(unix)]
    async fn is_refused(&mut self) -> bool {
        let wait = std::time::Duration::from_secs(10);
        let mut line = serde_json::to_vec(&Request::Ping).unwrap_or_default();
        line.push(b'\n');
        let _ = tokio::time::timeout(wait, self.w.write_all(&line)).await;
        let answer =
            tokio::time::timeout(wait, read_line_limited(&mut self.r, MAX_RESPONSE_BYTES)).await;
        match answer {
            Ok(Ok(bytes)) => serde_json::from_slice::<Response>(&bytes)
                .is_ok_and(|r| !r.ok && r.error.is_some_and(|e| e.starts_with("not authorized"))),
            _ => {
                self.poisoned = true;
                false
            }
        }
    }

    /// Ask Polkit (through `pkexec`) to admit this user to the running helper.
    #[cfg(unix)]
    async fn authorize_and_connect(bin: &Path, sock: &Path) -> Result<Client> {
        crate::log::info(
            "helper",
            "asking Polkit for access to the running sepehr-helper",
        );
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            tokio::process::Command::new("pkexec")
                .arg(bin)
                .arg("authorize")
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| anyhow!("timed out waiting for the Polkit prompt"))?
        .map_err(|e| anyhow!("pkexec is not available: {e}"))?;
        if !out.status.success() {
            let tail = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!(
                "not authorized to use sepehr-helper (add your user to the 'sepehr' group): {}",
                crate::log::redact(tail.trim())
            ));
        }
        let mut c = Self::connect_to(sock).await?;
        if c.is_refused().await {
            return Err(anyhow!(
                "not authorized: add your user to the 'sepehr' group and log in again"
            ));
        }
        Ok(c)
    }

    /// `false` once a request was cut off: this connection can only be dropped.
    pub fn is_usable(&self) -> bool {
        !self.poisoned
    }

    pub async fn request(&mut self, req: &Request) -> Result<Response> {
        self.request_timeout(req, std::time::Duration::from_secs(60))
            .await
    }

    /// Like [`Client::request`] with a custom wait (package installs take minutes).
    pub async fn request_timeout(
        &mut self,
        req: &Request,
        wait: std::time::Duration,
    ) -> Result<Response> {
        if self.poisoned {
            return Err(anyhow!(
                "helper connection is closed or desynchronized; reconnect required"
            ));
        }
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        // Poisoned until the answer is read: if the caller drops this future (an outer timeout),
        // the next request must not take this one's late answer for its own.
        self.poisoned = true;
        match tokio::time::timeout(wait, self.w.write_all(&line)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                self.poisoned = true;
                return Err(e.into());
            }
            Err(_) => {
                self.poisoned = true;
                return Err(anyhow!("timed out sending request to helper"));
            }
        }
        let resp =
            match tokio::time::timeout(wait, read_line_limited(&mut self.r, MAX_RESPONSE_BYTES))
                .await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    self.poisoned = true;
                    return Err(e.into());
                }
                Err(_) => {
                    self.poisoned = true;
                    return Err(anyhow!("helper did not answer"));
                }
            };
        if resp.is_empty() {
            self.poisoned = true;
            return Err(anyhow!("helper closed the connection"));
        }
        let parsed = serde_json::from_slice(&resp)?;
        self.poisoned = false;
        Ok(parsed)
    }

    pub async fn call(&mut self, req: &Request) -> Result<Option<serde_json::Value>> {
        let r = self.request(req).await?;
        if r.ok {
            Ok(r.data)
        } else {
            Err(anyhow!(r.error.unwrap_or_else(|| "helper error".into())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A helper that reads one request and answers `reply`.
    #[cfg(unix)]
    async fn refused_by(reply: &'static str) -> bool {
        let path = std::env::temp_dir().join(format!(
            "sepehr-refuse-{}-{}.sock",
            std::process::id(),
            reply.len()
        ));
        let _ = std::fs::remove_file(&path);
        let l = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut s = BufReader::new(s);
            let mut line = String::new();
            s.read_line(&mut line).await.unwrap();
            s.get_mut().write_all(reply.as_bytes()).await.unwrap();
        });
        let mut c = Client::connect_to(&path).await.unwrap();
        let refused = c.is_refused().await;
        let _ = std::fs::remove_file(&path);
        refused
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_not_authorized_answer_leads_to_polkit() {
        assert!(refused_by("{\"ok\":false,\"error\":\"not authorized: add your user\"}\n").await);
        assert!(!refused_by("{\"ok\":true}\n").await);
    }

    #[test]
    fn requests_use_snake_case_tags() {
        let j = serde_json::to_string(&Request::BlockUdp { uid: 1000 }).unwrap();
        assert_eq!(j, r#"{"cmd":"block_udp","uid":1000}"#);
        let j = serde_json::to_string(&Request::WgEndpoint {
            endpoint: "1.2.3.4:80".into(),
        })
        .unwrap();
        assert_eq!(j, r#"{"cmd":"wg_endpoint","endpoint":"1.2.3.4:80"}"#);
        let back: Request = serde_json::from_str(r#"{"cmd":"down"}"#).unwrap();
        assert_eq!(back, Request::Down);
        let j = serde_json::to_string(&Request::BypassAdd {
            ips: vec!["1.2.3.4".into()],
        })
        .unwrap();
        assert_eq!(j, r#"{"cmd":"bypass_add","ips":["1.2.3.4"]}"#);
        assert_eq!(
            serde_json::to_string(&Request::InstallIke).unwrap(),
            r#"{"cmd":"install_ike"}"#
        );
        let u: Request = serde_json::from_str(
            r#"{"cmd":"install_update","path":"/x/a.deb","name":"a.deb","tag":"v1.0.0"}"#,
        )
        .unwrap();
        assert!(matches!(u, Request::InstallUpdate { proxy: None, .. }));
    }

    #[test]
    fn check_version_warns_on_mismatch_or_missing() {
        let ok = serde_json::json!({"version": crate::VERSION, "uid": 1000});
        assert!(check_version(Some(&ok)).is_none());
        let ok_v = serde_json::json!({"version": format!("v{}", crate::VERSION)});
        assert!(check_version(Some(&ok_v)).is_none());
        let old = serde_json::json!({"version": "0.1.0"});
        let warn = check_version(Some(&old)).unwrap();
        assert!(warn.contains("0.1.0") && warn.contains(crate::VERSION));
        assert!(check_version(None).is_some());
        assert!(check_version(Some(&serde_json::json!({"uid": 1000}))).is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn client_poisons_on_timeout_and_rejects_oversized_response() {
        let dir = std::env::temp_dir().join(format!("sepehr-ipc-lim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("h.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let _ = w.write_all(b"{\"ok\":true}\n").await;
        });
        let mut c = Client::connect_to(&sock).await.unwrap();
        assert!(c
            .request_timeout(&Request::Ping, std::time::Duration::from_millis(30))
            .await
            .is_err());
        assert!(c.poisoned);
        assert!(c.request(&Request::Ping).await.is_err());

        let (a, b) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            let mut b = b;
            let big = vec![b'x'; 200];
            let _ = b.write_all(&big).await;
        });
        let mut br = BufReader::new(a);
        assert!(read_line_limited(&mut br, 100).await.is_err());
        drop(br);
        let _ = writer.await;
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dropped_request_never_hands_its_answer_to_the_next_one() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (r, w) = a.into_split();
        let mut c = Client {
            r: BufReader::new(r),
            w,
            poisoned: false,
        };
        let cut = std::time::Duration::from_millis(30);
        assert!(tokio::time::timeout(cut, c.request(&Request::Status))
            .await
            .is_err());
        assert!(c.poisoned);
        assert!(c.request(&Request::Ping).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn helper_stderr_is_drained_for_as_long_as_it_lives() {
        let (r, mut w) = tokio::io::duplex(64);
        let reader = tokio::spawn(drain_stderr_tail(r));
        for _ in 0..200 {
            w.write_all(&[b'x'; 1024]).await.unwrap();
        }
        w.write_all(b"last words").await.unwrap();
        drop(w);
        assert!(reader.await.unwrap().ends_with("last words"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn client_talks_json_lines() {
        let dir = std::env::temp_dir().join(format!("sepehr-ipc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("h.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            let req: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(req, Request::Ping);
            w.write_all(b"{\"ok\":true,\"data\":{\"pong\":1}}\n")
                .await
                .unwrap();
        });
        let mut c = Client::connect_to(&sock).await.unwrap();
        let d = c.call(&Request::Ping).await.unwrap().unwrap();
        assert_eq!(d["pong"], 1);
        std::fs::remove_dir_all(dir).ok();
    }
}

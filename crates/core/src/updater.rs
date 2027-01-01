//! In-app updater: checks GitHub Releases, downloads the package that matches
//! how Sepehr is installed (.deb / .rpm / AppImage), **verifies its SHA-256
//! against the release's `SHA256SUMS.txt`** and only then installs it.
//!
//! * `.deb` / `.rpm`: installed through `sepehr-helper` (`InstallUpdate`, no password prompt: the
//!   helper re-validates the path/name/version and the SHA-256 against the official
//!   `SHA256SUMS.txt` itself); when the helper is not reachable the old `pkexec` path is used.
//! * Every step is reported live (`UpdateEvent`): check, download (percent, MB, MB/s), SHA-256,
//!   install, ready.
//! * AppImage: the running file is replaced atomically (`rename`).
//! * When a VPN session is up the requests go through the local bridge
//!   (`socks5h://127.0.0.1:<port>`), so updates work under filtering too.
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const REPO: &str = "w15800974-debug/sepehr";
pub const MAX_PACKAGE_BYTES: u64 = 400 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallKind {
    Deb,
    Rpm,
    AppImage,
    Nsis,
    Portable,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub newer: bool,
    pub notes: String,
    pub html_url: String,
    pub kind: Option<InstallKind>,
    pub asset_name: String,
    pub asset_url: String,
    pub sums_url: String,
    /// Direct link for a manual install (filled whenever an asset exists).
    pub manual_url: String,
    /// Size of the picked asset in bytes (the progress total when the server sends no length).
    #[serde(default)]
    pub asset_size: u64,
}

// ------------------------------------------------------------- versions --

/// `v1.2.3`, `1.2.3-rc1`, `1.2.3+build-1` -> `(1, 2, 3, is_prerelease)`.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64, bool)> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let no_build = v.split('+').next().unwrap_or("");
    let pre = no_build.contains('-');
    let core = no_build.split('-').next().unwrap_or("");
    let mut it = core.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next().unwrap_or("0").parse().ok()?;
    let c = it.next().unwrap_or("0").parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c, pre))
}

/// `true` when `latest` is a strictly newer release than `current`.
pub fn is_newer(current: &str, latest: &str) -> bool {
    match (parse_version(current), parse_version(latest)) {
        (Some(c), Some(l)) => {
            // a pre-release sorts below the final release of the same number
            let key = |t: (u64, u64, u64, bool)| (t.0, t.1, t.2, !t.3);
            key(l) > key(c)
        }
        _ => false,
    }
}

// --------------------------------------------------------- install kind --

pub fn detect_install_kind() -> InstallKind {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if dir.join("uninstall.exe").is_file() {
                    return InstallKind::Nsis;
                }
            }
        }
        InstallKind::Portable
    }
    #[cfg(not(windows))]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            return InstallKind::AppImage;
        }
        let ok = |cmd: &str, args: &[&str]| {
            std::process::Command::new(cmd)
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        if Path::new("/var/lib/dpkg/info/sepehr.list").exists() || ok("dpkg", &["-s", "sepehr"]) {
            return InstallKind::Deb;
        }
        if ok("rpm", &["-q", "sepehr"]) {
            return InstallKind::Rpm;
        }
        InstallKind::Manual
    }
}

/// The release asset that belongs to this installation (x86_64 builds only).
pub fn pick_asset(kind: InstallKind, assets: &[(String, String)]) -> Option<(String, String)> {
    let want = |n: &str| match kind {
        InstallKind::Deb => n.ends_with("_amd64.deb"),
        InstallKind::Rpm => n.ends_with(".x86_64.rpm"),
        InstallKind::AppImage => n.ends_with("-x86_64.AppImage"),
        InstallKind::Nsis => n.ends_with("-windows-x64-setup.exe"),
        InstallKind::Portable => n.ends_with("-windows-x64-portable.zip"),
        InstallKind::Manual => n.ends_with("-linux-x86_64.tar.gz"),
    };
    assets.iter().find(|(n, _)| want(n)).cloned()
}

// ------------------------------------------------------------- checksums --

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Compute the SHA-256 hex digest of any reader (used to hash an already-open file descriptor).
pub fn sha256_reader(mut r: impl std::io::Read) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let f = std::fs::File::open(path)?;
    sha256_reader(f)
}

/// `sha256sum` output: `<hex>  <name>` or `<hex> *<name>` (a leading `./` is ignored).
pub fn parse_sha256sums(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let (h, n) = l.trim().split_once(char::is_whitespace)?;
            let n = n.trim().trim_start_matches('*').trim_start_matches("./");
            (h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) && !n.is_empty())
                .then(|| (n.to_string(), h.to_ascii_lowercase()))
        })
        .collect()
}

/// Mandatory integrity check: the file's hash must equal the listed one.
pub fn verify_file(path: &Path, name: &str, sums: &HashMap<String, String>) -> Result<()> {
    check_hash(name, &sha256_file(path)?, sums)
}

/// `got` (hex) must be exactly the hash `SHA256SUMS.txt` lists for `name`.
pub fn check_hash(name: &str, got: &str, sums: &HashMap<String, String>) -> Result<()> {
    let want = sums
        .get(name)
        .ok_or_else(|| anyhow!("{name} is not listed in SHA256SUMS.txt - refusing to install"))?;
    if !got.eq_ignore_ascii_case(want) {
        bail!("SHA-256 mismatch for {name} (expected {want}, got {got}) - refusing to install");
    }
    Ok(())
}

/// Copy `src` to `dst` while hashing it (one pass, so the hash is of the bytes that were
/// written: no window between "check" and "use"). Fails above `limit` bytes.
pub fn copy_and_hash(
    mut src: impl std::io::Read,
    mut dst: impl std::io::Write,
    limit: u64,
) -> Result<(u64, String)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            bail!("the package is larger than {limit} bytes");
        }
        h.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    dst.flush()?;
    Ok((total, hex(&h.finalize())))
}

// ---------------------------------------------------------- live progress --

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Checking,
    Downloading,
    Verifying,
    Installing,
    Ready,
    Error,
}

/// One live update of the whole flow (the GUI receives it as the `update-progress` event).
#[derive(Debug, Clone, Serialize)]
pub struct UpdateEvent {
    pub stage: Stage,
    /// Download progress, 0..=100 (`0` while the size is unknown).
    pub percent: f64,
    pub downloaded: u64,
    pub total: u64,
    /// Bytes per second over the last two seconds.
    pub speed_bps: f64,
    pub file: String,
    /// How the install runs: `helper` (no password), `pkexec`, `appimage`.
    pub via: String,
    pub error: Option<String>,
}

impl UpdateEvent {
    pub fn new(stage: Stage) -> Self {
        Self {
            stage,
            percent: if stage == Stage::Ready { 100.0 } else { 0.0 },
            downloaded: 0,
            total: 0,
            speed_bps: 0.0,
            file: String::new(),
            via: String::new(),
            error: None,
        }
    }
}

/// Where the flow reports to (the GUI turns it into a Tauri event, the CLI prints it).
pub type Reporter<'a> = &'a (dyn Fn(UpdateEvent) + Send + Sync);

/// A reading of the download at one moment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transfer {
    pub downloaded: u64,
    pub total: u64,
    pub percent: f64,
    pub speed_bps: f64,
}

const EMIT_EVERY_MS: u64 = 100;
const SPEED_WINDOW_MS: u64 = 2000;

/// Pure progress arithmetic (time is passed in, so it is testable): exact percent, and a speed
/// averaged over the last two seconds so the number is steady but still follows the link.
pub struct ProgressTracker {
    total: u64,
    done: u64,
    last_emit_ms: Option<u64>,
    window: VecDeque<(u64, u64)>,
}

impl ProgressTracker {
    /// `total` is `0` when the size is unknown.
    pub fn new(total: u64) -> Self {
        Self {
            total,
            done: 0,
            last_emit_ms: None,
            window: VecDeque::from([(0, 0)]),
        }
    }

    pub fn done(&self) -> u64 {
        self.done
    }

    pub fn snapshot(&self, now_ms: u64) -> Transfer {
        let total = if self.total > 0 {
            self.total.max(self.done)
        } else {
            0
        };
        let (t0, b0) = self.window.front().copied().unwrap_or((0, 0));
        let dt = now_ms.saturating_sub(t0);
        Transfer {
            downloaded: self.done,
            total,
            percent: if total == 0 {
                0.0
            } else {
                (self.done as f64 * 100.0 / total as f64).min(100.0)
            },
            speed_bps: if dt == 0 {
                0.0
            } else {
                (self.done - b0) as f64 * 1000.0 / dt as f64
            },
        }
    }

    /// `n` more bytes arrived at `now_ms`. Returns a reading at most every 100 ms (and always
    /// for the last byte) so the UI is smooth without being flooded.
    pub fn advance(&mut self, now_ms: u64, n: u64) -> Option<Transfer> {
        self.done += n;
        self.window.push_back((now_ms, self.done));
        while self.window.len() > 2 && now_ms.saturating_sub(self.window[0].0) > SPEED_WINDOW_MS {
            self.window.pop_front();
        }
        let finished = self.total > 0 && self.done >= self.total;
        let due = self
            .last_emit_ms
            .map(|l| now_ms.saturating_sub(l) >= EMIT_EVERY_MS)
            .unwrap_or(true);
        (due || finished).then(|| {
            self.last_emit_ms = Some(now_ms);
            self.snapshot(now_ms)
        })
    }
}

// ----------------------------------------------- strict package validation --

/// Prefix of every error the helper raises for something it refuses on principle
/// (the client must not retry such a request through `pkexec`).
pub const REJECT_PREFIX: &str = "update rejected: ";

/// Prefix of the error the helper raises when it merely *cannot* check the hash itself (no route
/// to GitHub from the root side): the client may then use `pkexec` for the already verified file.
pub const UNVERIFIABLE_PREFIX: &str = "helper cannot verify: ";

/// Prefix of the error the helper raises when it cannot even start the package manager outside
/// its own sandbox (`systemd-run` refused): `pkexec` is the way then.
pub const CANNOT_RUN_PREFIX: &str = "helper cannot run: ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgKind {
    Deb,
    Rpm,
}

/// `1.2.3` only: three plain numbers (no pre-release, no build metadata, no `..`).
pub fn valid_release_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// `v1.2.3` -> `1.2.3`.
pub fn tag_version(tag: &str) -> Option<&str> {
    tag.strip_prefix('v').filter(|v| valid_release_version(v))
}

/// The two official package names (`package.sh`): `sepehr_<v>_amd64.deb`, `sepehr-<v>-1.x86_64.rpm`.
pub fn parse_package_name(name: &str) -> Option<(PkgKind, String)> {
    let deb = name
        .strip_prefix("sepehr_")
        .and_then(|r| r.strip_suffix("_amd64.deb"))
        .map(|v| (PkgKind::Deb, v));
    let rpm = name
        .strip_prefix("sepehr-")
        .and_then(|r| r.strip_suffix("-1.x86_64.rpm"))
        .map(|v| (PkgKind::Rpm, v));
    deb.or(rpm)
        .filter(|(_, v)| valid_release_version(v))
        .map(|(k, v)| (k, v.to_string()))
}

/// Everything the helper checks about *what* it is asked to install, before it touches a file:
/// an official package name, a matching `vX.Y.Z` tag, and a version newer than `running`
/// (so the privileged path can never be used to downgrade to an older, vulnerable release).
pub fn validate_update_request(name: &str, tag: &str, running: &str) -> Result<PkgKind> {
    let (kind, ver) = parse_package_name(name)
        .ok_or_else(|| anyhow!("{name:?} is not an official Sepehr .deb/.rpm name"))?;
    let tv = tag_version(tag).ok_or_else(|| anyhow!("{tag:?} is not a release tag (vX.Y.Z)"))?;
    if tv != ver {
        bail!("the package version {ver} does not match the release {tag}");
    }
    if !is_newer(running, tag) {
        bail!("version {ver} is not newer than the installed {running}");
    }
    Ok(kind)
}

/// The official checksum list of a release - the only place the helper trusts a hash from.
pub fn official_sums_url(tag: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/SHA256SUMS.txt")
}

/// The bridge address a client may ask the helper to fetch through: loopback only.
pub fn loopback_proxy(s: &str) -> Option<SocketAddr> {
    s.parse::<SocketAddr>()
        .ok()
        .filter(|a| a.ip().is_loopback())
}

/// An absolute path that is already in its simplest form: no `..`, no `.`, no `//`, no
/// trailing slash, no NUL. (`Path::components` would silently hide those, so the path is
/// rebuilt and compared with what was sent.)
pub fn lexical_abs(path: &str) -> Result<PathBuf> {
    use std::path::Component;
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        bail!("invalid path");
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        bail!("the path must be absolute");
    }
    let mut rebuilt = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => rebuilt.push(n),
            _ => bail!("the path must not contain '.' or '..'"),
        }
    }
    if rebuilt.as_os_str() != p.as_os_str() || rebuilt == Path::new("/") {
        bail!("the path is not in canonical form");
    }
    Ok(rebuilt)
}

/// Open the package the client points at, refusing every trick: a relative or non-canonical
/// path, a file name that differs from the official name, a directory that is a symlink or
/// writable by others, a symlink / hardlink / device / FIFO instead of a plain file, and a file
/// that the caller does not own. The returned handle is what gets hashed and copied, so the
/// check and the use are about the same inode.
#[cfg(unix)]
pub fn open_package(path: &str, name: &str, caller_uid: u32) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let p = lexical_abs(path)?;
    if p.file_name().and_then(|n| n.to_str()) != Some(name) {
        bail!("the file name does not match the package name");
    }
    let parent = p.parent().ok_or_else(|| anyhow!("no parent directory"))?;
    let mut cur = Some(parent);
    let mut immediate = true;
    while let Some(dir) = cur {
        let pm = std::fs::symlink_metadata(dir).context("cannot inspect the package directory")?;
        if !pm.file_type().is_dir() {
            bail!("the package directory is not a real directory (symbolic link?)");
        }
        if pm.uid() != caller_uid && pm.uid() != 0 {
            bail!("the package directory belongs to another user");
        }
        let sticky_root_dir = !immediate && pm.uid() == 0 && (pm.mode() & 0o1000) != 0;
        if pm.mode() & 0o022 != 0 && !sticky_root_dir {
            bail!("the package directory is writable by other users");
        }
        immediate = false;
        cur = dir.parent();
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&p)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => anyhow!("the package is a symbolic link"),
            _ => anyhow!("cannot open the package: {e}"),
        })?;
    let m = f.metadata()?;
    if !m.is_file() {
        bail!("the package is not a regular file");
    }
    if m.nlink() != 1 {
        bail!("the package has several hard links");
    }
    if m.uid() != caller_uid {
        bail!("the package is not owned by the caller");
    }
    if m.mode() & 0o022 != 0 {
        bail!("the package is writable by other users");
    }
    if m.len() == 0 || m.len() > MAX_PACKAGE_BYTES {
        bail!("the package size is not plausible");
    }
    Ok(f)
}

// --------------------------------------------------------------- network --

fn trusted_url(u: &str) -> bool {
    // parsed the way the request will be: `https://github.com:x@evil.example/` is evil.example
    let Ok(u) = reqwest::Url::parse(u) else {
        return false;
    };
    u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && matches!(
            u.host_str(),
            Some(
                "github.com"
                    | "api.github.com"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
            )
        )
}

fn client(proxy: Option<SocketAddr>) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent(format!("sepehr/{}", crate::VERSION))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(900))
        // a redirect may only lead to another GitHub host (the release CDN)
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() < 5 && trusted_url(a.url().as_str()) {
                a.follow()
            } else {
                a.error("redirect to an untrusted address")
            }
        }));
    if let Some(p) = proxy {
        b = b.proxy(reqwest::Proxy::all(format!("socks5h://{p}"))?);
    }
    Ok(b.build()?)
}

/// Parse the JSON of `GET /repos/<repo>/releases/latest`.
pub fn parse_release(v: &serde_json::Value, kind: InstallKind) -> UpdateInfo {
    let latest = v["tag_name"].as_str().unwrap_or("").to_string();
    let assets: Vec<(String, String)> = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    Some((
                        x["name"].as_str()?.to_string(),
                        x["browser_download_url"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let picked = pick_asset(kind, &assets);
    let size = picked
        .as_ref()
        .and_then(|(n, _)| {
            v["assets"]
                .as_array()?
                .iter()
                .find(|x| x["name"].as_str() == Some(n))
        })
        .and_then(|x| x["size"].as_u64())
        .unwrap_or(0);
    let sums = assets
        .iter()
        .find(|(n, _)| n == "SHA256SUMS.txt")
        .map(|(_, u)| u.clone())
        .unwrap_or_default();
    UpdateInfo {
        current: crate::VERSION.to_string(),
        newer: is_newer(crate::VERSION, &latest),
        latest,
        notes: v["body"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(4000)
            .collect(),
        html_url: v["html_url"].as_str().unwrap_or("").to_string(),
        kind: Some(kind),
        manual_url: picked.as_ref().map(|p| p.1.clone()).unwrap_or_default(),
        asset_name: picked.as_ref().map(|p| p.0.clone()).unwrap_or_default(),
        asset_url: picked.map(|p| p.1).unwrap_or_default(),
        asset_size: size,
        sums_url: sums,
    }
}

/// Ask GitHub for the latest release. `proxy` = the local bridge when connected.
pub async fn check(proxy: Option<SocketAddr>) -> Result<UpdateInfo> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let c = client(proxy)?;
    let bytes = tokio::time::timeout(Duration::from_secs(30), async {
        let r = c
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .context("cannot reach GitHub (check your internet connection)")?;
        if !r.status().is_success() {
            bail!("GitHub answered {}", r.status());
        }
        r.bytes().await.context("cannot read release metadata")
    })
    .await
    .map_err(|_| anyhow!("GitHub release check timed out after 30 s"))??;
    let v: serde_json::Value = serde_json::from_slice(&bytes)?;
    Ok(parse_release(&v, detect_install_kind()))
}

/// No data for this long = the link is dead (the UI gets an error instead of a frozen bar).
const STALL: Duration = Duration::from_secs(30);

/// Stream `url` into `dest`, reporting through `on` (throttled by [`ProgressTracker`]).
/// No trust check here: [`download`] adds it (and tests talk to a local server).
async fn download_to(
    c: &reqwest::Client,
    url: &str,
    dest: &Path,
    limit: u64,
    size_hint: u64,
    stall: Duration,
    on: &mut (dyn FnMut(Transfer) + Send),
) -> Result<u64> {
    use tokio::io::AsyncWriteExt;
    let mut r = c
        .get(url)
        .send()
        .await
        .context("cannot reach GitHub (check your internet connection)")?
        .error_for_status()
        .context("GitHub refused the download")?;
    let total = r.content_length().unwrap_or(size_hint);
    if total > limit {
        bail!("download is larger than {limit} bytes");
    }
    let mut tracker = ProgressTracker::new(total);
    let started = Instant::now();
    let ms = |s: &Instant| s.elapsed().as_millis() as u64;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(dest).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Enforce 0600 even if umask is 0002 or an older group-writable file existed at `dest`.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .await?;
    }
    on(tracker.snapshot(0));
    loop {
        let chunk = match tokio::time::timeout(stall, r.chunk()).await {
            Err(_) => bail!(
                "download stalled: no data for {} s (check your internet connection)",
                stall.as_secs()
            ),
            Ok(Err(e)) => {
                return Err(anyhow::Error::new(e)
                    .context("cannot reach GitHub: the connection was interrupted"))
            }
            Ok(Ok(None)) => break,
            Ok(Ok(Some(c))) => c,
        };
        if tracker.done() + chunk.len() as u64 > limit {
            bail!("download is larger than {limit} bytes");
        }
        f.write_all(&chunk).await?;
        if let Some(t) = tracker.advance(ms(&started), chunk.len() as u64) {
            on(t);
        }
    }
    f.flush().await?;
    let mut last = tracker.snapshot(ms(&started));
    if last.total == 0 {
        last.total = last.downloaded;
        last.percent = 100.0;
    }
    on(last);
    Ok(tracker.done())
}

async fn download(
    c: &reqwest::Client,
    url: &str,
    dest: &Path,
    limit: u64,
    size_hint: u64,
    on: &mut (dyn FnMut(Transfer) + Send),
) -> Result<u64> {
    if !trusted_url(url) {
        bail!("refusing to download from an untrusted address: {url}");
    }
    let r = download_to(c, url, dest, limit, size_hint, STALL, on).await;
    if r.is_err() {
        let _ = tokio::fs::remove_file(dest).await; // never keep a half file
    }
    r
}

/// A small text file (the checksum list), straight into memory.
async fn fetch_text(c: &reqwest::Client, url: &str, limit: u64) -> Result<String> {
    if !trusted_url(url) {
        bail!("refusing to download from an untrusted address: {url}");
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut r = c
            .get(url)
            .send()
            .await
            .context("cannot reach GitHub (check your internet connection)")?
            .error_for_status()
            .context("GitHub refused the download of SHA256SUMS.txt")?;
        let mut out = Vec::new();
        while let Some(chunk) = r.chunk().await.context("cannot reach GitHub")? {
            if (out.len() + chunk.len()) as u64 > limit {
                bail!("SHA256SUMS.txt is larger than {limit} bytes");
            }
            out.extend_from_slice(&chunk);
        }
        String::from_utf8(out).context("SHA256SUMS.txt is not text")
    })
    .await
    .map_err(|_| anyhow!("fetching SHA256SUMS.txt timed out after 30 s"))?
}

/// The checksums of release `tag` from the official repository (used by the helper, which
/// never trusts a hash that came from the client).
pub async fn fetch_official_sums(
    tag: &str,
    proxy: Option<SocketAddr>,
) -> Result<HashMap<String, String>> {
    if tag_version(tag).is_none() {
        bail!("{tag:?} is not a release tag");
    }
    let text = fetch_text(&client(proxy)?, &official_sums_url(tag), MAX_SUMS_BYTES).await?;
    Ok(parse_sha256sums(&text))
}

/// [`fetch_official_sums`] for the helper's plain threads.
pub fn fetch_official_sums_blocking(
    tag: &str,
    proxy: Option<SocketAddr>,
) -> Result<HashMap<String, String>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(fetch_official_sums(tag, proxy))
}

fn safe_name(n: &str) -> bool {
    !n.is_empty() && !n.contains('/') && !n.contains("..") && !n.starts_with('.')
}

fn cache_dir() -> PathBuf {
    crate::paths::data_dir().join("updates")
}

/// Ensure `dir` exists and is readable/writable only by the owner (`0700`), regardless of the
/// user's `umask` (e.g. `0002` on Ubuntu/Debian/Fedora) or any pre-existing looser mode.
fn prepare_cache_dir(dir: &Path) -> Result<()> {
    crate::paths::ensure_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot secure {}", dir.display()))?;
    }
    Ok(())
}

// --------------------------------------------------------------- install --

#[cfg(unix)]
const INSTALL_WAIT: Duration = Duration::from_secs(15 * 60);

/// Version of the installed Sepehr package (`dpkg-query` / `rpm`), `None` when unknown.
#[cfg(unix)]
fn installed_version(kind: InstallKind) -> Option<String> {
    let (cmd, args): (&str, &[&str]) = match kind {
        InstallKind::Deb => ("dpkg-query", &["-W", "-f=${Version}", "sepehr"]),
        InstallKind::Rpm => ("rpm", &["-q", "--qf", "%{VERSION}", "sepehr"]),
        _ => return None,
    };
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// What the helper made of the request.
#[cfg(unix)]
enum Helper {
    Done,
    /// Not reachable / not allowed / too old: use `pkexec` instead.
    Fallback(String),
    Failed(anyhow::Error),
}

#[cfg(unix)]
async fn install_via_helper(pkg: &Path, info: &UpdateInfo, proxy: Option<SocketAddr>) -> Helper {
    use crate::ipc::{Client, Request, HELPER_SOCKET};
    let mut c = match Client::connect_to(Path::new(HELPER_SOCKET)).await {
        Ok(c) => c,
        Err(e) => return Helper::Fallback(format!("sepehr-helper is not reachable ({e})")),
    };
    let path = std::fs::canonicalize(pkg).unwrap_or_else(|_| pkg.to_path_buf());
    let req = Request::InstallUpdate {
        path: path.to_string_lossy().into_owned(),
        name: info.asset_name.clone(),
        tag: info.latest.clone(),
        proxy: proxy.map(|p| p.to_string()),
    };
    match c.request_timeout(&req, INSTALL_WAIT).await {
        Ok(r) if r.ok => Helper::Done,
        Ok(r) => {
            let e = r.error.unwrap_or_else(|| "helper error".into());
            if crate::ikesetup::helper_unavailable(&e) {
                Helper::Fallback(e)
            } else {
                Helper::Failed(anyhow!("{e}"))
            }
        }
        Err(e) => {
            // The package scripts may restart the helper itself, which closes this connection
            // while the install (a separate systemd unit) still runs or has just finished.
            let want = tag_version(&info.latest).unwrap_or_default().to_string();
            let kind = info.kind.unwrap_or(InstallKind::Manual);
            for _ in 0..30 {
                let k = kind;
                if tokio::task::spawn_blocking(move || installed_version(k))
                    .await
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some(want.as_str())
                {
                    return Helper::Done;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Helper::Failed(anyhow!(
                "the helper stopped answering before the installation finished ({e})"
            ))
        }
    }
}

/// The old way: one `pkexec` (password prompt) per run.
#[cfg(unix)]
fn install_via_pkexec(kind: InstallKind, p: &str) -> Result<()> {
    let run_code = |args: &[&str]| {
        std::process::Command::new("pkexec")
            .args(args)
            .status()
            .ok()
            .and_then(|s| s.code())
    };
    match kind {
        InstallKind::Deb => {
            let apt_available = crate::paths::find_binary("apt-get").is_some();
            if apt_available {
                match run_code(&["apt-get", "install", "-y", "--allow-downgrades", p]) {
                    Some(0) => return Ok(()),
                    Some(126) | Some(127) => {
                        bail!("installation was cancelled or refused (pkexec)")
                    }
                    _ => bail!("installation failed (pkexec apt-get)"),
                }
            }
            if run_code(&["dpkg", "-i", p]) != Some(0) {
                bail!("installation was cancelled or failed (pkexec dpkg)");
            }
        }
        InstallKind::Rpm => {
            if run_code(&["rpm", "-U", "--replacepkgs", p]) != Some(0) {
                bail!("installation was cancelled or failed (pkexec rpm)");
            }
        }
        _ => bail!("manual installation"),
    }
    Ok(())
}

async fn with_error_event<T>(
    report: Reporter<'_>,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    let r = fut.await;
    if let Err(e) = &r {
        crate::log::error("updater", &format!("{e:#}"));
        let mut ev = UpdateEvent::new(Stage::Error);
        ev.error = Some(format!("{e:#}"));
        report(ev);
    }
    r
}

/// Check, download, verify, install - one call, every step reported (`Stage::Error` is reported
/// for any failure, so a UI never stays locked on a half-finished step).
pub async fn run_update(proxy: Option<SocketAddr>, report: Reporter<'_>) -> Result<String> {
    with_error_event(report, async {
        report(UpdateEvent::new(Stage::Checking));
        let info = check(proxy).await?;
        install_inner(&info, proxy, report).await
    })
    .await
}

/// Download, verify SHA-256, install. Returns a human-readable result line.
pub async fn download_and_install(
    info: &UpdateInfo,
    proxy: Option<SocketAddr>,
    report: Reporter<'_>,
) -> Result<String> {
    with_error_event(report, install_inner(info, proxy, report)).await
}

async fn install_inner(
    info: &UpdateInfo,
    proxy: Option<SocketAddr>,
    report: Reporter<'_>,
) -> Result<String> {
    if !info.newer {
        bail!("already up to date");
    }
    let kind = info.kind.unwrap_or(InstallKind::Manual);
    if info.asset_url.is_empty() || info.sums_url.is_empty() || !safe_name(&info.asset_name) {
        bail!("this release has no package for your installation - download it manually");
    }
    if kind == InstallKind::Manual {
        bail!(
            "manual installation: download the .tar.gz from {}",
            info.manual_url
        );
    }
    if matches!(kind, InstallKind::Deb | InstallKind::Rpm) {
        let ok = match (parse_package_name(&info.asset_name), kind) {
            (Some((PkgKind::Deb, v)), InstallKind::Deb)
            | (Some((PkgKind::Rpm, v)), InstallKind::Rpm) => {
                tag_version(&info.latest) == Some(v.as_str())
            }
            _ => false,
        };
        if !ok {
            bail!(
                "{} is not an official Sepehr package for this release - download it manually",
                info.asset_name
            );
        }
    }
    let file = info.asset_name.clone();
    let ev = |stage: Stage| {
        let mut e = UpdateEvent::new(stage);
        e.file = file.clone();
        e
    };
    // AppImage: check target directory writability before downloading, and stage next to it so `rename` is atomic
    let target_app = if kind == InstallKind::AppImage {
        let target = std::env::var_os("APPIMAGE")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("APPIMAGE is not set"))?;
        let parent = target
            .parent()
            .ok_or_else(|| anyhow!("AppImage path has no parent directory"))?;
        let probe = parent.join(format!(".sepehr-write-probe-{}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
            }
            Err(e) => bail!(
                "the AppImage directory {} is not writable ({e})",
                parent.display()
            ),
        }
        Some(target)
    } else {
        None
    };
    report(ev(Stage::Downloading));
    let dir = cache_dir();
    prepare_cache_dir(&dir)?;
    let c = client(proxy)?;
    let sums = parse_sha256sums(&fetch_text(&c, &info.sums_url, MAX_SUMS_BYTES).await?);
    let pkg = match &target_app {
        Some(t) => t.with_file_name(format!(".{}.new", info.asset_name)),
        None => dir.join(&info.asset_name),
    };
    let mut on = |t: Transfer| {
        let mut e = ev(Stage::Downloading);
        e.percent = t.percent;
        e.downloaded = t.downloaded;
        e.total = t.total;
        e.speed_bps = t.speed_bps;
        report(e);
    };
    download(
        &c,
        &info.asset_url,
        &pkg,
        MAX_PACKAGE_BYTES,
        info.asset_size,
        &mut on,
    )
    .await?;

    report(ev(Stage::Verifying));
    let (pk, nm) = (pkg.clone(), info.asset_name.clone());
    let verified = tokio::task::spawn_blocking(move || verify_file(&pk, &nm, &sums)).await?;
    if let Err(e) = verified {
        let _ = std::fs::remove_file(&pkg); // never keep an unverified file
        return Err(e);
    }
    crate::log::info(
        "updater",
        &format!("{} verified (SHA-256)", info.asset_name),
    );

    let ready = |via: &str| {
        let mut e = ev(Stage::Ready);
        e.via = via.to_string();
        e
    };
    match kind {
        #[cfg(unix)]
        InstallKind::AppImage => {
            use std::os::unix::fs::PermissionsExt;
            let mut e = ev(Stage::Installing);
            e.via = "appimage".into();
            report(e);
            let target = target_app.ok_or_else(|| anyhow!("APPIMAGE is not set"))?;
            std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(&pkg, &target).context("cannot replace the AppImage")?;
            report(ready("appimage"));
            Ok(format!("{} installed - restart Sepehr", target.display()))
        }
        #[cfg(unix)]
        InstallKind::Deb | InstallKind::Rpm => {
            let mut e = ev(Stage::Installing);
            e.via = "helper".into();
            report(e);
            let via = match install_via_helper(&pkg, info, proxy).await {
                Helper::Done => "helper",
                Helper::Failed(e) => {
                    let _ = std::fs::remove_file(&pkg);
                    return Err(e);
                }
                Helper::Fallback(why) => {
                    crate::log::info("updater", &format!("{why} - using pkexec"));
                    let mut e = ev(Stage::Installing);
                    e.via = "pkexec".into();
                    report(e);
                    let p = pkg.to_string_lossy().into_owned();
                    let res =
                        tokio::task::spawn_blocking(move || install_via_pkexec(kind, &p)).await?;
                    if let Err(e) = res {
                        let _ = std::fs::remove_file(&pkg);
                        return Err(e);
                    }
                    "pkexec"
                }
            };
            let _ = std::fs::remove_file(&pkg);
            report(ready(via));
            Ok("package installed - restart Sepehr".into())
        }
        InstallKind::Nsis => {
            let marker = cache_dir().join("pending-installer.path");
            std::fs::write(&marker, pkg.to_string_lossy().as_bytes())?;
            report(ready("nsis"));
            Ok(format!(
                "{} verified (SHA-256) - click Restart to install",
                pkg.display()
            ))
        }
        InstallKind::Portable => {
            let marker = cache_dir().join("pending-portable.path");
            std::fs::write(&marker, pkg.to_string_lossy().as_bytes())?;
            report(ready("portable"));
            Ok(format!(
                "{} verified (SHA-256) - saved to updates folder",
                pkg.display()
            ))
        }
        #[cfg(not(unix))]
        InstallKind::Deb | InstallKind::Rpm | InstallKind::AppImage => {
            bail!("unsupported package kind on this OS")
        }
        InstallKind::Manual => bail!("manual installation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_in_a_url_cannot_disguise_the_host() {
        assert!(trusted_url(
            "https://github.com/o/r/releases/download/v1.0.0/a"
        ));
        assert!(!trusted_url("https://github.com:x@evil.example/a"));
        assert!(!trusted_url("https://github.com@evil.example/a"));
        assert!(!trusted_url("http://github.com/a"));
    }

    #[test]
    fn semver_comparison() {
        assert!(is_newer("0.2.0", "v0.3.0"));
        assert!(is_newer("0.3.0", "0.3.1"));
        assert!(is_newer("0.9.9", "v1.0.0"));
        assert!(!is_newer("0.3.0", "v0.3.0"));
        assert!(!is_newer("0.3.0", "v0.2.9"));
        assert!(!is_newer("0.3.0", "garbage"));
        assert!(
            is_newer("0.3.0-rc1", "0.3.0"),
            "final beats its pre-release"
        );
        assert!(!is_newer("0.3.0", "0.3.0-rc1"));
        assert!(!is_newer("0.10.0", "0.9.0"), "numeric, not lexical");
        assert_eq!(parse_version("1.2.3+build-4"), Some((1, 2, 3, false)));
        assert_eq!(parse_version("1.2.3-rc1+build-4"), Some((1, 2, 3, true)));
        assert!(!is_newer("1.2.3+build-4", "1.2.3"));
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sums_parse_both_styles() {
        let h = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let m = parse_sha256sums(&format!("{h}  a.deb\n{h} *./b.rpm\nnot a line\n{h}\n"));
        assert_eq!(m.len(), 2);
        assert_eq!(m["a.deb"], h);
        assert_eq!(m["b.rpm"], h);
    }

    #[test]
    fn verification_is_mandatory_and_exact() {
        let dir = std::env::temp_dir().join(format!("sepehr-upd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("pkg.deb");
        std::fs::write(&f, b"abc").unwrap();
        let good = parse_sha256sums(&format!("{}  pkg.deb\n", sha256_hex(b"abc")));
        assert!(verify_file(&f, "pkg.deb", &good).is_ok());
        let bad = parse_sha256sums(&format!("{}  pkg.deb\n", sha256_hex(b"abd")));
        assert!(verify_file(&f, "pkg.deb", &bad).is_err(), "tampered file");
        assert!(
            verify_file(&f, "pkg.deb", &HashMap::new()).is_err(),
            "unlisted file is refused"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn asset_follows_the_install_kind() {
        let a: Vec<(String, String)> = [
            "sepehr_0.5.0_amd64.deb",
            "sepehr-0.5.0-1.x86_64.rpm",
            "Sepehr-0.5.0-x86_64.AppImage",
            "sepehr-0.5.0-linux-x86_64.tar.gz",
            "SHA256SUMS.txt",
        ]
        .iter()
        .map(|n| (n.to_string(), format!("https://github.com/x/{n}")))
        .collect();
        assert!(pick_asset(InstallKind::Deb, &a)
            .unwrap()
            .0
            .ends_with(".deb"));
        assert!(pick_asset(InstallKind::Rpm, &a)
            .unwrap()
            .0
            .ends_with(".rpm"));
        assert!(pick_asset(InstallKind::AppImage, &a)
            .unwrap()
            .0
            .ends_with(".AppImage"));
        assert!(pick_asset(InstallKind::Manual, &a)
            .unwrap()
            .0
            .ends_with(".tar.gz"));
    }

    #[test]
    fn release_json_is_parsed() {
        let v = serde_json::json!({
            "tag_name": "v99.0.0", "body": "notes", "html_url": "https://github.com/x/r",
            "assets": [
                {"name": "sepehr_99.0.0_amd64.deb", "browser_download_url": "https://github.com/x/d.deb"},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/x/s.txt"}
            ]
        });
        let i = parse_release(&v, InstallKind::Deb);
        assert!(i.newer && i.latest == "v99.0.0");
        assert_eq!(i.asset_url, "https://github.com/x/d.deb");
        assert_eq!(i.sums_url, "https://github.com/x/s.txt");
    }

    #[test]
    fn only_github_https_is_trusted() {
        assert!(trusted_url(
            "https://github.com/a/b/releases/download/v1/x.deb"
        ));
        assert!(trusted_url("https://objects.githubusercontent.com/x"));
        assert!(!trusted_url("http://github.com/x"));
        assert!(!trusted_url("https://github.com.evil.example/x"));
        assert!(!trusted_url("https://evil.example/github.com"));
    }

    #[test]
    fn asset_names_cannot_escape_the_cache() {
        assert!(safe_name("sepehr_0.5.0_amd64.deb"));
        assert!(!safe_name("../etc/passwd"));
        assert!(!safe_name("a/b"));
        assert!(!safe_name(".hidden"));
    }

    // ------------------------------------------------ v0.5.6: live progress --

    #[test]
    fn percent_and_totals_are_exact() {
        let mut t = ProgressTracker::new(1000);
        let r = t.advance(100, 250).unwrap();
        assert_eq!((r.downloaded, r.total), (250, 1000));
        assert!((r.percent - 25.0).abs() < 1e-9);
        let r = t.advance(400, 750).unwrap();
        assert!(
            (r.percent - 100.0).abs() < 1e-9,
            "the last byte is always reported"
        );
        // unknown size: no percent, no division by zero
        let mut u = ProgressTracker::new(0);
        let r = u.advance(10, 500).unwrap();
        assert_eq!((r.total, r.percent), (0, 0.0));
        // a server that sends more than it announced never shows 101 %
        let mut o = ProgressTracker::new(100);
        let r = o.advance(10, 150).unwrap();
        assert!(r.percent <= 100.0 && r.total >= r.downloaded);
    }

    #[test]
    fn speed_follows_the_last_two_seconds() {
        let mut t = ProgressTracker::new(0);
        // 1 MB every 100 ms = 10 MB/s
        let mut last = None;
        for i in 1..=10u64 {
            if let Some(r) = t.advance(i * 100, 1_000_000) {
                last = Some(r);
            }
        }
        let s = last.unwrap().speed_bps;
        assert!((s - 10_000_000.0).abs() < 1.0, "{s}");
        // then the link slows to 100 kB per 100 ms: after > 2 s the old fast part is forgotten
        for i in 11..=40u64 {
            last = t.advance(i * 100, 100_000).or(last);
        }
        let s = last.unwrap().speed_bps;
        assert!(s < 1_200_000.0 && s > 900_000.0, "{s}");
    }

    #[test]
    fn readings_are_throttled() {
        let mut t = ProgressTracker::new(1_000_000);
        assert!(
            t.advance(0, 1000).is_some(),
            "the first reading is immediate"
        );
        assert!(t.advance(30, 1000).is_none());
        assert!(t.advance(60, 1000).is_none());
        assert!(t.advance(120, 1000).is_some());
    }

    /// A tiny HTTP server: `chunks` are sent with `gap` between them.
    async fn serve_once(chunks: Vec<Vec<u8>>, gap: Duration, announce: Option<usize>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pkg", l.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let len = announce.unwrap_or_else(|| chunks.iter().map(|c| c.len()).sum());
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
            let _ = s.write_all(head.as_bytes()).await;
            for c in chunks {
                if s.write_all(&c).await.is_err() {
                    return;
                }
                let _ = s.flush().await;
                tokio::time::sleep(gap).await;
            }
            tokio::time::sleep(Duration::from_secs(3)).await; // keep it open (stall test)
        });
        url
    }

    fn plain_client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[tokio::test]
    async fn download_streams_progress_to_the_end() {
        let body: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 40_000]).collect();
        let expect: Vec<u8> = body.iter().flatten().copied().collect();
        let url = serve_once(body, Duration::from_millis(30), None).await;
        let dir = std::env::temp_dir().join(format!("sepehr-dl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("pkg.deb");
        let mut seen: Vec<Transfer> = Vec::new();
        let n = download_to(
            &plain_client(),
            &url,
            &dest,
            10_000_000,
            0,
            Duration::from_secs(5),
            &mut |t| seen.push(t),
        )
        .await
        .unwrap();
        assert_eq!(n, 200_000);
        assert_eq!(std::fs::read(&dest).unwrap(), expect);
        assert!(seen.len() >= 3, "several live readings, got {}", seen.len());
        assert_eq!(seen[0].downloaded, 0, "starts at 0 %");
        assert!(seen.windows(2).all(|w| w[0].downloaded <= w[1].downloaded));
        assert!(seen.windows(2).all(|w| w[0].percent <= w[1].percent));
        let last = seen.last().unwrap();
        assert_eq!((last.downloaded, last.total), (200_000, 200_000));
        assert!((last.percent - 100.0).abs() < 1e-9);
        assert!(seen.iter().any(|t| t.speed_bps > 0.0));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_dead_link_is_an_error_not_a_frozen_bar() {
        // announces 100 kB, sends 10 kB and goes quiet
        let url = serve_once(
            vec![vec![1; 10_000]],
            Duration::from_secs(10),
            Some(100_000),
        )
        .await;
        let dir = std::env::temp_dir().join(format!("sepehr-dl-stall-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = download_to(
            &plain_client(),
            &url,
            &dir.join("x"),
            10_000_000,
            0,
            Duration::from_millis(300),
            &mut |_| {},
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("stalled"), "{e:#}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn oversized_downloads_are_cut_off() {
        let url = serve_once(vec![vec![0; 50_000]], Duration::from_millis(1), None).await;
        let dir = std::env::temp_dir().join(format!("sepehr-dl-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = download_to(
            &plain_client(),
            &url,
            &dir.join("x"),
            10_000,
            0,
            Duration::from_secs(2),
            &mut |_| {},
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("larger"), "{e:#}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn events_serialize_for_the_ui() {
        let mut e = UpdateEvent::new(Stage::Downloading);
        e.percent = 42.5;
        let j = serde_json::to_value(&e).unwrap();
        assert_eq!(j["stage"], "downloading");
        assert_eq!(j["percent"], 42.5);
        assert_eq!(UpdateEvent::new(Stage::Ready).percent, 100.0);
        assert_eq!(
            serde_json::to_value(UpdateEvent::new(Stage::Error)).unwrap()["stage"],
            "error"
        );
    }

    #[test]
    fn release_size_is_read() {
        let v = serde_json::json!({
            "tag_name": "v99.0.0",
            "assets": [
                {"name": "sepehr_99.0.0_amd64.deb", "browser_download_url": "https://github.com/x/d.deb", "size": 123456},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/x/s.txt", "size": 9}
            ]
        });
        assert_eq!(parse_release(&v, InstallKind::Deb).asset_size, 123456);
    }

    // ------------------------------- v0.5.6: what the helper accepts to install --

    #[cfg(unix)]
    fn uid() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    #[cfg(unix)]
    fn private_dir(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("sepehr-pkg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[cfg(unix)]
    fn write_private(path: &Path, data: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, data).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    const NAME: &str = "sepehr_0.5.6_amd64.deb";

    #[test]
    fn official_names_only() {
        assert_eq!(
            parse_package_name("sepehr_0.5.6_amd64.deb"),
            Some((PkgKind::Deb, "0.5.6".into()))
        );
        assert_eq!(
            parse_package_name("sepehr-0.5.6-1.x86_64.rpm"),
            Some((PkgKind::Rpm, "0.5.6".into()))
        );
        for bad in [
            "evil_0.5.6_amd64.deb",
            "sepehr_0.5.6_arm64.deb",
            "sepehr_0.5.6_amd64.deb.sh",
            "sepehr_0.5_amd64.deb",
            "sepehr_0.5.6-rc1_amd64.deb",
            "sepehr_0.5.6.1_amd64.deb",
            "sepehr_../../x_amd64.deb",
            "sepehr_0.5.6/../1.0.0_amd64.deb",
            "sepehr__amd64.deb",
            "sepehr_a.b.c_amd64.deb",
            "sepehr-0.5.6.x86_64.rpm",
            "Sepehr-0.5.6-x86_64.AppImage",
            "",
        ] {
            assert!(parse_package_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn request_needs_matching_tag_and_a_newer_version() {
        assert_eq!(
            validate_update_request(NAME, "v0.5.6", "0.5.5").unwrap(),
            PkgKind::Deb
        );
        assert_eq!(
            validate_update_request("sepehr-0.6.0-1.x86_64.rpm", "v0.6.0", "0.5.5").unwrap(),
            PkgKind::Rpm
        );
        // tag and file disagree
        assert!(validate_update_request(NAME, "v0.5.7", "0.5.5").is_err());
        // not a tag
        for t in ["0.5.6", "v0.5", "v0.5.6-rc1", "v0.5.6/../x", "", "latest"] {
            assert!(validate_update_request(NAME, t, "0.5.5").is_err(), "{t}");
        }
        // downgrade or same version through the privileged path
        assert!(validate_update_request(NAME, "v0.5.6", "0.5.6").is_err());
        assert!(validate_update_request(NAME, "v0.5.6", "0.9.0").is_err());
        assert!(validate_update_request("evil.deb", "v0.5.6", "0.5.5").is_err());
    }

    #[test]
    fn official_sums_url_is_built_by_the_helper() {
        assert_eq!(
            official_sums_url("v0.5.6"),
            "https://github.com/w15800974-debug/sepehr/releases/download/v0.5.6/SHA256SUMS.txt"
        );
        assert!(trusted_url(&official_sums_url("v0.5.6")));
    }

    #[test]
    fn only_loopback_proxies() {
        assert!(loopback_proxy("127.0.0.1:18180").is_some());
        assert!(loopback_proxy("[::1]:18180").is_some());
        assert!(loopback_proxy("10.0.0.5:18180").is_none());
        assert!(loopback_proxy("evil.example:80").is_none());
        assert!(loopback_proxy("").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_paths_are_refused() {
        for bad in [
            "",
            "relative/sepehr_0.5.6_amd64.deb",
            "/tmp/../etc/sepehr_0.5.6_amd64.deb",
            "/tmp/./sepehr_0.5.6_amd64.deb",
            "/tmp//sepehr_0.5.6_amd64.deb",
            "/tmp/sepehr_0.5.6_amd64.deb/",
            "/tmp/x\0/sepehr_0.5.6_amd64.deb",
            "..",
            "/",
        ] {
            assert!(lexical_abs(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            lexical_abs("/home/u/.local/share/sepehr/updates/a.deb").unwrap(),
            PathBuf::from("/home/u/.local/share/sepehr/updates/a.deb")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_plain_owned_file_is_accepted_and_hashed() {
        let d = private_dir("ok");
        let f = d.join(NAME);
        write_private(&f, b"abc");
        let h = open_package(f.to_str().unwrap(), NAME, uid()).unwrap();
        let mut out = Vec::new();
        let (n, hash) = copy_and_hash(h, &mut out, 1000).unwrap();
        assert_eq!((n, out.as_slice()), (3, &b"abc"[..]));
        assert_eq!(hash, sha256_hex(b"abc"));
        std::fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_instead_of_the_package_is_refused() {
        let d = private_dir("lnk");
        let real = d.join("real.bin");
        std::fs::write(&real, b"abc").unwrap();
        let link = d.join(NAME);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let e = open_package(link.to_str().unwrap(), NAME, uid()).unwrap_err();
        assert!(format!("{e}").contains("symbolic link"), "{e}");
        std::fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_is_refused() {
        let d = private_dir("dirlnk");
        let real = d.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join(NAME), b"abc").unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let via = link.join(NAME);
        let e = open_package(via.to_str().unwrap(), NAME, uid()).unwrap_err();
        assert!(format!("{e}").contains("not a real directory"), "{e}");
        std::fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn hardlinks_wrong_names_and_foreign_owners_are_refused() {
        let d = private_dir("misc");
        let f = d.join(NAME);
        write_private(&f, b"abc");
        // wrong file name
        assert!(open_package(f.to_str().unwrap(), "sepehr_9.9.9_amd64.deb", uid()).is_err());
        // owner mismatch (a file of another uid)
        assert!(open_package(f.to_str().unwrap(), NAME, uid() + 1).is_err());
        // hard link (e.g. to a file the attacker does not own but can link)
        let other = d.join("other-link");
        std::fs::hard_link(&f, &other).unwrap();
        assert!(open_package(f.to_str().unwrap(), NAME, uid()).is_err());
        std::fs::remove_file(&other).unwrap();
        assert!(open_package(f.to_str().unwrap(), NAME, uid()).is_ok());
        // a directory, a FIFO are not packages
        let sub = d.join("sepehr_0.5.7_amd64.deb");
        std::fs::create_dir(&sub).unwrap();
        assert!(open_package(sub.to_str().unwrap(), "sepehr_0.5.7_amd64.deb", uid()).is_err());
        // an empty file is not plausible
        let empty = d.join("sepehr_0.5.8_amd64.deb");
        write_private(&empty, b"");
        assert!(open_package(empty.to_str().unwrap(), "sepehr_0.5.8_amd64.deb", uid()).is_err());
        std::fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn writable_directories_and_files_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = private_dir("perm");
        let f = d.join(NAME);
        write_private(&f, b"abc");
        for mode in [0o660, 0o662, 0o666] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                open_package(f.to_str().unwrap(), NAME, uid()).is_err(),
                "writable file mode {mode:o} must be refused"
            );
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        for mode in [0o770, 0o772, 0o777] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                open_package(f.to_str().unwrap(), NAME, uid()).is_err(),
                "writable directory mode {mode:o} must be refused"
            );
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn v062_downloaded_package_and_cache_dir_are_secured_regardless_of_umask() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("sepehr-umask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("updates");
        std::fs::create_dir_all(&dir).unwrap();
        // Keep the test's stand-in `$HOME` root private; only the cache subdir simulates umask 0002.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Simulate a directory & existing file created under desktop Linux's umask 0002 (0775 / 0664).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        prepare_cache_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let dest = dir.join(NAME);
        std::fs::write(&dest, b"stale").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o664)).unwrap();

        let url = serve_once(
            vec![b"package-bytes".to_vec()],
            Duration::from_millis(1),
            None,
        )
        .await;
        download_to(
            &plain_client(),
            &url,
            &dest,
            10_000_000,
            0,
            Duration::from_secs(5),
            &mut |_| {},
        )
        .await
        .unwrap();

        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Must succeed under any umask (even 0002) once prepared and downloaded.
        assert!(open_package(dest.to_str().unwrap(), NAME, uid()).is_ok());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_hash_of_the_copy_decides() {
        let good = b"the real package".to_vec();
        let mut copy = Vec::new();
        let (_, h) = copy_and_hash(good.as_slice(), &mut copy, 1 << 20).unwrap();
        let sums = parse_sha256sums(&format!("{}  {NAME}\n", sha256_hex(&good)));
        assert!(check_hash(NAME, &h, &sums).is_ok());
        // a swapped file has another hash
        let mut other = Vec::new();
        let (_, h2) = copy_and_hash(&b"a swapped package"[..], &mut other, 1 << 20).unwrap();
        let e = check_hash(NAME, &h2, &sums).unwrap_err();
        assert!(format!("{e}").contains("SHA-256 mismatch"));
        // not listed = refused; uppercase hex in the list is fine
        assert!(check_hash("sepehr_0.5.9_amd64.deb", &h, &sums).is_err());
        let upper = parse_sha256sums(&format!("{}  {NAME}\n", sha256_hex(&good).to_uppercase()));
        assert!(check_hash(NAME, &h, &upper).is_ok());
        // too large
        assert!(copy_and_hash(&[0u8; 100][..], Vec::new(), 50).is_err());
    }

    #[test]
    fn the_flows_can_run_inside_tauri_commands() {
        // Tauri spawns async commands: their futures must be `Send` (compile-time check)
        fn is_send<T: Send>(_: &T) {}
        let report: Reporter = &|_| {};
        is_send(&run_update(None, report));
        is_send(&download_and_install(&UpdateInfo::default(), None, report));
        #[cfg(target_os = "linux")]
        is_send(&crate::ikesetup::install());
    }
}

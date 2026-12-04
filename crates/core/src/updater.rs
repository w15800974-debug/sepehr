//! In-app updater: checks GitHub Releases, downloads the package that matches
//! how Sepehr is installed (.deb / .rpm / AppImage), **verifies its SHA-256
//! against the release's `SHA256SUMS.txt`** and only then installs it.
//!
//! * `.deb` / `.rpm`: installed with `pkexec` (apt-get/dpkg or rpm).
//! * AppImage: the running file is replaced atomically (`rename`).
//! * When a VPN session is up the requests go through the local bridge
//!   (`socks5h://127.0.0.1:<port>`), so updates work under filtering too.
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const REPO: &str = "w15800974-debug/sepehr";
const MAX_PACKAGE_BYTES: u64 = 400 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallKind {
    Deb,
    Rpm,
    AppImage,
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
}

// ------------------------------------------------------------- versions --

/// `v1.2.3`, `1.2.3-rc1` -> `(1, 2, 3, is_prerelease)`.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64, bool)> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let pre = v.contains('-');
    let core = v.split(['-', '+']).next().unwrap_or("");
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

/// The release asset that belongs to this installation (x86_64 builds only).
pub fn pick_asset(kind: InstallKind, assets: &[(String, String)]) -> Option<(String, String)> {
    let want = |n: &str| match kind {
        InstallKind::Deb => n.ends_with("_amd64.deb"),
        InstallKind::Rpm => n.ends_with(".x86_64.rpm"),
        InstallKind::AppImage => n.ends_with("-x86_64.AppImage"),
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

pub fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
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
    let want = sums
        .get(name)
        .ok_or_else(|| anyhow!("{name} is not listed in SHA256SUMS.txt - refusing to install"))?;
    let got = sha256_file(path)?;
    if !got.eq_ignore_ascii_case(want) {
        bail!("SHA-256 mismatch for {name} (expected {want}, got {got}) - refusing to install");
    }
    Ok(())
}

// --------------------------------------------------------------- network --

fn trusted_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    matches!(
        host,
        "github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    )
}

fn client(proxy: Option<SocketAddr>) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent(format!("sepehr/{}", crate::VERSION))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600));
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
        sums_url: sums,
    }
}

/// Ask GitHub for the latest release. `proxy` = the local bridge when connected.
pub async fn check(proxy: Option<SocketAddr>) -> Result<UpdateInfo> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let r = client(proxy)?
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("cannot reach GitHub")?;
    if !r.status().is_success() {
        bail!("GitHub answered {}", r.status());
    }
    let v: serde_json::Value = serde_json::from_slice(&r.bytes().await?)?;
    Ok(parse_release(&v, detect_install_kind()))
}

async fn download(c: &reqwest::Client, url: &str, dest: &Path, limit: u64) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    if !trusted_url(url) {
        bail!("refusing to download from an untrusted address: {url}");
    }
    let mut r = c.get(url).send().await?.error_for_status()?;
    if r.content_length().map(|n| n > limit).unwrap_or(false) {
        bail!("download is larger than {limit} bytes");
    }
    let mut f = tokio::fs::File::create(dest).await?;
    let mut total = 0u64;
    while let Some(chunk) = r.chunk().await? {
        total += chunk.len() as u64;
        if total > limit {
            bail!("download is larger than {limit} bytes");
        }
        f.write_all(&chunk).await?;
    }
    f.flush().await?;
    Ok(())
}

fn safe_name(n: &str) -> bool {
    !n.is_empty() && !n.contains('/') && !n.contains("..") && !n.starts_with('.')
}

fn cache_dir() -> PathBuf {
    crate::paths::data_dir().join("updates")
}

/// Download, verify SHA-256, install. Returns a human-readable result line.
pub async fn download_and_install(info: &UpdateInfo, proxy: Option<SocketAddr>) -> Result<String> {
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
    let dir = cache_dir();
    crate::paths::ensure_dir(&dir)?;
    let c = client(proxy)?;
    let sums_path = dir.join("SHA256SUMS.txt");
    download(&c, &info.sums_url, &sums_path, MAX_SUMS_BYTES).await?;
    let sums = parse_sha256sums(&std::fs::read_to_string(&sums_path)?);

    // AppImage: download next to the running file so `rename` is atomic
    let target_app = if kind == InstallKind::AppImage {
        std::env::var_os("APPIMAGE").map(PathBuf::from)
    } else {
        None
    };
    let pkg = match &target_app {
        Some(t) => t.with_file_name(format!(".{}.new", info.asset_name)),
        None => dir.join(&info.asset_name),
    };
    download(&c, &info.asset_url, &pkg, MAX_PACKAGE_BYTES).await?;
    if let Err(e) = verify_file(&pkg, &info.asset_name, &sums) {
        let _ = std::fs::remove_file(&pkg); // never keep an unverified file
        return Err(e);
    }
    crate::log::info(
        "updater",
        &format!("{} verified (SHA-256)", info.asset_name),
    );

    let p = pkg.to_string_lossy().into_owned();
    match kind {
        InstallKind::AppImage => {
            use std::os::unix::fs::PermissionsExt;
            let target = target_app.ok_or_else(|| anyhow!("APPIMAGE is not set"))?;
            std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(&pkg, &target).context("cannot replace the AppImage")?;
            Ok(format!("{} installed - restart Sepehr", target.display()))
        }
        InstallKind::Deb => {
            let apt = std::process::Command::new("pkexec")
                .args(["apt-get", "install", "-y", "--allow-downgrades", &p])
                .status();
            let ok = match apt {
                Ok(s) if s.success() => true,
                _ => std::process::Command::new("pkexec")
                    .args(["dpkg", "-i", &p])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false),
            };
            if !ok {
                bail!("installation was cancelled or failed (pkexec)");
            }
            Ok("package installed - restart Sepehr".into())
        }
        InstallKind::Rpm => {
            let ok = std::process::Command::new("pkexec")
                .args(["rpm", "-U", "--replacepkgs", &p])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                bail!("installation was cancelled or failed (pkexec rpm)");
            }
            Ok("package installed - restart Sepehr".into())
        }
        InstallKind::Manual => bail!("manual installation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            "sepehr_0.4.0_amd64.deb",
            "sepehr-0.4.0-1.x86_64.rpm",
            "Sepehr-0.4.0-x86_64.AppImage",
            "sepehr-0.4.0-linux-x86_64.tar.gz",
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
        assert!(safe_name("sepehr_0.4.0_amd64.deb"));
        assert!(!safe_name("../etc/passwd"));
        assert!(!safe_name("a/b"));
        assert!(!safe_name(".hidden"));
    }
}

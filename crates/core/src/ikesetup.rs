//! One-click setup of the IKEv2 prerequisites (v0.5.6): strongSwan's `swanctl`, the charon
//! daemon and the plugins EAP-MSCHAPv2 needs.
//!
//! * [`readiness`] looks at the files on disk (the VICI socket of charon is root-only, so
//!   `swanctl --stats` cannot be used by the unprivileged GUI).
//! * [`install_script`] is a **constant** shell script per package manager (apt / dnf / pacman).
//!   Nothing the user or the UI sends is ever put into it, so the privileged helper can run it
//!   without a password prompt and without any injection surface.
//! * [`install`] runs it through `sepehr-helper` and falls back to `pkexec` when the helper is
//!   not reachable.
use crate::ipc::{Client, Request, HELPER_SOCKET};
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

/// How long a package-manager run may take before the UI gets an error (not a frozen screen).
pub const INSTALL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageManager {
    Apt,
    Dnf,
    Pacman,
}

impl PackageManager {
    pub fn id(self) -> &'static str {
        match self {
            PackageManager::Apt => "apt",
            PackageManager::Dnf => "dnf",
            PackageManager::Pacman => "pacman",
        }
    }

    /// The packages that make IKEv2 work (fixed lists, never built from input).
    pub fn packages(self) -> &'static str {
        match self {
            PackageManager::Apt => "strongswan-swanctl charon-systemd libcharon-extauth-plugins libcharon-extra-plugins libstrongswan-standard-plugins",
            PackageManager::Dnf => "strongswan",
            PackageManager::Pacman => "strongswan",
        }
    }
}

/// Pick the package manager from "does this executable exist?" (injected so it can be tested).
pub fn pick_package_manager(has: impl Fn(&str) -> bool) -> Option<PackageManager> {
    if has("apt-get") {
        Some(PackageManager::Apt)
    } else if has("dnf") {
        Some(PackageManager::Dnf)
    } else if has("pacman") {
        Some(PackageManager::Pacman)
    } else {
        None
    }
}

const BIN_DIRS: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

fn exe_exists(name: &str) -> bool {
    BIN_DIRS.iter().any(|d| Path::new(d).join(name).is_file())
}

pub fn detect_package_manager() -> Option<PackageManager> {
    pick_package_manager(exe_exists)
}

/// The complete script the privileged side runs: install, then restart strongSwan so charon
/// loads the new plugins. A failed restart is not an error (the unit name differs per distro
/// and the helper starts charon on demand when IKEv2 connects).
pub fn install_script(pm: PackageManager) -> String {
    let pk = pm.packages();
    let install = match pm {
        PackageManager::Apt => format!(
            // `;`, not `&&`: `set -e` ignores a failure left of `&&`, and a failed `update`
            // would then skip the retry and still exit 0. The retry's own status decides.
            "apt-get install -y -o DPkg::Lock::Timeout=120 {pk} || {{ apt-get update -o DPkg::Lock::Timeout=120 || true; apt-get install -y -o DPkg::Lock::Timeout=120 {pk}; }}"
        ),
        PackageManager::Dnf => format!("dnf install -y {pk}"),
        PackageManager::Pacman => format!("pacman -S --needed --noconfirm {pk}"),
    };
    format!(
        "set -e\nexport DEBIAN_FRONTEND=noninteractive LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n{install}\nfor u in strongswan strongswan-starter charon-systemd strongswan-swanctl; do systemctl restart \"$u\" >/dev/null 2>&1 && break; done\nexit 0\n"
    )
}

// ------------------------------------------------------------- readiness --

/// Where strongSwan keeps its plugins (Debian/Ubuntu, Fedora/RHEL, Arch, ARM, source builds).
const PLUGIN_DIRS: [&str; 11] = [
    "/usr/lib/ipsec/plugins",
    "/usr/lib/x86_64-linux-gnu/ipsec/plugins",
    "/usr/lib64/ipsec/plugins",
    "/usr/lib64/strongswan/plugins",
    "/usr/lib/strongswan/plugins",
    "/usr/libexec/ipsec/plugins",
    "/usr/local/lib/ipsec/plugins",
    "/usr/local/lib/strongswan/plugins",
    "/usr/lib/aarch64-linux-gnu/ipsec/plugins",
    "/usr/lib/arm-linux-gnueabihf/ipsec/plugins",
    "/usr/lib/arm-linux-gnueabihf/strongswan/plugins",
];

const CHARON_PATHS: [&str; 12] = [
    "/usr/lib/ipsec/charon-systemd",
    "/usr/libexec/ipsec/charon-systemd",
    "/usr/lib/x86_64-linux-gnu/ipsec/charon-systemd",
    "/usr/lib/aarch64-linux-gnu/ipsec/charon-systemd",
    "/usr/lib/arm-linux-gnueabihf/ipsec/charon-systemd",
    "/usr/lib/strongswan/charon-systemd",
    "/usr/sbin/charon-systemd",
    "/usr/lib/ipsec/charon",
    "/usr/libexec/ipsec/charon",
    "/usr/lib/strongswan/charon",
    "/usr/lib64/strongswan/charon",
    "/usr/sbin/charon",
];

fn charon_installed() -> bool {
    exe_exists("charon-systemd") || CHARON_PATHS.iter().any(|p| Path::new(p).is_file())
}

/// Plugins that can provide MD4/DES for `eap-mschapv2` (same list the helper checks at connect).
const MD4_PROVIDERS: [&str; 5] = ["md4", "openssl", "gcrypt", "wolfssl", "botan"];

/// `libstrongswan-eap-identity.so` -> `eap-identity`.
fn plugin_name(file: &str) -> Option<&str> {
    file.strip_prefix("libstrongswan-")?.strip_suffix(".so")
}

/// What IKEv2 still lacks, from the plugin file names found on disk.
/// Empty when no plugin was found at all (unknown layout: nothing is claimed).
pub fn missing_plugins(files: &[String]) -> Vec<&'static str> {
    let have: BTreeSet<&str> = files.iter().filter_map(|f| plugin_name(f)).collect();
    if have.is_empty() {
        return vec![];
    }
    let mut missing = Vec::new();
    if !have.contains("eap-mschapv2") {
        missing.push("eap-mschapv2");
    }
    if !have.contains("eap-identity") {
        missing.push("eap-identity");
    }
    if !MD4_PROVIDERS.iter().any(|p| have.contains(p)) {
        missing.push("md4|openssl|gcrypt");
    }
    missing
}

fn plugin_files() -> Vec<String> {
    PLUGIN_DIRS
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flat_map(|rd| rd.flatten())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Readiness {
    /// `swanctl` is installed.
    pub installed: bool,
    /// Installed and no required plugin is missing.
    pub ready: bool,
    pub missing: Vec<String>,
    /// `apt` / `dnf` / `pacman`, or `null` when none was found.
    pub manager: Option<PackageManager>,
    /// The one-click install can run on this system.
    pub can_install: bool,
    /// Detected MD4/DES provider plugin (e.g. `openssl`, `gcrypt`, `md4`), if plugins were found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md4_provider: Option<String>,
}

/// Pure rule behind [`readiness`].
pub fn assess(swanctl: bool, files: &[String], manager: Option<PackageManager>) -> Readiness {
    let have: BTreeSet<&str> = files.iter().filter_map(|f| plugin_name(f)).collect();
    let md4_provider = ["md4", "gcrypt", "wolfssl", "botan", "openssl"]
        .iter()
        .find(|p| have.contains(**p))
        .map(|p| (*p).to_string());
    let mut missing: Vec<String> = Vec::new();
    if !swanctl {
        missing.push("strongswan".into());
    } else {
        missing.extend(missing_plugins(files).into_iter().map(String::from));
    }
    Readiness {
        installed: swanctl,
        ready: missing.is_empty(),
        missing,
        manager,
        can_install: manager.is_some(),
        md4_provider,
    }
}

pub fn readiness() -> Readiness {
    let swanctl = crate::wsproto::strongswan_installed();
    let mut r = assess(swanctl, &plugin_files(), detect_package_manager());
    if swanctl && !charon_installed() {
        r.missing.push("charon-systemd".into());
        r.ready = false;
    }
    r
}

// --------------------------------------------------------------- install --

/// `true` when a helper answer means "this helper cannot do it for you" (so pkexec is the
/// way): not authorised, or an older helper that does not know the command.
pub fn helper_unavailable(err: &str) -> bool {
    err.starts_with("not authorized")
        || err.starts_with("bad request")
        || err.starts_with(crate::updater::UNVERIFIABLE_PREFIX)
        || err.starts_with(crate::updater::CANNOT_RUN_PREFIX)
}

/// The last `n` characters of a command's output (what the user needs to see on failure).
pub fn tail(s: &str, n: usize) -> String {
    let t = s.trim();
    let skip = t.chars().count().saturating_sub(n);
    t.chars().skip(skip).collect()
}

async fn via_pkexec(pm: PackageManager) -> Result<()> {
    let script = install_script(pm);
    let mut cmd = tokio::process::Command::new("pkexec");
    cmd.args(["sh", "-c", &script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| anyhow!("pkexec is not available: {e}"))?;
    let out = match tokio::time::timeout(INSTALL_TIMEOUT, child.wait_with_output()).await {
        Ok(res) => res.map_err(|e| anyhow!("pkexec failed: {e}"))?,
        Err(_) => bail!(
            "installation timed out after {} minutes (pkexec)",
            INSTALL_TIMEOUT.as_secs() / 60
        ),
    };
    if out.status.success() {
        return Ok(());
    }
    match out.status.code() {
        Some(126) | Some(127) => bail!("authorization was cancelled or refused (pkexec)"),
        _ => bail!(
            "installation failed ({}): {}",
            pm.id(),
            tail(
                &format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                400
            )
        ),
    }
}

/// Install the prerequisites. Returns `"helper"` or `"pkexec"` (how it was done).
pub async fn install() -> Result<&'static str> {
    let pm = detect_package_manager().ok_or_else(|| {
        anyhow!(
            "no supported package manager (apt, dnf, pacman) was found; openSUSE: sudo zypper install strongswan · Alpine: sudo apk add strongswan · {}",
            crate::wsproto::INSTALL_HINT
        )
    })?;
    if let Ok(mut c) = Client::connect_to(Path::new(HELPER_SOCKET)).await {
        match c
            .request_timeout(&Request::InstallIke, INSTALL_TIMEOUT)
            .await
        {
            Ok(r) if r.ok => return Ok("helper"),
            Ok(r) => {
                let e = r.error.unwrap_or_default();
                if !helper_unavailable(&e) {
                    bail!("{e}");
                }
                crate::log::info("ikesetup", "helper cannot install - falling back to pkexec");
            }
            Err(e) => crate::log::info("ikesetup", &format!("helper unreachable ({e}) - pkexec")),
        }
    }
    via_pkexec(pm).await?;
    Ok("pkexec")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|n| format!("libstrongswan-{n}.so")).collect()
    }

    #[test]
    fn package_manager_is_detected_in_order() {
        assert_eq!(
            pick_package_manager(|n| n == "apt-get" || n == "dnf"),
            Some(PackageManager::Apt)
        );
        assert_eq!(
            pick_package_manager(|n| n == "dnf"),
            Some(PackageManager::Dnf)
        );
        assert_eq!(
            pick_package_manager(|n| n == "pacman"),
            Some(PackageManager::Pacman)
        );
        assert_eq!(pick_package_manager(|_| false), None);
    }

    #[test]
    fn apt_installs_the_four_ike_packages_and_restarts_strongswan() {
        let s = install_script(PackageManager::Apt);
        for p in [
            "strongswan-swanctl",
            "charon-systemd",
            "libcharon-extauth-plugins",
            "libcharon-extra-plugins",
        ] {
            assert!(s.contains(p), "{p}");
        }
        assert!(s.contains("DEBIAN_FRONTEND=noninteractive"));
        assert!(s.contains("systemctl restart"));
        assert!(s.contains("apt-get update"), "retries after a stale index");
        assert!(install_script(PackageManager::Dnf).contains("dnf install -y strongswan"));
        assert!(install_script(PackageManager::Pacman)
            .contains("pacman -S --needed --noconfirm strongswan"));
    }

    #[test]
    fn scripts_take_no_input() {
        // no positional argument: nothing can reach the shell from outside
        for pm in [
            PackageManager::Apt,
            PackageManager::Dnf,
            PackageManager::Pacman,
        ] {
            let s = install_script(pm);
            assert!(
                !s.contains("$1") && !s.contains("$@") && !s.contains("$*"),
                "{s}"
            );
        }
    }

    #[test]
    fn missing_plugins_are_named() {
        let ok = names(&["eap-mschapv2", "eap-identity", "openssl", "vici"]);
        assert!(missing_plugins(&ok).is_empty());
        let no_extra = names(&["eap-mschapv2", "openssl"]);
        assert_eq!(missing_plugins(&no_extra), vec!["eap-identity"]);
        let no_auth = names(&["eap-identity", "gcrypt"]);
        assert_eq!(missing_plugins(&no_auth), vec!["eap-mschapv2"]);
        let no_crypto = names(&["eap-identity", "eap-mschapv2"]);
        assert_eq!(missing_plugins(&no_crypto), vec!["md4|openssl|gcrypt"]);
        assert!(
            missing_plugins(&[]).is_empty(),
            "unknown layout claims nothing"
        );
        assert!(missing_plugins(&["readme.txt".to_string()]).is_empty());
    }

    #[test]
    fn readiness_combines_swanctl_and_plugins() {
        let pm = Some(PackageManager::Apt);
        let none = assess(false, &[], pm);
        assert!(!none.ready && none.missing == vec!["strongswan"] && none.can_install);
        let partial = assess(true, &names(&["eap-mschapv2", "openssl"]), pm);
        assert!(!partial.ready && partial.installed);
        assert_eq!(partial.missing, vec!["eap-identity"]);
        let full = assess(
            true,
            &names(&["eap-mschapv2", "eap-identity", "openssl"]),
            None,
        );
        assert!(full.ready && !full.can_install);
        assert!(
            assess(true, &[], pm).ready,
            "unknown plugin layout is not accused"
        );
    }

    #[test]
    fn helper_refusals_fall_back_to_pkexec() {
        assert!(helper_unavailable(
            "not authorized: add your user to the 'sepehr' group or use pkexec"
        ));
        assert!(helper_unavailable(
            "bad request: unknown variant `install_ike`"
        ));
        assert!(helper_unavailable(
            "helper cannot verify: could not fetch the official SHA256SUMS.txt"
        ));
        assert!(helper_unavailable(
            "helper cannot run: systemd-run is not usable here"
        ));
        assert!(!helper_unavailable("installation failed (apt): E: boom"));
        assert!(!helper_unavailable("update rejected: SHA-256 mismatch"));
    }

    #[test]
    fn tail_keeps_the_end() {
        assert_eq!(tail("  abcdef  ", 3), "def");
        assert_eq!(tail("ab", 10), "ab");
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_install_is_not_reported_as_success() {
        // every apt-get call fails (offline / blocked mirror): the script must fail too
        let s = install_script(PackageManager::Apt).replace("apt-get", "false");
        let st = std::process::Command::new("sh")
            .args(["-c", &s])
            .status()
            .unwrap();
        assert!(!st.success(), "{s}");
    }
}

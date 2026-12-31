//! Privileged installs the GUI asks for without a password prompt (v0.5.6).
//!
//! * [`install_update`]: an official Sepehr `.deb`/`.rpm`. The helper does **not** trust the
//!   client about anything: it re-validates the package name, the release tag and that the
//!   version is newer ([`sepehr_core::updater::validate_update_request`]), opens the file with
//!   `O_NOFOLLOW` and refuses symlinks, hard links, foreign owners and writable directories
//!   ([`sepehr_core::updater::open_package`]), copies it to a root-owned directory while
//!   hashing it (the hash is of the bytes that are installed), fetches `SHA256SUMS.txt` itself
//!   from the official release and compares the hash exactly. Only then the package manager
//!   runs, on the root-owned copy.
//! * [`install_ike`]: the strongSwan packages IKEv2 needs. No parameter: the package list is
//!   fixed in `sepehr_core::ikesetup`.
//!
//! The package manager runs in a transient systemd unit (`systemd-run`), not inside the
//! helper: the helper's own unit is sandboxed (small capability set, `NoNewPrivileges`), which
//! `dpkg`/`rpm` cannot work in, and a package upgrade may restart the helper while it runs.
use anyhow::{anyhow, bail, Context, Result};
use sepehr_core::ikesetup;
use sepehr_core::updater::{self, PkgKind, CANNOT_RUN_PREFIX, REJECT_PREFIX, UNVERIFIABLE_PREFIX};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::Mutex;

/// One privileged install at a time.
static BUSY: Mutex<()> = Mutex::new(());

const STAGE_ROOT: &str = "/var/lib/sepehr";
const UNIT: &str = "sepehr-pkg-install";
const PATH_ENV: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const SUMS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn reject(e: impl std::fmt::Display) -> anyhow::Error {
    let msg = format!("{REJECT_PREFIX}{e}");
    crate::hlog!("sepehr-helper: {msg}");
    anyhow!("{msg}")
}

/// Removes the staged package whatever happens.
struct Staged(PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `/var/lib/sepehr/updates`: root-owned, not a symlink, not writable by others.
fn stage_dir() -> Result<PathBuf> {
    let root = Path::new(STAGE_ROOT);
    if !root.exists() {
        std::fs::create_dir_all(root).context("cannot create the staging root directory")?;
    }
    let rm = std::fs::symlink_metadata(root).context("cannot inspect the staging root")?;
    if !rm.file_type().is_dir() || rm.uid() != 0 || rm.mode() & 0o022 != 0 {
        bail!("the staging root directory is not safe");
    }
    let dir = root.join("updates");
    if !dir.exists() {
        std::fs::create_dir(&dir).context("cannot create the staging directory")?;
    }
    let m = std::fs::symlink_metadata(&dir).context("cannot inspect the staging directory")?;
    if !m.file_type().is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        bail!("the staging directory is not safe");
    }
    if m.mode() & 0o777 != 0o755 {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(dir)
}

/// Remove stale staged files from `/var/lib/sepehr/updates/` when no install is active.
pub fn cleanup_stale_updates() {
    let Ok(_g) = BUSY.try_lock() else {
        return;
    };
    let root = Path::new(STAGE_ROOT);
    let Ok(rm) = std::fs::symlink_metadata(root) else {
        return;
    };
    if !rm.file_type().is_dir() || rm.uid() != 0 || rm.mode() & 0o022 != 0 {
        return;
    }
    let dir = root.join("updates");
    let Ok(dm) = std::fs::symlink_metadata(&dir) else {
        return;
    };
    if !dm.file_type().is_dir() || dm.uid() != 0 || dm.mode() & 0o022 != 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.file_type().is_file() || m.file_type().is_symlink() {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// The script that installs the staged package; the path is `$1`, never part of the text.
fn package_script(kind: PkgKind) -> &'static str {
    match kind {
        PkgKind::Deb => "trap 'rm -f \"$1\"' EXIT\nexport DEBIAN_FRONTEND=noninteractive\napt-get install -y -o DPkg::Lock::Timeout=120 \"$1\"\n",
        PkgKind::Rpm => "trap 'rm -f \"$1\"' EXIT\nif command -v dnf >/dev/null 2>&1; then\n  dnf install -y \"$1\"\nelse\n  rpm -U --replacepkgs \"$1\"\nfi\n",
    }
}

/// `sh -c SCRIPT sh ARG`, optionally inside `systemd-run`.
fn command_args(systemd: bool, script: &str, arg: Option<&str>) -> (String, Vec<String>) {
    let mut a: Vec<String> = Vec::new();
    let prog = if systemd {
        a.extend(["--quiet", "--wait", "--collect", "--pipe"].map(String::from));
        a.push(format!("--unit={UNIT}"));
        a.extend(["--", "sh"].map(String::from));
        "systemd-run"
    } else {
        "sh"
    };
    a.push("-c".into());
    a.push(script.into());
    a.push("sh".into()); // $0
    if let Some(x) = arg {
        a.push(x.into()); // $1
    }
    (prog.into(), a)
}

/// `systemd-run` itself (not the package manager) could not start the unit.
fn systemd_run_refused(out: &str) -> bool {
    let lower = out.to_ascii_lowercase();
    [
        "failed to start transient",
        "failed to connect to",
        "failed to create bus connection",
        "interactive authentication required",
        "access denied",
        "already loaded",
        "already exists",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

fn read_tail(mut r: impl std::io::Read, max_bytes: usize) -> String {
    let mut ring = std::collections::VecDeque::with_capacity(max_bytes.min(8192));
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = if n >= max_bytes {
                    ring.clear();
                    &buf[n - max_bytes..n]
                } else {
                    let overflow = (ring.len() + n).saturating_sub(max_bytes);
                    for _ in 0..overflow {
                        ring.pop_front();
                    }
                    &buf[..n]
                };
                ring.extend(slice);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let bytes: Vec<u8> = ring.into_iter().collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn booted_with_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir()
        && ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .iter()
            .any(|d| Path::new(d).join("systemd-run").is_file())
}

/// Run a script as root (outside the helper's sandbox when systemd is there) and wait for it.
fn run_privileged(script: &str, arg: Option<&str>) -> Result<()> {
    let systemd = booted_with_systemd();
    if systemd {
        let _ = crate::tun::run_status_timeout(
            "systemctl",
            &["reset-failed", &format!("{UNIT}.service")],
            std::time::Duration::from_secs(5),
        );
    }
    let (prog, args) = command_args(systemd, script, arg);
    let mut cmd = Command::new(&prog);
    cmd.args(&args)
        .env_clear()
        .env("PATH", PATH_ENV)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !systemd {
        use std::os::unix::process::CommandExt;
        // SAFETY: setpgid(0, 0) is async-signal-safe and puts the child in its own group so
        // timeout cleanup can kill the entire subtree.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("cannot start {prog}"))?;
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    // take the pipes out first so waiting and reading cannot deadlock on a full pipe
    let (so, se) = (child.stdout.take(), child.stderr.take());
    std::thread::spawn(move || {
        let t = so.map(|s| std::thread::spawn(move || read_tail(s, MAX_CAPTURE_BYTES)));
        let err = se
            .map(|s| read_tail(s, MAX_CAPTURE_BYTES))
            .unwrap_or_default();
        let out = t.and_then(|h| h.join().ok()).unwrap_or_default();
        let status = child.wait();
        let _ = tx.send((status, format!("{out}\n{err}")));
    });
    match rx.recv_timeout(ikesetup::INSTALL_TIMEOUT) {
        Ok((Ok(st), _)) if st.success() => Ok(()),
        Ok((Ok(st), out)) => {
            if systemd && systemd_run_refused(&out) {
                // systemd-run itself could not start the unit: the client uses pkexec instead
                bail!(
                    "{CANNOT_RUN_PREFIX}systemd-run is not usable here: {}",
                    ikesetup::tail(&out, 300)
                );
            }
            bail!("installation failed ({st}): {}", ikesetup::tail(&out, 600))
        }
        Ok((Err(e), _)) => bail!("installation failed: {e}"),
        Err(_) => {
            // SAFETY: plain signal to the child / process group we created.
            unsafe {
                if !systemd && pid > 1 {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            if systemd {
                let _ = crate::tun::run_status_timeout(
                    "systemctl",
                    &["stop", &format!("{UNIT}.service")],
                    std::time::Duration::from_secs(10),
                );
            }
            bail!("installation failed: timed out")
        }
    }
}

fn fetch_sums_with_timeout(
    tag: &str,
    proxy: Option<std::net::SocketAddr>,
) -> Result<std::collections::HashMap<String, String>> {
    let tag_owned = tag.to_string();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = updater::fetch_official_sums_blocking(&tag_owned, proxy);
        let _ = tx.send(res);
    });
    match rx.recv_timeout(SUMS_TIMEOUT) {
        Ok(res) => res,
        Err(_) => bail!(
            "timed out fetching SHA256SUMS.txt after {}s",
            SUMS_TIMEOUT.as_secs()
        ),
    }
}

fn lock() -> Result<std::sync::MutexGuard<'static, ()>> {
    BUSY.try_lock()
        .map_err(|_| anyhow!("another installation is already running"))
}

/// Validate, stage, verify against the official checksums, install.
pub fn install_update(
    uid: u32,
    path: &str,
    name: &str,
    tag: &str,
    proxy: Option<&str>,
) -> Result<String> {
    let _g = lock()?;
    let kind = updater::validate_update_request(name, tag, sepehr_core::VERSION).map_err(reject)?;
    let proxy = match proxy {
        None => None,
        Some(p) => Some(
            updater::loopback_proxy(p)
                .ok_or_else(|| reject("the proxy must be a loopback address"))?,
        ),
    };
    let src = updater::open_package(path, name, uid).map_err(reject)?;

    let staged = stage_dir()?.join(name);
    let _ = std::fs::remove_file(&staged);
    let guard = Staged(staged.clone());
    let dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staged)
        .context("cannot create the staged copy")?;
    dst.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    let (_, got) = updater::copy_and_hash(src, dst, updater::MAX_PACKAGE_BYTES).map_err(reject)?;

    let sums = fetch_sums_with_timeout(tag, proxy).map_err(|e| {
        anyhow!("{UNVERIFIABLE_PREFIX}could not fetch the official SHA256SUMS.txt: {e:#}")
    })?;
    updater::check_hash(name, &got, &sums).map_err(reject)?;
    crate::hlog!("sepehr-helper: {name} verified against the official SHA256SUMS.txt - installing");

    let staged_s = staged
        .to_str()
        .ok_or_else(|| reject("non-UTF-8 staging path"))?;
    run_privileged(package_script(kind), Some(staged_s))?;
    drop(guard);
    Ok(format!("{name} installed"))
}

/// Install the IKEv2 prerequisites with the system's package manager.
pub fn install_ike() -> Result<String> {
    let _g = lock()?;
    let pm = ikesetup::detect_package_manager()
        .ok_or_else(|| anyhow!("no supported package manager (apt, dnf, pacman) was found"))?;
    run_privileged(&ikesetup::install_script(pm), None)?;
    crate::hlog!(
        "sepehr-helper: IKEv2 prerequisites installed with {}",
        pm.id()
    );
    Ok(format!("installed with {}", pm.id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_package_path_is_an_argument_never_script_text() {
        for k in [PkgKind::Deb, PkgKind::Rpm] {
            let s = package_script(k);
            assert!(s.contains("\"$1\""));
            assert!(!s.contains("/var/lib"), "{s}");
        }
    }

    #[test]
    fn systemd_run_wraps_the_script_outside_the_sandbox() {
        let (p, a) = command_args(true, "echo \"$1\"", Some("/var/lib/sepehr/updates/x.deb"));
        assert_eq!(p, "systemd-run");
        assert!(a.contains(&"--wait".to_string()) && a.contains(&"--pipe".to_string()));
        let dd = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(&a[dd + 1..dd + 3], ["sh", "-c"]);
        assert_eq!(a.last().unwrap(), "/var/lib/sepehr/updates/x.deb");
        // script, then $0 = sh, then $1
        assert_eq!(a[a.len() - 3], "echo \"$1\"");
        assert_eq!(a[a.len() - 2], "sh");
    }

    #[test]
    fn without_systemd_the_shell_runs_directly() {
        let (p, a) = command_args(false, "true", None);
        assert_eq!(p, "sh");
        assert_eq!(a, ["-c", "true", "sh"]);
    }

    #[test]
    fn a_script_runs_and_failures_carry_the_tail() {
        // no systemd in the test: runs through sh
        if booted_with_systemd() {
            return;
        }
        assert!(run_privileged("exit 0", None).is_ok());
        let e = run_privileged("echo boom-from-the-script >&2; exit 3", None).unwrap_err();
        let m = format!("{e}");
        assert!(
            m.contains("installation failed") && m.contains("boom-from-the-script"),
            "{m}"
        );
        assert!(run_privileged("test \"$1\" = ok", Some("ok")).is_ok());
    }

    #[test]
    fn a_refusing_systemd_run_is_told_apart_from_a_failing_install() {
        assert!(systemd_run_refused(
            "Failed to start transient service unit: Access denied"
        ));
        assert!(systemd_run_refused(
            "Failed to connect to bus: No such file or directory"
        ));
        assert!(systemd_run_refused(
            "Unit sepehr-pkg-install.service already loaded"
        ));
        assert!(systemd_run_refused(
            "Failed to start transient service unit: File already exists"
        ));
        assert!(!systemd_run_refused(
            "E: Unable to locate package strongswan-swanctl"
        ));
    }

    #[test]
    fn read_tail_bounds_capture_and_keeps_end() {
        let data = format!("{}END-MARKER", "a".repeat(200));
        let got = read_tail(data.as_bytes(), 32);
        assert_eq!(got.len(), 32);
        assert!(got.ends_with("END-MARKER"), "{got}");
    }

    #[test]
    fn package_scripts_clean_up_staged_file_and_avoid_blind_fallback() {
        let deb = package_script(PkgKind::Deb);
        assert!(deb.contains("rm -f \"$1\"") && !deb.contains("dpkg -i"));
        let rpm = package_script(PkgKind::Rpm);
        assert!(rpm.contains("rm -f \"$1\"") && rpm.contains("dnf install -y \"$1\""));
    }

    #[test]
    fn rejections_are_marked() {
        assert!(format!("{}", reject("x")).starts_with(REJECT_PREFIX));
    }

    #[test]
    fn installs_run_one_at_a_time() {
        let g = lock().unwrap();
        assert!(lock().is_err());
        drop(g);
        assert!(lock().is_ok());
    }
}

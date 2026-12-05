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

fn reject(e: impl std::fmt::Display) -> anyhow::Error {
    let msg = format!("{REJECT_PREFIX}{e}");
    eprintln!("sepehr-helper: {msg}");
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
    let dir = Path::new(STAGE_ROOT).join("updates");
    std::fs::create_dir_all(&dir).context("cannot create the staging directory")?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
    let m = std::fs::symlink_metadata(&dir)?;
    if !m.file_type().is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        bail!("the staging directory is not safe");
    }
    Ok(dir)
}

/// The script that installs the staged package; the path is `$1`, never part of the text.
fn package_script(kind: PkgKind) -> &'static str {
    match kind {
        PkgKind::Deb => "export DEBIAN_FRONTEND=noninteractive\napt-get install -y -o DPkg::Lock::Timeout=120 \"$1\" || dpkg -i \"$1\"\n",
        PkgKind::Rpm => "rpm -U --replacepkgs \"$1\"\n",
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
    [
        "Failed to start transient",
        "Failed to connect to",
        "Failed to create bus connection",
        "Interactive authentication required",
        "Access denied",
    ]
    .iter()
    .any(|m| out.contains(m))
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
    let (prog, args) = command_args(systemd, script, arg);
    let mut child = Command::new(&prog)
        .args(&args)
        .env_clear()
        .env("PATH", PATH_ENV)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start {prog}"))?;
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    // take the pipes out first so waiting and reading cannot deadlock on a full pipe
    let (so, se) = (child.stdout.take(), child.stderr.take());
    std::thread::spawn(move || {
        use std::io::Read;
        let (mut out, mut err) = (String::new(), String::new());
        let t = so.map(|mut s| {
            std::thread::spawn(move || {
                let mut b = String::new();
                let _ = s.read_to_string(&mut b);
                b
            })
        });
        if let Some(mut s) = se {
            let _ = s.read_to_string(&mut err);
        }
        if let Some(t) = t {
            out = t.join().unwrap_or_default();
        }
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
            // SAFETY: plain signal to the child we started.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            if systemd {
                let _ = Command::new("systemctl")
                    .args(["stop", &format!("{UNIT}.service")])
                    .env("PATH", PATH_ENV)
                    .status();
            }
            bail!("installation failed: timed out")
        }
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
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o644))?;
    let (_, got) = updater::copy_and_hash(src, dst, updater::MAX_PACKAGE_BYTES).map_err(reject)?;

    let sums = updater::fetch_official_sums_blocking(tag, proxy).map_err(|e| {
        anyhow!("{UNVERIFIABLE_PREFIX}could not fetch the official SHA256SUMS.txt: {e:#}")
    })?;
    updater::check_hash(name, &got, &sums).map_err(reject)?;
    eprintln!("sepehr-helper: {name} verified against the official SHA256SUMS.txt - installing");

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
    eprintln!(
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
        assert!(!systemd_run_refused(
            "E: Unable to locate package strongswan-swanctl"
        ));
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

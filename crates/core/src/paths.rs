//! Filesystem layout. Everything persistent lives under `~/.local/share/sepehr`
//! on Linux or `<filesDir>/sepehr` on Android — never `/tmp`, because a lost
//! WARP identity means a new device registration on every boot and Cloudflare
//! rate-limits that.
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

static DATA_DIR_OVERRIDE: RwLock<Option<PathBuf>> = RwLock::new(None);
static LIBEXEC_DIR_OVERRIDE: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Configure the app-private data and native library directories (used by Android JNI init).
/// Stores persistent Sepehr state inside `files_dir/sepehr`.
pub fn set_app_dirs(files_dir: PathBuf, libexec_dir: PathBuf) {
    let data = if files_dir.file_name().and_then(|n| n.to_str()) == Some("sepehr") {
        files_dir
    } else {
        files_dir.join("sepehr")
    };
    *DATA_DIR_OVERRIDE.write().unwrap_or_else(|e| e.into_inner()) = Some(data);
    *LIBEXEC_DIR_OVERRIDE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(libexec_dir);
}

#[cfg(not(target_os = "android"))]
fn home() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            return p;
        }
        if let (Some(d), Some(p)) = (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH")) {
            let mut s = d;
            s.push(p);
            return PathBuf::from(s);
        }
        return PathBuf::from(r"C:\Users\Public");
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from("/var/tmp"))
    }
}

/// `$SEPEHR_DATA_DIR`, Android `filesDir/sepehr`, Windows `%LOCALAPPDATA%\sepehr`,
/// `$XDG_DATA_HOME/sepehr`, or `~/.local/share/sepehr`.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("SEPEHR_DATA_DIR") {
        return PathBuf::from(d);
    }
    if let Some(d) = DATA_DIR_OVERRIDE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return d;
    }
    #[cfg(target_os = "android")]
    {
        PathBuf::from("/data/local/tmp/sepehr")
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home().join("AppData").join("Local"));
        base.join("sepehr")
    }
    #[cfg(all(not(target_os = "android"), not(windows)))]
    {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home().join(".local/share"));
        base.join("sepehr")
    }
}

/// Per-user runtime dir (control socket, pid files).
pub fn runtime_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(d);
        if p.is_absolute() {
            return p.join("sepehr");
        }
    }
    data_dir().join("run")
}

pub fn control_socket() -> PathBuf {
    runtime_dir().join("ctl.sock")
}

pub fn config_file() -> PathBuf {
    data_dir().join("settings.json")
}

pub fn sysproxy_backup() -> PathBuf {
    data_dir().join("sysproxy-backup.json")
}

pub fn memory_file() -> PathBuf {
    data_dir().join("smart-memory.json")
}

/// Working directory of the Aether engine (identities live here).
pub fn aether_dir() -> PathBuf {
    data_dir().join("aether")
}

/// Psiphon datastore directory. The config file is kept OUTSIDE of it so that
/// wiping the datastore never wipes the config.
pub fn psiphon_data_dir() -> PathBuf {
    data_dir().join("psiphon")
}

pub fn psiphon_config_file() -> PathBuf {
    data_dir().join("psiphon.config")
}

pub fn server_entries_file() -> PathBuf {
    data_dir().join("server_entries.txt")
}

pub fn log_file() -> PathBuf {
    data_dir().join("sepehr.log")
}

pub fn ensure_dir(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Write `bytes` atomically with mode 0600 (never world/group readable, not even briefly).
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        ensure_dir(d)?;
    }
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sepehr");
    let tmp = path.with_file_name(format!(".{name}.{pid}.{seq}.tmp"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Directories searched for helper binaries (`aether`, `psiphon-tunnel-core`,
/// `hev-socks5-tunnel`, `sepehr-helper` on Linux, or `lib*.so` in `nativeLibraryDir` on Android).
pub fn libexec_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(d) = std::env::var_os("SEPEHR_LIBEXEC") {
        v.push(PathBuf::from(d));
    }
    if let Some(d) = LIBEXEC_DIR_OVERRIDE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        v.push(d);
    }
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                v.push(dir.to_path_buf());
                v.push(dir.join("libexec"));
                v.push(dir.join("../libexec/sepehr"));
                v.push(dir.join("../lib/sepehr"));
                v.push(dir.join("../lib/Sepehr"));
            }
        }
        v.push(data_dir().join("bin"));
        for d in [
            "/usr/libexec/sepehr",
            "/usr/lib/sepehr",
            "/usr/local/libexec/sepehr",
            "/opt/sepehr",
        ] {
            v.push(PathBuf::from(d));
        }
    }
    v
}

/// Build an updated `LD_LIBRARY_PATH` value with `dir` prepended (deduplicated).
pub fn ld_library_path_with(dir: &Path, existing: Option<&OsStr>) -> Option<OsString> {
    if dir.as_os_str().is_empty() {
        return existing.map(OsStr::to_os_string);
    }
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(prev) = existing {
        for p in std::env::split_paths(prev) {
            if !p.as_os_str().is_empty() && p != dir {
                dirs.push(p);
            }
        }
    }
    std::env::join_paths(dirs).ok()
}

/// Prepend `bin`'s parent directory (`nativeLibraryDir`) to `LD_LIBRARY_PATH` so Android
/// child processes resolve bundled shared libraries such as `libc++_shared.so`.
#[cfg(target_os = "android")]
pub fn apply_android_lib_path(cmd: &mut tokio::process::Command, bin: &Path) {
    let dir = bin
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| {
            libexec_dirs()
                .into_iter()
                .find(|d| !d.as_os_str().is_empty())
        });
    if let Some(dir) = dir {
        if let Some(val) =
            ld_library_path_with(&dir, std::env::var_os("LD_LIBRARY_PATH").as_deref())
        {
            cmd.env("LD_LIBRARY_PATH", val);
        }
    }
}

fn is_executable(p: &Path) -> bool {
    let Ok(m) = std::fs::metadata(p) else {
        return false;
    };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Find a bundled helper binary by name (on Windows also checks `<name>.exe`).
pub fn find_binary(name: &str) -> Option<PathBuf> {
    let check_dir = |d: &Path| -> Option<PathBuf> {
        let p = d.join(name);
        if is_executable(&p) {
            return Some(p);
        }
        #[cfg(windows)]
        if !name.contains('.') {
            let exe = d.join(format!("{name}.exe"));
            if is_executable(&exe) {
                return Some(exe);
            }
        }
        None
    };
    for d in libexec_dirs() {
        if let Some(p) = check_dir(&d) {
            return Some(p);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            if let Some(p) = check_dir(&d) {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_is_never_tmp() {
        let d = data_dir();
        assert!(!d.starts_with("/tmp"), "{d:?}");
        assert!(d.ends_with("sepehr"));
    }

    #[test]
    fn config_lives_outside_psiphon_datastore() {
        assert!(!psiphon_config_file().starts_with(psiphon_data_dir()));
    }

    #[test]
    fn app_dir_overrides_work_when_env_unset() {
        let prev = std::env::var_os("SEPEHR_DATA_DIR");
        std::env::remove_var("SEPEHR_DATA_DIR");
        set_app_dirs(
            PathBuf::from("/data/user/0/org.sepehr.app/files"),
            PathBuf::from("/data/app/org.sepehr.app/lib/arm64"),
        );
        assert_eq!(
            data_dir(),
            PathBuf::from("/data/user/0/org.sepehr.app/files/sepehr")
        );
        assert!(libexec_dirs().contains(&PathBuf::from("/data/app/org.sepehr.app/lib/arm64")));
        *DATA_DIR_OVERRIDE.write().unwrap() = None;
        *LIBEXEC_DIR_OVERRIDE.write().unwrap() = None;
        if let Some(p) = prev {
            std::env::set_var("SEPEHR_DATA_DIR", p);
        }
    }

    #[test]
    fn ld_library_path_prepends_without_duplicating() {
        let dir = Path::new("/data/app/org.sepehr.app/lib/arm64");
        assert_eq!(
            ld_library_path_with(dir, None),
            Some(OsString::from("/data/app/org.sepehr.app/lib/arm64"))
        );
        let prev =
            std::env::join_paths([Path::new("/vendor/lib64"), dir, Path::new("/system/lib64")])
                .unwrap();
        let joined = ld_library_path_with(dir, Some(&prev)).unwrap();
        let parts: Vec<PathBuf> = std::env::split_paths(&joined).collect();
        assert_eq!(
            parts,
            vec![
                dir.to_path_buf(),
                PathBuf::from("/vendor/lib64"),
                PathBuf::from("/system/lib64"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn find_binary_requires_execute_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sepehr-paths-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("fake-bin");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable(&f));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable(&f));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_private_uses_unique_temp_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("sepehr-paths-wp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("secret.dat");
        write_private(&p, b"one").unwrap();
        write_private(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["secret.dat".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Filesystem layout. Everything persistent lives under `~/.local/share/sepehr`
//! — never `/tmp`, because a lost WARP identity means a new device
//! registration on every boot and Cloudflare rate-limits that.
use std::path::{Path, PathBuf};

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/var/tmp"))
}

/// `$XDG_DATA_HOME/sepehr` or `~/.local/share/sepehr`.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("SEPEHR_DATA_DIR") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(".local/share"));
    base.join("sepehr")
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

/// Write `bytes` atomically with mode 0600 (never world/group readable, not even briefly).
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        ensure_dir(d)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(tmp, path)
}

/// Directories searched for helper binaries (`aether`, `psiphon-tunnel-core`,
/// `hev-socks5-tunnel`, `sepehr-helper`).
pub fn libexec_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(d) = std::env::var_os("SEPEHR_LIBEXEC") {
        v.push(PathBuf::from(d));
    }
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
    v
}

/// Find a bundled helper binary by name.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    for d in libexec_dirs() {
        let p = d.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            let p = d.join(name);
            if p.is_file() {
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
}

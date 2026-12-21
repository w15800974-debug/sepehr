//! System proxy mode (no root): GNOME/Cinnamon via `gsettings`, KDE Plasma 5/6
//! via `kwriteconfig5/6`, plus ready-made `export` lines for terminals/XFCE.
//!
//! The previous values are written to a backup file *before* anything is
//! changed, so [`recover`] can restore them even after a crash.
use crate::{log, paths};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;

const TAG: &str = "sysproxy";
pub const LOCAL_BYPASS: &[&str] = &[
    "localhost",
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "*.local",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Desktop {
    Gnome,
    Kde,
    Other,
}

pub fn detect() -> Desktop {
    let xdg = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_uppercase();
    let parts: Vec<&str> = xdg.split(':').filter(|p| !p.is_empty()).collect();
    let has = |names: &[&str]| parts.iter().any(|p| names.contains(p));
    if has(&["KDE"]) {
        Desktop::Kde
    } else if has(&["GNOME", "CINNAMON", "UNITY", "BUDGIE", "PANTHEON", "MATE"]) {
        Desktop::Gnome
    } else {
        Desktop::Other
    }
}

fn have(bin: &str) -> bool {
    crate::paths::find_binary(bin).is_some()
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    /// gsettings schema, or kioslaverc group.
    pub scope: String,
    pub key: String,
    /// GVariant text (gsettings) or plain text (KDE). `None` = key was unset.
    pub value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Backup {
    pub desktop: Desktop,
    pub kde_tool: String,
    pub entries: Vec<Entry>,
}

fn q(s: &str) -> String {
    format!("'{s}'")
}

/// The gsettings values that turn the proxy on.
pub fn gnome_settings(host: &str, http_port: u16, socks_port: u16) -> Vec<Entry> {
    let ignore = format!(
        "[{}]",
        LOCAL_BYPASS
            .iter()
            .map(|h| q(h))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let e = |scope: &str, key: &str, v: String| Entry {
        scope: scope.into(),
        key: key.into(),
        value: Some(v),
    };
    vec![
        e("org.gnome.system.proxy.http", "host", q(host)),
        e("org.gnome.system.proxy.http", "port", http_port.to_string()),
        e("org.gnome.system.proxy.https", "host", q(host)),
        e(
            "org.gnome.system.proxy.https",
            "port",
            http_port.to_string(),
        ),
        e("org.gnome.system.proxy.socks", "host", q(host)),
        e(
            "org.gnome.system.proxy.socks",
            "port",
            socks_port.to_string(),
        ),
        e("org.gnome.system.proxy", "ignore-hosts", ignore),
        e("org.gnome.system.proxy", "mode", q("manual")),
    ]
}

/// The kioslaverc values that turn the proxy on (`[Proxy Settings]`).
pub fn kde_settings(host: &str, http_port: u16, socks_port: u16) -> Vec<Entry> {
    let e = |k: &str, v: String| Entry {
        scope: "Proxy Settings".into(),
        key: k.into(),
        value: Some(v),
    };
    vec![
        e("httpProxy", format!("http://{host} {http_port}")),
        e("httpsProxy", format!("http://{host} {http_port}")),
        e("socksProxy", format!("socks://{host} {socks_port}")),
        e("NoProxyFor", LOCAL_BYPASS.join(",")),
        e("ReversedException", "false".into()),
        e("ProxyType", "1".into()),
    ]
}

fn kde_tools() -> Option<(&'static str, &'static str)> {
    if have("kwriteconfig6") {
        Some(("kwriteconfig6", "kreadconfig6"))
    } else if have("kwriteconfig5") {
        Some(("kwriteconfig5", "kreadconfig5"))
    } else {
        None
    }
}

fn kde_notify() {
    let _ = Command::new("dbus-send")
        .args([
            "--session",
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ])
        .status();
}

struct FileLock(std::fs::File);

impl FileLock {
    fn acquire() -> Result<Self> {
        use std::os::unix::io::AsRawFd;
        let dir = paths::data_dir();
        paths::ensure_dir(&dir)?;
        let lock_path = dir.join("sysproxy.lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        // SAFETY: `f` is a valid open file descriptor.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self(f))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self.0` is a valid locked file descriptor.
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn write_backup(b: &Backup) -> Result<()> {
    paths::write_private(&paths::sysproxy_backup(), &serde_json::to_vec_pretty(b)?)?;
    Ok(())
}

/// Turn the system proxy on. Returns a human description of what was done.
pub fn apply(host: &str, http_port: u16, socks_port: u16) -> Result<String> {
    let _lock = FileLock::acquire()?;
    // never overwrite an existing backup: it holds the user's real settings
    if paths::sysproxy_backup().exists() {
        let _ = restore_unlocked();
    }
    match detect() {
        Desktop::Gnome => {
            if !have("gsettings") {
                return Err(anyhow!("gsettings not found"));
            }
            let wanted = gnome_settings(host, http_port, socks_port);
            let mut prev = vec![];
            for e in &wanted {
                prev.push(Entry {
                    scope: e.scope.clone(),
                    key: e.key.clone(),
                    value: run("gsettings", &["get", &e.scope, &e.key]),
                });
            }
            write_backup(&Backup {
                desktop: Desktop::Gnome,
                kde_tool: String::new(),
                entries: prev,
            })?;
            for e in &wanted {
                let v = e.value.clone().unwrap_or_default();
                if run("gsettings", &["set", &e.scope, &e.key, &v]).is_none() {
                    let _ = restore_unlocked();
                    return Err(anyhow!("gsettings set {} {} failed", e.scope, e.key));
                }
            }
            log::info(TAG, "GNOME/Cinnamon proxy set via gsettings");
            Ok("gsettings".into())
        }
        Desktop::Kde => {
            let (w, r) = kde_tools().ok_or_else(|| anyhow!("kwriteconfig5/6 not found"))?;
            let wanted = kde_settings(host, http_port, socks_port);
            let prev: Vec<Entry> = wanted
                .iter()
                .map(|e| Entry {
                    scope: e.scope.clone(),
                    key: e.key.clone(),
                    value: run(
                        r,
                        &["--file", "kioslaverc", "--group", &e.scope, "--key", &e.key],
                    )
                    .filter(|v| !v.is_empty()),
                })
                .collect();
            write_backup(&Backup {
                desktop: Desktop::Kde,
                kde_tool: w.into(),
                entries: prev,
            })?;
            for e in &wanted {
                let v = e.value.clone().unwrap_or_default();
                if run(
                    w,
                    &[
                        "--file",
                        "kioslaverc",
                        "--group",
                        &e.scope,
                        "--key",
                        &e.key,
                        &v,
                    ],
                )
                .is_none()
                {
                    let _ = restore_unlocked();
                    return Err(anyhow!("{w} failed for {}", e.key));
                }
            }
            kde_notify();
            log::info(TAG, &format!("KDE proxy set via {w}"));
            Ok(w.into())
        }
        Desktop::Other => Err(anyhow!(
            "no supported desktop found; use the env exports instead"
        )),
    }
}

/// Restore the backed-up values and delete the backup only if every restore succeeded. Idempotent.
pub fn restore() -> Result<()> {
    let _lock = FileLock::acquire()?;
    restore_unlocked()
}

fn restore_unlocked() -> Result<()> {
    let path = paths::sysproxy_backup();
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(());
    };
    let Ok(b) = serde_json::from_slice::<Backup>(&bytes) else {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    };
    let mut all_ok = true;
    match b.desktop {
        Desktop::Gnome => {
            // mode last-wins: restore mode after hosts so the proxy is never half-configured
            let (mode, rest): (Vec<_>, Vec<_>) = b.entries.iter().partition(|e| e.key == "mode");
            for e in rest.into_iter().chain(mode) {
                let ok = match &e.value {
                    Some(v) => run("gsettings", &["set", &e.scope, &e.key, v]).is_some(),
                    None => run("gsettings", &["reset", &e.scope, &e.key]).is_some(),
                };
                if !ok {
                    all_ok = false;
                }
            }
        }
        Desktop::Kde => {
            let w = if b.kde_tool.is_empty() {
                "kwriteconfig6"
            } else {
                b.kde_tool.as_str()
            };
            for e in &b.entries {
                let ok = match &e.value {
                    Some(v) => run(
                        w,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            &e.scope,
                            "--key",
                            &e.key,
                            v,
                        ],
                    )
                    .is_some(),
                    None => run(
                        w,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            &e.scope,
                            "--key",
                            &e.key,
                            "--delete",
                        ],
                    )
                    .is_some(),
                };
                if !ok {
                    all_ok = false;
                }
            }
            kde_notify();
        }
        Desktop::Other => {}
    }
    if all_ok {
        let _ = std::fs::remove_file(&path);
        log::info(TAG, "system proxy restored");
        Ok(())
    } else {
        log::warn(
            TAG,
            "some system proxy settings could not be restored; keeping backup",
        );
        Err(anyhow!(
            "some system proxy settings could not be restored; backup retained"
        ))
    }
}

/// Crash recovery: a backup file with no live session means a previous run
/// died with the proxy still on. Put the user's settings back.
pub fn recover(session_alive: bool) -> bool {
    if !session_alive && paths::sysproxy_backup().exists() {
        let _ = restore();
        return true;
    }
    false
}

/// Lines for `eval "$(sepehr env)"` or XFCE/terminal use.
pub fn env_exports(host: &str, http_port: u16, socks_port: u16) -> String {
    let no_proxy = LOCAL_BYPASS.join(",");
    format!(
        "export http_proxy=http://{host}:{http_port}\nexport https_proxy=http://{host}:{http_port}\nexport HTTP_PROXY=http://{host}:{http_port}\nexport HTTPS_PROXY=http://{host}:{http_port}\nexport all_proxy=socks5h://{host}:{socks_port}\nexport ALL_PROXY=socks5h://{host}:{socks_port}\nexport no_proxy={no_proxy}\nexport NO_PROXY={no_proxy}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnome_values_are_valid_gvariant() {
        let s = gnome_settings("127.0.0.1", 18180, 18180);
        let mode = s.iter().find(|e| e.key == "mode").unwrap();
        assert_eq!(mode.value.as_deref(), Some("'manual'"));
        let ign = s
            .iter()
            .find(|e| e.key == "ignore-hosts")
            .unwrap()
            .value
            .clone()
            .unwrap();
        assert!(
            ign.starts_with("['localhost'")
                && ign.contains("'192.168.0.0/16'")
                && ign.ends_with(']')
        );
        assert_eq!(
            s.last().unwrap().key,
            "mode",
            "mode flips last so it is never half configured"
        );
    }

    #[test]
    fn kde_values_use_kio_format() {
        let k = kde_settings("127.0.0.1", 18180, 18180);
        assert!(k.iter().any(
            |e| e.key == "socksProxy" && e.value.as_deref() == Some("socks://127.0.0.1 18180")
        ));
        assert!(k
            .iter()
            .any(|e| e.key == "ProxyType" && e.value.as_deref() == Some("1")));
    }

    #[test]
    fn env_exports_cover_both_cases() {
        let e = env_exports("127.0.0.1", 1, 2);
        assert!(e.contains("export http_proxy=http://127.0.0.1:1"));
        assert!(e.contains("export ALL_PROXY=socks5h://127.0.0.1:2"));
        assert!(e.contains("NO_PROXY"));
    }

    #[test]
    fn backup_roundtrips() {
        let b = Backup {
            desktop: Desktop::Gnome,
            kde_tool: String::new(),
            entries: vec![Entry {
                scope: "s".into(),
                key: "k".into(),
                value: None,
            }],
        };
        let j = serde_json::to_string(&b).unwrap();
        let back: Backup = serde_json::from_str(&j).unwrap();
        assert_eq!(back.entries, b.entries);
    }
}

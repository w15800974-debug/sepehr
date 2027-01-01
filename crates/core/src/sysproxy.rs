//! System proxy mode (no root / no admin):
//! * Linux: GNOME/Cinnamon via `gsettings`, KDE Plasma 5/6 via `kwriteconfig5/6`.
//! * Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` + WinINet notify.
//!
//! The previous values are written to a backup file *before* anything is
//! changed, so [`recover`] can restore them even after a crash.
use crate::{log, paths};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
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

#[cfg(windows)]
pub const WINDOWS_BYPASS: &str = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;*.local";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Desktop {
    Gnome,
    Kde,
    Windows,
    Other,
}

#[cfg(not(windows))]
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

#[cfg(windows)]
pub fn detect() -> Desktop {
    Desktop::Windows
}

#[cfg(not(windows))]
fn have(bin: &str) -> bool {
    crate::paths::find_binary(bin).is_some()
}

#[cfg(not(windows))]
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

#[cfg(not(windows))]
fn kde_tools() -> Option<(&'static str, &'static str)> {
    if have("kwriteconfig6") {
        Some(("kwriteconfig6", "kreadconfig6"))
    } else if have("kwriteconfig5") {
        Some(("kwriteconfig5", "kreadconfig5"))
    } else {
        None
    }
}

#[cfg(not(windows))]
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

#[cfg(unix)]
struct FileLock(std::fs::File);

#[cfg(unix)]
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

#[cfg(unix)]
impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self.0` is a valid locked file descriptor.
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(windows)]
struct FileLock;

#[cfg(windows)]
static WIN_PROXY_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
impl FileLock {
    fn acquire() -> Result<Self> {
        Ok(Self)
    }
}

#[cfg(windows)]
mod win {
    use super::{Backup, Desktop, Entry, WINDOWS_BYPASS};
    use crate::winnet::to_wide;
    use anyhow::{anyhow, Result};
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteKeyValueW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetKeyValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE,
        REG_DWORD, REG_SZ,
    };

    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    const RUN_ONCE_VALUE: &str = "SepehrRestoreProxy";

    /// A shutdown or logoff while connected would leave the user pointing at a dead local
    /// proxy ("no internet") until Sepehr is opened again: let the next logon restore it.
    pub fn arm_logon_restore() {
        let Some(cmd) = std::env::current_exe()
            .ok()
            .and_then(|exe| super::logon_restore_command(&exe))
        else {
            return;
        };
        let (key, value, data) = (to_wide(RUN_ONCE), to_wide(RUN_ONCE_VALUE), to_wide(&cmd));
        // SAFETY: NUL-terminated UTF-16 strings; the size is in bytes and includes the NUL.
        unsafe {
            let _ = RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            );
        }
    }

    pub fn disarm_logon_restore() {
        let (key, value) = (to_wide(RUN_ONCE), to_wide(RUN_ONCE_VALUE));
        // SAFETY: NUL-terminated UTF-16 strings.
        unsafe {
            let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr());
        }
    }

    fn open(access: u32) -> Result<HKEY> {
        let mut hkey: HKEY = std::ptr::null_mut();
        let sub = to_wide(SUBKEY);
        // SAFETY: valid root HKEY and null-terminated UTF-16 subkey.
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, access, &mut hkey) };
        if rc != 0 {
            return Err(anyhow!("cannot open Internet Settings registry key ({rc})"));
        }
        Ok(hkey)
    }

    fn read_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let n = to_wide(name);
        let mut ty = 0u32;
        let mut val = 0u32;
        let mut len = std::mem::size_of::<u32>() as u32;
        // SAFETY: valid buffers passed to RegQueryValueExW.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                (&mut val as *mut u32).cast(),
                &mut len,
            )
        };
        (rc == 0 && ty == REG_DWORD).then_some(val)
    }

    fn read_sz(hkey: HKEY, name: &str) -> Option<String> {
        let n = to_wide(name);
        let mut ty = 0u32;
        let mut len = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != 0 || ty != REG_SZ || len < 2 {
            return None;
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2)];
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    fn write_dword(hkey: HKEY, name: &str, val: u32) -> bool {
        let n = to_wide(name);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                REG_DWORD,
                (&val as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        rc == 0
    }

    fn write_sz(hkey: HKEY, name: &str, val: &str) -> bool {
        let n = to_wide(name);
        let w = to_wide(val);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                REG_SZ,
                w.as_ptr().cast(),
                (w.len() * 2) as u32,
            )
        };
        rc == 0
    }

    fn delete_val(hkey: HKEY, name: &str) -> bool {
        let n = to_wide(name);
        let rc = unsafe { RegDeleteValueW(hkey, n.as_ptr()) };
        // ERROR_FILE_NOT_FOUND (2) means already absent.
        rc == 0 || rc == 2
    }

    fn notify() {
        // SAFETY: NULL handle notifies all WinINet clients of system proxy changes.
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null(),
                0,
            );
        }
    }

    pub fn backup_current() -> Result<Backup> {
        let hkey = open(KEY_READ)?;
        let entries = vec![
            Entry {
                scope: "dword".into(),
                key: "ProxyEnable".into(),
                value: read_dword(hkey, "ProxyEnable").map(|v| v.to_string()),
            },
            Entry {
                scope: "sz".into(),
                key: "ProxyServer".into(),
                value: read_sz(hkey, "ProxyServer"),
            },
            Entry {
                scope: "sz".into(),
                key: "ProxyOverride".into(),
                value: read_sz(hkey, "ProxyOverride"),
            },
            Entry {
                scope: "sz".into(),
                key: "AutoConfigURL".into(),
                value: read_sz(hkey, "AutoConfigURL"),
            },
        ];
        unsafe { RegCloseKey(hkey) };
        Ok(Backup {
            desktop: Desktop::Windows,
            kde_tool: String::new(),
            entries,
        })
    }

    pub fn apply_proxy(host: &str, http_port: u16) -> Result<()> {
        let hkey = open(KEY_READ | KEY_SET_VALUE)?;
        let server = format!("{host}:{http_port}");
        // a PAC script wins over the manual proxy: switch it off (it is in the backup)
        let no_pac = read_sz(hkey, "AutoConfigURL").is_none() || delete_val(hkey, "AutoConfigURL");
        let ok = no_pac
            && write_sz(hkey, "ProxyServer", &server)
            && write_sz(hkey, "ProxyOverride", WINDOWS_BYPASS)
            && write_dword(hkey, "ProxyEnable", 1);
        unsafe { RegCloseKey(hkey) };
        if !ok {
            return Err(anyhow!("failed to update Windows proxy registry values"));
        }
        notify();
        Ok(())
    }

    pub fn restore_backup(b: &Backup) -> bool {
        let Ok(hkey) = open(KEY_SET_VALUE) else {
            return false;
        };
        let mut all_ok = true;
        // Restore ProxyServer/ProxyOverride before ProxyEnable.
        let (enable, rest): (Vec<_>, Vec<_>) =
            b.entries.iter().partition(|e| e.key == "ProxyEnable");
        for e in rest.into_iter().chain(enable) {
            let ok = match (&e.value, e.scope.as_str()) {
                (Some(v), "dword") => v
                    .parse::<u32>()
                    .ok()
                    .is_some_and(|d| write_dword(hkey, &e.key, d)),
                (Some(v), _) => write_sz(hkey, &e.key, v),
                (None, _) => delete_val(hkey, &e.key),
            };
            if !ok {
                all_ok = false;
            }
        }
        unsafe { RegCloseKey(hkey) };
        notify();
        all_ok
    }
}

/// Command line of the Windows `RunOnce` entry. Only Sepehr's own programs understand
/// `recover-proxy`, and `RunOnce` takes at most 260 characters.
#[cfg(any(windows, test))]
fn logon_restore_command(exe: &std::path::Path) -> Option<String> {
    let name = exe.file_name()?.to_str()?.to_ascii_lowercase();
    if name != "sepehr.exe" && name != "sepehr-desktop.exe" {
        return None;
    }
    let cmd = format!("\"{}\" recover-proxy", exe.to_str()?);
    (cmd.len() <= 260).then_some(cmd)
}

fn write_backup(b: &Backup) -> Result<()> {
    paths::write_private(&paths::sysproxy_backup(), &serde_json::to_vec_pretty(b)?)?;
    Ok(())
}

/// What to remember as the user's own settings: those of a backup that could not be restored
/// (for the same desktop), otherwise what is configured now.
fn original_values(stale: Option<Backup>, desktop: Desktop, current: Vec<Entry>) -> Vec<Entry> {
    match stale {
        Some(b) if b.desktop == desktop => {
            // a key an older version did not back up yet keeps its current value
            let mut entries = b.entries;
            let missing: Vec<Entry> = current
                .into_iter()
                .filter(|c| !entries.iter().any(|e| e.scope == c.scope && e.key == c.key))
                .collect();
            entries.extend(missing);
            entries
        }
        _ => current,
    }
}

/// Turn the system proxy on. Returns a human description of what was done.
pub fn apply(host: &str, http_port: u16, socks_port: u16) -> Result<String> {
    #[cfg(windows)]
    let _g = WIN_PROXY_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _lock = FileLock::acquire()?;
    // never overwrite an existing backup: it holds the user's real settings. If they cannot be
    // put back now, what the desktop reports is (partly) our own proxy - keep the old originals.
    let stale: Option<Backup> = if paths::sysproxy_backup().exists() && restore_unlocked().is_err()
    {
        std::fs::read(paths::sysproxy_backup())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    } else {
        None
    };
    #[cfg(windows)]
    {
        let _ = socks_port;
        let mut prev = win::backup_current()?;
        prev.entries = original_values(stale, Desktop::Windows, prev.entries);
        write_backup(&prev)?;
        win::arm_logon_restore();
        if let Err(e) = win::apply_proxy(host, http_port) {
            let _ = restore_unlocked();
            return Err(e);
        }
        log::info(TAG, "Windows system proxy enabled (WinINet registry)");
        Ok("wininet".into())
    }
    #[cfg(not(windows))]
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
                entries: original_values(stale, Desktop::Gnome, prev),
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
                entries: original_values(stale, Desktop::Kde, prev),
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
        Desktop::Windows | Desktop::Other => Err(anyhow!(
            "no supported desktop found; use the env exports instead"
        )),
    }
}

/// Restore the backed-up values and delete the backup only if every restore succeeded. Idempotent.
pub fn restore() -> Result<()> {
    #[cfg(windows)]
    let _g = WIN_PROXY_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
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
    #[cfg(windows)]
    let all_ok = if b.desktop == Desktop::Windows {
        win::restore_backup(&b)
    } else {
        true
    };
    #[cfg(not(windows))]
    let mut all_ok = true;
    #[cfg(not(windows))]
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
        Desktop::Windows | Desktop::Other => {}
    }
    if all_ok {
        #[cfg(windows)]
        win::disarm_logon_restore();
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

/// Lines for `eval "$(sepehr env)"` (Unix) or PowerShell `Invoke-Expression` (Windows).
pub fn env_exports(host: &str, http_port: u16, socks_port: u16) -> String {
    let no_proxy = LOCAL_BYPASS.join(",");
    #[cfg(windows)]
    {
        format!(
            "$env:http_proxy=\"http://{host}:{http_port}\"\n$env:https_proxy=\"http://{host}:{http_port}\"\n$env:HTTP_PROXY=\"http://{host}:{http_port}\"\n$env:HTTPS_PROXY=\"http://{host}:{http_port}\"\n$env:all_proxy=\"socks5h://{host}:{socks_port}\"\n$env:ALL_PROXY=\"socks5h://{host}:{socks_port}\"\n$env:no_proxy=\"{no_proxy}\"\n$env:NO_PROXY=\"{no_proxy}\"\n"
        )
    }
    #[cfg(not(windows))]
    {
        format!(
            "export http_proxy=http://{host}:{http_port}\nexport https_proxy=http://{host}:{http_port}\nexport HTTP_PROXY=http://{host}:{http_port}\nexport HTTPS_PROXY=http://{host}:{http_port}\nexport all_proxy=socks5h://{host}:{socks_port}\nexport ALL_PROXY=socks5h://{host}:{socks_port}\nexport no_proxy={no_proxy}\nexport NO_PROXY={no_proxy}\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unrestored_backup_keeps_the_users_own_values() {
        let entry = |v: &str| Entry {
            scope: "s".into(),
            key: "mode".into(),
            value: Some(v.into()),
        };
        let stale = |desktop| {
            Some(Backup {
                desktop,
                kde_tool: String::new(),
                entries: vec![entry("'none'")],
            })
        };
        let now = vec![entry("'manual'")];
        let gnome = Desktop::Gnome;
        assert_eq!(
            original_values(stale(gnome), gnome, now.clone()),
            vec![entry("'none'")]
        );
        assert_eq!(
            original_values(stale(Desktop::Kde), gnome, now.clone()),
            now
        );
        assert_eq!(original_values(None, gnome, now.clone()), now);
        // a key the old backup never knew is not lost
        let pac = Entry {
            key: "AutoConfigURL".into(),
            ..entry("http://pac.example")
        };
        assert_eq!(
            original_values(stale(gnome), gnome, vec![entry("'manual'"), pac.clone()]),
            vec![entry("'none'"), pac]
        );
    }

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
        #[cfg(windows)]
        {
            assert!(e.contains("$env:http_proxy=\"http://127.0.0.1:1\""));
            assert!(e.contains("$env:ALL_PROXY=\"socks5h://127.0.0.1:2\""));
        }
        #[cfg(not(windows))]
        {
            assert!(e.contains("export http_proxy=http://127.0.0.1:1"));
            assert!(e.contains("export ALL_PROXY=socks5h://127.0.0.1:2"));
        }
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

#[cfg(test)]
mod logon_tests {
    use super::logon_restore_command;
    use std::path::Path;

    #[test]
    fn only_sepehr_programs_are_registered_for_logon() {
        assert_eq!(
            logon_restore_command(Path::new("/Program Files/Sepehr/sepehr.exe")).as_deref(),
            Some("\"/Program Files/Sepehr/sepehr.exe\" recover-proxy")
        );
        assert!(logon_restore_command(Path::new("/x/Sepehr-Desktop.exe")).is_some());
        assert!(logon_restore_command(Path::new("/x/sepehr_core-1a2b.exe")).is_none());
        let long = format!("/{}/sepehr.exe", "d".repeat(260));
        assert!(logon_restore_command(Path::new(&long)).is_none());
    }
}

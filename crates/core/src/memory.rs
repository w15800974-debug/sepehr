//! Per-network memory of what worked (and what failed recently).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A proven tactic is trusted for a week.
pub const PROVEN_SECS: i64 = 7 * 86_400;
/// A failed tactic is demoted for fifteen minutes.
pub const FAILED_SECS: i64 = 15 * 60;
/// Upper bound on remembered networks in `smart-memory.json`.
pub const MAX_NETWORKS: usize = 64;

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub tactic_id: Option<String>,
    pub proven_at: i64,
    pub failures: BTreeMap<String, i64>,
}

impl Entry {
    pub fn proven(&self, now: i64) -> bool {
        self.tactic_id.is_some() && (0..PROVEN_SECS).contains(&now.saturating_sub(self.proven_at))
    }
    pub fn failed(&self, id: &str, now: i64) -> bool {
        self.failures
            .get(id)
            .map(|t| (0..FAILED_SECS).contains(&now.saturating_sub(*t)))
            .unwrap_or(false)
    }

    fn prune_failures(&mut self, now: i64) {
        self.failures
            .retain(|_, ts| (0..FAILED_SECS).contains(&now.saturating_sub(*ts)));
    }

    fn last_activity(&self) -> i64 {
        let fail_max = self.failures.values().copied().max().unwrap_or(i64::MIN);
        if self.tactic_id.is_some() {
            self.proven_at.max(fail_max)
        } else {
            fail_max
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Memory {
    pub networks: BTreeMap<String, Entry>,
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Wipe the smart memory (`memory.json`: proven/failed tactics per network) and,
/// when asked, the WARP identity files so Aether registers a fresh one.
/// Returns what was removed. Must not run while a session is live.
pub fn reset(warp_identity: bool) -> std::io::Result<Vec<String>> {
    let mut done = vec![];
    let m = crate::paths::memory_file();
    if m.exists() {
        std::fs::remove_file(&m)?;
        done.push("memory.json".to_string());
    }
    if warp_identity {
        if let Ok(rd) = std::fs::read_dir(crate::paths::aether_dir()) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "toml").unwrap_or(false) {
                    std::fs::remove_file(&p)?;
                    done.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }
    Ok(done)
}

fn write_private_unique(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        crate::paths::ensure_dir(d)?;
    }
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("memory");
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

impl Memory {
    pub fn load() -> Self {
        let mut m: Self = std::fs::read(crate::paths::memory_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        m.prune(now_secs());
        m
    }

    pub fn prune(&mut self, now: i64) {
        for e in self.networks.values_mut() {
            e.prune_failures(now);
        }
        self.networks
            .retain(|_, e| e.proven(now) || !e.failures.is_empty());
        if self.networks.len() > MAX_NETWORKS {
            let mut order: Vec<(String, i64)> = self
                .networks
                .iter()
                .map(|(k, e)| (k.clone(), e.last_activity()))
                .collect();
            order.sort_by_key(|(_, ts)| *ts);
            let drop_n = self.networks.len().saturating_sub(MAX_NETWORKS);
            for (k, _) in order.into_iter().take(drop_n) {
                self.networks.remove(&k);
            }
        }
    }

    pub fn save(&self) {
        let p = crate::paths::memory_file();
        if let Ok(b) = serde_json::to_vec_pretty(self) {
            let _ = write_private_unique(&p, &b);
        }
    }

    pub fn entry(&self, net: &str) -> Option<&Entry> {
        self.networks.get(net)
    }

    pub fn record_success(&mut self, net: &str, id: &str) {
        let now = now_secs();
        let e = self.networks.entry(net.to_string()).or_default();
        e.tactic_id = Some(id.to_string());
        e.proven_at = now;
        e.failures.remove(id);
        self.prune(now);
    }

    pub fn record_failure(&mut self, net: &str, id: &str) {
        let now = now_secs();
        let e = self.networks.entry(net.to_string()).or_default();
        e.failures.insert(id.to_string(), now);
        if e.tactic_id.as_deref() == Some(id) {
            e.tactic_id = None;
        }
        self.prune(now);
    }
}

static ANDROID_NET_KEY: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Record the active network fingerprint supplied by Android's `ConnectivityManager`.
pub fn set_network_key(key: &str) {
    let clean = key.trim();
    *ANDROID_NET_KEY.write().unwrap_or_else(|e| e.into_inner()) =
        (!clean.is_empty()).then(|| clean.to_string());
}

/// Identify the current network: default route interface + gateway on Linux, or
/// the network key reported by Android's `ConnectivityManager`.
pub fn network_key() -> String {
    #[cfg(target_os = "android")]
    {
        ANDROID_NET_KEY
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| "android".into())
    }
    #[cfg(not(target_os = "android"))]
    {
        if let Some(k) = ANDROID_NET_KEY
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return k;
        }
        let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        if let Some((iface, gw)) = crate::default_gateway_entries(&route).into_iter().next() {
            return format!("{iface}@{gw}");
        }
        "unknown".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_then_failure_demotes() {
        let mut m = Memory::default();
        m.record_success("wlan0@0101A8C0", "masque.h2");
        let now = now_secs();
        assert!(m.entry("wlan0@0101A8C0").unwrap().proven(now));
        m.record_failure("wlan0@0101A8C0", "masque.h2");
        let e = m.entry("wlan0@0101A8C0").unwrap();
        assert!(!e.proven(now));
        assert!(e.failed("masque.h2", now));
        assert!(!e.failed("masque.h2", now + FAILED_SECS + 1));
    }

    #[test]
    fn clock_rollback_invalidates_proven_and_failed() {
        let mut e = Entry {
            tactic_id: Some("masque.h2".into()),
            proven_at: 1_000,
            failures: BTreeMap::new(),
        };
        e.failures.insert("wg".into(), 1_000);
        assert!(e.proven(1_000));
        assert!(e.failed("wg", 1_000));
        assert!(!e.proven(999));
        assert!(!e.failed("wg", 999));
    }

    #[test]
    fn prune_expires_failures_and_caps_networks() {
        let mut m = Memory::default();
        let now = 100_000;
        for i in 0..(MAX_NETWORKS + 10) {
            let mut e = Entry {
                tactic_id: Some("wg".into()),
                proven_at: now - i as i64,
                failures: BTreeMap::new(),
            };
            e.failures.insert("old".into(), now - FAILED_SECS - 1);
            m.networks.insert(format!("net-{i}"), e);
        }
        m.prune(now);
        assert_eq!(m.networks.len(), MAX_NETWORKS);
        assert!(m.networks.contains_key("net-0"));
        assert!(!m
            .networks
            .contains_key(&format!("net-{}", MAX_NETWORKS + 9)));
        assert!(m.networks["net-0"].failures.is_empty());
    }
}

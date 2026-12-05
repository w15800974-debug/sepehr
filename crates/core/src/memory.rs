//! Per-network memory of what worked (and what failed recently).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A proven tactic is trusted for a week.
pub const PROVEN_SECS: i64 = 7 * 86_400;
/// A failed tactic is demoted for fifteen minutes.
pub const FAILED_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub tactic_id: Option<String>,
    pub proven_at: i64,
    pub failures: BTreeMap<String, i64>,
}

impl Entry {
    pub fn proven(&self, now: i64) -> bool {
        self.tactic_id.is_some() && now - self.proven_at < PROVEN_SECS
    }
    pub fn failed(&self, id: &str, now: i64) -> bool {
        self.failures
            .get(id)
            .map(|t| now - *t < FAILED_SECS)
            .unwrap_or(false)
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

impl Memory {
    pub fn load() -> Self {
        std::fs::read(crate::paths::memory_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let p = crate::paths::memory_file();
        if let Some(d) = p.parent() {
            let _ = crate::paths::ensure_dir(d);
        }
        if let Ok(b) = serde_json::to_vec_pretty(self) {
            let tmp = p.with_extension("tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(tmp, p);
            }
        }
    }

    pub fn entry(&self, net: &str) -> Option<&Entry> {
        self.networks.get(net)
    }

    pub fn record_success(&mut self, net: &str, id: &str) {
        let e = self.networks.entry(net.to_string()).or_default();
        e.tactic_id = Some(id.to_string());
        e.proven_at = now_secs();
        e.failures.remove(id);
    }

    pub fn record_failure(&mut self, net: &str, id: &str) {
        let e = self.networks.entry(net.to_string()).or_default();
        e.failures.insert(id.to_string(), now_secs());
        if e.tactic_id.as_deref() == Some(id) {
            e.tactic_id = None;
        }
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
        for line in route.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 2 && f[1] == "00000000" && f[0] != crate::TUN_NAME {
                return format!("{}@{}", f[0], f[2]);
            }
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
}

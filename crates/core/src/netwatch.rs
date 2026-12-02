//! Network-change and wake-from-sleep detection without D-Bus: polls the
//! default route and interface state, and notices wall-clock jumps (a laptop
//! that slept for a while).
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The default route / carrier interface changed.
    NetworkChanged,
    /// The machine slept and woke up.
    Resumed,
}

/// Fingerprint of the physical network: default route + oper state of its interface.
pub fn fingerprint() -> String {
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let mut parts = vec![];
    for line in route.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 2 && f[1] == "00000000" && f[0] != crate::TUN_NAME {
            let state = std::fs::read_to_string(format!("/sys/class/net/{}/operstate", f[0]))
                .unwrap_or_default();
            parts.push(format!("{}@{}:{}", f[0], f[2], state.trim()));
        }
    }
    parts.sort();
    parts.join("|")
}

/// Emit events until the receiver is dropped.
pub async fn watch(tx: tokio::sync::mpsc::Sender<Event>) {
    let mut last_fp = fingerprint();
    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();
    let mut stable_since = Instant::now();
    let mut pending = false;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let wall_gap = SystemTime::now()
            .duration_since(last_wall)
            .unwrap_or_default();
        let mono_gap = last_mono.elapsed();
        last_wall = SystemTime::now();
        last_mono = Instant::now();
        // CLOCK_MONOTONIC stops during suspend on Linux, so wall >> monotonic after a wake.
        if wall_gap > mono_gap + Duration::from_secs(10) {
            if tx.send(Event::Resumed).await.is_err() {
                return;
            }
            last_fp = fingerprint();
            pending = false;
            continue;
        }
        let fp = fingerprint();
        if fp != last_fp {
            last_fp = fp;
            stable_since = Instant::now();
            pending = true;
        } else if pending && stable_since.elapsed() >= Duration::from_secs(3) {
            pending = false;
            if tx.send(Event::NetworkChanged).await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_never_panics() {
        let _ = fingerprint();
    }
}

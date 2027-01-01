//! Network-change and wake-from-sleep detection.
//! * Linux: rtnetlink through `ip monitor`, logind `PrepareForSleep` through `gdbus`,
//!   backed by `/proc/net/route` polling and wall-clock jump detection.
//! * Android: `ConnectivityManager` callbacks pushed via [`notify_network_changed`],
//!   plus wall-clock jump detection for device sleep/wake.
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The default route / carrier interface changed.
    NetworkChanged,
    /// The machine slept and woke up.
    Resumed,
}

static ANDROID_POKE: OnceLock<tokio::sync::broadcast::Sender<()>> = OnceLock::new();

fn android_poke_tx() -> &'static tokio::sync::broadcast::Sender<()> {
    ANDROID_POKE.get_or_init(|| {
        let (tx, _) = tokio::sync::broadcast::channel(16);
        tx
    })
}

/// Signal active session watchers (used on Android from `ConnectivityManager.NetworkCallback`).
pub fn notify_network_changed() {
    let _ = android_poke_tx().send(());
}

/// Fingerprint of the physical network: default route + oper state of its interface.
#[cfg(target_os = "linux")]
pub fn fingerprint() -> String {
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let mut parts: Vec<String> = crate::default_gateway_entries(&route)
        .into_iter()
        .map(|(iface, gw)| {
            let state = std::fs::read_to_string(format!("/sys/class/net/{iface}/operstate"))
                .unwrap_or_default();
            format!("{iface}@{gw}:{}", state.trim())
        })
        .collect();
    parts.sort();
    parts.join("|")
}

#[cfg(windows)]
pub fn fingerprint() -> String {
    crate::winnet::physical_fingerprint()
}

/// A hint from an event source; the fingerprint decides whether it matters.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Poke {
    /// Route / link change reported by the kernel (`ip monitor`).
    Net,
    /// logind says the machine just woke up (`PrepareForSleep false`).
    Resume,
}

/// `ip -4 monitor route link`: ignore empty lines and irrelevant noise (Sepehr TUN, loopback,
/// multicast/broadcast/local/link-local lines).
#[cfg(target_os = "linux")]
fn classify_ip_monitor(_state: &mut bool, line: &str) -> Option<Poke> {
    let t = line.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("local ")
        || lower.starts_with("deleted local ")
        || lower.starts_with("broadcast ")
        || lower.starts_with("deleted broadcast ")
        || lower.starts_with("multicast ")
        || lower.starts_with("deleted multicast ")
        || lower.contains(" table 7777")
        || lower.contains(" dev lo ")
        || lower.ends_with(" dev lo")
        || lower.contains(": lo:")
        || crate::TUN_IFACES.iter().any(|iface| {
            lower.contains(&format!(" dev {iface} "))
                || lower.ends_with(&format!(" dev {iface}"))
                || lower.contains(&format!(": {iface}:"))
                || lower.contains(&format!(": {iface}@"))
        })
        || lower.contains("fe80::")
        || lower.contains("ff00::")
    {
        return None;
    }
    Some(Poke::Net)
}

/// logind's `PrepareForSleep(b)` as `gdbus monitor` prints it; `false` means "woke up".
#[cfg(target_os = "linux")]
fn classify_prepare_for_sleep(_state: &mut bool, line: &str) -> Option<Poke> {
    // `gdbus monitor`: `/org/freedesktop/login1: ….Manager.PrepareForSleep (false,)`
    line.contains("login1.Manager.PrepareForSleep (false")
        .then_some(Poke::Resume)
}

#[cfg(target_os = "linux")]
struct Sources(Vec<tokio::task::JoinHandle<()>>);

#[cfg(target_os = "linux")]
impl Drop for Sources {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

#[cfg(target_os = "linux")]
type Classifier = fn(&mut bool, &str) -> Option<Poke>;

#[cfg(target_os = "linux")]
fn spawn_source(
    cmd: &str,
    args: &[&str],
    tx: tokio::sync::mpsc::UnboundedSender<Poke>,
    classify: Classifier,
) -> Option<tokio::task::JoinHandle<()>> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut child = tokio::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    Some(tokio::spawn(async move {
        let mut lines = BufReader::new(out).lines();
        let mut state = false;
        while let Ok(Some(l)) = lines.next_line().await {
            if let Some(p) = classify(&mut state, &l) {
                if tx.send(p).is_err() {
                    break;
                }
            }
        }
        // the source died: polling (below) keeps working on its own
        let _ = child.wait().await;
    }))
}

/// Emit events until the receiver is dropped.
///
/// Event-driven where the system allows it (rtnetlink via `ip monitor`, logind
/// `PrepareForSleep` via `gdbus`), with the old polling loop always running
/// as a safe fallback (slower when an event source is alive).
#[cfg(target_os = "linux")]
pub async fn watch(tx: tokio::sync::mpsc::Sender<Event>) {
    let (poke_tx, mut poke_rx) = tokio::sync::mpsc::unbounded_channel::<Poke>();
    let mut sources = Sources(vec![]);
    if let Some(h) = spawn_source(
        "ip",
        &["-4", "monitor", "route", "link"],
        poke_tx.clone(),
        classify_ip_monitor,
    ) {
        sources.0.push(h);
    }
    // not `busctl monitor`: that needs root (BecomeMonitor), so the desktop app never saw a resume
    if let Some(h) = spawn_source(
        "gdbus",
        &["monitor", "--system", "--dest", "org.freedesktop.login1"],
        poke_tx.clone(),
        classify_prepare_for_sleep,
    ) {
        sources.0.push(h);
    }
    let poll = if sources.0.is_empty() {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(5)
    };

    let mut emitted_fp = fingerprint();
    let mut last_fp = emitted_fp.clone();
    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();
    let mut stable_since = Instant::now();
    let mut pending = false;
    let mut last_resume: Option<Instant> = None;
    loop {
        let wait = if pending {
            Duration::from_secs(1)
        } else {
            poll
        };
        let mut poke = None;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            p = poke_rx.recv() => { poke = p; }
        }
        let wall_gap = SystemTime::now()
            .duration_since(last_wall)
            .unwrap_or_default();
        let mono_gap = last_mono.elapsed();
        last_wall = SystemTime::now();
        last_mono = Instant::now();
        // CLOCK_MONOTONIC stops during suspend on Linux, so wall >> monotonic after a wake.
        // Use a 30 s margin so small NTP forward adjustments are ignored.
        let slept = wall_gap > mono_gap + Duration::from_secs(30);
        if poke == Some(Poke::Resume) || slept {
            // the clock gap and the logind signal report the same wake-up: reconnect once
            if !slept && last_resume.is_some_and(|t| t.elapsed() < Duration::from_secs(20)) {
                continue;
            }
            last_resume = Some(Instant::now());
            crate::windscribe::reset_reachability_cache();
            if tx.send(Event::Resumed).await.is_err() {
                return;
            }
            emitted_fp = fingerprint();
            last_fp = emitted_fp.clone();
            pending = false;
            continue;
        }
        let fp = fingerprint();
        if fp != last_fp {
            last_fp = fp;
            stable_since = Instant::now();
            // A -> B -> A flap back to the already-emitted fingerprint cancels the pending event.
            pending = last_fp != emitted_fp;
        } else if pending && stable_since.elapsed() >= Duration::from_secs(3) {
            pending = false;
            emitted_fp = last_fp.clone();
            crate::windscribe::reset_reachability_cache();
            if tx.send(Event::NetworkChanged).await.is_err() {
                return;
            }
        }
    }
}

/// Did the machine sleep during a `wait`? On Windows the monotonic clock (QPC) keeps counting
/// through sleep and hibernation, so the wall clock alone running ahead of it never happens.
#[cfg(any(windows, test))]
fn woke_from_sleep(wall_gap: Duration, mono_gap: Duration, wait: Duration) -> bool {
    const SLACK: Duration = Duration::from_secs(30);
    mono_gap > wait + SLACK || wall_gap > mono_gap + SLACK
}

/// Windows network/resume watcher polling physical default route + wall-clock wake jumps.
#[cfg(windows)]
pub async fn watch(tx: tokio::sync::mpsc::Sender<Event>) {
    let mut emitted_fp = fingerprint();
    let mut last_fp = emitted_fp.clone();
    let mut stable_since = Instant::now();
    let mut pending = false;
    loop {
        let wait = if pending {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(3)
        };
        // measured around the sleep only: a slow receiver must not look like a suspend
        let (wall, mono) = (SystemTime::now(), Instant::now());
        tokio::time::sleep(wait).await;
        let wall_gap = SystemTime::now().duration_since(wall).unwrap_or_default();
        if woke_from_sleep(wall_gap, mono.elapsed(), wait) {
            crate::windscribe::reset_reachability_cache();
            if tx.send(Event::Resumed).await.is_err() {
                return;
            }
            emitted_fp = fingerprint();
            last_fp = emitted_fp.clone();
            pending = false;
            continue;
        }
        let fp = fingerprint();
        if fp != last_fp {
            last_fp = fp;
            stable_since = Instant::now();
            pending = last_fp != emitted_fp;
        } else if pending && stable_since.elapsed() >= Duration::from_secs(3) {
            pending = false;
            emitted_fp = last_fp.clone();
            crate::windscribe::reset_reachability_cache();
            if tx.send(Event::NetworkChanged).await.is_err() {
                return;
            }
        }
    }
}

/// Android network/resume watcher driven by `ConnectivityManager` callbacks + sleep detection.
#[cfg(target_os = "android")]
pub async fn watch(tx: tokio::sync::mpsc::Sender<Event>) {
    use tokio::sync::broadcast::error::RecvError;
    let mut rx = android_poke_tx().subscribe();
    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();
    let mut pending_since: Option<Instant> = None;
    loop {
        let wait = if pending_since.is_some() {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(5)
        };
        let mut net_poked = false;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            r = rx.recv() => {
                match r {
                    Ok(()) | Err(RecvError::Lagged(_)) => net_poked = true,
                    Err(RecvError::Closed) => return,
                }
            }
        }
        let wall_gap = SystemTime::now()
            .duration_since(last_wall)
            .unwrap_or_default();
        let mono_gap = last_mono.elapsed();
        last_wall = SystemTime::now();
        last_mono = Instant::now();
        if wall_gap > mono_gap + Duration::from_secs(30) {
            crate::windscribe::reset_reachability_cache();
            if tx.send(Event::Resumed).await.is_err() {
                return;
            }
            pending_since = None;
            continue;
        }
        if net_poked && pending_since.is_none() {
            // Debounce from the first callback in a burst.
            pending_since = Some(Instant::now());
        } else if let Some(since) = pending_since {
            if since.elapsed() >= Duration::from_secs(2) {
                pending_since = None;
                crate::windscribe::reset_reachability_cache();
                if tx.send(Event::NetworkChanged).await.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_never_panics() {
        let _ = fingerprint();
    }

    #[test]
    fn ip_monitor_lines_are_net_pokes() {
        let mut st = false;
        assert_eq!(
            classify_ip_monitor(&mut st, "default via 192.168.1.1 dev wlan0 proto dhcp"),
            Some(Poke::Net)
        );
        assert_eq!(classify_ip_monitor(&mut st, "   "), None);
        assert_eq!(
            classify_ip_monitor(&mut st, "local 127.0.0.1 dev lo table local"),
            None
        );
        assert_eq!(
            classify_ip_monitor(&mut st, "default dev sepehr0 table 7777 scope link"),
            None
        );
        assert_eq!(
            classify_ip_monitor(&mut st, "224.0.0.0/4 dev wlan0"),
            Some(Poke::Net)
        );
        assert_eq!(
            classify_ip_monitor(&mut st, "multicast ff02::1 dev wlan0"),
            None
        );
    }

    #[test]
    fn prepare_for_sleep_false_means_resume() {
        let mut st = false;
        let line = |v: &str| {
            format!(
                "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep ({v},)"
            )
        };
        assert_eq!(
            classify_prepare_for_sleep(&mut st, &line("true")),
            None,
            "going to sleep is not a wake-up"
        );
        assert_eq!(
            classify_prepare_for_sleep(&mut st, &line("false")),
            Some(Poke::Resume)
        );
        assert_eq!(
            classify_prepare_for_sleep(&mut st, "Monitoring signals on org.freedesktop.login1"),
            None
        );
    }

    #[test]
    fn default_gateway_entries_skip_all_sepehr_tun_interfaces() {
        let route = "\
Iface\tDestination\tGateway\tFlags\n\
sepehr0\t00000000\t00000000\t0003\n\
sepehrwg0\t00000000\t00000000\t0003\n\
sepehrike0\t00000000\t00000000\t0003\n\
wlp3s0\t00000000\tE9BD510A\t0003\n\
wlp3s0\t00BD510A\t00000000\t0001\n";
        assert_eq!(
            crate::default_gateway_entries(route),
            vec![("wlp3s0", "E9BD510A")]
        );
    }
}

#[cfg(test)]
mod resume_tests {
    #[test]
    fn resume_is_seen_on_either_clock() {
        let s = std::time::Duration::from_secs;
        assert!(!super::woke_from_sleep(s(3), s(3), s(3)));
        // Windows: both clocks jumped together
        assert!(super::woke_from_sleep(s(3600), s(3600), s(3)));
        // a clock that stops during sleep
        assert!(super::woke_from_sleep(s(3600), s(3), s(3)));
        assert!(!super::woke_from_sleep(s(20), s(20), s(3)));
    }
}

//! Network-change and wake-from-sleep detection.
//! * Linux: rtnetlink through `ip monitor`, logind `PrepareForSleep` through `busctl`,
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
#[cfg(not(target_os = "android"))]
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

/// A hint from an event source; the fingerprint decides whether it matters.
#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Poke {
    /// Route / link change reported by the kernel (`ip monitor`).
    Net,
    /// logind says the machine just woke up (`PrepareForSleep false`).
    Resume,
}

/// `ip -4 monitor route link`: every line is a kernel (rtnetlink) notification.
#[cfg(not(target_os = "android"))]
fn classify_ip_monitor(_state: &mut bool, line: &str) -> Option<Poke> {
    (!line.trim().is_empty()).then_some(Poke::Net)
}

/// `busctl monitor` output for logind's `PrepareForSleep(b)`: the header line
/// names the member, a later line carries `BOOLEAN true|false;`.
#[cfg(not(target_os = "android"))]
fn classify_prepare_for_sleep(awaiting: &mut bool, line: &str) -> Option<Poke> {
    if line.contains("Member=PrepareForSleep") {
        *awaiting = true;
        return None;
    }
    if *awaiting && line.contains("BOOLEAN") {
        *awaiting = false;
        return line.contains("false").then_some(Poke::Resume);
    }
    None
}

/// Aborts the event-source tasks (and, through `kill_on_drop`, their child
/// processes) when the watcher goes away.
#[cfg(not(target_os = "android"))]
struct Sources(Vec<tokio::task::JoinHandle<()>>);

#[cfg(not(target_os = "android"))]
impl Drop for Sources {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

#[cfg(not(target_os = "android"))]
type Classifier = fn(&mut bool, &str) -> Option<Poke>;

#[cfg(not(target_os = "android"))]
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
/// `PrepareForSleep` via `busctl`), with the old polling loop always running
/// as a safe fallback (slower when an event source is alive).
#[cfg(not(target_os = "android"))]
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
    if let Some(h) = spawn_source(
        "busctl",
        &[
            "monitor",
            "--system",
            "--match",
            "type=signal,interface=org.freedesktop.login1.Manager,member=PrepareForSleep",
        ],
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

    let mut last_fp = fingerprint();
    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();
    let mut stable_since = Instant::now();
    let mut pending = false;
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
        if poke == Some(Poke::Resume) || wall_gap > mono_gap + Duration::from_secs(10) {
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

/// Android network/resume watcher driven by `ConnectivityManager` callbacks + sleep detection.
#[cfg(target_os = "android")]
pub async fn watch(tx: tokio::sync::mpsc::Sender<Event>) {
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
                if r.is_ok() {
                    net_poked = true;
                }
            }
        }
        let wall_gap = SystemTime::now()
            .duration_since(last_wall)
            .unwrap_or_default();
        let mono_gap = last_mono.elapsed();
        last_wall = SystemTime::now();
        last_mono = Instant::now();
        if wall_gap > mono_gap + Duration::from_secs(10) {
            if tx.send(Event::Resumed).await.is_err() {
                return;
            }
            pending_since = None;
            continue;
        }
        if net_poked {
            pending_since = Some(Instant::now());
        } else if let Some(since) = pending_since {
            if since.elapsed() >= Duration::from_secs(2) {
                pending_since = None;
                if tx.send(Event::NetworkChanged).await.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(all(test, not(target_os = "android")))]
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
    }

    #[test]
    fn prepare_for_sleep_false_means_resume() {
        let mut st = false;
        let hdr = "\u{2023} Type=signal  Endian=l  Path=/org/freedesktop/login1  Interface=org.freedesktop.login1.Manager  Member=PrepareForSleep";
        assert_eq!(classify_prepare_for_sleep(&mut st, hdr), None);
        assert_eq!(
            classify_prepare_for_sleep(&mut st, "    BOOLEAN true;"),
            None,
            "going to sleep is not a wake-up"
        );
        assert_eq!(classify_prepare_for_sleep(&mut st, hdr), None);
        assert_eq!(
            classify_prepare_for_sleep(&mut st, "    BOOLEAN false;"),
            Some(Poke::Resume)
        );
        assert_eq!(classify_prepare_for_sleep(&mut st, "BOOLEAN false;"), None);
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

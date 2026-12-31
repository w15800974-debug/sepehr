//! Engine output → censorship symptoms, and the readiness record of one
//! engine process.
//!
//! The core binds its SOCKS5 port immediately but only *serves* it once a
//! tunnel is validated (it prints `socks5 server listening on`). A bare TCP
//! connect therefore lies; readiness here means "the engine said it serves"
//! AND "a real SOCKS5 greeting succeeded" (see `engine::wait_ready`).
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const SERVING_MARK: &str = "socks5 server listening on";

/// What Aether 2.5 prints instead when Psiphon alone serves the port.
pub const PSIPHON_SERVING_MARK: &str = "leaves through psiphon";

pub const S_UDP_SILENT: u32 = 1;
pub const S_TLS_RESET: u32 = 1 << 1;
pub const S_SCAN_EMPTY: u32 = 1 << 2;
pub const S_API_BLOCKED: u32 = 1 << 3;
pub const S_IDENTITY: u32 = 1 << 4;
pub const S_ECH: u32 = 1 << 5;
pub const S_TCP_BLOCKED: u32 = 1 << 6;

pub fn names(bits: u32) -> Vec<&'static str> {
    let mut v = vec![];
    for (b, n) in [
        (S_UDP_SILENT, "UDP_SILENT"),
        (S_TLS_RESET, "TLS_RESET"),
        (S_SCAN_EMPTY, "SCAN_EMPTY"),
        (S_API_BLOCKED, "API_BLOCKED"),
        (S_IDENTITY, "IDENTITY_DAMAGED"),
        (S_ECH, "ECH_UNAVAILABLE"),
        (S_TCP_BLOCKED, "TCP_BLOCKED"),
    ] {
        if bits & b != 0 {
            v.push(n);
        }
    }
    v
}

/// Symptom bits found in one engine output line.
pub fn signals_of(line: &str) -> u32 {
    let l = line.to_ascii_lowercase();
    let has = |n: &str| l.contains(n);
    let mut bits = 0;
    let recovered = has("provisioning a fresh identity");
    if !recovered
        && (has("valid utf-8")
            || has("config parse")
            || has("damaged file was moved")
            || has("fresh identity can be provisioned"))
    {
        bits |= S_IDENTITY;
    }
    if has("ech is on but") || has("no ech key") {
        bits |= S_ECH;
    }
    if has("could not reach the account api")
        || ((has("register") || has("enrol") || has("provision"))
            && (has("failed") || has("error")))
        || (has("api.cloudflareclient.com") && (has("timed out") || has("error") || has("refused")))
    {
        bits |= S_API_BLOCKED;
    }
    if has("scan deadline reached with no")
        || (has("no usable") && has("found"))
        || has("found no data-plane endpoint")
    {
        bits |= S_SCAN_EMPTY;
    }
    let tls_http_ctx = has("tls")
        || has("ssl")
        || has("http")
        || has("h2")
        || has("handshake")
        || has("reset")
        || has("clienthello");
    if has("connection reset")
        || has("reset by peer")
        || (tls_http_ctx && (has("broken pipe") || has("unexpected eof")))
        || (has("tls") && (has("alert") || has("handshake failure") || has("handshake eof")))
        || (has("handshake") && has("reset"))
    {
        bits |= S_TLS_RESET;
    }
    if (has("handshake") && (has("timed out") || has("timeout")))
        || has("idle timeout")
        || (has("no response")
            && (has("udp") || has("quic") || has("wireguard") || has("endpoint")))
    {
        bits |= S_UDP_SILENT;
    }
    if has("network is unreachable")
        || has("connection refused")
        || (has("tcp") && has("connect") && (has("timed out") || has("timeout")))
    {
        bits |= S_TCP_BLOCKED;
    }
    bits
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
        .max(1)
}

/// Readiness of one engine process. A fresh one per start, so a late line of
/// an older process can never mark a newer one as ready.
#[derive(Debug, Default)]
pub struct Readiness {
    serving_at_ms: AtomicU64,
    fatal: Mutex<Option<String>>,
    signals: AtomicU32,
}

fn is_fatal_line(t: &str) -> bool {
    t.starts_with("Error:")
        || t.contains("] Error:")
        || t.starts_with("ERROR:")
        || t.starts_with("ERROR ")
        || t.contains(" ERROR ")
        || t.contains(" ERROR:")
        || t.contains("[ERROR]")
        || t.contains("] ERROR ")
        || t.contains("panicked at")
}

impl Readiness {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Fed with **every** engine output line.
    pub fn ingest(&self, line: &str) {
        if line.contains(SERVING_MARK) || line.contains(PSIPHON_SERVING_MARK) {
            let _ = self.serving_at_ms.compare_exchange(
                0,
                now_ms(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        let bits = signals_of(line);
        if bits != 0 {
            self.signals.fetch_or(bits, Ordering::SeqCst);
        }
        let t = line.trim();
        if is_fatal_line(t) {
            let mut g = self.fatal.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                *g = Some(t.chars().take(400).collect());
            }
        }
    }

    pub fn is_serving(&self) -> bool {
        self.serving_at_ms.load(Ordering::SeqCst) != 0
    }
    pub fn serving_since_ms(&self) -> u64 {
        self.serving_at_ms.load(Ordering::SeqCst)
    }
    pub fn fatal_line(&self) -> Option<String> {
        self.fatal.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn signals(&self) -> u32 {
        self.signals.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_death_is_identity() {
        let b = signals_of("Error: Io(Error { kind: InvalidData, message: \"stream did not contain valid UTF-8\" })");
        assert!(b & S_IDENTITY != 0);
    }

    #[test]
    fn fresh_identity_is_not_a_symptom() {
        assert_eq!(
            signals_of("[*] provisioning a fresh identity (valid utf-8 check)"),
            0
        );
    }

    #[test]
    fn tls_reset_and_udp_silent() {
        assert!(
            signals_of("[h2] tls handshake failure: connection reset by peer") & S_TLS_RESET != 0
        );
        assert!(signals_of("quic handshake timed out") & S_UDP_SILENT != 0);
        assert!(signals_of("network is unreachable") & S_TCP_BLOCKED != 0);
        assert!(signals_of("scan deadline reached with no endpoint") & S_SCAN_EMPTY != 0);
        assert!(signals_of("could not reach the account api") & S_API_BLOCKED != 0);
    }

    #[test]
    fn serving_mark_flips_once() {
        let r = Readiness::new();
        assert!(!r.is_serving());
        r.ingest("[+] socks5 server listening on 127.0.0.1:1819");
        assert!(r.is_serving());
        let t = r.serving_since_ms();
        r.ingest("[+] socks5 server listening on 127.0.0.1:1819");
        assert_eq!(t, r.serving_since_ms());
    }

    #[test]
    fn fatal_line_captured() {
        let r = Readiness::new();
        r.ingest("Error: boom");
        assert_eq!(r.fatal_line().as_deref(), Some("Error: boom"));

        let r2 = Readiness::new();
        r2.ingest("2026-12-20T12:00:00Z ERROR aether: bind failed");
        assert!(r2.fatal_line().is_some());

        let r3 = Readiness::new();
        r3.ingest("thread 'main' panicked at src/main.rs:10:5:");
        assert!(r3.fatal_line().is_some());
    }

    #[test]
    fn generic_broken_pipe_or_eof_does_not_trigger_tls_reset() {
        assert_eq!(
            signals_of("stdout write failed: broken pipe") & S_TLS_RESET,
            0
        );
        assert_eq!(signals_of("unexpected eof reading config") & S_TLS_RESET, 0);
        assert!(signals_of("tls: unexpected eof during handshake") & S_TLS_RESET != 0);
        assert!(signals_of("[h2] broken pipe on stream") & S_TLS_RESET != 0);
    }
}

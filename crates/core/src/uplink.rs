//! Adaptive uplink controller (anti-bufferbloat).
//!
//! Saturating a slow uplink fills the carrier's queue; every other flow then
//! sees seconds of latency. The controller watches the RTT of a lightweight
//! probe: when the RTT rises well above its clean baseline *while upload is
//! loaded*, the allowed upload rate is cut (multiplicative); when the queue
//! is calm it creeps back up (+1 %/tick) and opens fully once it is fast.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MIN_RATE: f64 = 12.0 * 1024.0;
pub const OPEN_RATE: f64 = 6.0 * 1024.0 * 1024.0;
/// Upload below this is not "load" — no limiting is engaged.
pub const ENGAGE: f64 = 16.0 * 1024.0;

#[derive(Debug, Clone)]
pub struct RateController {
    /// bytes/s; `INFINITY` = unlimited.
    pub rate: f64,
    pub baseline: f64,
    pub last_rtt: f64,
    pub jitter: f64,
    pub cuts: u64,
    prev: f64,
    hold: u64,
}

impl Default for RateController {
    fn default() -> Self {
        Self {
            rate: f64::INFINITY,
            baseline: f64::NAN,
            last_rtt: f64::NAN,
            jitter: 0.0,
            cuts: 0,
            prev: f64::NAN,
            hold: 0,
        }
    }
}

impl RateController {
    /// Tolerated queueing delay above baseline (ms).
    pub fn target(&self) -> f64 {
        let base = if self.baseline.is_nan() {
            0.0
        } else {
            self.baseline
        };
        (base * 0.25).max(40.0).max(2.0 * self.jitter).min(250.0)
    }

    pub fn limited(&self) -> bool {
        self.rate.is_finite()
    }

    pub fn loaded(&self, bps: f64) -> bool {
        bps >= if self.limited() {
            self.rate * 0.6
        } else {
            ENGAGE
        }
    }

    /// Called every second with the current upload speed.
    pub fn tick(&mut self, bps: f64) {
        if self.limited() && !self.loaded(bps) {
            self.rate *= 1.01;
            if self.rate >= OPEN_RATE {
                self.rate = f64::INFINITY;
            }
        }
    }

    /// Feed one RTT sample (ms) with the upload speed measured at that time.
    pub fn sample(&mut self, now_ms: u64, rtt: f64, bps: f64) {
        if !rtt.is_finite() || rtt < 0.0 || !bps.is_finite() || bps < 0.0 {
            return;
        }
        self.last_rtt = rtt;
        let loaded = self.loaded(bps);
        if !loaded || self.baseline.is_nan() || rtt - self.baseline < self.target() {
            if self.prev.is_finite() {
                let step = (rtt - self.prev).abs();
                self.jitter = if self.jitter == 0.0 {
                    step
                } else {
                    self.jitter * 0.9 + step * 0.1
                };
            }
            self.prev = rtt;
            self.baseline = if self.baseline.is_nan() {
                rtt
            } else {
                self.baseline.min(rtt)
            };
        }
        let queue = rtt - self.baseline;
        if loaded && queue > self.target() && now_ms >= self.hold {
            let cur = if self.limited() { self.rate } else { bps };
            self.rate = (cur * 0.7).max(MIN_RATE);
            self.cuts += 1;
            // do not cut again until the previous cut had time to drain the queue
            self.hold = now_ms + 1_500;
        }
    }
}

/// Shared limiter used by the bridge's client→server copy loops.
#[derive(Debug)]
pub struct Uplink {
    /// f64 bits of the current rate (bytes/s); `INFINITY` = open.
    rate_bits: AtomicU64,
    pub sent: AtomicU64,
}

impl Default for Uplink {
    fn default() -> Self {
        Self {
            rate_bits: AtomicU64::new(f64::INFINITY.to_bits()),
            sent: AtomicU64::new(0),
        }
    }
}

impl Uplink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn set_rate(&self, r: f64) {
        self.rate_bits.store(r.to_bits(), Ordering::Relaxed);
    }
    pub fn rate(&self) -> f64 {
        f64::from_bits(self.rate_bits.load(Ordering::Relaxed))
    }
    pub fn account(&self, n: usize) {
        self.sent.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Delay needed so that `n` bytes respect the current rate.
    pub fn delay_for(&self, n: usize) -> Duration {
        let r = self.rate();
        if !r.is_finite() || r <= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(n as f64 / r)
    }
}

/// Background task: samples the probe RTT and steers the limiter.
pub async fn run_controller<F, Fut>(
    uplink: Arc<Uplink>,
    mut probe: F,
    stop: tokio::sync::watch::Receiver<bool>,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<f64>>,
{
    let start = Instant::now();
    let mut ctl = RateController::default();
    let mut last_sent = 0u64;
    let mut ticks = 0u64;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        if *stop.borrow() {
            return;
        }
        let sent = uplink.sent.load(Ordering::Relaxed);
        let bps = (sent - last_sent) as f64;
        last_sent = sent;
        ctl.tick(bps);
        ticks += 1;
        // probe only while upload is loaded (that is when bufferbloat shows) and every 5 s for the baseline
        if ctl.loaded(bps) || ticks % crate::probe_period(bps) == 1 {
            if let Some(rtt) = probe().await {
                ctl.sample(start.elapsed().as_millis() as u64, rtt, bps);
            }
        }
        uplink.set_rate(ctl.rate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bufferbloat_cuts_rate() {
        let mut c = RateController::default();
        let mut t = 0;
        // clean baseline under no load
        for _ in 0..5 {
            t += 1000;
            c.sample(t, 100.0, 0.0);
        }
        assert!(!c.limited());
        // upload saturates and RTT balloons
        t += 1000;
        c.sample(t, 900.0, 2.0 * 1024.0 * 1024.0);
        assert!(c.limited());
        assert!(c.rate < 2.0 * 1024.0 * 1024.0);
        assert_eq!(c.cuts, 1);
    }

    #[test]
    fn quiet_link_recovers_to_open() {
        let mut c = RateController {
            rate: 5.0 * 1024.0 * 1024.0,
            ..Default::default()
        };
        for _ in 0..200 {
            c.tick(0.0);
        }
        assert!(!c.limited());
    }

    #[test]
    fn small_uploads_never_engage() {
        let mut c = RateController::default();
        for i in 0..20 {
            c.sample(i * 1000, if i % 2 == 0 { 100.0 } else { 800.0 }, 1000.0);
        }
        assert!(!c.limited());
    }

    #[test]
    fn limiter_delay() {
        let u = Uplink::new();
        assert_eq!(u.delay_for(1000), Duration::ZERO);
        u.set_rate(1000.0);
        assert!(u.delay_for(500) >= Duration::from_millis(499));
    }
}

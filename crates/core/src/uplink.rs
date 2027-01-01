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
    calm_ticks: u32,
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
            calm_ticks: 0,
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

    /// Called periodically with the current upload speed (bytes/s).
    /// Also periodically probes upward when stuck near `MIN_RATE` or while RTT
    /// stays calm under load, avoiding permanent starvation at `MIN_RATE`.
    pub fn tick(&mut self, bps: f64) {
        if !self.limited() {
            self.calm_ticks = 0;
            return;
        }
        if !self.loaded(bps) {
            self.calm_ticks = 0;
            self.rate *= 1.01;
            if self.rate >= OPEN_RATE {
                self.rate = f64::INFINITY;
            }
            return;
        }
        let rtt_calm = self.last_rtt.is_finite()
            && self.baseline.is_finite()
            && self.last_rtt - self.baseline < self.target() * 0.75;
        if rtt_calm || self.rate <= MIN_RATE * 1.05 {
            self.calm_ticks = self.calm_ticks.saturating_add(1);
            if self.calm_ticks >= 5 {
                self.calm_ticks = 0;
                self.rate *= 1.10;
                if self.rate >= OPEN_RATE {
                    self.rate = f64::INFINITY;
                }
            }
        } else {
            self.calm_ticks = 0;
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
            self.calm_ticks = 0;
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
    /// Shared pacing epoch and next allowed send offset (ns), so concurrent
    /// uploads share one aggregate rate limit.
    epoch: Instant,
    next_send_ns: AtomicU64,
    /// Incremented by [`Self::reset_baseline`] so the controller clears stale state.
    reset_gen: AtomicU64,
}

impl Default for Uplink {
    fn default() -> Self {
        Self {
            rate_bits: AtomicU64::new(f64::INFINITY.to_bits()),
            sent: AtomicU64::new(0),
            epoch: Instant::now(),
            next_send_ns: AtomicU64::new(0),
            reset_gen: AtomicU64::new(0),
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

    /// Clear learned baseline/jitter/rate and pacing backlog (used on hot-switches).
    pub fn reset_baseline(&self) {
        self.reset_gen.fetch_add(1, Ordering::Relaxed);
        self.set_rate(f64::INFINITY);
        self.next_send_ns.store(0, Ordering::Relaxed);
    }

    /// Reserve the next aggregate pacing slot for `n` bytes and return how long
    /// this caller must wait so N concurrent uploads obey `self.rate()`.
    pub fn delay_for(&self, n: usize) -> Duration {
        let r = self.rate();
        if !r.is_finite() || r <= 0.0 || n == 0 {
            return Duration::ZERO;
        }
        const MAX_QUEUE_NS: u64 = 10_000_000_000;
        let slot_ns = ((n as f64 / r) * 1_000_000_000.0)
            .ceil()
            .min(MAX_QUEUE_NS as f64) as u64;
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        loop {
            let cur = self.next_send_ns.load(Ordering::Relaxed);
            let base = cur.max(now_ns);
            let target = base
                .saturating_add(slot_ns)
                .min(now_ns.saturating_add(MAX_QUEUE_NS));
            if self
                .next_send_ns
                .compare_exchange_weak(cur, target, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Duration::from_nanos(target.saturating_sub(now_ns));
            }
        }
    }
}

/// Background task: samples the probe RTT and steers the limiter.
pub async fn run_controller<F, Fut>(
    uplink: Arc<Uplink>,
    mut probe: F,
    mut stop: tokio::sync::watch::Receiver<bool>,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<f64>>,
{
    let start = Instant::now();
    let mut last_tick = start;
    let mut seen_gen = uplink.reset_gen.load(Ordering::Relaxed);
    let mut ctl = RateController::default();
    let mut last_sent = uplink.sent.load(Ordering::Relaxed);
    let mut ticks = 0u64;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        if *stop.borrow() {
            return;
        }
        tokio::select! {
            r = stop.changed() => {
                // a dropped sender (a connect that failed half-way) is a stop too: `changed()`
                // then fails at once, forever, and would spin a whole CPU core
                if r.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            _ = tick.tick() => {}
        }
        if *stop.borrow() {
            return;
        }
        let cur_gen = uplink.reset_gen.load(Ordering::Relaxed);
        if cur_gen != seen_gen {
            seen_gen = cur_gen;
            ctl = RateController::default();
            last_sent = uplink.sent.load(Ordering::Relaxed);
            last_tick = Instant::now();
            continue;
        }
        let now = Instant::now();
        let elapsed_s = now.duration_since(last_tick).as_secs_f64().max(0.05);
        last_tick = now;
        let sent = uplink.sent.load(Ordering::Relaxed);
        let bps = sent.saturating_sub(last_sent) as f64 / elapsed_s;
        last_sent = sent;
        ctl.tick(bps);
        ticks += 1;
        // probe only while upload is loaded (that is when bufferbloat shows) and every 5 s for the baseline
        if ctl.loaded(bps) || ticks % crate::probe_period(bps) == 1 {
            let rtt = tokio::select! {
                r = stop.changed() => {
                    if r.is_err() || *stop.borrow() {
                        return;
                    }
                    None
                }
                r = probe() => r,
            };
            if let Some(rtt) = rtt {
                ctl.sample(start.elapsed().as_millis() as u64, rtt, bps);
            }
        }
        if uplink.reset_gen.load(Ordering::Relaxed) == seen_gen {
            uplink.set_rate(ctl.rate);
        }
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
        let d1 = u.delay_for(500);
        let d2 = u.delay_for(500);
        assert!(d1 >= Duration::from_millis(499), "{d1:?}");
        assert!(
            d2 >= d1 + Duration::from_millis(490),
            "aggregate pacing: {d1:?} vs {d2:?}"
        );
        u.reset_baseline();
        assert!(!u.rate().is_finite());
        assert_eq!(u.delay_for(500), Duration::ZERO);
    }

    #[test]
    fn min_rate_trap_recovers_periodically() {
        let mut c = RateController {
            rate: MIN_RATE,
            baseline: 100.0,
            last_rtt: 105.0,
            ..Default::default()
        };
        let loaded_bps = MIN_RATE * 0.8;
        assert!(c.loaded(loaded_bps));
        for _ in 0..5 {
            c.tick(loaded_bps);
        }
        assert!(
            c.rate > MIN_RATE,
            "rate must probe above MIN_RATE: {}",
            c.rate
        );
    }

    #[tokio::test]
    async fn controller_exits_promptly_while_probe_is_pending() {
        let u = Uplink::new();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let h = tokio::spawn(run_controller(
            u,
            || async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Some(100.0)
            },
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t0 = Instant::now();
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .expect("controller must stop without waiting for probe")
            .unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn controller_exits_when_the_stop_sender_is_dropped() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let h = tokio::spawn(run_controller(Uplink::new(), || async { None }, rx));
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(tx);
        tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .expect("no sender left: the controller must end, not spin")
            .unwrap();
    }
}

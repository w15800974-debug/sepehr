//! Coordinated Rust <-> Kotlin `VpnService` TUN lifecycle bridge.
//!
//! Avoids JVM thread attachment callbacks by letting `SepehrVpnService` poll/block on
//! `await_event` in an IO thread and respond with `attach_tun_fd` / `ack_down`.
use crate::hev::HevRunner;
use anyhow::{anyhow, Result};
use sepehr_core::SHIM_PORT;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "android")]
use std::sync::Arc;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunEvent {
    Up(u32),
    Down,
    Exit,
}

impl TunEvent {
    pub fn wire_string(&self) -> String {
        match self {
            TunEvent::Up(mtu) => format!("up:{mtu}"),
            TunEvent::Down => "down".into(),
            TunEvent::Exit => "exit".into(),
        }
    }
}

pub struct TunCoordinator {
    native_lib_dir: Mutex<Option<PathBuf>>,
    queue: Mutex<VecDeque<TunEvent>>,
    queue_cv: Condvar,
    up_result: Mutex<Option<Result<(), String>>>,
    up_cv: Condvar,
    down_done: Mutex<bool>,
    down_cv: Condvar,
    hev: Mutex<HevRunner>,
    alive: AtomicBool,
    cancelled: AtomicBool,
}

impl Default for TunCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl TunCoordinator {
    pub fn new() -> Self {
        Self {
            native_lib_dir: Mutex::new(None),
            queue: Mutex::new(VecDeque::new()),
            queue_cv: Condvar::new(),
            up_result: Mutex::new(None),
            up_cv: Condvar::new(),
            down_done: Mutex::new(false),
            down_cv: Condvar::new(),
            hev: Mutex::new(HevRunner::new()),
            alive: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        }
    }

    pub fn set_native_lib_dir(&self, dir: PathBuf) {
        *self
            .native_lib_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(dir);
    }

    fn push_event(&self, ev: TunEvent) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(ev);
        self.queue_cv.notify_all();
    }

    pub fn clear_events(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.cancelled.store(false, Ordering::SeqCst);
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *self.up_result.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.down_done.lock().unwrap_or_else(|e| e.into_inner()) = false;
    }

    fn wake_waiters_and_clear_queue(&self, up_err: &str, push_exit: bool) {
        {
            let mut up = self.up_result.lock().unwrap_or_else(|e| e.into_inner());
            if up.is_none() {
                *up = Some(Err(up_err.to_string()));
            }
            self.up_cv.notify_all();
        }
        {
            *self.down_done.lock().unwrap_or_else(|e| e.into_inner()) = true;
            self.down_cv.notify_all();
        }
        {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.clear();
            if push_exit {
                q.push_back(TunEvent::Exit);
            }
            self.queue_cv.notify_all();
        }
    }

    /// Blocks up to `timeout` waiting for the next TUN lifecycle command for `SepehrVpnService`.
    pub fn await_event(&self, timeout: Duration) -> Option<TunEvent> {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.is_empty() {
            let (guard, _) = self
                .queue_cv
                .wait_timeout(q, timeout)
                .unwrap_or_else(|e| e.into_inner());
            q = guard;
        }
        q.pop_front()
    }

    /// Request Kotlin `VpnService.Builder.establish()` and launch `hev-socks5-tunnel`.
    pub fn request_up(&self, mtu: u32) -> Result<()> {
        {
            let mut up = self.up_result.lock().unwrap_or_else(|e| e.into_inner());
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(anyhow!("TUN session stopped"));
            }
            *up = None;
            // pushed under the lock: a concurrent exit clears the queue only after this
            self.push_event(TunEvent::Up(mtu));
        }
        let mut guard = self.up_result.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while guard.is_none() {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(anyhow!("TUN session stopped"));
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(anyhow!("timed out waiting for Android VpnService TUN"));
            }
            let (g, _) = self
                .up_cv
                .wait_timeout(guard, left)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
        match guard.take() {
            Some(Ok(())) => {
                self.alive.store(true, Ordering::SeqCst);
                Ok(())
            }
            Some(Err(e)) => Err(anyhow!(e)),
            None => Err(anyhow!("TUN wait interrupted")),
        }
    }

    /// Called by Kotlin after `establish()` yields `tun_fd` (`< 0` signals permission/setup failure).
    pub fn attach_tun_fd(&self, mtu: u32, tun_fd: i32, err_msg: &str) -> Result<()> {
        let res = if self.cancelled.load(Ordering::SeqCst) {
            Err("TUN session stopped".to_string())
        } else if tun_fd < 0 {
            Err(if err_msg.is_empty() {
                "VpnService.Builder.establish() returned null".to_string()
            } else {
                err_msg.to_string()
            })
        } else {
            let dir = self
                .native_lib_dir
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let mut hev = self.hev.lock().unwrap_or_else(|e| e.into_inner());
            // `signal_exit` sets the flag before it takes this lock, and `signal_exit_fast`
            // only tries the lock: check on both sides of the start, or the relay outlives it.
            if self.cancelled.load(Ordering::SeqCst) {
                Err("TUN session stopped".to_string())
            } else {
                let started = hev
                    .start(dir.as_ref(), mtu, SHIM_PORT, tun_fd)
                    .map_err(|e| format!("{e:#}"));
                if self.cancelled.load(Ordering::SeqCst) {
                    hev.stop();
                    Err("TUN session stopped".to_string())
                } else {
                    started
                }
            }
        };
        let out = res.clone().map_err(|e| anyhow!(e));
        *self.up_result.lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
        self.up_cv.notify_all();
        out
    }

    /// Stop `hev-socks5-tunnel` and ask Kotlin to close `ParcelFileDescriptor`.
    pub fn request_down(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.hev.lock().unwrap_or_else(|e| e.into_inner()).stop();
        if self.cancelled.load(Ordering::SeqCst) {
            return;
        }
        *self.down_done.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.push_event(TunEvent::Down);
        let mut guard = self.down_done.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !*guard {
            if self.cancelled.load(Ordering::SeqCst) {
                break;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let (g, _) = self
                .down_cv
                .wait_timeout(guard, left)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    /// Stop the relay only: the `VpnService` interface stays up and swallows all traffic until
    /// the next `request_up` replaces it.
    pub fn hold(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.hev.lock().unwrap_or_else(|e| e.into_inner()).stop();
    }

    pub fn ack_down(&self) {
        *self.down_done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.down_cv.notify_all();
    }

    /// Wake all pending `request_up`/`request_down` waiters and drop queued events
    /// without pushing a stale `Exit` (used during restart before stopping the old session).
    pub fn cancel_pending(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake_waiters_and_clear_queue("TUN session stopped", false);
        self.hev.lock().unwrap_or_else(|e| e.into_inner()).stop();
    }

    pub fn signal_exit(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake_waiters_and_clear_queue("TUN session stopped", true);
        self.hev.lock().unwrap_or_else(|e| e.into_inner()).stop();
    }

    /// Non-blocking exit signal for Android UI/Binder callbacks (`onRevoke`, `onDestroy`).
    pub fn signal_exit_fast(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake_waiters_and_clear_queue("TUN session stopped", true);
        if let Ok(hev) = self.hev.try_lock() {
            hev.request_quit();
        }
    }

    pub fn mark_revoked(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.cancelled.store(true, Ordering::SeqCst);
        *self.up_result.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Err("VPN permission was revoked".to_string()));
        self.up_cv.notify_all();
        self.wake_waiters_and_clear_queue("VPN permission was revoked", false);
        self.hev.lock().unwrap_or_else(|e| e.into_inner()).stop();
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
            && self
                .hev
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_running()
    }
}

#[cfg(target_os = "android")]
pub struct AndroidTunAdapter {
    pub coord: Arc<TunCoordinator>,
}

#[cfg(target_os = "android")]
impl sepehr_core::session::AndroidTun for AndroidTunAdapter {
    fn start(&self, mtu: u32) -> Result<()> {
        tokio::task::block_in_place(|| self.coord.request_up(mtu))
    }

    fn stop(&self) {
        tokio::task::block_in_place(|| self.coord.request_down());
    }

    fn hold(&self) {
        tokio::task::block_in_place(|| self.coord.hold());
    }

    fn is_alive(&self) -> bool {
        self.coord.is_alive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn coordinator_up_and_down_handshake() {
        let coord = Arc::new(TunCoordinator::new());
        let c2 = coord.clone();
        let h = std::thread::spawn(move || {
            let ev = c2.await_event(Duration::from_secs(2)).unwrap();
            assert_eq!(ev, TunEvent::Up(1280));
            assert_eq!(ev.wire_string(), "up:1280");
            c2.attach_tun_fd(1280, 99, "").unwrap();
        });
        coord.request_up(1280).unwrap();
        h.join().unwrap();
        assert!(coord.is_alive());

        let c3 = coord.clone();
        let h2 = std::thread::spawn(move || {
            let ev = c3.await_event(Duration::from_secs(2)).unwrap();
            assert_eq!(ev, TunEvent::Down);
            c3.ack_down();
        });
        coord.request_down();
        h2.join().unwrap();
        assert!(!coord.is_alive());
    }

    #[test]
    fn signal_exit_unblocks_pending_up_and_clears_stale_events() {
        let coord = Arc::new(TunCoordinator::new());
        let c2 = coord.clone();
        let waiter = std::thread::spawn(move || c2.request_up(1280));
        assert_eq!(
            coord.await_event(Duration::from_secs(2)),
            Some(TunEvent::Up(1280))
        );
        coord.signal_exit();
        assert!(waiter.join().unwrap().is_err());
        assert_eq!(
            coord.await_event(Duration::from_millis(200)),
            Some(TunEvent::Exit)
        );
    }

    #[test]
    fn cancel_pending_unblocks_up_without_pushing_exit() {
        let coord = Arc::new(TunCoordinator::new());
        let c2 = coord.clone();
        let waiter = std::thread::spawn(move || c2.request_up(1280));
        assert_eq!(
            coord.await_event(Duration::from_secs(2)),
            Some(TunEvent::Up(1280))
        );
        coord.cancel_pending();
        assert!(waiter.join().unwrap().is_err());
        assert!(coord.await_event(Duration::from_millis(100)).is_none());
        coord.clear_events();
        let c3 = coord.clone();
        let waiter2 = std::thread::spawn(move || c3.request_up(1280));
        assert_eq!(
            coord.await_event(Duration::from_secs(2)),
            Some(TunEvent::Up(1280))
        );
        coord.attach_tun_fd(1280, 99, "").unwrap();
        waiter2.join().unwrap().unwrap();
    }
}

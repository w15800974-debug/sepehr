//! Dynamic loader and runner for `libhev_socks5_tunnel.so` on Android.
//!
//! Android 10+ enforces W^X (`noexec`) on app data directories, so `hev-socks5-tunnel`
//! is packaged as a shared library inside `jniLibs/<abi>/libhev_socks5_tunnel.so`
//! and invoked in-process with the `tun_fd` granted by `VpnService.Builder.establish()`.
#[cfg(target_os = "android")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
#[cfg(target_os = "android")]
use std::sync::Condvar;
#[cfg(target_os = "android")]
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
#[cfg(any(target_os = "android", test))]
use std::time::Duration;
#[cfg(target_os = "android")]
use std::time::Instant;

#[cfg(target_os = "android")]
const HEV_INIT: u8 = 0;
#[cfg(target_os = "android")]
const HEV_RUNNING: u8 = 1;
const HEV_STOPPED: u8 = 2;

/// `hev_socks5_tunnel_quit` called while no tunnel runs (hev-socks5-tunnel 2.20.0) is latched
/// and makes the *next* run return at once with success. Such a run is started a second time;
/// the latch is consumed by the first one.
#[cfg(any(target_os = "android", test))]
fn is_stale_quit_exit(rc: i32, still_wanted: bool, ran_for: Duration, attempt: u32) -> bool {
    rc == 0 && still_wanted && attempt == 1 && ran_for < Duration::from_millis(500)
}

/// Build the `hev-socks5-tunnel` YAML configuration pointing at `127.0.0.1:<port>`.
/// `tunnel.ipv6` is intentionally omitted: Android `VpnService` routes `::/0` into `tun_fd`
/// as an IPv6 sinkhole while `tunshim` suppresses `AAAA` queries, preventing IPv6 leaks.
pub fn build_hev_yaml(mtu: u32, socks_port: u16) -> String {
    format!(
        "tunnel:\n  name: tun0\n  mtu: {mtu}\n  multi-queue: false\n  ipv4: 198.18.0.1\nsocks5:\n  port: {socks_port}\n  address: 127.0.0.1\n  udp: 'udp'\nmisc:\n  task-stack-size: 24576\n  tcp-buffer-size: 65536\n  connect-timeout: 8000\n  read-write-timeout: 60000\n  log-file: stderr\n  log-level: warn\n"
    )
}

#[cfg(target_os = "android")]
type FnMainFromStr = unsafe extern "C" fn(
    *const std::ffi::c_uchar,
    std::ffi::c_uint,
    std::ffi::c_int,
) -> std::ffi::c_int;
#[cfg(target_os = "android")]
type FnQuit = unsafe extern "C" fn();

#[cfg(target_os = "android")]
struct HevApi {
    main_fn: FnMainFromStr,
    quit_fn: FnQuit,
}

// SAFETY: Resolved once from `libhev_socks5_tunnel.so`, which stays resident for the process lifetime.
#[cfg(target_os = "android")]
unsafe impl Send for HevApi {}
#[cfg(target_os = "android")]
unsafe impl Sync for HevApi {}

#[cfg(target_os = "android")]
static HEV_API: OnceLock<HevApi> = OnceLock::new();

#[cfg(target_os = "android")]
fn load_hev_api(native_lib_dir: Option<&Path>) -> anyhow::Result<&'static HevApi> {
    use anyhow::anyhow;
    use std::ffi::{CStr, CString};

    if let Some(api) = HEV_API.get() {
        return Ok(api);
    }

    let mut candidates = Vec::new();
    if let Some(dir) = native_lib_dir {
        candidates.push(dir.join("libhev_socks5_tunnel.so"));
        candidates.push(dir.join("libhev-socks5-tunnel.so"));
    }
    candidates.push(PathBuf::from("libhev_socks5_tunnel.so"));
    candidates.push(PathBuf::from("libhev-socks5-tunnel.so"));

    let mut handle = std::ptr::null_mut();
    let mut last_err = String::new();
    for p in &candidates {
        let Ok(cp) = CString::new(p.to_string_lossy().as_bytes()) else {
            continue;
        };
        // SAFETY: valid NUL-terminated path string; RTLD_NOW resolves symbols at load time.
        let h = unsafe { libc::dlopen(cp.as_ptr(), libc::RTLD_NOW) };
        if !h.is_null() {
            handle = h;
            break;
        }
        // SAFETY: `dlerror` returns null or a static thread-local NUL-terminated error string.
        let err_ptr = unsafe { libc::dlerror() };
        if !err_ptr.is_null() {
            last_err = unsafe { CStr::from_ptr(err_ptr) }
                .to_string_lossy()
                .into_owned();
        }
    }
    if handle.is_null() {
        return Err(anyhow!(
            "failed to load libhev_socks5_tunnel.so from {:?}: {}",
            native_lib_dir,
            if last_err.is_empty() {
                "unknown error"
            } else {
                &last_err
            }
        ));
    }

    let sym_main = CString::new("hev_socks5_tunnel_main_from_str")
        .map_err(|e| anyhow!("invalid symbol name: {e}"))?;
    let sym_quit =
        CString::new("hev_socks5_tunnel_quit").map_err(|e| anyhow!("invalid symbol name: {e}"))?;
    // SAFETY: `handle` is a valid `dlopen` handle; symbols match `hev-main.h`.
    let main_ptr = unsafe { libc::dlsym(handle, sym_main.as_ptr()) };
    let quit_ptr = unsafe { libc::dlsym(handle, sym_quit.as_ptr()) };
    if main_ptr.is_null() || quit_ptr.is_null() {
        return Err(anyhow!(
            "libhev_socks5_tunnel.so lacks hev_socks5_tunnel_main_from_str/quit"
        ));
    }
    // SAFETY: verified non-null symbols matching `hev-main.h`.
    let api = HevApi {
        main_fn: unsafe { std::mem::transmute::<*mut std::ffi::c_void, FnMainFromStr>(main_ptr) },
        quit_fn: unsafe { std::mem::transmute::<*mut std::ffi::c_void, FnQuit>(quit_ptr) },
    };
    let _ = HEV_API.set(api);
    HEV_API
        .get()
        .ok_or_else(|| anyhow!("HEV_API initialization failed"))
}

pub struct HevRunner {
    running: Arc<AtomicBool>,
    lifecycle_state: Arc<AtomicU8>,
    #[cfg(target_os = "android")]
    finished: Arc<(Mutex<bool>, Condvar)>,
    join: Mutex<Option<JoinHandle<i32>>>,
    #[cfg(target_os = "android")]
    quit_fn: Option<FnQuit>,
}

// SAFETY: `quit_fn` is a function pointer into `libhev_socks5_tunnel.so`,
// which remains loaded for the lifetime of the process.
unsafe impl Send for HevRunner {}
unsafe impl Sync for HevRunner {}

impl Default for HevRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl HevRunner {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            lifecycle_state: Arc::new(AtomicU8::new(HEV_STOPPED)),
            #[cfg(target_os = "android")]
            finished: Arc::new((Mutex::new(true), Condvar::new())),
            join: Mutex::new(None),
            #[cfg(target_os = "android")]
            quit_fn: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Non-blocking quit signal safe to call from UI/Binder threads (e.g. `onRevoke`/`onDestroy`).
    pub fn request_quit(&self) {
        #[cfg(target_os = "android")]
        {
            let prev = self.lifecycle_state.swap(HEV_STOPPED, Ordering::SeqCst);
            if prev == HEV_RUNNING {
                if let Some(q) = self.quit_fn {
                    // SAFETY: `q` comes from a loaded shared library that stays resident.
                    unsafe { q() };
                }
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = self.lifecycle_state.swap(HEV_STOPPED, Ordering::SeqCst);
        }
    }

    #[cfg(target_os = "android")]
    pub fn start(
        &mut self,
        native_lib_dir: Option<&PathBuf>,
        mtu: u32,
        socks_port: u16,
        tun_fd: i32,
    ) -> anyhow::Result<()> {
        use anyhow::{anyhow, bail};
        use std::ffi::c_uint;

        if tun_fd < 0 {
            bail!("invalid TUN file descriptor: {tun_fd}");
        }
        self.stop();
        {
            let (lock, _) = &*self.finished;
            if !*lock.lock().unwrap_or_else(|e| e.into_inner()) {
                bail!("previous hev-socks5-tunnel thread did not exit yet");
            }
        }

        let api = load_hev_api(native_lib_dir.map(PathBuf::as_path))?;
        let main_fn = api.main_fn;
        self.quit_fn = Some(api.quit_fn);

        // Duplicate `tun_fd` so Kotlin's `ParcelFileDescriptor` remains independent.
        // Note: upstream `hev-socks5-tunnel` does not close externally passed `tun_fd >= 0`,
        // so the worker closes `dup_fd` explicitly once `main_fn` returns.
        // SAFETY: `tun_fd >= 0` validated above.
        let dup_fd = unsafe { libc::dup(tun_fd) };
        if dup_fd < 0 {
            return Err(anyhow!(
                "dup(tun_fd) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let yaml = build_hev_yaml(mtu, socks_port).into_bytes();
        self.lifecycle_state.store(HEV_INIT, Ordering::SeqCst);
        {
            let (lock, _) = &*self.finished;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = false;
        }
        let running = self.running.clone();
        let state = self.lifecycle_state.clone();
        let finished = self.finished.clone();
        running.store(true, Ordering::SeqCst);
        let j = std::thread::Builder::new()
            .name("sepehr-hev".into())
            .spawn(move || {
                let rc = if state
                    .compare_exchange(HEV_INIT, HEV_RUNNING, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    let len = yaml.len() as c_uint;
                    let mut attempt = 1;
                    loop {
                        let began = Instant::now();
                        // SAFETY: `yaml` outlives `main_fn` and `dup_fd` is valid and owned by this thread.
                        let rc = unsafe { main_fn(yaml.as_ptr(), len, dup_fd) };
                        let wanted = state.load(Ordering::SeqCst) == HEV_RUNNING;
                        if !is_stale_quit_exit(rc, wanted, began.elapsed(), attempt) {
                            if rc != 0 {
                                crate::jni_ffi::log_android(
                                    true,
                                    &format!("hev-socks5-tunnel exited with code {rc}"),
                                );
                            }
                            break rc;
                        }
                        attempt += 1;
                    }
                } else {
                    0
                };
                state.store(HEV_STOPPED, Ordering::SeqCst);
                // SAFETY: `hev-socks5-tunnel` keeps `tun_fd_local = 0` for external fds and never closes `dup_fd`.
                unsafe { libc::close(dup_fd) };
                running.store(false, Ordering::SeqCst);
                let (lock, cv) = &*finished;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cv.notify_all();
                rc
            })
            .map_err(|e| {
                self.lifecycle_state.store(HEV_STOPPED, Ordering::SeqCst);
                self.running.store(false, Ordering::SeqCst);
                let (lock, cv) = &*self.finished;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cv.notify_all();
                unsafe { libc::close(dup_fd) };
                anyhow!("failed to spawn sepehr-hev thread: {e}")
            })?;
        *self.join.lock().unwrap_or_else(|e| e.into_inner()) = Some(j);
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    pub fn start(
        &mut self,
        _native_lib_dir: Option<&PathBuf>,
        _mtu: u32,
        _socks_port: u16,
        _tun_fd: i32,
    ) -> anyhow::Result<()> {
        self.lifecycle_state.store(HEV_STOPPED, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub fn stop(&mut self) {
        #[cfg(target_os = "android")]
        {
            let prev = self.lifecycle_state.swap(HEV_STOPPED, Ordering::SeqCst);
            // `HEV_STOPPED` with an unfinished thread means `request_quit` already ran;
            // its single signal can be lost before the C event loop is up, so keep signalling.
            // In `HEV_INIT` the thread never enters the C code at all.
            let quit = if prev == HEV_INIT { None } else { self.quit_fn };
            let (lock, cv) = &*self.finished;
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let (false, Some(q)) = (*done, quit) {
                // SAFETY: `q` comes from a loaded shared library that stays resident.
                unsafe { q() };
            }
            while !*done {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    crate::jni_ffi::log_android(
                        true,
                        "hev-socks5-tunnel did not exit within 5s after quit signals",
                    );
                    break;
                }
                let step = left.min(Duration::from_millis(50));
                let (g, _) = cv
                    .wait_timeout(done, step)
                    .unwrap_or_else(|e| e.into_inner());
                done = g;
                if !*done {
                    if let Some(q) = quit {
                        // Re-signal quit periodically to close the race between
                        // HEV_INIT -> HEV_RUNNING and C event-loop entry.
                        unsafe { q() };
                    }
                }
            }
            let is_done = *done;
            drop(done);
            if is_done {
                if let Some(j) = self.join.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = j.join();
                }
                self.running.store(false, Ordering::SeqCst);
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = self.lifecycle_state.swap(HEV_STOPPED, Ordering::SeqCst);
            if let Some(j) = self.join.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = j.join();
            }
            self.running.store(false, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_instant_clean_first_exit_is_a_stale_quit() {
        let quick = Duration::from_millis(5);
        assert!(is_stale_quit_exit(0, true, quick, 1));
        assert!(!is_stale_quit_exit(0, true, quick, 2), "retry once only");
        assert!(
            !is_stale_quit_exit(0, false, quick, 1),
            "quit was asked for"
        );
        assert!(!is_stale_quit_exit(-1, true, quick, 1), "a real failure");
        assert!(!is_stale_quit_exit(0, true, Duration::from_secs(3), 1));
    }

    #[test]
    fn hev_yaml_points_to_shim_and_disables_ipv6() {
        let y = build_hev_yaml(1280, 18181);
        assert!(y.contains("mtu: 1280"));
        assert!(y.contains("port: 18181"));
        assert!(y.contains("address: 127.0.0.1"));
        assert!(y.contains("udp: 'udp'"));
        assert!(!y.contains("ipv6:"));
    }
}

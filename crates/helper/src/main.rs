#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

/// `eprintln!` that never panics: release builds abort on panic, and the reader of the helper's
/// stderr (the app that started it through pkexec) may be gone while the TUN is still up.
#[cfg(target_os = "linux")]
macro_rules! hlog {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}
#[cfg(target_os = "linux")]
pub(crate) use hlog;

#[cfg(target_os = "linux")]
mod linux_main;
#[cfg(any(windows, test))]
mod relay;
#[cfg(target_os = "linux")]
mod tun;
#[cfg(target_os = "linux")]
mod update;

#[cfg(windows)]
mod win_main;
#[cfg(windows)]
mod win_tun;
#[cfg(windows)]
mod win_wfp;

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(e) = linux_main::main() {
        hlog!("sepehr-helper: {e:#}");
        std::process::exit(1);
    }
    #[cfg(windows)]
    win_main::main();
}

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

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
        eprintln!("sepehr-helper: {e:#}");
        std::process::exit(1);
    }
    #[cfg(windows)]
    win_main::main();
}

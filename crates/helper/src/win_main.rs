//! Windows privileged helper (`sepehr-helper.exe`).
//!
//! Launched on demand by `sepehr-desktop.exe` / `sepehr.exe` via UAC (`runas`) ONLY when
//! TUN mode is enabled. Owns:
//!   * the Wintun virtual adapter (`Sepehr`) and `smoltcp` L3 <-> SOCKS5 relay,
//!   * IP Helper bypass routes & split `/1` capture routes,
//!   * a `FWPM_SESSION_FLAG_DYNAMIC` WFP firewall session (auto-cleaned on crash).
//!
//! Monitors the launching parent process handle; if the GUI/CLI dies or disconnects, it
//! tears everything down cleanly and exits.
use crate::win_tun::{cleanup_stale, WinTun};
use crate::win_wfp::WfpGuard;
use anyhow::{anyhow, Result};
use sepehr_core::ipc::{Request, Response, UpParams};
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, INFINITE};

#[derive(Deserialize)]
struct LaunchSpec {
    pipe: String,
    token: String,
    parent_pid: u32,
}

fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn create_secure_pipe(pipe_name: &str) -> Result<HANDLE> {
    // Allow SYSTEM (SY), Administrators (BA), and Authenticated Users (AU — restricted further
    // by the random 128-bit launch token sent on the first line).
    let sddl = wide("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: if ok != 0 { sd } else { std::ptr::null_mut() },
        bInheritHandle: 0,
    };
    let name_w = wide(pipe_name);
    let h = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    if !sd.is_null() {
        unsafe { windows_sys::Win32::Foundation::LocalFree(sd) };
    }
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(anyhow!(
            "CreateNamedPipeW failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    Ok(h)
}

fn write_resp(w: &mut std::fs::File, r: &Response) -> std::io::Result<()> {
    let mut b = serde_json::to_vec(r).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    b.push(b'\n');
    w.write_all(&b)?;
    w.flush()
}

fn run_serve(launch_path: &str) -> Result<()> {
    let raw = std::fs::read_to_string(launch_path)?;
    // Delete the launch file immediately so the secret token never lingers on disk.
    let _ = std::fs::remove_file(launch_path);
    let spec: LaunchSpec = serde_json::from_str(&raw)?;
    // Only our own directory: the launch file is written by an unprivileged process and must
    // not be able to choose where this elevated process loads wintun.dll from.
    let app_dir = std::env::current_exe()?
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();

    let tun: Arc<Mutex<Option<WinTun>>> = Arc::new(Mutex::new(None));

    // Watch the parent process handle so if the GUI/CLI crashes, we tear down immediately.
    if spec.parent_pid > 0 {
        let tun_w = tun.clone();
        let pid = spec.parent_pid;
        std::thread::spawn(move || {
            const SYNCHRONIZE: u32 = 0x0010_0000;
            let h = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
            if !h.is_null() {
                unsafe {
                    WaitForSingleObject(h, INFINITE);
                    CloseHandle(h);
                }
                if let Some(t) = tun_w.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    t.down();
                }
                cleanup_stale();
                std::process::exit(0);
            }
        });
    }

    let pipe_h = create_secure_pipe(&spec.pipe)?;
    // A client that gave up never connects: do not linger as an elevated process forever.
    let authenticated = Arc::new(AtomicBool::new(false));
    {
        let authenticated = authenticated.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(90));
            if !authenticated.load(Ordering::SeqCst) {
                std::process::exit(0);
            }
        });
    }
    let connected = unsafe { ConnectNamedPipe(pipe_h, std::ptr::null_mut()) };
    if connected == 0 {
        let err = std::io::Error::last_os_error();
        // ERROR_PIPE_CONNECTED (535) means the client connected before ConnectNamedPipe.
        if err.raw_os_error() != Some(535) {
            unsafe { CloseHandle(pipe_h) };
            return Err(anyhow!("ConnectNamedPipe failed: {err}"));
        }
    }

    use std::os::windows::io::FromRawHandle;
    let file = unsafe { std::fs::File::from_raw_handle(pipe_h as std::os::windows::io::RawHandle) };
    let mut writer = file.try_clone()?;
    let mut reader = BufReader::new(file);

    // First line must authenticate with the launch token.
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.is_empty() {
        return Ok(());
    }
    let auth_ok = serde_json::from_str::<serde_json::Value>(&line)
        .ok()
        .and_then(|v| {
            v.get("token")
                .and_then(|t| t.as_str())
                .map(|s| ct_eq(s, &spec.token))
        })
        .unwrap_or(false);
    if !auth_ok {
        let _ = write_resp(&mut writer, &Response::err("unauthorized"));
        return Ok(());
    }
    authenticated.store(true, Ordering::SeqCst);
    let _ = write_resp(&mut writer, &Response::ok());

    // The kill switch between two tunnels, and the parameters of the current one. A dynamic WFP
    // session: it disappears with this process whatever happens.
    let mut hold: Option<WfpGuard> = None;
    let mut slot = false;
    let mut current: Option<UpParams> = None;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_resp(&mut writer, &Response::err(format!("invalid request: {e}")));
                continue;
            }
        };
        let resp = match req {
            Request::Ping => Response::data(json!({
                "version": sepehr_core::VERSION,
                "platform": "windows",
            })),
            Request::Up(params) => {
                let mut g = tun.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(old) = g.take() {
                    // a replaced tunnel must not open a gap in the kill switch
                    if let Some(p) = current.as_ref().filter(|p| p.kill_switch) {
                        if hold.is_none() {
                            slot = !slot;
                            hold = WfpGuard::hold(&app_dir, &p.keep_direct, false, slot).ok();
                        }
                    }
                    old.down();
                }
                match WinTun::up(&params, &app_dir) {
                    Ok(t) => {
                        let idx = t.phys.if_index;
                        *g = Some(t);
                        hold = None; // the new tunnel has its own filters
                        current = Some(params);
                        Response::data(json!({ "phys_if_index": idx }))
                    }
                    Err(e) => Response::err(format!("{e:#}")),
                }
            }
            Request::Hold { permit, dns } => match current.as_ref().filter(|p| p.kill_switch) {
                Some(_) => {
                    let permit: Vec<String> = permit
                        .into_iter()
                        .filter(|s| {
                            s.parse::<std::net::Ipv4Addr>()
                                .is_ok_and(|ip| !ip.is_unspecified())
                        })
                        .take(64)
                        .collect();
                    let mut g = tun.lock().unwrap_or_else(|e| e.into_inner());
                    slot = !slot;
                    match WfpGuard::hold(&app_dir, &permit, dns, slot) {
                        Ok(h) => {
                            hold = Some(h);
                            if let Some(t) = g.take() {
                                t.down();
                            }
                            Response::ok()
                        }
                        Err(e) => Response::err(format!("{e:#}")),
                    }
                }
                None => Response::err("no kill switch to hold"),
            },
            Request::Down => {
                hold = None;
                current = None;
                if let Some(t) = tun.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    t.down();
                }
                cleanup_stale();
                Response::ok()
            }
            Request::Status => {
                let g = tun.lock().unwrap_or_else(|e| e.into_inner());
                let active = g.as_ref().is_some_and(WinTun::alive);
                Response::data(json!({ "tun": g.is_some(), "relay_alive": active }))
            }
            Request::SetChain { chain } => {
                let mut g = tun.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_mut() {
                    Some(t) => match t.set_chain(chain) {
                        Ok(()) => Response::ok(),
                        Err(e) => Response::err(format!("{e:#}")),
                    },
                    None => Response::err("TUN is not active"),
                }
            }
            Request::BypassAdd { ips } => {
                if let Some(t) = tun.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                    t.bypass_add(&ips);
                }
                Response::ok()
            }
            _ => Response::err("not supported on Windows helper"),
        };
        if write_resp(&mut writer, &resp).is_err() {
            break;
        }
    }

    if let Some(t) = tun.lock().unwrap_or_else(|e| e.into_inner()).take() {
        t.down();
    }
    cleanup_stale();
    unsafe {
        let _ = DisconnectNamedPipe(pipe_h);
    }
    drop(writer);
    drop(reader);
    Ok(())
}

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("serve") => {
            if args.get(2).map(String::as_str) == Some("--launch") {
                if let Some(path) = args.get(3) {
                    if let Err(e) = run_serve(path) {
                        eprintln!("sepehr-helper: {e:#}");
                        std::process::exit(1);
                    }
                    return;
                }
            }
            eprintln!("usage: sepehr-helper serve --launch <file>");
            std::process::exit(2);
        }
        Some("cleanup") => {
            cleanup_stale();
        }
        _ => {
            eprintln!("sepehr-helper {}", sepehr_core::VERSION);
        }
    }
}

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
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
};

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

/// SID (`S-1-…`) of the user who owns process `pid`.
fn process_user_sid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: every handle and allocation made here is released before returning; the buffer is
    // 8-byte aligned and as large as the size the system asked for.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        CloseHandle(process);
        if opened == 0 {
            return None;
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 || text.is_null() {
            return None;
        }
        let n = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        windows_sys::Win32::Foundation::LocalFree(text.cast());
        Some(sid)
    }
}

/// SYSTEM, Administrators and the user who launched us. Only when that user cannot be told
/// (the prompt was answered with another account) any authenticated user, who still needs the
/// random 128-bit launch token.
fn pipe_sddl(user_sid: Option<&str>) -> String {
    let who = user_sid
        .filter(|s| {
            s.starts_with("S-1-") && s[1..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        })
        .unwrap_or("AU");
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{who})")
}

/// The launch file we are willing to read (and delete, elevated): only the app's own.
fn is_launch_file(path: &std::path::Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("helper-launch-") && n.ends_with(".json"))
}

fn create_secure_pipe(pipe_name: &str, user_sid: Option<&str>) -> Result<HANDLE> {
    let sddl = wide(&pipe_sddl(user_sid));
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        // never fall back to the default DACL
        return Err(anyhow!(
            "cannot build the pipe security descriptor ({})",
            std::io::Error::last_os_error()
        ));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let name_w = wide(pipe_name);
    let h = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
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
    if !is_launch_file(std::path::Path::new(launch_path)) {
        return Err(anyhow!("not a Sepehr launch file"));
    }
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

    let user_sid = process_user_sid(spec.parent_pid);
    let pipe_h = create_secure_pipe(&spec.pipe, user_sid.as_deref())?;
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
    // bounded: this client has not authenticated yet
    if std::io::Read::take(&mut reader, 4096)
        .read_line(&mut line)
        .is_err()
        || line.is_empty()
    {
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
                            hold = WfpGuard::hold(&app_dir, &p.keep_direct, false, !slot).ok();
                            slot ^= hold.is_some();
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
                    // the key set changes only on success: the current hold keeps its own
                    match WfpGuard::hold(&app_dir, &permit, dns, !slot) {
                        Ok(h) => {
                            slot = !slot;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_is_limited_to_the_launching_user() {
        assert_eq!(
            pipe_sddl(Some("S-1-5-21-1-2-3-1001")),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-1-2-3-1001)"
        );
        for bad in [None, Some("WD"), Some("S-1-5)(A;;GA;;;WD")] {
            assert!(pipe_sddl(bad).ends_with("(A;;GRGW;;;AU)"));
        }
        let own = process_user_sid(std::process::id()).expect("own SID");
        assert!(own.starts_with("S-1-"));
        let h = create_secure_pipe(
            &format!(r"\\.\pipe\sepehr-test-{}", std::process::id()),
            Some(&own),
        )
        .expect("pipe");
        // SAFETY: the handle was just created.
        unsafe { CloseHandle(h) };
    }

    #[test]
    fn only_our_launch_files_are_touched() {
        let p = std::path::Path::new;
        assert!(is_launch_file(p(r"C:\u\run\helper-launch-ab12.json")));
        assert!(!is_launch_file(p(r"C:\Windows\System32\drivers\etc\hosts")));
        assert!(!is_launch_file(p(r"C:\u\settings.json")));
    }
}

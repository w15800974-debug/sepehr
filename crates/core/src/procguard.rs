//! Orphan-process protection.
//!
//! * Linux/Android: every child dies with us (`PR_SET_PDEATHSIG(SIGKILL)` + its own process group);
//!   `kill_group` takes the whole tree down; `reclaim_port` finds stale owned listeners in `/proc`.
//! * Windows: children start hidden (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`) with
//!   `kill_on_drop(true)` and `kill_group` terminates via `TerminateProcess`.
#[cfg(unix)]
use std::path::Path;

/// Configure a tokio command so the child cannot outlive us (and never flashes a console on Windows).
pub fn configure(cmd: &mut tokio::process::Command) {
    cmd.kill_on_drop(true);
    #[cfg(unix)]
    // SAFETY: only async-signal-safe libc calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            );
            // the parent may already be gone between fork and prctl
            if libc::getppid() == 1 {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

/// Same for `std::process::Command` (used by the helper).
pub fn configure_std(cmd: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: see above.
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0,
                    0,
                    0,
                );
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

#[cfg(unix)]
pub fn kill_group(pid: u32) {
    if pid > 1 {
        // SAFETY: plain signal delivery; only signal the process group if `pid` leads it.
        unsafe {
            if libc::getpgid(pid as i32) == pid as i32 {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
}

#[cfg(windows)]
pub fn kill_group(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    if pid == 0 || pid == std::process::id() {
        return;
    }
    // SAFETY: standard OpenProcess + TerminateProcess cleanup.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            let _ = TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
}

#[cfg(unix)]
pub fn terminate_group(pid: u32) {
    if pid > 1 {
        // SAFETY: as above.
        unsafe {
            if libc::getpgid(pid as i32) == pid as i32 {
                libc::kill(-(pid as i32), libc::SIGTERM);
            } else {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
    }
}

#[cfg(windows)]
pub fn terminate_group(pid: u32) {
    kill_group(pid);
}

/// Socket inodes LISTENing on `port` in a `/proc/net/tcp`-formatted text.
#[cfg(unix)]
pub fn parse_proc_net_tcp(text: &str, port: u16) -> Vec<u64> {
    let mut out = vec![];
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        // f[1] = local_address "0100007F:0717", f[3] = st (0A = LISTEN), f[9] = inode
        let Some((_, p)) = f[1].rsplit_once(':') else {
            continue;
        };
        if u16::from_str_radix(p, 16).ok() != Some(port) || f[3] != "0A" {
            continue;
        }
        if let Ok(i) = f[9].parse::<u64>() {
            if i != 0 {
                out.push(i);
            }
        }
    }
    out
}

#[cfg(unix)]
pub fn listener_inodes(port: u16) -> Vec<u64> {
    #[cfg(target_os = "android")]
    {
        let _ = port;
        vec![]
    }
    #[cfg(not(target_os = "android"))]
    {
        let mut v = vec![];
        for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(t) = std::fs::read_to_string(f) {
                v.extend(parse_proc_net_tcp(&t, port));
            }
        }
        v
    }
}

#[cfg(unix)]
fn pids_with_inode(inode: u64) -> Vec<u32> {
    let needle = format!("socket:[{inode}]");
    let mut pids = vec![];
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return pids;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(l) = std::fs::read_link(fd.path()) {
                if l.to_string_lossy() == needle {
                    pids.push(pid);
                    break;
                }
            }
        }
    }
    pids
}

#[cfg(unix)]
fn strip_deleted_suffix(s: &str) -> &str {
    s.strip_suffix(" (deleted)").unwrap_or(s)
}

/// File name of `/proc/<pid>/exe` (None if unreadable).
#[cfg(unix)]
pub fn exe_name(pid: u32) -> Option<String> {
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let lossy = p.to_string_lossy();
    let s = strip_deleted_suffix(&lossy);
    Path::new(s)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
}

/// Kill stale listeners of ours on `port`. Foreign programs are never touched.
/// Returns the pids that were killed.
pub fn reclaim_port(port: u16, owned_exes: &[&str]) -> Vec<u32> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (port, owned_exes);
        vec![]
    }
    #[cfg(target_os = "linux")]
    {
        let mut killed = vec![];
        for inode in listener_inodes(port) {
            for pid in pids_with_inode(inode) {
                if pid == std::process::id() {
                    continue;
                }
                if exe_name(pid)
                    .map(|n| owned_exes.contains(&n.as_str()))
                    .unwrap_or(false)
                {
                    kill_group(pid);
                    killed.push(pid);
                }
            }
        }
        if !killed.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        killed
    }
}

/// Is the port free to bind right now on both IPv4 and IPv6 loopback?
pub fn port_is_free(port: u16) -> bool {
    if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
        return false;
    }
    match std::net::TcpListener::bind(("::1", port)) {
        Ok(_) => true,
        Err(e) => {
            #[cfg(unix)]
            {
                matches!(
                    e.raw_os_error(),
                    Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)
                )
            }
            #[cfg(windows)]
            {
                // WSAEAFNOSUPPORT = 10047, WSAEADDRNOTAVAIL = 10049
                matches!(e.raw_os_error(), Some(10047 | 10049))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    const SAMPLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0723 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:1F90 0100007F:D000 01 00000000:00000000 00:00000000 00000000  1000        0 555 1 0000000000000000 100 0 0 10 0\n";

    #[cfg(unix)]
    #[test]
    fn parses_listening_socket_only() {
        assert_eq!(parse_proc_net_tcp(SAMPLE, 0x0723), vec![424242]);
        assert!(
            parse_proc_net_tcp(SAMPLE, 0x1F90).is_empty(),
            "ESTABLISHED is not LISTEN"
        );
        assert!(parse_proc_net_tcp(SAMPLE, 9).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn own_exe_name_resolves() {
        assert!(exe_name(std::process::id()).is_some());
    }

    #[test]
    fn reclaim_never_kills_foreign_or_self() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // we are the listener, and our exe name is not in the allow-list
        assert!(reclaim_port(port, &["aether"]).is_empty());
        assert!(!port_is_free(port));
    }

    #[cfg(unix)]
    #[test]
    fn strip_deleted_preserves_trailing_letters() {
        assert_eq!(
            strip_deleted_suffix("/usr/bin/aether (deleted)"),
            "/usr/bin/aether"
        );
        assert_eq!(strip_deleted_suffix("/usr/bin/sepehrd"), "/usr/bin/sepehrd");
        assert_eq!(strip_deleted_suffix("/usr/bin/held"), "/usr/bin/held");
    }

    #[test]
    fn port_is_free_checks_ipv6_loopback_too() {
        if let Ok(l6) = std::net::TcpListener::bind(("::1", 0)) {
            let port = l6.local_addr().unwrap().port();
            assert!(!port_is_free(port));
        }
    }
}

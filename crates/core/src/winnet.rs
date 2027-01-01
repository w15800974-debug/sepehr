//! Windows networking helpers: physical interface discovery, loop-free socket binding
//! (`IP_UNICAST_IF`), elevation check, and physical network fingerprinting.
//!
//! No shell-outs are needed for interface lookup or per-socket bypass routing.
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Interface index of the physical default-route NIC saved while Wintun TUN is active (`0` = off).
static PHYS_IF_INDEX: AtomicU32 = AtomicU32::new(0);

/// Record (or clear with `0`) the physical interface index used to bypass Wintun.
pub fn set_physical_if_index(index: u32) {
    PHYS_IF_INDEX.store(index, Ordering::SeqCst);
}

/// Currently recorded physical interface index (`0` when TUN is not active).
pub fn physical_if_index() -> u32 {
    PHYS_IF_INDEX.load(Ordering::SeqCst)
}

/// Information about the active physical default-route interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalRoute {
    pub if_index: u32,
    pub gateway: Ipv4Addr,
}

/// The physical default route: the cheapest connected `0.0.0.0/0` entry.
///
/// A "best route to 1.1.1.1" query is wrong here: once our two `/1` capture routes are in place
/// it answers with the Wintun adapter, so `netwatch` saw the network "change" as soon as the
/// tunnel came up and reconnected forever. Sepehr never installs a `/0`, so the table is stable.
#[cfg(windows)]
pub fn physical_route() -> Option<PhysicalRoute> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: on success `table` points to an allocation released with FreeMibTable below.
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // SAFETY: the table holds `NumEntries` contiguous rows.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut best: Option<(u64, PhysicalRoute)> = None;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == 0 {
            continue;
        }
        let mut iface: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        // SAFETY: initialized row, identified by family + interface index.
        unsafe { InitializeIpInterfaceEntry(&mut iface) };
        iface.Family = AF_INET;
        iface.InterfaceIndex = row.InterfaceIndex;
        if unsafe { GetIpInterfaceEntry(&mut iface) } != 0 || !iface.Connected {
            continue;
        }
        let gw_bytes = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
        let metric = u64::from(row.Metric) + u64::from(iface.Metric);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((
                metric,
                PhysicalRoute {
                    if_index: row.InterfaceIndex,
                    gateway: Ipv4Addr::from(gw_bytes),
                },
            ));
        }
    }
    // SAFETY: releases the allocation made by GetIpForwardTable2.
    unsafe { FreeMibTable(table.cast()) };
    best.map(|(_, r)| r)
}

/// Stable fingerprint of the physical default route for `netwatch`.
pub fn physical_fingerprint() -> String {
    match physical_route() {
        Some(r) => format!("if{}@{}", r.if_index, r.gateway),
        None => String::new(),
    }
}

/// The IPv4 address of the physical NIC. A plain "which source would reach X" socket answers
/// with the tunnel's own address while TUN mode is up.
#[cfg(windows)]
pub fn physical_local_ip() -> Option<Ipv4Addr> {
    use std::os::windows::io::AsRawSocket;
    let route = physical_route()?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    set_unicast_if(sock.as_raw_socket() as usize, route.if_index);
    sock.connect("192.0.2.1:9").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

/// Bind a raw Windows socket handle to the physical interface via `IP_UNICAST_IF`
/// (network byte order interface index per Winsock docs).
#[cfg(windows)]
fn set_unicast_if(raw_sock: usize, if_index: u32) {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};
    if if_index == 0 {
        return;
    }
    let val = if_index.to_be();
    // SAFETY: `raw_sock` is a valid live Winsock SOCKET owned by caller.
    unsafe {
        let _ = setsockopt(
            raw_sock,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&val as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        );
    }
}

/// Bind a Tokio `UdpSocket` to the physical NIC while Wintun TUN is up (no-op for loopback or
/// when TUN is off).
pub fn bind_udp_to_physical(sock: &tokio::net::UdpSocket, dest_ip: Ipv4Addr) {
    use std::os::windows::io::AsRawSocket;
    if dest_ip.is_loopback() || dest_ip.is_unspecified() {
        return;
    }
    let idx = physical_if_index();
    if idx != 0 {
        set_unicast_if(sock.as_raw_socket() as usize, idx);
    }
}

/// Connect a TCP stream directly over the physical interface when Wintun TUN is active,
/// falling back to a normal connect when TUN is off or target is loopback.
pub async fn connect_tcp_physical(
    addr: SocketAddr,
    timeout: Duration,
) -> std::io::Result<tokio::net::TcpStream> {
    use std::os::windows::io::AsRawSocket;
    let idx = physical_if_index();
    let SocketAddr::V4(v4) = addr else {
        return tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?;
    };
    if idx == 0 || v4.ip().is_loopback() || v4.ip().is_unspecified() {
        return tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?;
    }
    let sock = tokio::net::TcpSocket::new_v4()?;
    let _ = sock.bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
    set_unicast_if(sock.as_raw_socket() as usize, idx);
    tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?
}

/// Returns `true` if the current process runs with an elevated Administrators token.
pub fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: standard Windows elevation token query.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Start a program the way Explorer does, so a `requireAdministrator` manifest raises the UAC
/// prompt. `CreateProcess` (`std::process::Command`) fails with error 740 for such programs.
#[cfg(windows)]
pub fn shell_execute(path: &std::path::Path) -> std::io::Result<()> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let verb = to_wide("open");
    let file = to_wide(&path.to_string_lossy());
    // SAFETY: null-terminated UTF-16 strings that live for the call; other pointers may be null.
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW reports success with a value above 32
    if rc as usize > 32 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Encode a Rust string as a null-terminated UTF-16 vector for Windows `*W` APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Returns `true` when the Microsoft Edge WebView2 Runtime is installed. Microsoft's rule: the
/// `pv` value exists and is not empty or `0.0.0.0` (the key itself can outlive an uninstall).
pub fn webview2_installed() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
    };
    let paths: [(HKEY, &str); 3] = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
    ];
    let pv = to_wide("pv");
    paths.into_iter().any(|(root, sub)| {
        let sub = to_wide(sub);
        let mut buf = [0u16; 64];
        let mut len = std::mem::size_of_val(&buf) as u32;
        // SAFETY: NUL-terminated names; `len` is the size of `buf` in bytes.
        let rc = unsafe {
            RegGetValueW(
                root,
                sub.as_ptr(),
                pv.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
        rc == 0
            && !matches!(
                String::from_utf16_lossy(&buf[..end]).as_str(),
                "" | "0.0.0.0"
            )
    })
}

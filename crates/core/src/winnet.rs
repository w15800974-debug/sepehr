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

/// Query Windows for the best non-Wintun IPv4 default route (via `GetBestRoute2` / `GetBestInterface`).
pub fn physical_route() -> Option<PhysicalRoute> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
    };

    // Query route to a public IPv4 address (Cloudflare 1.1.1.1).
    let mut dst: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    dst.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
            },
        },
        sin_zero: [0; 8],
    };
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut best_src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    // SAFETY: valid initialized structs passed to GetBestRoute2.
    let status = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dst,
            0,
            &mut row,
            &mut best_src,
        )
    };
    if status != 0 || row.InterfaceIndex == 0 {
        return None;
    }
    let gw_bytes = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
    let gw = Ipv4Addr::from(gw_bytes);
    // Avoid picking our own Wintun subnet (`198.18.0.0/15`).
    let src_bytes = unsafe { best_src.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
    let src_ip = Ipv4Addr::from(src_bytes);
    if src_ip.octets()[0] == 198 && (src_ip.octets()[1] == 18 || src_ip.octets()[1] == 19) {
        return None;
    }
    Some(PhysicalRoute {
        if_index: row.InterfaceIndex,
        gateway: gw,
    })
}

/// Stable fingerprint of the physical default route for `netwatch`.
pub fn physical_fingerprint() -> String {
    match physical_route() {
        Some(r) => format!("if{}@{}", r.if_index, r.gateway),
        None => String::new(),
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

/// Encode a Rust string as a null-terminated UTF-16 vector for Windows `*W` APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Returns `true` when Microsoft Edge WebView2 Runtime appears installed (HKLM/HKCU registry key).
pub fn webview2_installed() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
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
    for (root, sub) in paths {
        let wide = to_wide(sub);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: valid HKEY and null-terminated UTF-16 subkey path.
        let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == 0 {
            unsafe { RegCloseKey(hkey) };
            return true;
        }
    }
    false
}

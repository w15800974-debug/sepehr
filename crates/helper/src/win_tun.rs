//! Windows Wintun TUN adapter, IP Helper route manager, and pure-Rust `smoltcp` L3 <-> SOCKS5
//! relay (talks directly to `sepehr_core::tunshim` on `127.0.0.1:SHIM_PORT`).
//!
//! Crash safety:
//! * Wintun is session-scoped: when `sepehr-helper.exe` exits or crashes, Windows immediately
//!   destroys the `Sepehr` adapter together with its `0.0.0.0/1` / `128.0.0.0/1` routes and DNS.
//! * WFP rules live in a `FWPM_SESSION_FLAG_DYNAMIC` session (auto-deleted by the kernel).
//! * Added physical-gateway bypass routes are journaled in `HKLM\SOFTWARE\Sepehr` (writable by
//!   administrators only) so `cleanup_stale()` removes every leftover route after a hard crash
//!   or uninstall.
use crate::relay::{run_relay, PacketSink, WINTUN_IP, WINTUN_PREFIX};
use crate::win_wfp::WfpGuard;
use anyhow::{anyhow, bail, Context, Result};
use sepehr_core::ipc::UpParams;
use sepehr_core::winnet::{physical_route, to_wide, PhysicalRoute};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, GetIpInterfaceEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_BINARY,
    RRF_RT_REG_BINARY,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const ADAPTER_NAME: &str = "Sepehr";
const ADAPTER_TYPE: &str = "Sepehr";
const RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB
const MIB_IPPROTO_NETMGMT: i32 = 3;

const ADAPTER_GUID: GUID = GUID {
    data1: 0x5E9E_7A20,
    data2: 0x41B3,
    data3: 0x4C55,
    data4: [0x8F, 0x19, 0x22, 0xA4, 0x6C, 0xD1, 0x00, 0x01],
};

// ------------------------------------------------------------ Wintun FFI ---

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

struct WintunApi {
    lib: HMODULE,
    create_adapter:
        unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> WintunAdapterHandle,
    close_adapter: unsafe extern "system" fn(WintunAdapterHandle),
    get_adapter_luid: unsafe extern "system" fn(WintunAdapterHandle, *mut NET_LUID_LH),
    start_session: unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle,
    end_session: unsafe extern "system" fn(WintunSessionHandle),
    get_read_wait_event: unsafe extern "system" fn(WintunSessionHandle) -> HANDLE,
    receive_packet: unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(WintunSessionHandle, *const u8),
    allocate_send_packet: unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(WintunSessionHandle, *const u8),
}

// SAFETY: Wintun API function pointers remain valid while `lib` is loaded.
unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if !self.lib.is_null() {
            unsafe {
                let _ = FreeLibrary(self.lib);
            }
        }
    }
}

unsafe fn proc<T>(lib: HMODULE, name: &[u8]) -> Result<T> {
    let p = GetProcAddress(lib, name.as_ptr()).ok_or_else(|| {
        anyhow!(
            "wintun.dll is missing export {}",
            String::from_utf8_lossy(name)
        )
    })?;
    Ok(std::mem::transmute_copy(&p))
}

impl WintunApi {
    fn load(app_dir: &Path) -> Result<Self> {
        let dll = app_dir.join("wintun.dll");
        if !dll.is_file() {
            bail!("wintun.dll was not found at {}", dll.display());
        }
        let wd = to_wide(&dll.to_string_lossy());
        // SAFETY: search only the helper's own directory + System32 (prevents DLL hijacking).
        let lib = unsafe {
            LoadLibraryExW(
                wd.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if lib.is_null() {
            return Err(anyhow!(
                "cannot load {} (OS error {})",
                dll.display(),
                std::io::Error::last_os_error()
            ));
        }
        unsafe {
            Ok(Self {
                lib,
                create_adapter: proc(lib, b"WintunCreateAdapter\0")?,
                close_adapter: proc(lib, b"WintunCloseAdapter\0")?,
                get_adapter_luid: proc(lib, b"WintunGetAdapterLUID\0")?,
                start_session: proc(lib, b"WintunStartSession\0")?,
                end_session: proc(lib, b"WintunEndSession\0")?,
                get_read_wait_event: proc(lib, b"WintunGetReadWaitEvent\0")?,
                receive_packet: proc(lib, b"WintunReceivePacket\0")?,
                release_receive_packet: proc(lib, b"WintunReleaseReceivePacket\0")?,
                allocate_send_packet: proc(lib, b"WintunAllocateSendPacket\0")?,
                send_packet: proc(lib, b"WintunSendPacket\0")?,
            })
        }
    }
}

struct WintunDev {
    api: Arc<WintunApi>,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
    read_event: HANDLE,
    luid: u64,
    if_index: u32,
}

unsafe impl Send for WintunDev {}
unsafe impl Sync for WintunDev {}

impl WintunDev {
    fn open(app_dir: &Path) -> Result<Self> {
        let api = Arc::new(WintunApi::load(app_dir)?);
        let name = to_wide(ADAPTER_NAME);
        let ty = to_wide(ADAPTER_TYPE);
        let adapter = unsafe { (api.create_adapter)(name.as_ptr(), ty.as_ptr(), &ADAPTER_GUID) };
        if adapter.is_null() {
            return Err(anyhow!(
                "WintunCreateAdapter failed (error {}) — ensure Sepehr runs elevated",
                std::io::Error::last_os_error()
            ));
        }
        let mut luid_s: NET_LUID_LH = unsafe { std::mem::zeroed() };
        unsafe { (api.get_adapter_luid)(adapter, &mut luid_s) };
        let luid = unsafe { luid_s.Value };
        let mut if_index = 0u32;
        let rc = unsafe { ConvertInterfaceLuidToIndex(&luid_s, &mut if_index) };
        if rc != 0 || if_index == 0 {
            unsafe { (api.close_adapter)(adapter) };
            return Err(anyhow!("ConvertInterfaceLuidToIndex failed ({rc})"));
        }
        let session = unsafe { (api.start_session)(adapter, RING_CAPACITY) };
        if session.is_null() {
            unsafe { (api.close_adapter)(adapter) };
            return Err(anyhow!(
                "WintunStartSession failed (error {})",
                std::io::Error::last_os_error()
            ));
        }
        let read_event = unsafe { (api.get_read_wait_event)(session) };
        Ok(Self {
            api,
            adapter,
            session,
            read_event,
            luid,
            if_index,
        })
    }

    fn send_packet(&self, pkt: &[u8]) {
        if pkt.is_empty() || pkt.len() > 65535 {
            return;
        }
        unsafe {
            let buf = (self.api.allocate_send_packet)(self.session, pkt.len() as u32);
            if !buf.is_null() {
                std::ptr::copy_nonoverlapping(pkt.as_ptr(), buf, pkt.len());
                (self.api.send_packet)(self.session, buf);
            }
        }
    }

    fn recv_packet(&self) -> Option<Vec<u8>> {
        let mut size = 0u32;
        unsafe {
            let ptr = (self.api.receive_packet)(self.session, &mut size);
            if ptr.is_null() {
                return None;
            }
            let data = std::slice::from_raw_parts(ptr, size as usize).to_vec();
            (self.api.release_receive_packet)(self.session, ptr);
            Some(data)
        }
    }
}

impl Drop for WintunDev {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.api.end_session)(self.session);
                self.session = std::ptr::null_mut();
            }
            if !self.adapter.is_null() {
                (self.api.close_adapter)(self.adapter);
                self.adapter = std::ptr::null_mut();
            }
        }
    }
}

// ------------------------------------------------------------ Route table ---

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct RouteEntry {
    prefix: String,
    prefix_len: u8,
    gateway: String,
    if_index: u32,
    /// `false`: the route existed before us, so it is not ours to delete.
    #[serde(skip, default = "owned_by_default")]
    owned: bool,
}

fn owned_by_default() -> bool {
    true
}

impl RouteEntry {
    fn new(prefix: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr, if_index: u32) -> Self {
        Self {
            prefix: prefix.to_string(),
            prefix_len,
            gateway: gateway.to_string(),
            if_index,
            owned: true,
        }
    }
}

// The journal lives under HKLM: a folder in %ProgramData% can be created (and then controlled)
// by any local user, who could make this elevated process delete routes of their choice.
const STATE_KEY: &str = r"SOFTWARE\Sepehr";
const STATE_VALUE: &str = "TunRoutes";

fn save_state(routes: &[RouteEntry]) {
    let owned: Vec<&RouteEntry> = routes.iter().filter(|r| r.owned).collect();
    let Ok(bytes) = serde_json::to_vec(&owned) else {
        return;
    };
    let (key, value) = (to_wide(STATE_KEY), to_wide(STATE_VALUE));
    // SAFETY: NUL-terminated names; `bytes` is valid for the given length.
    unsafe {
        let _ = RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            REG_BINARY,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
        );
    }
}

fn load_state() -> Option<Vec<u8>> {
    let (key, value) = (to_wide(STATE_KEY), to_wide(STATE_VALUE));
    let mut len = 0u32;
    // SAFETY: a null buffer asks for the size only.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: `buf` holds `len` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(buf)
}

fn clear_state() {
    let (key, value) = (to_wide(STATE_KEY), to_wide(STATE_VALUE));
    // SAFETY: NUL-terminated names.
    unsafe {
        let _ = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr());
    }
}

/// Delete the routes we own. A default route (`/0`) is never ours and never touched.
fn remove_routes(routes: &[RouteEntry]) {
    for r in routes.iter().filter(|r| r.owned && r.prefix_len > 0) {
        if let (Ok(prefix), Ok(gw)) = (r.prefix.parse::<Ipv4Addr>(), r.gateway.parse::<Ipv4Addr>())
        {
            del_route(prefix, r.prefix_len, gw, r.if_index);
        }
    }
}

fn make_sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    sa.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    sa
}

fn build_row(
    prefix: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    if_index: u32,
    metric: u32,
) -> MIB_IPFORWARD_ROW2 {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = if_index;
    row.DestinationPrefix.Prefix = make_sockaddr_v4(prefix);
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = make_sockaddr_v4(gateway);
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Added {
    New,
    /// ERROR_OBJECT_ALREADY_EXISTS: in place, but not created by this call.
    Existing,
    Failed,
}

fn add_route(
    prefix: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    if_index: u32,
    metric: u32,
) -> Added {
    let row = build_row(prefix, prefix_len, gateway, if_index, metric);
    // SAFETY: a fully initialised row.
    match unsafe { CreateIpForwardEntry2(&row) } {
        0 => Added::New,
        5010 => Added::Existing,
        _ => Added::Failed,
    }
}

fn del_route(prefix: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr, if_index: u32) {
    let row = build_row(prefix, prefix_len, gateway, if_index, 0);
    unsafe {
        let _ = DeleteIpForwardEntry2(&row);
    }
}

fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, bits_s) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let bits: u8 = bits_s.parse().ok()?;
    (bits <= 32).then_some((ip, bits))
}

/// netsh from System32: an elevated process must not pick one up next to its own .exe.
fn netsh_path() -> PathBuf {
    let mut buf = [0u16; 260];
    // SAFETY: the buffer length is passed along.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return PathBuf::from(r"C:\Windows\System32\netsh.exe");
    }
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])).join("netsh.exe")
}

fn run_netsh(args: &[&str]) -> Result<()> {
    let mut c = Command::new(netsh_path());
    c.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sepehr_core::procguard::configure_std(&mut c);
    let out = c.output().context("cannot run netsh")?;
    if !out.status.success() {
        bail!(
            "netsh {} failed: {}",
            args.join(" "),
            format!(
                "{} {}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .trim()
        );
    }
    Ok(())
}

/// Address, MTU and metric through the IP Helper API: microseconds, where every `netsh.exe`
/// run costs a process start. `Err` is the Win32 error code.
fn set_ip_native(luid: u64, mtu: u32) -> std::result::Result<(), u32> {
    let luid = NET_LUID_LH { Value: luid };
    // SAFETY: both rows are initialised by their Initialize* function before use.
    unsafe {
        let mut addr: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut addr);
        addr.InterfaceLuid = luid;
        addr.Address = make_sockaddr_v4(WINTUN_IP);
        addr.OnLinkPrefixLength = WINTUN_PREFIX;
        // usable at once: there is nobody on a point-to-point tunnel to clash with
        addr.DadState = IpDadStatePreferred;
        let rc = CreateUnicastIpAddressEntry(&addr);
        // 5010: ERROR_OBJECT_ALREADY_EXISTS
        if rc != 0 && rc != 5010 {
            return Err(rc);
        }
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET;
        row.InterfaceLuid = luid;
        let rc = GetIpInterfaceEntry(&mut row);
        if rc != 0 {
            return Err(rc);
        }
        // must be zero when an IPv4 row is written back
        row.SitePrefixLength = 0;
        row.NlMtu = mtu;
        row.UseAutomaticMetric = false;
        row.Metric = 1;
        let rc = SetIpInterfaceEntry(&mut row);
        if rc != 0 {
            return Err(rc);
        }
    }
    Ok(())
}

/// Retry `step` every `pause` while the new adapter is still settling.
fn retry<E>(
    tries: u32,
    pause: Duration,
    mut step: impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    let mut left = tries;
    loop {
        match step() {
            Err(_) if left > 1 => {
                left -= 1;
                std::thread::sleep(pause);
            }
            done => return done,
        }
    }
}

/// The `netsh` route to the same settings, for a system where the API refuses.
fn set_ip_netsh(mtu: u32) -> Result<()> {
    let mask = "255.254.0.0"; // /15
    let name_arg = format!("name={ADAPTER_NAME}");
    let addr_arg = format!("addr={WINTUN_IP}");
    let mask_arg = format!("mask={mask}");
    let set_address = [
        "interface",
        "ipv4",
        "set",
        "address",
        &name_arg,
        "source=static",
        &addr_arg,
        &mask_arg,
    ];
    retry(10, Duration::from_millis(300), || run_netsh(&set_address))?;
    let _ = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "subinterface",
        ADAPTER_NAME,
        &format!("mtu={mtu}"),
        "store=active",
    ]);
    let _ = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "interface",
        ADAPTER_NAME,
        "metric=1",
    ]);
    Ok(())
}

fn configure_adapter(luid: u64, mtu: u32, dns_virtual: &str) -> Result<()> {
    if retry(10, Duration::from_millis(50), || set_ip_native(luid, mtu)).is_err() {
        set_ip_netsh(mtu)?;
    }
    // DNS stays with netsh: the API for it does not exist before Windows 10 2004
    retry(5, Duration::from_millis(200), || {
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &format!("name={ADAPTER_NAME}"),
            "source=static",
            &format!("address={dns_virtual}"),
            "register=none",
            "validate=no",
        ])
    })?;
    Ok(())
}

/// Remove any bypass routes left behind by a crashed helper process.
pub fn cleanup_stale() {
    let Some(bytes) = load_state() else {
        return;
    };
    if let Ok(entries) = serde_json::from_slice::<Vec<RouteEntry>>(&bytes) {
        remove_routes(&entries);
    }
    clear_state();
}

// ------------------------------------------------------------------ Relay ---

impl PacketSink for WintunDev {
    fn send_packet(&self, pkt: &[u8]) {
        WintunDev::send_packet(self, pkt);
    }
}

async fn run_wintun_relay(
    dev: Arc<WintunDev>,
    relay_socks: SocketAddr,
    mtu: usize,
    stop: Arc<AtomicBool>,
) {
    let (tun_rx_tx, tun_rx) = mpsc::channel::<Vec<u8>>(512);
    // Dedicated OS thread blocked on Wintun's read wait event.
    let dev_rd = dev.clone();
    let stop_rd = stop.clone();
    let read_event_raw = dev.read_event as usize;
    let reader = std::thread::spawn(move || {
        while !stop_rd.load(Ordering::Relaxed) {
            if let Some(pkt) = dev_rd.recv_packet() {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
                    let _ = tun_rx_tx.blocking_send(pkt);
                }
            } else {
                unsafe {
                    WaitForSingleObject(read_event_raw as HANDLE, 50);
                }
            }
        }
    });
    // Returns once `stop` is set; dropping the receiver inside unblocks the reader.
    run_relay(dev, tun_rx, relay_socks, mtu, stop.clone()).await;
    // Join before the adapter is closed, so an immediate reconnect cannot race the previous
    // session for the same adapter GUID.
    stop.store(true, Ordering::SeqCst);
    let _ = reader.join();
}

// ------------------------------------------------------------ Public API ---

pub struct WinTun {
    stop: Arc<AtomicBool>,
    task: Option<std::thread::JoinHandle<()>>,
    wfp: Option<WfpGuard>,
    routes: Vec<RouteEntry>,
    pub phys: PhysicalRoute,
    dev: Option<Arc<WintunDev>>,
}

impl WinTun {
    pub fn up(p: &UpParams, app_dir: &Path) -> Result<Self> {
        cleanup_stale();
        let relay: SocketAddr = p
            .relay_socks
            .parse()
            .map_err(|_| anyhow!("invalid relay_socks"))?;
        if !relay.ip().is_loopback() {
            bail!("relay_socks must be loopback");
        }
        // both values end up on a netsh command line
        if !(576..=65535).contains(&p.mtu) {
            bail!("invalid MTU {}", p.mtu);
        }
        p.dns_virtual
            .parse::<Ipv4Addr>()
            .map_err(|_| anyhow!("invalid tunnel DNS address"))?;
        let phys = physical_route()
            .ok_or_else(|| anyhow!("cannot detect physical default route gateway"))?;
        let dev = Arc::new(WintunDev::open(app_dir)?);
        configure_adapter(dev.luid, p.mtu, &p.dns_virtual)?;

        // 1. Add bypass routes via physical gateway (LAN + Iran + split + keep_direct peer IPs).
        let mut added: Vec<RouteEntry> = p
            .bypass_cidrs
            .iter()
            .chain(p.keep_direct.iter())
            .filter_map(|c| parse_cidr_v4(c))
            .filter(|&(_, len)| len > 0)
            .map(|(prefix, len)| RouteEntry::new(prefix, len, phys.gateway, phys.if_index))
            .collect();
        // journal the intent first: a crash half-way through must not leave unknown routes
        save_state(&added);
        added.retain_mut(|r| {
            let Ok(prefix) = r.prefix.parse::<Ipv4Addr>() else {
                return false;
            };
            let rc = add_route(prefix, r.prefix_len, phys.gateway, phys.if_index, 5);
            r.owned = rc == Added::New;
            rc != Added::Failed
        });
        save_state(&added);

        // 2. Capture all other IPv4 traffic via split /1 routes (physical default route untouched).
        for (pfx, len) in [
            (Ipv4Addr::new(0, 0, 0, 0), 1u8),
            (Ipv4Addr::new(128, 0, 0, 0), 1u8),
        ] {
            if add_route(pfx, len, Ipv4Addr::UNSPECIFIED, dev.if_index, 1) == Added::Failed {
                // Without the capture routes "connected" would silently leak everything.
                remove_routes(&added);
                clear_state();
                bail!("cannot install the {pfx}/{len} route into the tunnel");
            }
            added.push(RouteEntry::new(
                pfx,
                len,
                Ipv4Addr::UNSPECIFIED,
                dev.if_index,
            ));
        }
        save_state(&added);

        // 3. Dynamic WFP session (auto-removed by Windows kernel on crash or exit).
        let wfp = match WfpGuard::install(
            dev.luid,
            app_dir,
            p.chain,
            p.kill_switch,
            &p.bypass_cidrs,
            &p.keep_direct,
        ) {
            Ok(w) => Some(w),
            Err(e) => {
                // Tear down routes + adapter cleanly if WFP fails.
                remove_routes(&added);
                clear_state();
                return Err(e);
            }
        };

        // 4. Start smoltcp L3 <-> SOCKS5 relay on a dedicated tokio runtime thread.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = stop.clone();
        let dev_t = dev.clone();
        let mtu = p.mtu as usize;
        let task = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build();
            if let Ok(rt) = rt {
                rt.block_on(run_wintun_relay(dev_t, relay, mtu, stop_t));
            }
        });

        Ok(Self {
            stop,
            task: Some(task),
            wfp,
            routes: added,
            phys,
            dev: Some(dev),
        })
    }

    pub fn set_chain(&mut self, chain: bool) -> Result<()> {
        if let Some(wfp) = self.wfp.as_mut() {
            wfp.set_chain(chain)?;
        }
        Ok(())
    }

    pub fn bypass_add(&mut self, ips: &[String]) {
        let mut changed = false;
        for s in ips {
            if let Ok(ip) = s.parse::<Ipv4Addr>() {
                let prefix = ip.to_string();
                if ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || self
                        .routes
                        .iter()
                        .any(|r| r.prefix == prefix && r.prefix_len == 32)
                {
                    continue;
                }
                let rc = add_route(ip, 32, self.phys.gateway, self.phys.if_index, 5);
                if rc == Added::Failed {
                    continue;
                }
                let mut entry = RouteEntry::new(ip, 32, self.phys.gateway, self.phys.if_index);
                entry.owned = rc == Added::New;
                self.routes.push(entry);
                // the kill switch must let this address out on the physical NIC too
                if let Some(wfp) = self.wfp.as_mut() {
                    let _ = wfp.permit_ip(ip);
                }
                changed = true;
            }
        }
        if changed {
            save_state(&self.routes);
        }
    }

    pub fn alive(&self) -> bool {
        self.task.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub fn down(mut self) {
        self.teardown();
    }

    fn teardown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.task.take() {
            let _ = t.join();
        }
        drop(self.wfp.take());
        // `down()` is followed by `Drop`: only the first call may touch the journal, which a
        // newer tunnel may own by then
        if !self.routes.is_empty() {
            remove_routes(&self.routes);
            self.routes.clear();
            clear_state();
        }
        drop(self.dev.take());
    }
}

impl Drop for WinTun {
    fn drop(&mut self) {
        self.teardown();
    }
}

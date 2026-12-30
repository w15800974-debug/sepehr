//! Windows Wintun TUN adapter, IP Helper route manager, and pure-Rust `smoltcp` L3 <-> SOCKS5
//! relay (talks directly to `sepehr_core::tunshim` on `127.0.0.1:SHIM_PORT`).
//!
//! Crash safety:
//! * Wintun is session-scoped: when `sepehr-helper.exe` exits or crashes, Windows immediately
//!   destroys the `Sepehr` adapter together with its `0.0.0.0/1` / `128.0.0.0/1` routes and DNS.
//! * WFP rules live in a `FWPM_SESSION_FLAG_DYNAMIC` session (auto-deleted by the kernel).
//! * Added physical-gateway bypass routes are journaled in `%ProgramData%\Sepehr\tun-state.json`
//!   so `cleanup_stale()` removes every leftover route after a hard crash or uninstall.
use crate::win_wfp::WfpGuard;
use anyhow::{anyhow, bail, Context, Result};
use sepehr_core::ipc::UpParams;
use sepehr_core::socks::{self, Target};
use sepehr_core::wgudp;
use sepehr_core::winnet::{physical_route, to_wide, PhysicalRoute};
use smoltcp::iface::{Config as SConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, DeleteIpForwardEntry2,
    InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const ADAPTER_NAME: &str = "Sepehr";
const ADAPTER_TYPE: &str = "Sepehr";
const WINTUN_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const WINTUN_PREFIX: u8 = 15;
const RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB
const MAX_TCP_FLOWS: usize = 512;
const MAX_UDP_FLOWS: usize = 256;
const TCP_BUF: usize = 128 * 1024;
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
}

fn state_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("Sepehr").join("tun-state.json")
}

fn save_state(routes: &[RouteEntry]) {
    let p = state_path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(bytes) = serde_json::to_vec(routes) {
        let _ = std::fs::write(&p, bytes);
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

fn add_route(
    prefix: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    if_index: u32,
    metric: u32,
) -> bool {
    let row = build_row(prefix, prefix_len, gateway, if_index, metric);
    let rc = unsafe { CreateIpForwardEntry2(&row) };
    // ERROR_OBJECT_ALREADY_EXISTS (5010) means already installed.
    rc == 0 || rc == 5010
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

fn run_netsh(args: &[&str]) -> Result<()> {
    let mut c = Command::new("netsh");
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

fn configure_adapter(mtu: u32, dns_virtual: &str) -> Result<()> {
    let ip_s = WINTUN_IP.to_string();
    let mask = "255.254.0.0"; // /15
    let name_arg = format!("name={ADAPTER_NAME}");
    let addr_arg = format!("addr={ip_s}");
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
    let mut tries = 0;
    while let Err(e) = run_netsh(&set_address) {
        tries += 1;
        if tries >= 10 {
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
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
    ])?;
    Ok(())
}

/// Remove any bypass routes left behind by a crashed helper process.
pub fn cleanup_stale() {
    let p = state_path();
    let Ok(bytes) = std::fs::read(&p) else {
        return;
    };
    if let Ok(entries) = serde_json::from_slice::<Vec<RouteEntry>>(&bytes) {
        for r in entries {
            if let (Ok(prefix), Ok(gw)) =
                (r.prefix.parse::<Ipv4Addr>(), r.gateway.parse::<Ipv4Addr>())
            {
                del_route(prefix, r.prefix_len, gw, r.if_index);
            }
        }
    }
    let _ = std::fs::remove_file(&p);
}

// -------------------------------------------------- smoltcp virtual device ---

struct VirtDev {
    rx: VecDeque<Vec<u8>>,
    tx_out: Vec<Vec<u8>>,
    mtu: usize,
}

struct VToken(Vec<u8>);
struct VTx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for VToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for VTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for VirtDev {
    type RxToken<'a> = VToken;
    type TxToken<'a> = VTx<'a>;

    fn receive(&mut self, _ts: SInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((VToken(p), VTx(&mut self.tx_out)))
    }

    fn transmit(&mut self, _ts: SInstant) -> Option<Self::TxToken<'_>> {
        Some(VTx(&mut self.tx_out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

struct TcpFlow {
    handle: SocketHandle,
    /// `None` once the application's FIN was passed on to the proxy.
    to_proxy: Option<mpsc::Sender<Vec<u8>>>,
    from_proxy: mpsc::Receiver<Vec<u8>>,
    pending_tx: Vec<u8>,
    eof_in: bool,
    eof_out: bool,
}

struct UdpFlow {
    tx: mpsc::Sender<(Ipv4Addr, u16, Vec<u8>)>,
    last_seen: Instant,
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    if i < hdr.len() {
        sum += (hdr[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // UDP checksum 0 is valid for IPv4.
    pkt[28..].copy_from_slice(payload);
    pkt
}

async fn run_relay(
    dev: Arc<WintunDev>,
    relay_socks: SocketAddr,
    mtu: usize,
    stop: Arc<AtomicBool>,
) {
    let (tun_rx_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(512);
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

    let mut vdev = VirtDev {
        rx: VecDeque::new(),
        tx_out: Vec::new(),
        mtu,
    };
    let mut iface = Interface::new(
        SConfig::new(HardwareAddress::Ip),
        &mut vdev,
        SInstant::now(),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(WINTUN_IP), WINTUN_PREFIX));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(WINTUN_IP);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), TcpFlow> = HashMap::new();
    let mut udp_flows: HashMap<(Ipv4Addr, u16), UdpFlow> = HashMap::new();
    let mut last_gc = Instant::now();
    // Proxy tasks wake the loop. A plain 1 ms sleep is ~15 ms on Windows, which capped every
    // connection at a couple of MB/s and kept a core busy while idle.
    let wake = Arc::new(tokio::sync::Notify::new());
    let mut woken_by: Option<Vec<u8>> = None;

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // Drain packets coming from Wintun.
        for _ in 0..256 {
            let Some(pkt) = woken_by.take().or_else(|| tun_rx.try_recv().ok()) else {
                break;
            };
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                continue;
            }
            let proto = pkt[9];
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let body = &pkt[ihl..];

            if proto == 6 && body.len() >= 20 {
                let src_port = u16::from_be_bytes([body[0], body[1]]);
                let dst_port = u16::from_be_bytes([body[2], body[3]]);
                let flags = body[13];
                let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
                let key = (src_ip, src_port, dst_ip, dst_port);
                if is_syn && !tcp_flows.contains_key(&key) && tcp_flows.len() < MAX_TCP_FLOWS {
                    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
                    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
                    let mut sock = tcp::Socket::new(rx, tx);
                    sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
                    // reap half-open / vanished local peers
                    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
                    let listen_ep = IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port);
                    if sock.listen(listen_ep).is_ok() {
                        let handle = sockets.add(sock);
                        let (to_proxy, mut rx_p) = mpsc::channel::<Vec<u8>>(64);
                        let (tx_p, from_proxy) = mpsc::channel::<Vec<u8>>(64);
                        let target =
                            Target::Ip(SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)));
                        let wake_up = wake.clone();
                        let wake_down = wake.clone();
                        tokio::spawn(async move {
                            // wakes the loop when `tx_p` is dropped by any exit path below
                            let _wake = WakeOnDrop(wake_down.clone());
                            let tx_p = tx_p;
                            let Ok(stream) =
                                socks::connect_via(relay_socks, &target, Duration::from_secs(8))
                                    .await
                            else {
                                return;
                            };
                            stream.set_nodelay(true).ok();
                            let (mut sr, mut sw) = stream.into_split();
                            let up = tokio::spawn(async move {
                                while let Some(chunk) = rx_p.recv().await {
                                    wake_up.notify_one();
                                    if sw.write_all(&chunk).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = sw.shutdown().await;
                            });
                            let mut buf = vec![0u8; 32 * 1024];
                            loop {
                                match sr.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if tx_p.send(buf[..n].to_vec()).await.is_err() {
                                            break;
                                        }
                                        wake_down.notify_one();
                                    }
                                }
                            }
                            // the server finished sending: the application may still upload
                            drop(tx_p);
                            wake_down.notify_one();
                            let _ = up.await;
                        });
                        tcp_flows.insert(
                            key,
                            TcpFlow {
                                handle,
                                to_proxy: Some(to_proxy),
                                from_proxy,
                                pending_tx: Vec::new(),
                                eof_in: false,
                                eof_out: false,
                            },
                        );
                    }
                }
                vdev.rx.push_back(pkt);
            } else if proto == 17 && body.len() >= 8 {
                let src_port = u16::from_be_bytes([body[0], body[1]]);
                let dst_port = u16::from_be_bytes([body[2], body[3]]);
                let payload = body[8..].to_vec();
                let ukey = (src_ip, src_port);
                // a flow whose association failed or idled out must be rebuilt, not reused
                if udp_flows.get(&ukey).is_some_and(|f| f.tx.is_closed()) {
                    udp_flows.remove(&ukey);
                }
                if !udp_flows.contains_key(&ukey) && udp_flows.len() < MAX_UDP_FLOWS {
                    let (utx, mut urx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(64);
                    let dev_u = dev.clone();
                    tokio::spawn(async move {
                        let Ok((_ctl, sock, _relay)) = wgudp::associate(relay_socks).await else {
                            return;
                        };
                        let sock = Arc::new(sock);
                        let mut frame = vec![0u8; 65536];
                        let mut rbuf = vec![0u8; 65536];
                        loop {
                            tokio::select! {
                                req = tokio::time::timeout(Duration::from_secs(60), urx.recv()) => {
                                    match req {
                                        Ok(Some((dip, dport, data))) => {
                                            if let Some(n) = wgudp::write_socks_udp(&mut frame, dip, dport, &data) {
                                                let _ = sock.send(&frame[..n]).await;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                                rep = sock.recv(&mut rbuf) => {
                                    let Ok(n) = rep else { break };
                                    if let Some((Some(from_v4), off)) = wgudp::unwrap(&rbuf[..n]) {
                                        let pkt = build_ipv4_udp(*from_v4.ip(), from_v4.port(), src_ip, src_port, &rbuf[off..n]);
                                        dev_u.send_packet(&pkt);
                                    }
                                }
                            }
                        }
                    });
                    udp_flows.insert(
                        ukey,
                        UdpFlow {
                            tx: utx,
                            last_seen: Instant::now(),
                        },
                    );
                }
                if let Some(f) = udp_flows.get_mut(&ukey) {
                    f.last_seen = Instant::now();
                    let _ = f.tx.try_send((dst_ip, dst_port, payload));
                }
            }
        }

        // Ingest first, so the pump below sees this iteration's data: the loop sleeps until the
        // next event and must not leave received bytes waiting in a socket buffer.
        iface.poll(SInstant::now(), &mut vdev, &mut sockets);

        // Pump active TCP flows between smoltcp and SOCKS5 channels.
        let mut dead_tcp = Vec::new();
        for (&key, flow) in &mut tcp_flows {
            let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
            while sock.can_recv() && !flow.eof_in {
                let Some(to_proxy) = flow.to_proxy.as_ref() else {
                    break;
                };
                let got = sock.recv(|data| {
                    let take = data.len().min(32 * 1024);
                    match to_proxy.try_send(data[..take].to_vec()) {
                        Ok(()) => (take, (take, false)),
                        Err(mpsc::error::TrySendError::Full(_)) => (0, (0, false)),
                        Err(mpsc::error::TrySendError::Closed(_)) => (take, (take, true)),
                    }
                });
                match got {
                    Ok((_, true)) => flow.eof_in = true,
                    Ok((n, false)) if n > 0 => {}
                    _ => break,
                }
            }
            // the application sent FIN and everything was forwarded: half-close upstream
            if !sock.can_recv() && sock.state() == tcp::State::CloseWait {
                flow.to_proxy = None;
            }
            if !flow.eof_out {
                while flow.pending_tx.is_empty() {
                    match flow.from_proxy.try_recv() {
                        Ok(b) => flow.pending_tx = b,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.eof_out = true;
                            sock.close();
                            flow.eof_out = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                    if sock.can_send() {
                        if let Ok(sent) = sock.send_slice(&flow.pending_tx) {
                            flow.pending_tx.drain(..sent);
                        }
                    }
                }
                if !flow.pending_tx.is_empty() && sock.can_send() {
                    if let Ok(sent) = sock.send_slice(&flow.pending_tx) {
                        flow.pending_tx.drain(..sent);
                    }
                }
            }
            if (!sock.is_active() && !sock.can_recv() && flow.eof_out && flow.pending_tx.is_empty())
                || sock.state() == tcp::State::Closed
            {
                dead_tcp.push(key);
            }
        }
        for k in dead_tcp {
            if let Some(f) = tcp_flows.remove(&k) {
                sockets.remove(f.handle);
            }
        }

        // Poll smoltcp and flush synthesized IPv4 packets back to Wintun.
        iface.poll(SInstant::now(), &mut vdev, &mut sockets);
        for out in vdev.tx_out.drain(..) {
            dev.send_packet(&out);
        }

        if last_gc.elapsed() > Duration::from_secs(15) {
            last_gc = Instant::now();
            udp_flows.retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(60));
        }
        if !tun_rx.is_empty() {
            tokio::task::yield_now().await;
            continue;
        }
        let delay = iface
            .poll_delay(SInstant::now(), &sockets)
            .map_or(50_000, |d| d.total_micros())
            .clamp(1_000, 50_000);
        tokio::select! {
            pkt = tun_rx.recv() => woken_by = pkt,
            _ = wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_micros(delay)) => {}
        }
    }
    // Unblock and join the reader before the adapter is closed, so an immediate reconnect
    // cannot race the previous session for the same adapter GUID.
    stop.store(true, Ordering::SeqCst);
    drop(tun_rx);
    let _ = reader.join();
}

struct WakeOnDrop(Arc<tokio::sync::Notify>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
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
        let phys = physical_route()
            .ok_or_else(|| anyhow!("cannot detect physical default route gateway"))?;
        let dev = Arc::new(WintunDev::open(app_dir)?);
        configure_adapter(p.mtu, &p.dns_virtual)?;

        let mut added = Vec::new();
        // 1. Add bypass routes via physical gateway (LAN + Iran + split + keep_direct peer IPs).
        for cidr in p.bypass_cidrs.iter().chain(p.keep_direct.iter()) {
            if let Some((prefix, len)) = parse_cidr_v4(cidr) {
                if add_route(prefix, len, phys.gateway, phys.if_index, 5) {
                    added.push(RouteEntry {
                        prefix: prefix.to_string(),
                        prefix_len: len,
                        gateway: phys.gateway.to_string(),
                        if_index: phys.if_index,
                    });
                }
            }
        }
        save_state(&added);

        // 2. Capture all other IPv4 traffic via split /1 routes (physical default route untouched).
        for (pfx, len) in [
            (Ipv4Addr::new(0, 0, 0, 0), 1u8),
            (Ipv4Addr::new(128, 0, 0, 0), 1u8),
        ] {
            if !add_route(pfx, len, Ipv4Addr::UNSPECIFIED, dev.if_index, 1) {
                // Without the capture routes "connected" would silently leak everything.
                for r in &added {
                    if let (Ok(pf), Ok(gw)) =
                        (r.prefix.parse::<Ipv4Addr>(), r.gateway.parse::<Ipv4Addr>())
                    {
                        del_route(pf, r.prefix_len, gw, r.if_index);
                    }
                }
                let _ = std::fs::remove_file(state_path());
                bail!("cannot install the {pfx}/{len} route into the tunnel");
            } else {
                added.push(RouteEntry {
                    prefix: pfx.to_string(),
                    prefix_len: len,
                    gateway: "0.0.0.0".into(),
                    if_index: dev.if_index,
                });
            }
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
                for r in &added {
                    if let (Ok(pf), Ok(gw)) =
                        (r.prefix.parse::<Ipv4Addr>(), r.gateway.parse::<Ipv4Addr>())
                    {
                        del_route(pf, r.prefix_len, gw, r.if_index);
                    }
                }
                let _ = std::fs::remove_file(state_path());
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
                rt.block_on(run_relay(dev_t, relay, mtu, stop_t));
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
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !self
                        .routes
                        .iter()
                        .any(|r| r.prefix == prefix && r.prefix_len == 32)
                    && add_route(ip, 32, self.phys.gateway, self.phys.if_index, 5)
                {
                    self.routes.push(RouteEntry {
                        prefix: ip.to_string(),
                        prefix_len: 32,
                        gateway: self.phys.gateway.to_string(),
                        if_index: self.phys.if_index,
                    });
                    // the kill switch must let this address out on the physical NIC too
                    if let Some(wfp) = self.wfp.as_mut() {
                        let _ = wfp.permit_ip(ip);
                    }
                    changed = true;
                }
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
        for r in self.routes.drain(..) {
            if let (Ok(pf), Ok(gw)) = (r.prefix.parse::<Ipv4Addr>(), r.gateway.parse::<Ipv4Addr>())
            {
                del_route(pf, r.prefix_len, gw, r.if_index);
            }
        }
        let _ = std::fs::remove_file(state_path());
        drop(self.dev.take());
    }
}

impl Drop for WinTun {
    fn drop(&mut self) {
        self.teardown();
    }
}

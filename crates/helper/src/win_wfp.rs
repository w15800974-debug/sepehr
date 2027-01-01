//! Windows Filtering Platform (WFP) dynamic session for Sepehr TUN mode.
//!
//! Uses `FWPM_SESSION_FLAG_DYNAMIC` so the Windows kernel automatically deletes
//! our sublayer and every single filter the instant the engine handle closes —
//! even on `TerminateProcess`, crash, or power loss.
use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::Path;
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_FLAGS_NONE_SET,
    FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_VALUE0, FWP_VALUE0_0,
};

#[link(name = "fwpuclnt")]
extern "system" {
    fn FwpmEngineOpen0(
        server_name: *const u16,
        authn_service: u32,
        auth_identity: *const c_void,
        session: *const FWPM_SESSION0,
        engine_handle: *mut *mut c_void,
    ) -> u32;
}

const RPC_C_AUTHN_DEFAULT: u32 = u32::MAX;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// Deterministic GUID identifying Sepehr's dynamic WFP sublayer.
const SUBLAYER_GUID: GUID = GUID {
    data1: 0x5E9E_4A10,
    data2: 0x7C2D,
    data3: 0x4F31,
    data4: [0x9A, 0x42, 0x8B, 0x51, 0x3D, 0x6E, 0x10, 0x01],
};

const SESSION_GUID: GUID = GUID {
    data1: 0x5E9E_4A10,
    data2: 0x7C2D,
    data3: 0x4F31,
    data4: [0x9A, 0x42, 0x8B, 0x51, 0x3D, 0x6E, 0x10, 0x02],
};

// The hold session lives next to the tunnel's own, so neither may reuse the other's keys.
const HOLD_SUBLAYER_GUID: GUID = GUID {
    data1: 0x5E9E_4A10,
    data2: 0x7C2D,
    data3: 0x4F31,
    data4: [0x9A, 0x42, 0x8B, 0x51, 0x3D, 0x6E, 0x10, 0x03],
};

const HOLD_SESSION_GUID: GUID = GUID {
    data1: 0x5E9E_4A10,
    data2: 0x7C2D,
    data3: 0x4F31,
    data4: [0x9A, 0x42, 0x8B, 0x51, 0x3D, 0x6E, 0x10, 0x04],
};

pub struct WfpGuard {
    engine: *mut c_void,
    wintun_luid: u64,
    quic_filter_id: Option<u64>,
    kill_switch: bool,
}

// SAFETY: WFP engine handles are thread-safe kernel handles released once in Drop.
unsafe impl Send for WfpGuard {}

fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn weight_val(w: u8) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: w },
    }
}

fn cond_uint32(field: GUID, match_type: i32, v: u32) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: v },
        },
    }
}

fn cond_uint64_ptr(field: GUID, match_type: i32, ptr: *mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: ptr },
        },
    }
}

fn cond_uint16(field: GUID, match_type: i32, v: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: v },
        },
    }
}

fn cond_uint8(field: GUID, match_type: i32, v: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: v },
        },
    }
}

fn cond_app_id(blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        },
    }
}

fn cond_v4_mask(mask: *mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: mask },
        },
    }
}

/// `a.b.c.d/n`, or a bare address (= /32): the reconnect permits arrive without a prefix.
fn parse_cidr(s: &str) -> Option<(u32, u32)> {
    let (ip_s, bits_s) = s.split_once('/').unwrap_or((s, "32"));
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let bits: u32 = bits_s.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let addr = u32::from(ip);
    let mask = if bits == 0 { 0 } else { (!0u32) << (32 - bits) };
    Some((addr & mask, mask))
}

unsafe fn add_filter(
    engine: *mut c_void,
    name: &[u16],
    layer: GUID,
    action: u32,
    weight: u8,
    conds: &[FWPM_FILTER_CONDITION0],
) -> Result<u64> {
    add_filter_in(engine, SUBLAYER_GUID, name, layer, action, weight, conds)
}

unsafe fn add_filter_in(
    engine: *mut c_void,
    sublayer: GUID,
    name: &[u16],
    layer: GUID,
    action: u32,
    weight: u8,
    conds: &[FWPM_FILTER_CONDITION0],
) -> Result<u64> {
    let mut f: FWPM_FILTER0 = std::mem::zeroed();
    f.displayData.name = name.as_ptr().cast_mut();
    f.layerKey = layer;
    f.subLayerKey = sublayer;
    f.weight = weight_val(weight);
    f.action = FWPM_ACTION0 {
        r#type: action,
        Anonymous: std::mem::zeroed(),
    };
    f.numFilterConditions = conds.len() as u32;
    f.filterCondition = if conds.is_empty() {
        std::ptr::null_mut()
    } else {
        conds.as_ptr().cast_mut()
    };
    let mut id = 0u64;
    let rc = FwpmFilterAdd0(engine, &f, std::ptr::null_mut(), &mut id);
    if rc != 0 {
        return Err(anyhow!("FwpmFilterAdd0 failed (0x{rc:08x})"));
    }
    Ok(id)
}

unsafe fn add_quic_block_filter(engine: *mut c_void, mut wintun_luid: u64) -> Result<u64> {
    let name = wide("Sepehr Block QUIC UDP 443");
    let conds = [
        cond_uint64_ptr(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_MATCH_EQUAL,
            &mut wintun_luid,
        ),
        cond_uint8(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, IPPROTO_UDP),
        cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, 443),
    ];
    add_filter(
        engine,
        &name,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWP_ACTION_BLOCK,
        12,
        &conds,
    )
}

impl WfpGuard {
    /// Open a dynamic WFP session and install DNS-leak guard, IPv6 block, optional QUIC block,
    /// and optional Kill Switch. Every rule disappears automatically when this guard drops or
    /// the process dies.
    pub fn install(
        mut wintun_luid: u64,
        app_dir: &Path,
        chain: bool,
        kill_switch: bool,
        bypass_cidrs: &[String],
        keep_direct: &[String],
    ) -> Result<Self> {
        let sname = wide("Sepehr Dynamic Firewall");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.sessionKey = SESSION_GUID;
        session.displayData.name = sname.as_ptr().cast_mut();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid session struct passed to FwpmEngineOpen0.
        let rc = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_DEFAULT,
                std::ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != 0 || engine.is_null() {
            return Err(anyhow!("FwpmEngineOpen0 failed (0x{rc:08x})"));
        }

        let mut guard = Self {
            engine,
            wintun_luid,
            quic_filter_id: None,
            kill_switch,
        };

        let tx_rc = unsafe { FwpmTransactionBegin0(engine, 0) };
        if tx_rc != 0 {
            return Err(anyhow!("FwpmTransactionBegin0 failed (0x{tx_rc:08x})"));
        }

        let res = (|| -> Result<()> {
            let sl_name = wide("Sepehr TUN Sublayer");
            let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sublayer.subLayerKey = SUBLAYER_GUID;
            sublayer.displayData.name = sl_name.as_ptr().cast_mut();
            sublayer.weight = 0xFFFF;
            let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
            if rc != 0 {
                return Err(anyhow!("FwpmSubLayerAdd0 failed (0x{rc:08x})"));
            }

            let mut app_blobs: Vec<*mut FWP_BYTE_BLOB> = Vec::new();
            for exe in [
                "aether.exe",
                "sepehr-desktop.exe",
                "sepehr.exe",
                "sepehr-helper.exe",
            ] {
                let p = app_dir.join(exe);
                if p.is_file() {
                    let wp = wide(&p.to_string_lossy());
                    let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                    let rc = unsafe { FwpmGetAppIdFromFileName0(wp.as_ptr(), &mut blob) };
                    if rc == 0 && !blob.is_null() {
                        app_blobs.push(blob);
                    }
                }
            }

            let install_res = (|| -> Result<()> {
                let nm_lo = wide("Sepehr Permit Loopback");
                let nm_tun = wide("Sepehr Permit Wintun");
                let nm_app = wide("Sepehr Permit Sepehr App");
                let nm_dns_blk = wide("Sepehr Block Outside DNS");
                let nm_v6_blk = wide("Sepehr Block Non-Loopback IPv6");
                let nm_lan = wide("Sepehr Permit LAN");
                let nm_dhcp = wide("Sepehr Permit DHCP");
                let nm_ks = wide("Sepehr Kill Switch Block");

                unsafe {
                    // 1. Always permit loopback (both v4 and v6).
                    let lo_cond = [cond_uint32(
                        FWPM_CONDITION_FLAGS,
                        FWP_MATCH_FLAGS_ALL_SET,
                        FWP_CONDITION_FLAG_IS_LOOPBACK,
                    )];
                    add_filter(
                        engine,
                        &nm_lo,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWP_ACTION_PERMIT,
                        15,
                        &lo_cond,
                    )?;
                    add_filter(
                        engine,
                        &nm_lo,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        FWP_ACTION_PERMIT,
                        15,
                        &lo_cond,
                    )?;

                    // 2. Always block non-loopback IPv6 (fail fast so Happy Eyeballs picks IPv4).
                    let non_lo_cond = [cond_uint32(
                        FWPM_CONDITION_FLAGS,
                        FWP_MATCH_FLAGS_NONE_SET,
                        FWP_CONDITION_FLAG_IS_LOOPBACK,
                    )];
                    add_filter(
                        engine,
                        &nm_v6_blk,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        FWP_ACTION_BLOCK,
                        10,
                        &non_lo_cond,
                    )?;

                    // 3. Permit Sepehr executables (Aether / Windscribe / direct bypass lane).
                    for &blob in &app_blobs {
                        let c = [cond_app_id(blob)];
                        add_filter(
                            engine,
                            &nm_app,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            FWP_ACTION_PERMIT,
                            14,
                            &c,
                        )?;
                    }

                    // 4. Optional QUIC reject on Wintun (weight 12, below loopback/app permit).
                    if chain {
                        guard.quic_filter_id = Some(add_quic_block_filter(engine, wintun_luid)?);
                    }

                    // 5. Permit traffic leaving through the Wintun interface (weight 11).
                    let tun_cond = [cond_uint64_ptr(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_MATCH_EQUAL,
                        &mut wintun_luid,
                    )];
                    add_filter(
                        engine,
                        &nm_tun,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWP_ACTION_PERMIT,
                        11,
                        &tun_cond,
                    )?;

                    // 6. DNS leak guard: block port 53 outside Wintun/loopback/Sepehr apps (weight 9).
                    for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                        let dns_cond = [
                            cond_uint8(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, proto),
                            cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, 53),
                        ];
                        add_filter(
                            engine,
                            &nm_dns_blk,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            FWP_ACTION_BLOCK,
                            9,
                            &dns_cond,
                        )?;
                    }

                    // 7. Kill Switch: permit DHCP, LAN, multicast, and bypass CIDRs, then block rest.
                    if kill_switch {
                        let dhcp_cond = [
                            cond_uint8(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, IPPROTO_UDP),
                            cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, 67),
                        ];
                        add_filter(
                            engine,
                            &nm_dhcp,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            FWP_ACTION_PERMIT,
                            13,
                            &dhcp_cond,
                        )?;
                        let mut masks = Vec::new();
                        for cidr in [
                            "10.0.0.0/8",
                            "172.16.0.0/12",
                            "192.168.0.0/16",
                            "169.254.0.0/16",
                            "224.0.0.0/4",
                            "255.255.255.255/32",
                        ]
                        .into_iter()
                        .chain(keep_direct.iter().map(String::as_str))
                        .chain(bypass_cidrs.iter().map(String::as_str))
                        {
                            if let Some((addr, mask)) = parse_cidr(cidr) {
                                masks.push(FWP_V4_ADDR_AND_MASK { addr, mask });
                            }
                        }
                        for m in &mut masks {
                            let c = [cond_v4_mask(m as *mut FWP_V4_ADDR_AND_MASK)];
                            add_filter(
                                engine,
                                &nm_lan,
                                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                FWP_ACTION_PERMIT,
                                8,
                                &c,
                            )?;
                        }
                        add_filter(
                            engine,
                            &nm_ks,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            FWP_ACTION_BLOCK,
                            1,
                            &[],
                        )?;
                    }
                }
                Ok(())
            })();

            for blob in app_blobs {
                let mut raw = blob.cast::<c_void>();
                unsafe { FwpmFreeMemory0(&mut raw) };
            }
            install_res
        })();

        match res {
            Ok(()) => {
                let rc = unsafe { FwpmTransactionCommit0(engine) };
                if rc != 0 {
                    unsafe { FwpmTransactionAbort0(engine) };
                    return Err(anyhow!("FwpmTransactionCommit0 failed (0x{rc:08x})"));
                }
                Ok(guard)
            }
            Err(e) => {
                unsafe { FwpmTransactionAbort0(engine) };
                Err(e)
            }
        }
    }

    /// The kill switch while there is no tunnel: loopback, Sepehr's own programs (the reconnect),
    /// the LAN, DHCP and `permits` may leave; DNS of other programs only when `dns` is set.
    /// `slot` alternates between two key sets so a new hold is installed before the old one goes.
    pub fn hold(app_dir: &Path, permits: &[String], dns: bool, slot: bool) -> Result<Self> {
        let keys = |mut g: GUID| {
            g.data4[6] ^= u8::from(slot);
            g
        };
        let hold_sublayer = keys(HOLD_SUBLAYER_GUID);
        let sname = wide("Sepehr Reconnect Hold");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.sessionKey = keys(HOLD_SESSION_GUID);
        session.displayData.name = sname.as_ptr().cast_mut();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid session struct passed to FwpmEngineOpen0.
        let rc = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_DEFAULT,
                std::ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != 0 || engine.is_null() {
            return Err(anyhow!("FwpmEngineOpen0 failed (0x{rc:08x})"));
        }
        // dropping the guard closes the session, which removes whatever was added
        let guard = Self {
            engine,
            wintun_luid: 0,
            quic_filter_id: None,
            kill_switch: true,
        };
        // SAFETY: the engine handle is open.
        let rc = unsafe { FwpmTransactionBegin0(engine, 0) };
        if rc != 0 {
            return Err(anyhow!("FwpmTransactionBegin0 failed (0x{rc:08x})"));
        }
        let mut apps: Vec<*mut FWP_BYTE_BLOB> = Vec::new();
        for exe in [
            "aether.exe",
            "psiphon-tunnel-core.exe",
            "sepehr-desktop.exe",
            "sepehr.exe",
            "sepehr-helper.exe",
        ] {
            let p = app_dir.join(exe);
            if p.is_file() {
                let wp = wide(&p.to_string_lossy());
                let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                // SAFETY: NUL-terminated path; the blob is freed below.
                let rc = unsafe { FwpmGetAppIdFromFileName0(wp.as_ptr(), &mut blob) };
                if rc == 0 && !blob.is_null() {
                    apps.push(blob);
                }
            }
        }
        let res = (|| -> Result<()> {
            let sl_name = wide("Sepehr Hold Sublayer");
            let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sublayer.subLayerKey = hold_sublayer;
            sublayer.displayData.name = sl_name.as_ptr().cast_mut();
            sublayer.weight = 0xFFFE;
            // SAFETY: valid sublayer struct; the name outlives the call.
            let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
            if rc != 0 {
                return Err(anyhow!("FwpmSubLayerAdd0 failed (0x{rc:08x})"));
            }
            let name = wide("Sepehr Reconnect Hold");
            let add = |layer: GUID, action, weight, conds: &[FWPM_FILTER_CONDITION0]| {
                // SAFETY: conditions and the memory they point to outlive the call.
                unsafe { add_filter_in(engine, hold_sublayer, &name, layer, action, weight, conds) }
            };
            let v4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            let v6 = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            let loopback = [cond_uint32(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_CONDITION_FLAG_IS_LOOPBACK,
            )];
            add(v4, FWP_ACTION_PERMIT, 15, &loopback)?;
            add(v6, FWP_ACTION_PERMIT, 15, &loopback)?;
            add(v6, FWP_ACTION_BLOCK, 1, &[])?;
            for &blob in &apps {
                add(v4, FWP_ACTION_PERMIT, 14, &[cond_app_id(blob)])?;
            }
            let dhcp = [
                cond_uint8(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, IPPROTO_UDP),
                cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, 67),
            ];
            add(v4, FWP_ACTION_PERMIT, 13, &dhcp)?;
            for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                let conds = [
                    cond_uint8(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, proto),
                    cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, 53),
                ];
                let action = if dns {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                };
                add(v4, action, 9, &conds)?;
            }
            for cidr in [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ]
            .into_iter()
            .chain(permits.iter().map(String::as_str))
            {
                if let Some((addr, mask)) = parse_cidr(cidr) {
                    let mut m = FWP_V4_ADDR_AND_MASK { addr, mask };
                    let c = [cond_v4_mask(&mut m)];
                    add(v4, FWP_ACTION_PERMIT, 8, &c)?;
                }
            }
            add(v4, FWP_ACTION_BLOCK, 1, &[])?;
            Ok(())
        })();
        for blob in apps {
            let mut raw = blob.cast::<c_void>();
            // SAFETY: allocated by FwpmGetAppIdFromFileName0, freed once.
            unsafe { FwpmFreeMemory0(&mut raw) };
        }
        match res {
            Ok(()) => {
                // SAFETY: a transaction is open on this engine.
                let rc = unsafe { FwpmTransactionCommit0(engine) };
                if rc != 0 {
                    unsafe { FwpmTransactionAbort0(engine) };
                    return Err(anyhow!("FwpmTransactionCommit0 failed (0x{rc:08x})"));
                }
                Ok(guard)
            }
            Err(e) => {
                // SAFETY: a transaction is open on this engine.
                unsafe { FwpmTransactionAbort0(engine) };
                Err(e)
            }
        }
    }

    /// Let one more bypass address (DNS-learned direct domain) through the kill switch.
    pub fn permit_ip(&mut self, ip: Ipv4Addr) -> Result<()> {
        if !self.kill_switch {
            return Ok(());
        }
        let name = wide("Sepehr Permit Bypass IP");
        let mut mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(ip),
            mask: u32::MAX,
        };
        let conds = [cond_v4_mask(&mut mask)];
        // SAFETY: `mask` and `name` outlive the call; the engine handle is open.
        unsafe {
            add_filter(
                self.engine,
                &name,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT,
                8,
                &conds,
            )?;
        }
        Ok(())
    }

    /// Dynamically enable or remove the QUIC UDP/443 reject rule without disturbing the tunnel.
    pub fn set_chain(&mut self, chain: bool) -> Result<()> {
        if chain && self.quic_filter_id.is_none() {
            let id = unsafe { add_quic_block_filter(self.engine, self.wintun_luid)? };
            self.quic_filter_id = Some(id);
        } else if !chain {
            if let Some(id) = self.quic_filter_id.take() {
                unsafe {
                    let _ = FwpmFilterDeleteById0(self.engine, id);
                }
            }
        }
        Ok(())
    }
}

impl Drop for WfpGuard {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // Closing a FWPM_SESSION_FLAG_DYNAMIC handle atomically deletes all filters & sublayer.
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_cidr;

    #[test]
    fn bare_addresses_are_host_routes() {
        assert_eq!(parse_cidr("1.2.3.4"), Some((0x0102_0304, u32::MAX)));
        assert_eq!(parse_cidr("10.1.2.3/8"), Some((0x0a00_0000, 0xff00_0000)));
        assert_eq!(parse_cidr("0.0.0.0/0"), Some((0, 0)));
        assert_eq!(parse_cidr("1.2.3.4/33"), None);
        assert_eq!(parse_cidr("example.com"), None);
    }
}

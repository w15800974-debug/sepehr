//! sepehr-helper — the only privileged piece of Sepehr.
//!
//! `serve` listens on `/run/sepehr/helper.sock` (or the systemd-activated
//! socket), authenticates the peer with `SO_PEERCRED` and speaks one JSON line
//! per request. `cleanup` removes leftovers (routes, rules, nftables, DNS) of
//! a crash.
//!
//! The connection is a lease: when it closes the TUN is torn down.

use crate::{tun, update};
use anyhow::Result;
use sepehr_core::ipc::{Request, Response, UpParams, HELPER_SOCKET};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_REQ_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONCURRENT_THREADS: usize = 32;
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: `on_signal` only performs an atomic store (async-signal-safe).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // no SA_RESTART so accept() wakes promptly
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

fn wipe_string(s: &mut String) {
    if s.is_empty() {
        return;
    }
    // SAFETY: zeroing the owned UTF-8 buffer bytes with volatile writes before clearing.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    s.clear();
}

fn wipe_params_secrets(p: &mut UpParams) {
    if let Some(w) = p.wg.as_mut() {
        wipe_string(&mut w.private_key);
        wipe_string(&mut w.preshared_key);
    }
    if let Some(k) = p.ike.as_mut() {
        wipe_string(&mut k.username);
        wipe_string(&mut k.password);
    }
}

struct Active {
    owner: u64,
    owner_uid: u32,
    tun: tun::Tun,
    params: UpParams,
}

/// The kill switch of a tunnel that is being re-established (locked after `active`).
struct Held {
    owner: u64,
    params: UpParams,
}

struct State {
    active: Mutex<Option<Active>>,
    held: Mutex<Option<Held>>,
    /// Users an administrator authorised through Polkit while this helper runs.
    granted: Mutex<Vec<u32>>,
    next_conn: AtomicU64,
    allowed_uids: Vec<u32>,
    once: bool,
    /// Authorised connections that are open right now (the pkexec `--once`
    /// helper serves several: the session lease AND the DNS-bypass pump).
    conns: AtomicUsize,
    /// Total handler threads currently running (capped at `MAX_CONCURRENT_THREADS`).
    threads: AtomicUsize,
}

struct ThreadGuard<'a>(&'a State);

impl Drop for ThreadGuard<'_> {
    fn drop(&mut self) {
        self.0.threads.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ConnGuard<'a>(&'a State, bool);

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        let left = self.0.conns.fetch_sub(1, Ordering::SeqCst) - 1;
        if self.1 {
            let tun_active = self
                .0
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some();
            if should_exit(self.0.once, left, tun_active) {
                std::process::exit(0);
            }
        }
    }
}

/// A `--once` helper (started through pkexec) ends only when the last client is
/// gone **and** nobody owns a TUN any more. v0.2.0 exited as soon as *any*
/// connection closed, which killed the helper under a live TUN (leaving
/// nftables, the kill switch and /etc/resolv.conf behind) whenever the
/// bypass-pump's second connection closed.
fn should_exit(once: bool, open_conns: usize, tun_active: bool) -> bool {
    once && open_conns == 0 && !tun_active
}

fn peer_cred(s: &UnixStream) -> Option<(u32, u32)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd and correctly sized out-parameter.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (r == 0).then_some((cred.uid, cred.gid))
}

/// Members of the `sepehr` group (primary or supplementary, via NSS `getpwuid_r`/`getgrouplist`).
fn in_sepehr_group(uid: u32) -> bool {
    use std::ffi::{CStr, CString};
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut pbuf = vec![0u8; 4096];
    let mut pres: *mut libc::passwd = std::ptr::null_mut();
    let (name, primary_gid) = loop {
        // SAFETY: valid pointers and buffer length for `getpwuid_r`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                pbuf.as_mut_ptr().cast(),
                pbuf.len(),
                &mut pres,
            )
        };
        if rc == libc::ERANGE && pbuf.len() < 1024 * 1024 {
            pbuf.resize(pbuf.len() * 2, 0);
            continue;
        }
        if rc != 0 || pres.is_null() {
            return false;
        }
        let pw = unsafe { pwd.assume_init_ref() };
        if pw.pw_name.is_null() {
            return false;
        }
        let cname = unsafe { CStr::from_ptr(pw.pw_name) }.to_owned();
        break (cname, pw.pw_gid);
    };

    let grp_name = CString::new("sepehr").unwrap();
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut gbuf = vec![0u8; 4096];
    let mut gres: *mut libc::group = std::ptr::null_mut();
    let target_gid = loop {
        // SAFETY: valid pointers and buffer length for `getgrnam_r`.
        let rc = unsafe {
            libc::getgrnam_r(
                grp_name.as_ptr(),
                grp.as_mut_ptr(),
                gbuf.as_mut_ptr().cast(),
                gbuf.len(),
                &mut gres,
            )
        };
        if rc == libc::ERANGE && gbuf.len() < 1024 * 1024 {
            gbuf.resize(gbuf.len() * 2, 0);
            continue;
        }
        if rc != 0 || gres.is_null() {
            return false;
        }
        break unsafe { grp.assume_init_ref() }.gr_gid;
    };

    if primary_gid == target_gid {
        return true;
    }

    let mut groups: Vec<libc::gid_t> = vec![0; 64];
    loop {
        let mut ngroups = groups.len() as libc::c_int;
        // SAFETY: `name` is NUL-terminated and `groups` has `ngroups` capacity.
        let rc = unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if rc >= 0 {
            groups.truncate(ngroups as usize);
            return groups.contains(&target_gid);
        }
        if ngroups as usize <= groups.len() || ngroups > 65_536 {
            return false;
        }
        groups.resize(ngroups as usize, 0);
    }
}

fn can_bypass_add(owner_conn: u64, owner_uid: u32, conn: u64, uid: u32) -> bool {
    owner_conn == conn || owner_uid == uid || uid == 0
}

fn read_line_limited(r: &mut BufReader<UnixStream>, max: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            return Ok(Vec::new());
        }
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                // Idle leases stay open across timeouts; stalled partial JSON lines are dropped.
                if out.is_empty() {
                    continue;
                }
                return Err(e);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(out);
        }
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request exceeded size limit",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            r.consume(take);
            return Ok(out);
        }
        let len = buf.len();
        if out.len() + len > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request exceeded size limit",
            ));
        }
        out.extend_from_slice(buf);
        r.consume(len);
    }
}

fn authorized(st: &State, uid: u32) -> bool {
    uid == 0
        || st.allowed_uids.contains(&uid)
        || st
            .granted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&uid)
        || in_sepehr_group(uid)
}

fn respond(w: &mut UnixStream, r: &Response) -> bool {
    let mut b = serde_json::to_vec(r).unwrap_or_default();
    b.push(b'\n');
    w.write_all(&b).is_ok()
}

fn teardown_if_owner(st: &State, conn: u64) {
    let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().map(|a| a.owner == conn).unwrap_or(false) {
        if let Some(a) = g.take() {
            let params = a.params.clone();
            a.tun.down(&params);
            crate::hlog!("sepehr-helper: lease ended — TUN torn down");
        }
    }
    release_held(st, conn);
}

/// The owner disconnected on purpose (or died): lift a held kill switch.
fn release_held(st: &State, conn: u64) {
    let mut h = st.held.lock().unwrap_or_else(|e| e.into_inner());
    if h.as_ref().is_some_and(|h| h.owner == conn) {
        *h = None;
        tun::release_hold();
    }
}

/// Addresses the reconnect must still reach; anything that is not a plain IP is dropped.
fn hold_permits(permit: &[String], params: &UpParams) -> Vec<std::net::IpAddr> {
    permit
        .iter()
        .chain(params.ike.as_ref().map(|k| &k.server))
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_unspecified())
        .take(64)
        .collect()
}

fn handle(st: Arc<State>, stream: UnixStream) {
    let _thread_guard = ThreadGuard(&st);
    let conn_guard = ConnGuard(&st, false);
    let conn = st.next_conn.fetch_add(1, Ordering::SeqCst);
    let Some((uid, _gid)) = peer_cred(&stream) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut w = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    if !authorized(&st, uid) {
        // take the request first: closing over unread data resets the peer before it reads us
        let mut first = BufReader::new(stream);
        let _ = read_line_limited(&mut first, MAX_REQ_BYTES);
        respond(
            &mut w,
            &Response::err("not authorized: add your user to the 'sepehr' group or use pkexec"),
        );
        return;
    }
    let mut conn_guard = conn_guard;
    conn_guard.1 = true;
    let mut r = BufReader::new(stream);
    // only the connection that installed the anti-WebRTC block may lift it
    // (v0.1.0 lifted it whenever *any* client disconnected)
    let mut owns_udp_block = false;
    loop {
        let line = match read_line_limited(&mut r, MAX_REQ_BYTES) {
            Ok(b) if b.is_empty() => break,
            Ok(b) => b,
            Err(_) => break,
        };
        let resp = match serde_json::from_slice::<Request>(&line) {
            Err(e) => Response::err(format!("bad request: {e}")),
            Ok(Request::Ping) => {
                Response::data(serde_json::json!({"version": sepehr_core::VERSION, "uid": uid}))
            }
            Ok(Request::Status) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                let tun_up = g.is_some();
                let alive = g.as_mut().map(|a| a.tun.alive()).unwrap_or(false);
                let (is_wg, is_ike, wg_age, ike_sa) = match g.as_ref() {
                    Some(a) => match a.tun.backend() {
                        tun::TunBackend::Hev => (false, false, None, None),
                        tun::TunBackend::WireGuard => {
                            (true, false, tun::wg_handshake_age(&a.params.tun_name), None)
                        }
                        tun::TunBackend::Ike => {
                            let sa = tun::ike_sa_state();
                            (true, true, tun::ike_age_from(sa), Some(sa.as_str()))
                        }
                    },
                    None => (false, false, None, None),
                };
                Response::data(serde_json::json!({
                    "tun": tun_up,
                    "relay_alive": alive,
                    "wg": is_wg,
                    "wg_handshake_age": wg_age,
                    "ike": is_ike,
                    "ike_sa": ike_sa,
                }))
            }
            Ok(Request::Up(mut p)) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(a) = g.as_ref() {
                    if a.owner != conn {
                        wipe_params_secrets(&mut p);
                        respond(
                            &mut w,
                            &Response::err("another client already owns the TUN"),
                        );
                        continue;
                    }
                }
                if st
                    .held
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|h| h.owner != conn)
                {
                    wipe_params_secrets(&mut p);
                    respond(
                        &mut w,
                        &Response::err("another client already owns the TUN"),
                    );
                    continue;
                }
                // Validate BEFORE tearing down any live TUN so invalid input cannot drop protection.
                if let Err(e) = tun::validate(&p) {
                    wipe_params_secrets(&mut p);
                    respond(&mut w, &Response::err(format!("{e:#}")));
                    continue;
                }
                if let Some(old) = g.take() {
                    let params = old.params.clone();
                    // a replaced tunnel must not open a gap in the kill switch
                    if params.kill_switch {
                        let permit = hold_permits(&params.keep_direct, &params);
                        match tun::hold(&params, &permit, false) {
                            Ok(()) => {
                                *st.held.lock().unwrap_or_else(|e| e.into_inner()) = Some(Held {
                                    owner: conn,
                                    params: params.clone(),
                                })
                            }
                            Err(e) => crate::hlog!("sepehr-helper: cannot hold traffic: {e:#}"),
                        }
                    }
                    old.tun.down(&params);
                }
                let res = tun::up(&p);
                wipe_params_secrets(&mut p);
                match res {
                    Ok(t) => {
                        *st.held.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        let pid = t.pid();
                        *g = Some(Active {
                            owner: conn,
                            owner_uid: uid,
                            tun: t,
                            params: p,
                        });
                        Response::data(serde_json::json!({"relay_pid": pid}))
                    }
                    Err(e) => Response::err(format!("{e:#}")),
                }
            }
            Ok(Request::Hold { permit, dns }) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                let mut held = st.held.lock().unwrap_or_else(|e| e.into_inner());
                let params = match (g.as_ref(), held.as_ref()) {
                    (Some(a), _) if a.owner == conn => Some(a.params.clone()),
                    (None, Some(h)) if h.owner == conn => Some(h.params.clone()),
                    _ => None,
                };
                match params {
                    Some(params) if params.kill_switch => {
                        match tun::hold(&params, &hold_permits(&permit, &params), dns) {
                            Ok(()) => {
                                if let Some(a) = g.take() {
                                    a.tun.down(&params);
                                }
                                *held = Some(Held {
                                    owner: conn,
                                    params,
                                });
                                Response::ok()
                            }
                            Err(e) => Response::err(format!("{e:#}")),
                        }
                    }
                    _ => Response::err("no kill switch of yours to hold"),
                }
            }
            Ok(Request::Authorize { uid: target }) => {
                if uid != 0 {
                    Response::err("only root may authorise a user")
                } else {
                    let mut g = st.granted.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.contains(&target) && g.len() < 64 {
                        g.push(target);
                    }
                    Response::ok()
                }
            }
            Ok(Request::Down) => {
                teardown_if_owner(&st, conn);
                Response::ok()
            }
            Ok(Request::BlockUdp { uid: target }) => {
                // a client may only restrict itself
                if target != uid && uid != 0 {
                    Response::err("a client may only restrict its own uid")
                } else {
                    match tun::block_udp(target) {
                        Ok(()) => {
                            owns_udp_block = true;
                            Response::ok()
                        }
                        Err(e) => Response::err(format!("{e:#}")),
                    }
                }
            }
            Ok(Request::UnblockUdp) => {
                if owns_udp_block {
                    tun::unblock_udp();
                    owns_udp_block = false;
                }
                Response::ok()
            }
            Ok(Request::BypassAdd { ips }) => {
                let g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_ref() {
                    Some(a) if can_bypass_add(a.owner, a.owner_uid, conn, uid) => {
                        match tun::bypass_add(&ips) {
                            Ok(()) => Response::ok(),
                            Err(e) => Response::err(format!("{e:#}")),
                        }
                    }
                    Some(_) => Response::err("another client owns the TUN"),
                    None => Response::err("the TUN is not up"),
                }
            }
            Ok(Request::SetChain { chain }) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_mut() {
                    Some(a) if a.owner == conn && a.tun.backend() == tun::TunBackend::Hev => {
                        let mut np = a.params.clone();
                        np.chain = chain;
                        match tun::set_chain(&np) {
                            Ok(()) => {
                                a.params = np;
                                Response::ok()
                            }
                            Err(e) => Response::err(format!("{e:#}")),
                        }
                    }
                    Some(a) if a.owner == conn => {
                        Response::err("SetChain is only supported on the hev TUN backend")
                    }
                    Some(_) => Response::err("another client owns the TUN"),
                    None => Response::err("the TUN is not up"),
                }
            }
            Ok(Request::WgEndpoint { endpoint }) => {
                let g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_ref() {
                    Some(a) if a.owner == conn && a.tun.is_wg() => {
                        let peer = a.params.wg.as_ref().map(|w| w.peer_public_key.clone());
                        match peer {
                            Some(k) => {
                                match tun::wg_set_endpoint(&a.params.tun_name, &k, &endpoint) {
                                    Ok(()) => Response::ok(),
                                    Err(e) => Response::err(format!("{e:#}")),
                                }
                            }
                            None => Response::err("no WireGuard peer"),
                        }
                    }
                    Some(_) => Response::err("not the owner of a Kernel WireGuard interface"),
                    None => Response::err("the TUN is not up"),
                }
            }
            Ok(Request::GrantMarkCap { path }) => match tun::grant_mark_cap(&path, uid) {
                Ok(()) => Response::ok(),
                Err(e) => Response::err(format!("{e:#}")),
            },
            // v0.5.6: no password prompt, but everything is re-checked here (see update.rs)
            Ok(Request::InstallUpdate {
                path,
                name,
                tag,
                proxy,
            }) => match update::install_update(uid, &path, &name, &tag, proxy.as_deref()) {
                Ok(m) => Response::data(serde_json::json!({ "message": m })),
                Err(e) => Response::err(format!("{e:#}")),
            },
            Ok(Request::InstallIke) => match update::install_ike() {
                Ok(m) => Response::data(serde_json::json!({ "message": m })),
                Err(e) => Response::err(format!("{e:#}")),
            },
        };
        if !respond(&mut w, &resp) {
            break;
        }
    }
    // lease over (clean exit or crash of the client)
    teardown_if_owner(&st, conn);
    if owns_udp_block {
        tun::unblock_udp();
    }
    drop(conn_guard);
}

fn listener() -> Result<(UnixListener, bool)> {
    // systemd socket activation
    if let (Ok(pid), Ok(n)) = (std::env::var("LISTEN_PID"), std::env::var("LISTEN_FDS")) {
        if pid.parse::<u32>().ok() == Some(std::process::id()) && n.parse::<i32>().unwrap_or(0) >= 1
        {
            // SAFETY: systemd hands us fd 3 as documented in sd_listen_fds(3).
            return Ok((unsafe { UnixListener::from_raw_fd(3) }, true));
        }
    }
    std::fs::create_dir_all("/run/sepehr")?;
    std::fs::set_permissions("/run/sepehr", std::fs::Permissions::from_mode(0o755))?;
    let _ = std::fs::remove_file(HELPER_SOCKET);
    let l = UnixListener::bind(HELPER_SOCKET)?;
    // authentication is SO_PEERCRED-based, so the socket itself can be open
    std::fs::set_permissions(HELPER_SOCKET, std::fs::Permissions::from_mode(0o666))?;
    Ok((l, false))
}

/// `true` when `fd` has something to accept within `timeout_ms`.
///
/// `UnixListener::accept` retries on `EINTR` inside the standard library, so a signal can never
/// wake it: SIGTERM/SIGINT were ignored until the next client connected (systemd then SIGKILLed
/// the helper after its stop timeout). `poll` with a short timeout lets the loop see the flag.
fn wait_readable(fd: std::os::unix::io::RawFd, timeout_ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid, initialised pollfd.
    unsafe { libc::poll(&mut p, 1, timeout_ms) > 0 }
}

/// Is another helper already answering on `path`?
fn helper_is_live(path: &std::path::Path) -> bool {
    UnixStream::connect(path).is_ok()
}

fn serve(once: bool, mut allowed: Vec<u32>) -> Result<()> {
    if let Ok(pk) = std::env::var("PKEXEC_UID") {
        if let Ok(u) = pk.parse() {
            allowed.push(u);
        }
    }
    if let Ok(t) = std::fs::read_to_string("/etc/sepehr/allowed-uids") {
        allowed.extend(t.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
    }
    install_signal_handlers();
    // A second helper (e.g. pkexec while the systemd one runs) must not "clean up" the live
    // tunnel and take over its socket. A socket-activated start is the owner of that socket.
    let activated = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        == Some(std::process::id());
    if !activated && helper_is_live(std::path::Path::new(HELPER_SOCKET)) {
        anyhow::bail!("another sepehr-helper is already serving {HELPER_SOCKET}");
    }
    tun::cleanup_stale();
    let st = Arc::new(State {
        active: Mutex::new(None),
        held: Mutex::new(None),
        granted: Mutex::new(Vec::new()),
        next_conn: AtomicU64::new(1),
        allowed_uids: allowed,
        once,
        conns: AtomicUsize::new(0),
        threads: AtomicUsize::new(0),
    });
    let (l, systemd_activated) = listener()?;
    crate::hlog!("sepehr-helper {} ready", sepehr_core::VERSION);
    while !SHUTDOWN.load(Ordering::SeqCst) {
        if !wait_readable(l.as_raw_fd(), 500) {
            continue;
        }
        match l.accept() {
            Ok((mut s, _)) => {
                let prev = st.threads.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_CONCURRENT_THREADS {
                    st.threads.fetch_sub(1, Ordering::SeqCst);
                    let _ = respond(
                        &mut s,
                        &Response::err("helper busy: too many concurrent connections"),
                    );
                    continue;
                }
                // Increment `conns` in the accept loop so `--once` exit cannot race a freshly accepted client.
                st.conns.fetch_add(1, Ordering::SeqCst);
                let st2 = st.clone();
                if std::thread::Builder::new()
                    .name("helper-conn".into())
                    .spawn(move || handle(st2, s))
                    .is_err()
                {
                    st.conns.fetch_sub(1, Ordering::SeqCst);
                    st.threads.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) if SHUTDOWN.load(Ordering::SeqCst) => break,
            Err(e) => {
                crate::hlog!("sepehr-helper: accept error: {e}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    if let Some(a) = st.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let params = a.params.clone();
        a.tun.down(&params);
    }
    tun::release_hold();
    tun::unblock_udp();
    if !systemd_activated {
        let _ = std::fs::remove_file(HELPER_SOCKET);
    }
    crate::hlog!("sepehr-helper: shut down cleanly");
    Ok(())
}

/// `pkexec sepehr-helper authorize`: let the user who passed the Polkit prompt use the helper
/// that is already running (they are not in the `sepehr` group). A second helper could not: it
/// must not take over a live one's socket or tunnel. The grant is held in memory only.
fn authorize(arg: Option<&str>) -> Result<()> {
    // pkexec names the authenticated user itself; an argument is only honoured without it (sudo)
    let uid: u32 = std::env::var("PKEXEC_UID")
        .ok()
        .or_else(|| arg.map(str::to_string))
        .and_then(|u| u.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("no user to authorise"))?;
    let mut s = UnixStream::connect(HELPER_SOCKET)?;
    if peer_cred(&s).map(|c| c.0) != Some(0) {
        anyhow::bail!("the helper socket is not served by root");
    }
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut line = serde_json::to_vec(&Request::Authorize { uid })?;
    line.push(b'\n');
    s.write_all(&line)?;
    let mut answer = String::new();
    std::io::BufRead::read_line(&mut BufReader::new(&s), &mut answer)?;
    let r: Response = serde_json::from_str(&answer)?;
    if !r.ok {
        anyhow::bail!(r.error.unwrap_or_else(|| "authorisation failed".into()));
    }
    Ok(())
}

pub fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("serve") => {
            let once = args.iter().any(|a| a == "--once");
            let allowed = args
                .windows(2)
                .filter(|w| w[0] == "--allow-uid")
                .filter_map(|w| w[1].parse().ok())
                .collect();
            serve(once, allowed)
        }
        Some("print-nft") => {
            // CI: `sepehr-helper print-nft [--chain] <name>` prints one generated ruleset
            let chain = args.iter().any(|a| a == "--chain");
            let wg = args.iter().any(|a| a == "--wg");
            let ike = args.iter().any(|a| a == "--ike");
            for (name, rules) in tun::print_all_rulesets(chain, wg, ike) {
                if args.last().map(|a| a == name).unwrap_or(false) {
                    print!("{rules}");
                }
            }
            Ok(())
        }
        Some("authorize") => authorize(args.get(1).map(String::as_str)),
        Some("cleanup") => {
            tun::cleanup_stale();
            Ok(())
        }
        Some("--version") | Some("version") => {
            println!("sepehr-helper {}", sepehr_core::VERSION);
            Ok(())
        }
        _ => {
            crate::hlog!("usage: sepehr-helper serve [--once] [--allow-uid N] | authorize [UID] | cleanup | print-nft [--chain] [--wg|--ike] NAME | version");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::should_exit;

    #[test]
    fn accept_wait_times_out_so_the_shutdown_flag_is_seen() {
        use std::os::unix::io::AsRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};
        let dir = std::env::temp_dir().join(format!("sepehr-helper-poll-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("h.sock");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        assert!(!super::wait_readable(l.as_raw_fd(), 20));
        assert!(super::helper_is_live(&path));
        let _c = UnixStream::connect(&path).unwrap();
        assert!(super::wait_readable(l.as_raw_fd(), 1000));
        drop(l);
        assert!(
            !super::helper_is_live(&path),
            "a stale socket file is not a live helper"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn once_helper_survives_the_bypass_pump_closing() {
        // the pump connection closed, the session lease (TUN owner) is still open
        assert!(!should_exit(true, 1, true));
        // the pump closed first and the TUN is still up with no other connection
        assert!(!should_exit(true, 0, true), "never exit under a live TUN");
    }

    #[test]
    fn once_helper_exits_only_when_everything_is_gone() {
        assert!(should_exit(true, 0, false));
        assert!(
            !should_exit(true, 1, false),
            "another client is still connected"
        );
    }

    #[test]
    fn the_systemd_helper_never_exits() {
        assert!(!should_exit(false, 0, false));
    }

    #[test]
    fn bypass_add_requires_owner_or_same_uid_or_root() {
        assert!(super::can_bypass_add(10, 1000, 10, 1000));
        assert!(super::can_bypass_add(10, 1000, 11, 1000));
        assert!(super::can_bypass_add(10, 1000, 12, 0));
        assert!(!super::can_bypass_add(10, 1000, 11, 1001));
    }

    #[test]
    fn wipe_string_clears_buffer() {
        let mut s = String::from("super-secret-value");
        super::wipe_string(&mut s);
        assert!(s.is_empty());
    }
}

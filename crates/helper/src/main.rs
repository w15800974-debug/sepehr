//! sepehr-helper — the only privileged piece of Sepehr.
//!
//! `serve` listens on `/run/sepehr/helper.sock` (or the systemd-activated
//! socket), authenticates the peer with `SO_PEERCRED` and speaks one JSON line
//! per request. `cleanup` removes leftovers (routes, rules, nftables, DNS) of
//! a crash.
//!
//! The connection is a lease: when it closes the TUN is torn down.
mod tun;
mod update;

use anyhow::Result;
use sepehr_core::ipc::{Request, Response, UpParams, HELPER_SOCKET};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct Active {
    owner: u64,
    tun: tun::Tun,
    params: UpParams,
}

struct State {
    active: Mutex<Option<Active>>,
    next_conn: AtomicU64,
    allowed_uids: Vec<u32>,
    once: bool,
    /// Authorised connections that are open right now (the pkexec `--once`
    /// helper serves several: the session lease AND the DNS-bypass pump).
    conns: AtomicUsize,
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

/// Members of the `sepehr` group (or the user's primary group) may use the helper.
fn in_sepehr_group(uid: u32) -> bool {
    let Ok(groups) = std::fs::read_to_string("/etc/group") else {
        return false;
    };
    let Ok(passwd) = std::fs::read_to_string("/etc/passwd") else {
        return false;
    };
    let Some(name) = passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_string())
    }) else {
        return false;
    };
    groups.lines().any(|l| {
        let f: Vec<&str> = l.split(':').collect();
        f.len() > 3 && f[0] == "sepehr" && f[3].split(',').any(|m| m == name)
    })
}

fn authorized(st: &State, uid: u32) -> bool {
    uid == 0 || st.allowed_uids.contains(&uid) || in_sepehr_group(uid)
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
            eprintln!("sepehr-helper: lease ended — TUN torn down");
        }
    }
}

fn handle(st: Arc<State>, stream: UnixStream) {
    let conn = st.next_conn.fetch_add(1, Ordering::SeqCst);
    let Some((uid, _gid)) = peer_cred(&stream) else {
        return;
    };
    let mut w = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    if !authorized(&st, uid) {
        respond(
            &mut w,
            &Response::err("not authorized: add your user to the 'sepehr' group or use pkexec"),
        );
        return;
    }
    st.conns.fetch_add(1, Ordering::SeqCst);
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    // only the connection that installed the anti-WebRTC block may lift it
    // (v0.1.0 lifted it whenever *any* client disconnected)
    let mut owns_udp_block = false;
    loop {
        line.clear();
        match r.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let resp = match serde_json::from_str::<Request>(&line) {
            Err(e) => Response::err(format!("bad request: {e}")),
            Ok(Request::Ping) => {
                Response::data(serde_json::json!({"version": sepehr_core::VERSION, "uid": uid}))
            }
            Ok(Request::Status) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                let alive = g.as_mut().map(|a| a.tun.alive()).unwrap_or(false);
                let wg_age = g.as_ref().and_then(|a| {
                    a.tun
                        .is_wg()
                        .then(|| tun::wg_handshake_age(&a.params.tun_name))
                        .flatten()
                });
                let is_wg = g.as_ref().map(|a| a.tun.is_wg()).unwrap_or(false);
                // v0.5.5: IKEv2 (`sepehrike*`) also reports whether its IKE SA is alive, so a
                // server that dropped the tunnel quietly is noticed
                let ike_sa = g
                    .as_ref()
                    .filter(|a| tun::is_ike_iface(&a.params.tun_name))
                    .map(|_| tun::ike_sa_state().as_str());
                Response::data(serde_json::json!({
                    "tun": g.is_some(),
                    "relay_alive": alive,
                    "wg": is_wg,
                    "wg_handshake_age": wg_age,
                    "ike": ike_sa.is_some(),
                    "ike_sa": ike_sa,
                }))
            }
            Ok(Request::Up(p)) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(a) = g.as_ref() {
                    if a.owner != conn {
                        respond(
                            &mut w,
                            &Response::err("another client already owns the TUN"),
                        );
                        continue;
                    }
                    let old = g.take().unwrap();
                    let params = old.params.clone();
                    old.tun.down(&params);
                }
                match tun::up(&p) {
                    Ok(t) => {
                        let pid = t.pid();
                        *g = Some(Active {
                            owner: conn,
                            tun: t,
                            params: p,
                        });
                        Response::data(serde_json::json!({"relay_pid": pid}))
                    }
                    Err(e) => Response::err(format!("{e:#}")),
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
            Ok(Request::BypassAdd { ips }) => match tun::bypass_add(&ips) {
                Ok(()) => Response::ok(),
                Err(e) => Response::err(format!("{e:#}")),
            },
            Ok(Request::SetChain { chain }) => {
                let mut g = st.active.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_mut() {
                    Some(a) if a.owner == conn => {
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
    let left = st.conns.fetch_sub(1, Ordering::SeqCst) - 1;
    let tun_active = st
        .active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    if should_exit(st.once, left, tun_active) {
        std::process::exit(0);
    }
}

fn listener() -> Result<UnixListener> {
    // systemd socket activation
    if let (Ok(pid), Ok(n)) = (std::env::var("LISTEN_PID"), std::env::var("LISTEN_FDS")) {
        if pid.parse::<u32>().ok() == Some(std::process::id()) && n.parse::<i32>().unwrap_or(0) >= 1
        {
            // SAFETY: systemd hands us fd 3 as documented in sd_listen_fds(3).
            return Ok(unsafe { UnixListener::from_raw_fd(3) });
        }
    }
    std::fs::create_dir_all("/run/sepehr")?;
    std::fs::set_permissions("/run/sepehr", std::fs::Permissions::from_mode(0o755))?;
    let _ = std::fs::remove_file(HELPER_SOCKET);
    let l = UnixListener::bind(HELPER_SOCKET)?;
    // authentication is SO_PEERCRED-based, so the socket itself can be open
    std::fs::set_permissions(HELPER_SOCKET, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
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
    tun::cleanup_stale();
    let st = Arc::new(State {
        active: Mutex::new(None),
        next_conn: AtomicU64::new(1),
        allowed_uids: allowed,
        once,
        conns: AtomicUsize::new(0),
    });
    let l = listener()?;
    eprintln!("sepehr-helper {} ready", sepehr_core::VERSION);
    for s in l.incoming().flatten() {
        let st = st.clone();
        std::thread::spawn(move || handle(st, s));
    }
    Ok(())
}

fn main() -> Result<()> {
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
        Some("cleanup") => {
            tun::cleanup_stale();
            Ok(())
        }
        Some("--version") | Some("version") => {
            println!("sepehr-helper {}", sepehr_core::VERSION);
            Ok(())
        }
        _ => {
            eprintln!("usage: sepehr-helper serve [--once] [--allow-uid N] | cleanup | print-nft [--chain] [--wg|--ike] NAME | version");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::should_exit;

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
}

//! Everything privileged: TUN relay, policy routing, DNS, nftables.
//!
//! Every argument that reaches a command line is validated first; nothing is
//! ever passed through a shell.
use anyhow::{anyhow, bail, Context, Result};
use sepehr_core::ipc::{IkeParams, UpParams, WgParams};
use sepehr_core::routes::CidrSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const RUN_DIR: &str = "/run/sepehr";
pub const TABLE: u32 = 7777;
/// Packets to Iran / LAN / split destinations are marked with this value by the
/// `sepehr_rt` nftables set (O(log N) in the kernel) and routed through `main`.
pub const BYPASS_MARK: u32 = 0xfe;
/// IKE/ESP to the node always goes out of the main table (IKEv2 only).
const PRIO_IKE_SERVER: u32 = 80;
/// The tunnel's own resolver range always enters the tunnel (v0.5.0).
const PRIO_TUNNEL_INTERNAL: u32 = 85;
const PRIO_BYPASS: u32 = 90;
const PRIO_UID: u32 = 95;
const PRIO_MARK: u32 = 100;
const PRIO_TUN: u32 = 120;
// bypass rules must sort before the mark rule so LAN/Iran stay direct
const _: () = assert!(PRIO_IKE_SERVER < PRIO_TUNNEL_INTERNAL && PRIO_TUNNEL_INTERNAL < PRIO_BYPASS);
const _: () = assert!(PRIO_BYPASS < PRIO_UID && PRIO_UID < PRIO_MARK && PRIO_MARK < PRIO_TUN);
/// Windscribe's resolver / gateway range inside its tunnels.
pub const WS_INTERNAL: &str = "10.255.255.0/24";
const NFT_MAIN: &str = "sepehr";
const NFT_KS: &str = "sepehr_ks";
const NFT_UDP: &str = "sepehr_udp";
const NFT_RT: &str = "sepehr_rt";
/// v0.5.7: `redirect` of the virtual resolver to the session's DNS-only resolver (kernel tunnels).
const NFT_DNS: &str = "sepehr_dns";
const NM_DIR: &str = "/run/NetworkManager/conf.d";
const NM_DROPIN_NAME: &str = "90-sepehr-dns.conf";
const NM_CONNECTIVITY_DROPIN_NAME: &str = "91-sepehr-connectivity.conf";
const NM_CONNECTIVITY_BODY: &str = "[connectivity]\nenabled=false\n";
const TUN_IFACES: [&str; 3] = sepehr_core::TUN_IFACES;
const RP_ALL: &str = "/proc/sys/net/ipv4/conf/all/rp_filter";

mod ike;

pub struct Tun {
    /// `None` for the Kernel WireGuard backend (no relay process at all).
    hev: Option<Child>,
    name: String,
    resolver: Option<Resolver>,
    rp_all: Option<String>,
    torn_down: bool,
}

enum Resolver {
    Resolved,
    File {
        backup: PathBuf,
        was_link: Option<PathBuf>,
        guard: ResolvGuard,
    },
}

/// Keeps `/etc/resolv.conf` pointing at the virtual resolver even if
/// NetworkManager (or a DHCP client) rewrites it behind our back.
struct ResolvGuard {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl ResolvGuard {
    fn start(dns: Ipv4Addr) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let join = std::thread::spawn(move || {
            let want = format!("nameserver {dns}");
            'outer: loop {
                for _ in 0..6 {
                    if flag.load(Ordering::Relaxed) {
                        break 'outer;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                let ok = fs::read_to_string("/etc/resolv.conf")
                    .map(|c| c.lines().any(|l| l.trim() == want))
                    .unwrap_or(false);
                if !ok {
                    let _ = write_resolv_conf(dns);
                }
            }
        });
        Self {
            stop,
            join: Some(join),
        }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn write_resolv_conf(dns: Ipv4Addr) -> Result<()> {
    let tmp = Path::new("/etc/resolv.conf.sepehr");
    fs::write(
        tmp,
        format!("# managed by sepehr-helper; restored on disconnect\nnameserver {dns}\n"),
    )?;
    fs::rename(tmp, "/etc/resolv.conf")?;
    Ok(())
}

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("cannot run {cmd}"))?;
    if !out.status.success() {
        bail!(
            "{cmd} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_stdin(cmd: &str, args: &[&str], input: &str) -> Result<()> {
    use std::io::Write;
    let mut c = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {cmd}"))?;
    c.stdin
        .take()
        .ok_or_else(|| anyhow!("no stdin"))?
        .write_all(input.as_bytes())?;
    let out = c.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "{cmd} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

// --------------------------------------------------------------- validation --

pub fn valid_ifname(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 15
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn valid_cidr(c: &str) -> bool {
    sepehr_core::config::valid_cidr(c)
}

pub fn validate(p: &UpParams) -> Result<(SocketAddr, Ipv4Addr)> {
    if !valid_ifname(&p.tun_name) {
        bail!("invalid interface name");
    }
    if !(576..=1500).contains(&p.mtu) {
        bail!("invalid MTU");
    }
    if p.mark == 0 || p.mark > 0xffff || p.mark == BYPASS_MARK {
        bail!("invalid fwmark");
    }
    if p.wg.is_some() && p.ike.is_some() {
        bail!("WireGuard and IKEv2 cannot be combined");
    }
    let relay: SocketAddr = if p.wg.is_some() || p.ike.is_some() {
        SocketAddr::from(([127, 0, 0, 1], 1)) // unused by the Kernel WireGuard backend
    } else {
        p.relay_socks
            .parse()
            .map_err(|_| anyhow!("invalid relay address"))?
    };
    if !relay.ip().is_loopback() {
        bail!("the relay must be a loopback address");
    }
    let dns: Ipv4Addr = match (&p.wg, &p.ike) {
        (Some(w), _) => {
            validate_wg(w)?;
            w.dns.parse().map_err(|_| anyhow!("invalid tunnel DNS"))?
        }
        (None, Some(k)) => {
            ike::validate_ike(k)?;
            k.dns.parse().map_err(|_| anyhow!("invalid tunnel DNS"))?
        }
        (None, None) => p
            .dns_virtual
            .parse()
            .map_err(|_| anyhow!("invalid virtual DNS"))?,
    };
    if let Some(port) = p.dns_local {
        if p.wg.is_none() && p.ike.is_none() {
            bail!("the local DNS resolver is only for the kernel tunnels");
        }
        if port < 1024 {
            bail!("invalid local DNS port");
        }
        if dns == sepehr_core::tunshim::VIRTUAL_DNS {
            bail!("the tunnel's resolver cannot be the redirected virtual resolver");
        }
    }
    if !(p.bypass_cidrs.iter().chain(p.keep_direct.iter())).all(|c| valid_cidr(c)) {
        bail!("invalid CIDR in bypass list");
    }
    if p.bypass_cidrs.len() > 20_000 {
        bail!("too many bypass rules");
    }
    Ok((relay, dns))
}

/// The hev-socks5-tunnel YAML.
pub fn hev_config(p: &UpParams, relay: SocketAddr) -> String {
    format!(
        "tunnel:\n  name: {name}\n  mtu: {mtu}\n  multi-queue: false\n  ipv4: 198.18.0.1\nsocks5:\n  port: {port}\n  address: 127.0.0.1\n  udp: 'udp'\nmisc:\n  task-stack-size: 24576\n  tcp-buffer-size: 65536\n  connect-timeout: 8000\n  read-write-timeout: 60000\n  log-file: stderr\n  log-level: warn\n",
        name = p.tun_name,
        mtu = p.mtu,
        port = relay.port()
    )
}

/// `ip -batch` lines that install the policy routing.
///
/// Iran/LAN/split destinations are deliberately **not** listed here any more:
/// thousands of `ip rule to <cidr>` entries are slow to install, slow to walk
/// and can make `ip -batch` fail half-way. They live in an nftables interval
/// set ([`nft_route`]) that marks the packets, and one rule routes the mark.
///
/// For IKEv2 this is [`route_batch_base`] plus the `PRIO_IKE_SERVER` rule: the full set, used by
/// every teardown (`down`, `state.json`, cleanup). [`ike::up_ike`] installs the server rule
/// *before* `swanctl --initiate` and therefore adds only [`route_batch_base`] afterwards (v0.5.3:
/// adding it twice made the kernel answer `RTNETLINK answers: File exists`).
pub fn route_batch(p: &UpParams, add: bool) -> String {
    let mut b = route_batch_base(p, add);
    if let Some(k) = &p.ike {
        b.push_str(&ike::server_rule(k, add));
    }
    b
}

/// [`route_batch`] without the IKE node rule (`PRIO_IKE_SERVER`), which has its own lifecycle.
fn route_batch_base(p: &UpParams, add: bool) -> String {
    let verb = if add { "add" } else { "del" };
    let mut b = String::new();
    b.push_str(&format!(
        "rule {verb} priority {PRIO_BYPASS} fwmark 0x{BYPASS_MARK:x} lookup main\n"
    ));
    b.push_str(&format!(
        "rule {verb} priority {PRIO_MARK} fwmark 0x{:x} lookup main\n",
        p.mark
    ));
    b.push_str(&format!("rule {verb} priority {PRIO_TUN} lookup {TABLE}\n"));
    for u in &p.bypass_uids {
        b.push_str(&format!(
            "rule {verb} priority {PRIO_UID} uidrange {u}-{u} lookup main\n"
        ));
    }
    if p.wg.is_some() || p.ike.is_some() {
        // the resolver inside the tunnel is reachable only through the tunnel, whatever the
        // bypass list says (v0.5.0: 10.0.0.0/8 used to swallow it)
        for c in tunnel_internal(p) {
            b.push_str(&format!(
                "rule {verb} priority {PRIO_TUNNEL_INTERNAL} to {c} lookup {TABLE}\n"
            ));
        }
    }
    b
}

/// The resolver the system uses while this tunnel is up.
pub fn tunnel_dns(p: &UpParams) -> Option<Ipv4Addr> {
    match (&p.wg, &p.ike) {
        (Some(w), _) => w.dns.parse().ok(),
        (None, Some(k)) => k.dns.parse().ok(),
        (None, None) => p.dns_virtual.parse().ok(),
    }
}

/// Addresses that must enter the tunnel even if a bypass range covers them: the tunnel's
/// resolver and, for Windscribe, its internal `10.255.255.0/24` (resolver / gateway range).
pub fn tunnel_internal(p: &UpParams) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Some(d) = tunnel_dns(p) {
        v.push(format!("{d}/32"));
    }
    if p.wg.is_some() || p.ike.is_some() {
        v.push(WS_INTERNAL.into());
    }
    CidrSet::parse(&v.join("\n")).to_cidrs()
}

/// Merged, non-overlapping CIDRs (an nftables interval set rejects overlaps).
pub fn bypass_elements(p: &UpParams) -> Vec<String> {
    // the tunnel's own resolver is carved out of every bypass range (10.0.0.0/8 includes
    // Windscribe's 10.255.255.x); explicit keep_direct addresses are added afterwards
    let bypass = CidrSet::parse(&p.bypass_cidrs.join("\n"))
        .subtract(&CidrSet::parse(&tunnel_internal(p).join("\n")));
    let mut all = bypass.to_cidrs();
    all.extend(p.keep_direct.iter().cloned());
    CidrSet::parse(&all.join("\n")).to_cidrs()
}

/// GID of the `sepehr` group: `sepehr bypass <cmd>` runs a program with that
/// group so its sockets skip the tunnel.
pub fn sepehr_gid() -> Option<u32> {
    let g = fs::read_to_string("/etc/group").ok()?;
    g.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[0] == "sepehr").then(|| f[2].parse().ok())?
    })
}

/// The policy-routing marker: an `interval` set of direct destinations, a
/// dynamic set (filled from DNS answers of Iranian domains) and the per-group
/// bypass. Needs `table ip` — the `route` hook (re-route after a mark change)
/// does not exist in the `inet` family.
pub fn nft_route(p: &UpParams, gid: Option<u32>) -> String {
    let m = p.mark;
    let mut s =
        format!("table ip {NFT_RT} {{\n  set bypass4 {{\n    type ipv4_addr; flags interval;\n");
    let els = bypass_elements(p);
    if !els.is_empty() {
        s.push_str(&format!("    elements = {{ {} }}\n", els.join(", ")));
    }
    s.push_str("  }\n  set dyn_bypass4 {\n    type ipv4_addr; flags timeout; timeout 15m; size 16384;\n  }\n");
    s.push_str("  chain route_out {\n    type route hook output priority -150; policy accept;\n");
    if p.wg.is_some() || p.ike.is_some() {
        // never mark the tunnel's own resolver, whatever the sets below contain
        let internal = tunnel_internal(p);
        s.push_str(&format!(
            "    ip daddr {{ {} }} accept\n",
            internal.join(", ")
        ));
    }
    // engine sockets (mark 0xff) are never touched
    s.push_str(&format!(
        "    meta mark != 0x{m:x} ip daddr @bypass4 meta mark set 0x{BYPASS_MARK:x}\n"
    ));
    s.push_str(&format!(
        "    meta mark != 0x{m:x} ip daddr @dyn_bypass4 meta mark set 0x{BYPASS_MARK:x}\n"
    ));
    if let Some(g) = gid {
        s.push_str(&format!(
            "    meta mark != 0x{m:x} meta skgid {g} meta mark set 0x{BYPASS_MARK:x}\n"
        ));
    }
    s.push_str("  }\n");
    // Bypassed packets were initially routed to the TUN before `route_out` marked them 0xfe, so
    // their source IP is still the TUN's virtual address (198.18.0.1 / 100.64.x.x / VIP). Masquerade
    // them on egress so the physical interface's real IP is used and return traffic can come back.
    s.push_str(&format!(
        "  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    meta mark 0x{BYPASS_MARK:x} oifname != \"lo\" masquerade\n  }}\n}}\n"
    ));
    s
}

/// The resolver address the system is given. Normally the tunnel's own resolver; with the
/// DNS-only resolver (v0.5.7) it is the virtual address [`nft_dns_redirect`] steers to loopback.
pub fn system_dns(p: &UpParams, tunnel_dns: Ipv4Addr) -> Ipv4Addr {
    if p.dns_local.is_some() {
        sepehr_core::tunshim::VIRTUAL_DNS
    } else {
        tunnel_dns
    }
}

/// Steer DNS aimed at the virtual resolver (UDP and TCP port 53) to the session's DNS-only
/// resolver on loopback. `redirect` is the standard way to hand locally generated packets to a
/// local daemon: the destination becomes 127.0.0.1:<port>, the reply is NAT-reversed
/// automatically. Only the virtual address matches, so the resolver's own upstream queries (to the
/// tunnel's real resolver, inside the tunnel) can never loop back into it.
pub fn nft_dns_redirect(port: u16) -> String {
    let virt = sepehr_core::tunshim::VIRTUAL_DNS;
    format!(
        "table ip {NFT_DNS} {{\n  chain out {{\n    type nat hook output priority -100; policy accept;\n    ip daddr {virt} udp dport 53 redirect to :{port}\n    ip daddr {virt} tcp dport 53 redirect to :{port}\n  }}\n}}\n"
    )
}

/// Pure plan for the DNS step of any TUN bring-up: optional local redirect port + system resolver.
fn tunnel_dns_plan(p: &UpParams, tunnel_dns: Ipv4Addr) -> (Option<u16>, Ipv4Addr) {
    (p.dns_local, system_dns(p, tunnel_dns))
}

/// Install the redirect when the parameters ask for the DNS-only resolver.
fn apply_dns_redirect(p: &UpParams) -> Result<()> {
    match p.dns_local {
        Some(port) => nft_apply(&nft_dns_redirect(port)),
        None => Ok(()),
    }
}

/// Shared DNS bring-up across all three TUN backends (`up`, `up_wg`, `ike::up_ike`).
fn setup_tunnel_dns(p: &UpParams, name: &str, dns: Ipv4Addr) -> Result<Resolver> {
    let (_redirect, sys_dns) = tunnel_dns_plan(p, dns);
    apply_dns_redirect(p)?;
    set_dns(name, sys_dns)
}

/// DNS-aware bypass: add the addresses of an Iranian domain to the dynamic set.
pub fn bypass_add(ips: &[String]) -> Result<()> {
    let list: Vec<Ipv4Addr> = ips
        .iter()
        .filter_map(|i| i.parse::<Ipv4Addr>().ok())
        .filter(|i| !i.is_loopback() && !i.is_unspecified() && !i.is_multicast())
        .take(128)
        .collect();
    if list.is_empty() {
        return Ok(());
    }
    let els = list
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    run(
        "nft",
        &[
            "add",
            "element",
            "ip",
            NFT_RT,
            "dyn_bypass4",
            &format!("{{ {els} }}"),
        ],
    )
    .map(|_| ())
}

/// The nftables ruleset: IPv6/QUIC rejection, DNS-leak guard, optional kill switch.
pub fn nft_main(p: &UpParams) -> String {
    let name = &p.tun_name;
    let mut s = format!("table inet {NFT_MAIN} {{\n  chain out {{\n    type filter hook output priority -5; policy accept;\n");
    // IPv6 is not carried by the tunnel: fail fast so Happy Eyeballs picks IPv4
    s.push_str("    meta nfproto ipv6 oifname != \"lo\" reject with icmpv6 type no-route\n");
    // any DNS that tries to leave outside the tunnel (router, ISP) is refused; marked engine traffic is exempt
    s.push_str(&format!(
        "    meta mark != 0x{:x} oifname != \"lo\" oifname != \"{name}\" udp dport 53 reject\n",
        p.mark
    ));
    s.push_str(&format!(
        "    meta mark != 0x{:x} oifname != \"lo\" oifname != \"{name}\" tcp dport 53 reject\n",
        p.mark
    ));
    if p.chain {
        // Psiphon cannot carry UDP: reject QUIC at once so browsers fall back to TCP/HTTPS
        s.push_str(&format!("    oifname \"{name}\" udp dport 443 reject\n"));
    }
    s.push_str("  }\n}\n");
    s
}

/// Atomic replacement of the main table (one nft transaction): used by the
/// live Aether <-> Aether + Psiphon switch to add/lift the QUIC reject rule.
pub fn nft_main_replace(p: &UpParams) -> String {
    format!(
        "table inet {NFT_MAIN}\ndelete table inet {NFT_MAIN}\n{}",
        nft_main(p)
    )
}

/// Hot-switch: re-apply the main ruleset with the new `chain` flag.
pub fn set_chain(p: &UpParams) -> Result<()> {
    nft_apply(&nft_main_replace(p))
}

/// Every ruleset the helper can generate, for `nft -c` in CI (`print-nft`).
/// Uses the real built-in Iran CIDR list so the interval set is exercised.
pub fn print_all_rulesets(chain: bool, wg: bool, ike: bool) -> Vec<(&'static str, String)> {
    let mut p = UpParams {
        relay_socks: "127.0.0.1:18181".into(),
        mark: 0xff,
        mtu: 1280,
        tun_name: if ike {
            "sepehrike0"
        } else if wg {
            "sepehrwg0"
        } else {
            "sepehr0"
        }
        .into(),
        dns_virtual: "198.18.0.2".into(),
        chain,
        kill_switch: true,
        bypass_cidrs: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
        bypass_uids: vec![1000],
        hev_bin: None,
        keep_direct: vec![],
        dns_local: (wg || ike).then_some(18185),
        wg: wg.then(|| WgParams {
            private_key: "A".repeat(43) + "=",
            preshared_key: String::new(),
            peer_public_key: "B".repeat(43) + "=",
            endpoint: "185.1.2.3:443".into(),
            address: "100.64.0.2/32".into(),
            dns: "10.255.255.3".into(),
            keepalive: 25,
        }),
        ike: ike.then(|| IkeParams {
            server: "185.1.2.3".into(),
            remote_id: "us-east-001.example.com".into(),
            username: "user".into(),
            password: "pass".into(),
            dns: "10.255.255.1".into(),
        }),
    };
    p.bypass_cidrs
        .extend(sepehr_core::routes::RouteIndex::builtin_iran_cidrs());
    vec![
        ("route", nft_route(&p, Some(990))),
        ("main", nft_main(&p)),
        ("main-replace", nft_main_replace(&p)),
        ("killswitch", nft_killswitch(&p)),
        ("block-udp", nft_block_udp(1000)),
        ("dns-redirect", nft_dns_redirect(18185)),
    ]
}

pub fn nft_killswitch(p: &UpParams) -> String {
    let name = &p.tun_name;
    let mut s = format!("table inet {NFT_KS} {{\n  chain out {{\n    type filter hook output priority 10; policy accept;\n    oifname \"lo\" accept\n    oifname \"{name}\" accept\n    meta mark 0x{:x} accept\n    meta mark 0x{BYPASS_MARK:x} accept\n", p.mark);
    s.push_str("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept\n");
    s.push_str("    udp sport 68 udp dport 67 accept\n");
    if let Some(k) = &p.ike {
        // IKE / ESP to the node leave outside the tunnel
        s.push_str(&format!("    ip daddr {} accept\n", k.server));
    }
    if !p.bypass_uids.is_empty() {
        let ids: Vec<String> = p.bypass_uids.iter().map(|u| u.to_string()).collect();
        s.push_str(&format!("    meta skuid {{ {} }} accept\n", ids.join(", ")));
    }
    s.push_str("    drop\n  }\n}\n");
    s
}

/// Anti-WebRTC in proxy mode: STUN/TURN discovery ports are refused for this user.
pub fn nft_block_udp(uid: u32) -> String {
    format!(
        "table inet {NFT_UDP} {{\n  chain out {{\n    type filter hook output priority 0; policy accept;\n    meta skuid {uid} udp dport {{ 3478, 3479, 5349, 5350, 19302-19309 }} drop\n    meta skuid {uid} tcp dport {{ 3478, 3479, 5349, 5350 }} reject with tcp reset\n  }}\n}}\n"
    )
}

// -------------------------------------------------------------- bring up/down --

pub fn find_trusted_binary(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut dirs: Vec<PathBuf> = vec![
        "/usr/libexec/sepehr".into(),
        "/usr/lib/sepehr".into(),
        "/usr/local/libexec/sepehr".into(),
        "/opt/sepehr".into(),
    ];
    if let Ok(me) = std::env::current_exe() {
        if let Some(d) = me.parent() {
            dirs.insert(0, d.to_path_buf());
        }
    }
    for d in dirs {
        let p = d.join(name);
        if let Ok(m) = fs::metadata(&p) {
            if m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 {
                return Some(p);
            }
        }
    }
    None
}

fn have(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
        .unwrap_or(false)
        || ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
            .iter()
            .any(|d| Path::new(d).join(cmd).is_file())
}

fn resolved_active() -> bool {
    have("resolvectl")
        && Command::new("systemctl")
            .args(["is-active", "--quiet", "systemd-resolved"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

fn set_dns(name: &str, dns: Ipv4Addr) -> Result<Resolver> {
    if resolved_active() {
        let d = dns.to_string();
        run("resolvectl", &["dns", name, &d])?;
        run("resolvectl", &["domain", name, "~."])?;
        let _ = run("resolvectl", &["default-route", name, "yes"]);
        let _ = run("resolvectl", &["flush-caches"]);
        return Ok(Resolver::Resolved);
    }
    // fallback: NetworkManager / plain resolv.conf
    let conf = Path::new("/etc/resolv.conf");
    let backup = Path::new(RUN_DIR).join("resolv.conf.bak");
    let was_link = fs::read_link(conf).ok();
    if let Some(target) = &was_link {
        fs::write(
            Path::new(RUN_DIR).join("resolv.conf.link"),
            target.to_string_lossy().as_bytes(),
        )?;
    }
    fs::copy(conf, &backup).ok();
    nm_hands_off(true);
    write_resolv_conf(dns)?;
    let guard = ResolvGuard::start(dns);
    Ok(Resolver::File {
        backup,
        was_link,
        guard,
    })
}

fn nm_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", "NetworkManager"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn nm_reload_conf() {
    if !have("nmcli") {
        return;
    }
    let _ = Command::new("nmcli")
        .args(["general", "reload", "conf"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn nm_connectivity_check_async() {
    if !have("nmcli") {
        return;
    }
    if let Ok(mut child) = Command::new("nmcli")
        .args(["networking", "connectivity", "check"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        // Reap in a detached thread so teardown stays non-blocking and leaves no zombies.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

fn write_nm_dropin(dir: &Path, filename: &str, body: &str, nm_running: bool) -> bool {
    if !nm_running {
        return false;
    }
    let _ = fs::create_dir_all(dir);
    fs::write(dir.join(filename), body).is_ok()
}

fn remove_nm_dropin(dir: &Path, filename: &str) -> bool {
    fs::remove_file(dir.join(filename)).is_ok()
}

fn nm_hands_off_at(dir: &Path, nm_running: bool, on: bool) -> bool {
    if on {
        write_nm_dropin(
            dir,
            NM_DROPIN_NAME,
            "[main]\nrc-manager=unmanaged\n",
            nm_running,
        )
    } else {
        remove_nm_dropin(dir, NM_DROPIN_NAME)
    }
}

fn nm_connectivity_pause_at(dir: &Path, nm_running: bool, on: bool) -> bool {
    if on {
        write_nm_dropin(
            dir,
            NM_CONNECTIVITY_DROPIN_NAME,
            NM_CONNECTIVITY_BODY,
            nm_running,
        )
    } else {
        remove_nm_dropin(dir, NM_CONNECTIVITY_DROPIN_NAME)
    }
}

/// NetworkManager would rewrite /etc/resolv.conf (`rc-manager=file|symlink`)
/// whenever a lease or link changes. A runtime drop-in tells it to keep its
/// hands off while the tunnel is up; [`ResolvGuard`] is the second line of defence.
fn nm_hands_off(on: bool) {
    if nm_hands_off_at(Path::new(NM_DIR), on && nm_active(), on) {
        nm_reload_conf();
    }
}

/// Pause NetworkManager's periodic connectivity check while any TUN is active
/// (independent of `systemd-resolved`), preventing Kill-Switch-blocked probes on
/// the physical interface from turning the GNOME/Ubuntu Wi-Fi icon to `?`.
fn nm_connectivity_pause(on: bool) {
    if !nm_connectivity_pause_at(Path::new(NM_DIR), on && nm_active(), on) {
        return;
    }
    nm_reload_conf();
    if !on {
        nm_connectivity_check_async();
    }
}

fn restore_dns(r: &mut Resolver, name: &str) {
    match r {
        Resolver::Resolved => {
            let _ = run("resolvectl", &["revert", name]);
            let _ = run("resolvectl", &["flush-caches"]);
        }
        Resolver::File {
            backup,
            was_link,
            guard,
        } => {
            guard.stop();
            restore_resolv_conf(backup, was_link.as_deref());
            nm_hands_off(false);
        }
    }
}

fn restore_resolv_conf(backup: &Path, link: Option<&Path>) {
    let conf = Path::new("/etc/resolv.conf");
    let _ = fs::remove_file(conf);
    if let Some(l) = link {
        let _ = std::os::unix::fs::symlink(l, conf);
    } else if backup.exists() {
        let _ = fs::copy(backup, conf);
    }
    let _ = fs::remove_file(backup);
    let _ = fs::remove_file(Path::new(RUN_DIR).join("resolv.conf.link"));
}

fn restore_resolv_backup_if_present() {
    let bak = Path::new(RUN_DIR).join("resolv.conf.bak");
    if bak.exists() {
        let link = fs::read_to_string(Path::new(RUN_DIR).join("resolv.conf.link"))
            .ok()
            .map(PathBuf::from);
        restore_resolv_conf(&bak, link.as_deref());
    }
}

fn nft_apply(rules: &str) -> Result<()> {
    run_stdin("nft", &["-f", "-"], rules)
}

fn nft_drop(family: &str, table: &str) {
    let _ = Command::new("nft")
        .args(["delete", "table", family, table])
        .stderr(Stdio::null())
        .status();
}

fn ip_batch(batch: &str, force: bool) -> Result<()> {
    let path = Path::new(RUN_DIR).join(if force { "down.batch" } else { "up.batch" });
    fs::write(&path, batch)?;
    let mut args = vec![];
    if force {
        args.push("-force");
    }
    args.extend(["-4", "-batch", path.to_str().unwrap_or("")]);
    run("ip", &args).map(|_| ())
}

fn rp_iface_path(name: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{name}/rp_filter")
}

fn rp_needs_relax(all: &str, any_iface_strict: bool) -> bool {
    all != "2" && (all == "1" || any_iface_strict)
}

fn rp_iface_strict() -> bool {
    let Ok(rd) = fs::read_dir("/proc/sys/net/ipv4/conf") else {
        return false;
    };
    rd.flatten().any(|e| {
        fs::read_to_string(e.path().join("rp_filter"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
    })
}

/// Ubuntu/Debian ship `rp_filter=1` (strict). The effective value is
/// `max(all, <iface>)`, so strict mode would silently drop policy-routed
/// packets on the TUN and masqueraded return packets on the physical NIC.
/// Loosen `all` to 2 if `all` (or any interface) is 1 and return the old value
/// so teardown can put it back.
fn rp_all_relax() -> Option<String> {
    let cur = fs::read_to_string(RP_ALL).ok()?.trim().to_string();
    if rp_needs_relax(&cur, rp_iface_strict()) && fs::write(RP_ALL, "2").is_ok() {
        return Some(cur);
    }
    None
}

fn rp_all_restore(prev: Option<&str>) {
    if let Some(v) = prev {
        if v.len() == 1 && v.chars().all(|c| c.is_ascii_digit()) {
            let _ = fs::write(RP_ALL, v);
        }
    }
}

pub fn up(p: &UpParams) -> Result<Tun> {
    let (relay, dns) = validate(p)?;
    for c in ["ip", "nft"] {
        if !have(c) {
            bail!("'{c}' is required for TUN mode (install iproute2 and nftables)");
        }
    }
    fs::create_dir_all(RUN_DIR)?;
    cleanup_stale(); // never stack on top of leftovers
    let rp_all = rp_all_relax();
    if let Some(wg) = &p.wg {
        return up_wg(p, wg, rp_all, dns);
    }
    if let Some(k) = &p.ike {
        return ike::up_ike(p, k, rp_all, dns);
    }
    let hev_bin = match find_trusted_binary("hev-socks5-tunnel") {
        Some(b) => b,
        None => {
            rp_all_restore(rp_all.as_deref());
            bail!(
                "hev-socks5-tunnel is not installed in a root-owned directory (/usr/libexec/sepehr)"
            );
        }
    };
    let cfg = Path::new(RUN_DIR).join("hev.yml");
    fs::write(&cfg, hev_config(p, relay))?;
    let mut cmd = Command::new(&hev_bin);
    cmd.arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    sepehr_core::procguard::configure_std(&mut cmd);
    let mut hev = cmd.spawn().context("cannot start hev-socks5-tunnel")?;

    let name = p.tun_name.clone();
    let result = (|| -> Result<Resolver> {
        // wait for the device
        let t = Instant::now();
        while !Path::new(&format!("/sys/class/net/{name}")).exists() {
            if let Ok(Some(st)) = hev.try_wait() {
                bail!("hev-socks5-tunnel exited early ({st})");
            }
            if t.elapsed() > Duration::from_secs(6) {
                bail!("the TUN device did not appear");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mtu = p.mtu.to_string();
        run("ip", &["link", "set", "dev", &name, "mtu", &mtu, "up"])?;
        // best effort: a missing sysctl must not abort the connection
        let _ = fs::write(rp_iface_path(&name), "0");
        run("ip", &["addr", "replace", "198.18.0.1/15", "dev", &name])?;
        run(
            "ip",
            &[
                "route",
                "replace",
                "default",
                "dev",
                &name,
                "table",
                &TABLE.to_string(),
            ],
        )?;
        nft_apply(&nft_route(p, sepehr_gid()))?;
        ip_batch(&route_batch(p, true), false)?;
        nm_connectivity_pause(true);
        nft_apply(&nft_main(p))?;
        if p.kill_switch {
            nft_apply(&nft_killswitch(p))?;
        }
        setup_tunnel_dns(p, &name, dns)
    })();
    match result {
        Ok(resolver) => {
            let _ = fs::write(
                Path::new(RUN_DIR).join("state.json"),
                serde_json::json!({"tun": name, "batch": route_batch(p, false), "rp_all": rp_all})
                    .to_string(),
            );
            Ok(Tun::new(Some(hev), name, resolver, rp_all))
        }
        Err(e) => {
            let _ = hev.kill();
            let _ = hev.wait();
            teardown_system(&name, Some(&route_batch(p, false)), rp_all.as_deref());
            Err(e)
        }
    }
}

/// Strict checks for everything that reaches the `wg`/`ip` command lines.
pub fn validate_wg(w: &WgParams) -> Result<()> {
    let key = |k: &str| {
        k.len() == 44
            && k.ends_with('=')
            && k[..43]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
    };
    if !key(&w.private_key) || !key(&w.peer_public_key) {
        bail!("invalid WireGuard key");
    }
    if !w.preshared_key.is_empty() && !key(&w.preshared_key) {
        bail!("invalid WireGuard preshared key");
    }
    let ep: SocketAddr = w
        .endpoint
        .parse()
        .map_err(|_| anyhow!("invalid WireGuard endpoint"))?;
    if !ep.is_ipv4() || ep.port() == 0 {
        bail!("the WireGuard endpoint must be IPv4 with a port");
    }
    let (ip, bits) = w
        .address
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid tunnel address"))?;
    if ip.parse::<Ipv4Addr>().is_err() || bits.parse::<u8>().map(|b| b > 32).unwrap_or(true) {
        bail!("invalid tunnel address");
    }
    if w.keepalive > 600 {
        bail!("invalid keepalive");
    }
    Ok(())
}

/// The `wg setconf` text for `sepehrwg0`: private key, fwmark, and the single
/// Windscribe peer (preshared key, endpoint, keepalive). It carries secrets, so it
/// only ever travels through a pipe (or, as a fallback, a 0600 file) and is never
/// logged or put on a command line.
pub fn wg_conf(p: &UpParams, w: &WgParams) -> String {
    let mut c = format!(
        "[Interface]\nPrivateKey = {}\nFwMark = {}\n\n[Peer]\nPublicKey = {}\n",
        w.private_key, p.mark, w.peer_public_key
    );
    if !w.preshared_key.is_empty() {
        c.push_str(&format!("PresharedKey = {}\n", w.preshared_key));
    }
    c.push_str(&format!(
        "Endpoint = {}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n",
        w.endpoint,
        w.keepalive.max(1)
    ));
    c
}

/// The only place the distribution's AppArmor profile for `wg`
/// (`/etc/apparmor.d/wg`, Ubuntu 25.10+/26.04) lets `wg` open files from.
const WG_ALLOWED_DIR: &str = "/etc/wireguard";

/// `wg` echoes the offending line / key in some parse errors; never let a secret
/// reach an error message or a log.
fn redact_wg(text: &str, w: &WgParams) -> String {
    let mut t = text.trim().to_string();
    for secret in [&w.private_key, &w.preshared_key] {
        if !secret.is_empty() {
            t = t.replace(secret.as_str(), "<redacted>");
        }
    }
    t
}

/// `wg setconf <if> /dev/stdin`, the configuration written to a pipe that the
/// (root) helper itself creates. A root-owned pipe is what the AppArmor profile of
/// `wg` accepts: it never has to open `/run/sepehr/...` (denied by the profile)
/// and needs no DAC capability. The secrets never touch the disk on this path.
fn wg_setconf_pipe(name: &str, conf: &str) -> std::result::Result<(), String> {
    use std::io::Write;
    let mut c = Command::new("wg")
        .args(["setconf", name, "/dev/stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run wg: {e}"))?;
    if let Some(mut si) = c.stdin.take() {
        // a write error (EPIPE) just means wg already exited; its status explains why
        let _ = si.write_all(conf.as_bytes());
    }
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn wg_leftover_file(name: &str) -> PathBuf {
    Path::new(WG_ALLOWED_DIR).join(format!(".sepehr-{name}.conf"))
}

/// Fallback for a system whose profile also refuses the pipe: a 0600 file inside
/// `/etc/wireguard`, which the profile (and every other setup) allows `wg` to read.
/// It exists for the duration of one command and is removed right after; the
/// directory is removed again too when we had to create it.
fn wg_setconf_file(name: &str, conf: &str) -> std::result::Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = Path::new(WG_ALLOWED_DIR);
    let created = !dir.exists();
    if created {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {WG_ALLOWED_DIR}: {e}"))?;
    }
    let path = wg_leftover_file(name);
    let _ = fs::remove_file(&path);
    let result = (|| -> std::result::Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        f.write_all(conf.as_bytes()).map_err(|e| e.to_string())?;
        drop(f);
        let out = Command::new("wg")
            .arg("setconf")
            .arg(name)
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run wg: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    })();
    let _ = fs::remove_file(&path);
    if created {
        let _ = fs::remove_dir(dir); // only succeeds while it is empty
    }
    result
}

/// Configure `name` (key, fwmark, peer) without ever handing `wg` a secret as an
/// argument. Order: pipe first (works with and without AppArmor), then, only if
/// that is refused with `Permission denied`, the allowed-directory file.
fn wg_apply(name: &str, conf: &str, w: &WgParams) -> Result<()> {
    let first = match wg_setconf_pipe(name, conf) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if !first.to_ascii_lowercase().contains("permission denied") {
        bail!("wg setconf {name} failed: {}", redact_wg(&first, w));
    }
    wg_setconf_file(name, conf).map_err(|second| {
        anyhow!(
            "wg setconf {name} failed (pipe: {}; file: {})",
            redact_wg(&first, w),
            redact_wg(&second, w)
        )
    })
}

/// Remove files an older helper (<= 0.4.2) or a crash may have left behind.
fn wg_remove_leftovers() {
    let _ = fs::remove_file(Path::new(RUN_DIR).join("wg.key"));
    let _ = fs::remove_file(Path::new(RUN_DIR).join("wg.psk"));
    let _ = fs::remove_file(wg_leftover_file("sepehrwg0"));
    let _ = fs::remove_dir(WG_ALLOWED_DIR); // only if empty (we created it)
}

/// Kernel WireGuard backend: `sepehrwg0` + the same policy routing, bypass set,
/// IPv6/DNS guard and kill switch as the hev backend. The WireGuard UDP socket
/// carries `fwmark`, so it can never be routed into the tunnel it belongs to.
fn up_wg(p: &UpParams, w: &WgParams, rp_all: Option<String>, dns: Ipv4Addr) -> Result<Tun> {
    if !have("wg") {
        rp_all_restore(rp_all.as_deref());
        bail!("kernel WireGuard is unavailable: 'wg' (wireguard-tools) is not installed");
    }
    let name = p.tun_name.clone();
    let result = (|| -> Result<Resolver> {
        let _ = Command::new("modprobe")
            .arg("wireguard")
            .stderr(Stdio::null())
            .status();
        run("ip", &["link", "add", "dev", &name, "type", "wireguard"])
            .map_err(|e| anyhow!("kernel WireGuard is unavailable: {e}"))?;
        wg_apply(&name, &wg_conf(p, w), w)?;
        run("ip", &["addr", "add", &w.address, "dev", &name])?;
        run(
            "ip",
            &["link", "set", "dev", &name, "mtu", &p.mtu.to_string(), "up"],
        )?;
        let _ = fs::write(rp_iface_path(&name), "0");
        run(
            "ip",
            &[
                "route",
                "replace",
                "default",
                "dev",
                &name,
                "table",
                &TABLE.to_string(),
            ],
        )?;
        nft_apply(&nft_route(p, sepehr_gid()))?;
        ip_batch(&route_batch(p, true), false)?;
        nm_connectivity_pause(true);
        nft_apply(&nft_main(p))?;
        if p.kill_switch {
            nft_apply(&nft_killswitch(p))?;
        }
        setup_tunnel_dns(p, &name, dns)
    })();
    match result {
        Ok(resolver) => {
            let _ = fs::write(
                Path::new(RUN_DIR).join("state.json"),
                serde_json::json!({"tun": name, "batch": route_batch(p, false), "rp_all": rp_all})
                    .to_string(),
            );
            Ok(Tun::new(None, name, resolver, rp_all))
        }
        Err(e) => {
            wg_remove_leftovers();
            teardown_system(&name, Some(&route_batch(p, false)), rp_all.as_deref());
            Err(e)
        }
    }
}

const TEARDOWN_TABLES: [(&str, &str); 4] = [
    ("inet", NFT_KS),
    ("inet", NFT_MAIN),
    ("ip", NFT_RT),
    ("ip", NFT_DNS),
];

fn teardown_system(name: &str, batch: Option<&str>, rp_all: Option<&str>) {
    if ike::is_ike_name(name) {
        ike::terminate();
        ike::cleanup();
    }
    for (family, table) in TEARDOWN_TABLES {
        nft_drop(family, table);
    }
    rp_all_restore(rp_all);
    if let Some(b) = batch {
        let _ = ip_batch(b, true);
    }
    let _ = Command::new("ip")
        .args(["-4", "route", "flush", "table", &TABLE.to_string()])
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("ip")
        .args(["link", "del", name])
        .stderr(Stdio::null())
        .status();
    restore_resolv_backup_if_present();
    nm_hands_off(false);
    nm_connectivity_pause(false);
}

/// Is this the XFRM interface of the IKEv2 backend (`sepehrike*`)?
pub fn is_ike_iface(name: &str) -> bool {
    ike::is_ike_name(name)
}

/// Liveness of the IKE SA for the helper's status (v0.5.5).
pub fn ike_sa_state() -> ike::SaState {
    ike::sa_state()
}

/// `wg show <if> latest-handshakes` → seconds since the last handshake of the peer
/// (`None` = never completed). Only the interface name is passed; no secret is involved.
pub fn wg_handshake_age(name: &str) -> Option<u64> {
    if ike::is_ike_name(name) {
        return ike::age();
    }
    if !valid_ifname(name) {
        return None;
    }
    let out = Command::new("wg")
        .args(["show", name, "latest-handshakes"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    parse_latest_handshake(
        &String::from_utf8_lossy(&out.stdout),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
}

/// `<pubkey>\t<unix time>` lines; `0` means no handshake yet.
pub fn parse_latest_handshake(out: &str, now: u64) -> Option<u64> {
    out.lines()
        .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        .filter(|t| *t > 0)
        .max()
        .map(|t| now.saturating_sub(t))
}

/// Move the single peer of `name` to a new endpoint (`wg set <if> peer <key> endpoint <ip:port>`).
pub fn wg_set_endpoint(name: &str, peer_pub: &str, endpoint: &str) -> Result<()> {
    let ep: SocketAddr = endpoint
        .parse()
        .map_err(|_| anyhow!("invalid WireGuard endpoint"))?;
    if !ep.is_ipv4() || ep.port() == 0 {
        bail!("the WireGuard endpoint must be IPv4 with a port");
    }
    run(
        "wg",
        &["set", name, "peer", peer_pub, "endpoint", &ep.to_string()],
    )
    .map(|_| ())
}

impl Tun {
    fn new(hev: Option<Child>, name: String, resolver: Resolver, rp_all: Option<String>) -> Self {
        Self {
            hev,
            name,
            resolver: Some(resolver),
            rp_all,
            torn_down: false,
        }
    }

    pub fn is_wg(&self) -> bool {
        self.hev.is_none()
    }

    pub fn pid(&self) -> u32 {
        self.hev.as_ref().map(|h| h.id()).unwrap_or(0)
    }

    /// hev-socks5-tunnel running, or (Kernel WireGuard) the interface still exists.
    pub fn alive(&mut self) -> bool {
        match self.hev.as_mut() {
            Some(h) => matches!(h.try_wait(), Ok(None)),
            None => Path::new(&format!("/sys/class/net/{}", self.name)).exists(),
        }
    }

    fn cleanup_with(&mut self, batch: Option<&str>) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        if let Some(mut r) = self.resolver.take() {
            restore_dns(&mut r, &self.name);
        }
        if let Some(h) = self.hev.as_mut() {
            let _ = h.kill();
            let _ = h.wait();
        }
        teardown_system(&self.name, batch, self.rp_all.as_deref());
        let _ = fs::remove_file(Path::new(RUN_DIR).join("state.json"));
    }

    /// Idempotent full teardown.
    pub fn down(mut self, p: &UpParams) {
        self.cleanup_with(Some(&route_batch(p, false)));
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        if self.torn_down {
            return;
        }
        let batch = fs::read_to_string(Path::new(RUN_DIR).join("state.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v["batch"].as_str().map(|s| s.to_string()));
        self.cleanup_with(batch.as_deref());
    }
}

/// Undo whatever a crashed helper left behind.
pub fn cleanup_stale() {
    let state = Path::new(RUN_DIR).join("state.json");
    let (state_name, batch, rp_all) = fs::read_to_string(&state)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .map(|v| {
            (
                v["tun"]
                    .as_str()
                    .filter(|s| valid_ifname(s))
                    .map(|s| s.to_string()),
                v["batch"].as_str().map(|s| s.to_string()),
                v["rp_all"].as_str().map(|s| s.to_string()),
            )
        })
        .unwrap_or((None, None, None));

    let mut ifaces: Vec<String> = Vec::new();
    if let Some(n) = state_name {
        ifaces.push(n);
    }
    for n in TUN_IFACES {
        if !ifaces.iter().any(|x| x == n) {
            ifaces.push(n.to_string());
        }
    }
    let existing: Vec<&str> = ifaces
        .iter()
        .map(|s| s.as_str())
        .filter(|n| Path::new(&format!("/sys/class/net/{n}")).exists())
        .collect();

    if state.exists() || !existing.is_empty() {
        for n in &ifaces {
            let _ = Command::new("resolvectl")
                .args(["revert", n])
                .stderr(Stdio::null())
                .status();
        }
        for n in existing {
            teardown_system(n, None, None);
        }
        teardown_system(ifaces[0].as_str(), batch.as_deref(), rp_all.as_deref());
        let _ = fs::remove_file(&state);
    } else {
        restore_resolv_backup_if_present();
        nm_hands_off(false);
        nm_connectivity_pause(false);
        for (family, table) in TEARDOWN_TABLES {
            nft_drop(family, table);
        }
    }
    wg_remove_leftovers();
    nft_drop("ip", NFT_RT);
    nft_drop("inet", NFT_UDP);
}

pub fn block_udp(uid: u32) -> Result<()> {
    nft_drop("inet", NFT_UDP);
    nft_apply(&nft_block_udp(uid))
}

pub fn unblock_udp() {
    nft_drop("inet", NFT_UDP);
}

/// `setcap cap_net_admin+ep` on a user copy of Aether (needed for `--mark`).
pub fn grant_mark_cap(path: &str, peer_uid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let p = fs::canonicalize(path).context("no such file")?;
    if p.file_name().and_then(|n| n.to_str()) != Some("aether") {
        bail!("only the aether binary can be granted this capability");
    }
    let m = fs::metadata(&p)?;
    if !m.is_file() {
        bail!("not a regular file");
    }
    let mut magic = [0u8; 4];
    use std::io::Read;
    fs::File::open(&p)?.read_exact(&mut magic)?;
    if &magic != b"\x7fELF" {
        bail!("not an ELF executable");
    }
    let root_owned = m.uid() == 0 && m.mode() & 0o022 == 0;
    let in_users_dir = m.uid() == peer_uid && p.to_string_lossy().contains("/sepehr/bin/");
    if !(root_owned || in_users_dir) {
        bail!("refusing to grant capabilities to this location");
    }
    run(
        "setcap",
        &[
            "cap_net_admin+ep",
            p.to_str().ok_or_else(|| anyhow!("bad path"))?,
        ],
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> UpParams {
        UpParams {
            relay_socks: "127.0.0.1:18181".into(),
            mark: 0xff,
            mtu: 1280,
            tun_name: "sepehr0".into(),
            dns_virtual: "198.18.0.2".into(),
            chain: true,
            kill_switch: true,
            bypass_cidrs: vec!["10.0.0.0/8".into(), "5.22.0.0/17".into()],
            bypass_uids: vec![1000],
            hev_bin: Some("/evil".into()),
            keep_direct: vec![],
            wg: None,
            ike: None,
            dns_local: None,
        }
    }

    #[test]
    fn hot_switch_replaces_the_table_atomically_and_toggles_quic() {
        let mut p = params();
        p.chain = true;
        let on = nft_main_replace(&p);
        assert!(on.starts_with("table inet sepehr\ndelete table inet sepehr\ntable inet sepehr {"));
        assert!(on.contains("udp dport 443 reject"));
        p.chain = false;
        let off = nft_main_replace(&p);
        assert!(!off.contains("udp dport 443"), "QUIC passes in Aether-only");
        assert!(off.contains("udp dport 53 reject"), "DNS-leak guard stays");
        assert!(off.contains("meta nfproto ipv6"), "IPv6 guard stays");
    }

    #[test]
    fn every_ruleset_is_generated_for_ci() {
        for chain in [false, true] {
            let all = print_all_rulesets(chain, false, false);
            assert_eq!(all.len(), 6);
            assert!(all.iter().all(|(_, r)| r.contains("table ")));
        }
    }

    #[test]
    fn validation_rejects_dangerous_input() {
        assert!(validate(&params()).is_ok());
        let mut p = params();
        p.tun_name = "x; reboot".into();
        assert!(validate(&p).is_err());
        let mut p = params();
        p.relay_socks = "8.8.8.8:1080".into();
        assert!(validate(&p).is_err(), "relay must be loopback");
        let mut p = params();
        p.bypass_cidrs.push("1.2.3.4/8; id".into());
        assert!(validate(&p).is_err());
        let mut p = params();
        p.mtu = 99999;
        assert!(validate(&p).is_err());
        let mut p = params();
        p.mark = 0;
        assert!(validate(&p).is_err());
    }

    #[test]
    fn client_supplied_binary_path_is_never_used() {
        // hev is located by find_trusted_binary only; the field exists for logging compatibility
        assert!(find_trusted_binary("definitely-not-installed").is_none());
    }

    #[test]
    fn hev_config_is_mtu_1280_udp_and_named() {
        let c = hev_config(&params(), "127.0.0.1:18181".parse().unwrap());
        assert!(
            c.contains("name: sepehr0")
                && c.contains("mtu: 1280")
                && c.contains("udp: 'udp'")
                && c.contains("port: 18181")
        );
    }

    #[test]
    fn route_batch_has_fwmark_rules_and_is_symmetric() {
        let up = route_batch(&params(), true);
        let down = route_batch(&params(), false);
        assert!(up.contains("rule add priority 100 fwmark 0xff lookup main"));
        assert!(up.contains("rule add priority 90 fwmark 0xfe lookup main"));
        assert!(up.contains("rule add priority 120 lookup 7777"));
        assert!(up.contains("uidrange 1000-1000"));
        assert_eq!(up.lines().count(), down.lines().count());
        assert!(down.lines().all(|l| l.starts_with("rule del")));
    }

    #[test]
    fn iran_cidrs_are_never_individual_ip_rules() {
        // regression: thousands of `ip rule to <cidr>` made ip -batch slow and fragile
        let mut p = params();
        p.bypass_cidrs = sepehr_core::routes::RouteIndex::builtin_iran_cidrs();
        assert!(p.bypass_cidrs.len() > 100);
        let batch = route_batch(&p, true);
        assert!(!batch.contains(" to "), "no per-CIDR rules");
        assert!(batch.lines().count() < 10);
    }

    #[test]
    fn nft_route_uses_a_merged_interval_set_and_the_route_hook() {
        let mut p = params();
        p.bypass_cidrs = vec![
            "10.0.0.0/8".into(),
            "10.1.0.0/16".into(), // overlaps: must be merged away
            "5.22.0.0/17".into(),
        ];
        let r = nft_route(&p, None);
        assert!(
            r.starts_with("table ip sepehr_rt"),
            "route hook needs the ip family"
        );
        assert!(r.contains("type ipv4_addr; flags interval;"));
        assert!(r.contains("type route hook output"));
        assert!(r.contains("ip daddr @bypass4 meta mark set 0xfe"));
        assert!(r.contains("ip daddr @dyn_bypass4 meta mark set 0xfe"));
        assert!(r.contains("5.22.0.0/17") && r.contains("10.0.0.0/8"));
        assert!(!r.contains("10.1.0.0/16"));
        assert!(!r.contains("skgid"));
        assert!(nft_route(&p, Some(990)).contains("meta skgid 990 meta mark set 0xfe"));
        // the engine's own mark is never overwritten
        assert!(r.contains("meta mark != 0xff ip daddr @bypass4"));
    }

    #[test]
    fn the_bypass_mark_cannot_collide_with_the_engine_mark() {
        let mut p = params();
        p.mark = BYPASS_MARK;
        assert!(validate(&p).is_err());
    }

    #[test]
    fn dynamic_bypass_input_is_validated() {
        // nothing valid → nothing to run (no nft needed)
        assert!(bypass_add(&["not an ip".into(), "127.0.0.1".into(), "0.0.0.0".into()]).is_ok());
        assert!(bypass_add(&[]).is_ok());
    }

    #[test]
    fn nft_rules_cover_ipv6_quic_dns_and_killswitch() {
        let m = nft_main(&params());
        assert!(
            m.contains("nfproto ipv6")
                && m.contains("udp dport 443 reject")
                && m.contains("udp dport 53 reject")
        );
        let mut p = params();
        p.chain = false;
        assert!(
            !nft_main(&p).contains("dport 443"),
            "QUIC is only rejected in chain mode"
        );
        let k = nft_killswitch(&params());
        assert!(
            k.contains("meta mark 0xff accept")
                && k.trim_end().ends_with('}')
                && k.contains("drop")
        );
        assert!(k.contains("meta skuid { 1000 } accept"));
        assert!(
            k.contains("meta mark 0xfe accept"),
            "Iran/LAN bypass survives the kill switch"
        );
        assert!(nft_block_udp(1000).contains("19302-19309"));
    }

    fn wg_params() -> WgParams {
        let k = "A".repeat(43) + "=";
        WgParams {
            private_key: k.clone(),
            preshared_key: k.clone(),
            peer_public_key: "B".repeat(43) + "=",
            endpoint: "203.0.113.9:443".into(),
            address: "100.64.3.4/32".into(),
            dns: "10.255.255.1".into(),
            keepalive: 25,
        }
    }

    #[test]
    fn kernel_wg_conf_has_fwmark_the_chosen_endpoint_and_both_keys() {
        let mut p = params();
        p.tun_name = "sepehrwg0".into();
        p.mtu = 1420;
        let w = wg_params();
        let c = wg_conf(&p, &w);
        assert!(c.starts_with("[Interface]\nPrivateKey = "));
        assert!(c.contains("\nFwMark = 255\n"));
        assert!(c.contains(&format!("PublicKey = {}\n", w.peer_public_key)));
        assert!(c.contains(&format!("PresharedKey = {}\n", w.preshared_key)));
        assert!(c.contains(
            "Endpoint = 203.0.113.9:443\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
        ));
        // no Address/DNS/MTU keys: `wg setconf` rejects them (the helper uses `ip` for those)
        assert!(!c.contains("Address") && !c.contains("DNS") && !c.contains("MTU"));
        let mut none = w.clone();
        none.preshared_key.clear();
        assert!(!wg_conf(&p, &none).contains("PresharedKey"));
        // a zero keepalive still keeps the NAT mapping alive
        none.keepalive = 0;
        assert!(wg_conf(&p, &none).contains("PersistentKeepalive = 1\n"));
    }

    #[test]
    fn wg_secrets_are_redacted_from_errors() {
        let mut w = wg_params();
        w.private_key = "P".repeat(43) + "=";
        w.preshared_key = "Q".repeat(43) + "=";
        let msg = format!(
            "Key is not the correct length or format: `{}` / `{}`",
            w.private_key, w.preshared_key
        );
        let r = redact_wg(&msg, &w);
        assert!(!r.contains(&w.private_key) && !r.contains(&w.preshared_key));
        assert!(r.contains("<redacted>"));
    }

    #[test]
    fn wg_leftover_file_lives_where_the_apparmor_profile_allows() {
        assert!(wg_leftover_file("sepehrwg0").starts_with("/etc/wireguard"));
    }

    #[test]
    fn sepehrwg0_routing_built_from_the_real_session_parameters() {
        use sepehr_core::windscribe::WgConfig;
        let (private_key, peer_public_key) = sepehr_core::windscribe::generate_keypair().unwrap();
        let cfg = WgConfig {
            private_key,
            preshared_key: String::new(),
            peer_public_key,
            address: "100.64.7.7/32".into(),
            dns: "10.255.255.1".into(),
            endpoint_ip: "185.9.9.9".parse().unwrap(),
            port: 443,
            allowed_ips: "0.0.0.0/0".into(),
            host: "x".into(),
        };
        let st = sepehr_core::config::Settings {
            kill_switch: true,
            split_bypass_uids: vec![1000],
            ..Default::default()
        }
        .sanitize();
        for (via_aether, mtu, ep) in [
            (false, 1420, "185.9.9.9:443"),
            (true, 1280, "127.0.0.1:40000"),
        ] {
            let p = sepehr_core::wsmode::kernel_params(&st, &cfg, ep.parse().unwrap(), via_aether);
            let (relay, dns) = validate(&p).expect("the session's own parameters must validate");
            assert!(relay.ip().is_loopback());
            assert_eq!(dns.to_string(), "10.255.255.1");
            assert_eq!(p.mtu, mtu);
            // table 7777 + fwmark loop guard + uid bypass
            let batch = route_batch(&p, true);
            assert!(batch.contains("rule add priority 120 lookup 7777"));
            assert!(
                batch.contains("fwmark 0xff lookup main"),
                "the WG socket never loops"
            );
            assert!(batch.contains("uidrange 1000-1000"));
            // Iran + LAN bypass in table ip sepehr_rt, IPv6/DNS guard + kill switch for sepehrwg0
            let rt = nft_route(&p, None);
            assert!(rt.contains("table ip sepehr_rt") && rt.contains("192.168.0.0/16"));
            let main = nft_main(&p);
            assert!(
                main.contains("oifname != \"sepehrwg0\""),
                "IPv6/DNS leak guard"
            );
            let ks = nft_killswitch(&p);
            assert!(ks.contains("table inet sepehr_ks"));
            assert!(
                ks.contains("oifname \"sepehrwg0\" accept") && ks.contains("meta mark 0xff accept")
            );
            // the kernel carries QUIC: no chain-mode rejection
            assert!(!main.contains("udp dport 443 reject"), "{main}");
            let c = wg_conf(&p, p.wg.as_ref().unwrap());
            assert!(c.contains(&format!("Endpoint = {ep}\n")));
            assert!(c.contains("FwMark = 255\n"));
        }
    }

    #[test]
    fn handshake_age_is_parsed_from_wg_show() {
        let out = "AAAA=\t0\nBBBB=\t1700000100\n";
        assert_eq!(parse_latest_handshake(out, 1700000130), Some(30));
        assert_eq!(parse_latest_handshake("AAAA=\t0\n", 1700000130), None);
        assert_eq!(parse_latest_handshake("", 5), None);
        assert_eq!(wg_handshake_age("bad name; rm"), None);
    }

    #[test]
    fn kernel_wg_validation_rejects_injection_and_ipv6() {
        assert!(validate_wg(&wg_params()).is_ok());
        for bad in [
            |w: &mut WgParams| w.private_key = "x; rm -rf /".into(),
            |w: &mut WgParams| w.endpoint = "[::1]:443".into(),
            |w: &mut WgParams| w.endpoint = "1.2.3.4:0".into(),
            |w: &mut WgParams| w.address = "1.2.3.4".into(),
            |w: &mut WgParams| w.address = "1.2.3.4/99".into(),
            |w: &mut WgParams| w.keepalive = 9999,
        ] {
            let mut w = wg_params();
            bad(&mut w);
            assert!(validate_wg(&w).is_err());
        }
        let mut p = params();
        p.tun_name = "sepehrwg0".into();
        p.relay_socks = "not an address".into(); // irrelevant for Kernel WireGuard
        p.wg = Some(wg_params());
        let (_, dns) = validate(&p).unwrap();
        assert_eq!(dns, "10.255.255.1".parse::<Ipv4Addr>().unwrap());
        let dbg = format!("{:?}", p.wg.as_ref().unwrap());
        assert!(dbg.contains("redacted") && !dbg.contains(&"A".repeat(43)));
    }

    #[test]
    fn every_ruleset_is_also_generated_for_sepehrwg0() {
        for chain in [false, true] {
            let all = print_all_rulesets(chain, true, false);
            let main = &all.iter().find(|(n, _)| *n == "main").unwrap().1;
            assert!(main.contains("oifname != \"sepehrwg0\""));
            let ks = &all.iter().find(|(n, _)| *n == "killswitch").unwrap().1;
            assert!(
                ks.contains("oifname \"sepehrwg0\" accept") && ks.contains("meta mark 0xff accept")
            );
        }
    }

    // ----------------------------------------------------------- v0.5.0 --

    fn ws_params(dns: &str, bypass: &[&str]) -> UpParams {
        let mut p = params();
        p.tun_name = "sepehrwg0".into();
        p.chain = false;
        p.bypass_cidrs = bypass.iter().map(|s| s.to_string()).collect();
        let mut w = wg_params();
        w.dns = dns.into();
        p.wg = Some(w);
        p
    }

    /// REGRESSION (v0.4.3): Windscribe's resolver is inside 10.0.0.0/8, which is a bypass range, so the
    /// DNS packets were marked 0xfe, routed outside `sepehrwg0` and rejected by the DNS guard — the
    /// connection test timed out. The tunnel's resolver must NEVER be part of the bypass set.
    #[test]
    fn tunnel_dns_in_10_0_0_0_8_is_never_bypassed() {
        for dns in ["10.255.255.1", "10.255.255.3", "10.255.255.2"] {
            let p = ws_params(dns, &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
            let set = CidrSet::parse(&bypass_elements(&p).join("\n"));
            let d: Ipv4Addr = dns.parse().unwrap();
            assert!(!set.contains(d), "{dns} must not be in the bypass set");
            assert!(
                !set.contains("10.255.255.77".parse().unwrap()),
                "Windscribe's internal range stays in the tunnel"
            );
            // the rest of 10/8 and the other LAN ranges are still direct
            assert!(set.contains("10.1.2.3".parse().unwrap()));
            assert!(set.contains("10.254.0.1".parse().unwrap()));
            assert!(set.contains("192.168.1.1".parse().unwrap()));
            // the generated ruleset says the same
            let rt = nft_route(&p, None);
            assert!(rt.contains("ip daddr { 10.255.255.0/24 } accept"), "{rt}");
            assert!(!rt.contains("10.0.0.0/8"), "{rt}");
        }
    }

    #[test]
    fn tunnel_dns_is_also_routed_into_the_tunnel_by_an_ip_rule() {
        let p = ws_params("10.255.255.3", &["10.0.0.0/8"]);
        let up = route_batch(&p, true);
        let down = route_batch(&p, false);
        assert!(
            up.contains("rule add priority 85 to 10.255.255.0/24 lookup 7777"),
            "{up}"
        );
        assert_eq!(up.lines().count(), down.lines().count());
        assert!(down.lines().all(|l| l.starts_with("rule del")));
        // a custom resolver outside the Windscribe range is protected too
        let p = ws_params("9.9.9.9", &["9.0.0.0/8"]);
        let set = CidrSet::parse(&bypass_elements(&p).join("\n"));
        assert!(!set.contains("9.9.9.9".parse().unwrap()));
        assert!(route_batch(&p, true).contains("to 9.9.9.9/32 lookup 7777"));
    }

    #[test]
    fn the_dns_guard_never_blocks_the_tunnel_resolver_and_hev_mode_is_unchanged() {
        let p = ws_params("10.255.255.1", &["10.0.0.0/8"]);
        let main = nft_main(&p);
        // bypass-marked DNS would be rejected by this very rule; the resolver now leaves via the tunnel
        assert!(main.contains("oifname != \"sepehrwg0\" udp dport 53 reject"));
        assert!(
            CidrSet::parse(&bypass_elements(&p).join("\n")).contains("10.9.9.9".parse().unwrap())
        );
        // hev mode keeps its old behaviour: no per-resolver ip rule, no accept rule
        let h = params();
        assert!(!route_batch(&h, true).contains(" to "));
        assert!(!nft_route(&h, None).contains("ip daddr {"));
    }

    #[test]
    fn keep_direct_survives_the_resolver_carve_out() {
        let mut p = ws_params("10.255.255.1", &["10.0.0.0/8"]);
        p.keep_direct = vec!["185.9.9.9/32".into()];
        let set = CidrSet::parse(&bypass_elements(&p).join("\n"));
        assert!(set.contains("185.9.9.9".parse().unwrap()));
        assert!(!set.contains("10.255.255.1".parse().unwrap()));
    }

    fn ike_params() -> IkeParams {
        IkeParams {
            server: "185.1.2.3".into(),
            remote_id: "us-east-001.whiskergalaxy.com".into(),
            username: "wsuser123".into(),
            password: "S3cretPass-word".into(),
            dns: "10.255.255.1".into(),
        }
    }

    fn up_ike_params() -> UpParams {
        let mut p = params();
        p.tun_name = "sepehrike0".into();
        p.chain = false;
        p.bypass_cidrs = vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()];
        p.ike = Some(ike_params());
        p
    }

    #[test]
    fn swanctl_conf_is_route_based_eap_with_the_node_identity() {
        let c = ike::conf(&ike_params(), &["/run/sepehr/ca/0.pem".into()]);
        assert!(c.contains("remote_addrs = 185.1.2.3"));
        assert!(c.contains("auth = eap-mschapv2"));
        assert!(c.contains("eap_id = \"wsuser123\""));
        assert!(c.contains("auth = pubkey") && c.contains("id = us-east-001.whiskergalaxy.com"));
        assert!(
            c.contains("vips = 0.0.0.0")
                && c.contains("local_ts = dynamic")
                && c.contains("remote_ts = 0.0.0.0/0")
        );
        assert!(c.contains("if_id_in = 1513") && c.contains("if_id_out = 1513"));
        assert!(c.contains("sepehr0 { cacert = /run/sepehr/ca/0.pem }"));
        assert!(c.contains("secret = \"S3cretPass-word\""));
        assert!(
            c.contains("start_action = none"),
            "the helper initiates, charon never auto-starts it"
        );
    }

    #[test]
    fn ike_validation_rejects_injection_and_bad_values() {
        let ok = ike_params();
        assert!(ike::validate_ike(&ok).is_ok());
        for bad in [
            IkeParams {
                server: "example.com".into(),
                ..ok.clone()
            },
            IkeParams {
                server: "127.0.0.1".into(),
                ..ok.clone()
            },
            IkeParams {
                remote_id: "a b".into(),
                ..ok.clone()
            },
            IkeParams {
                remote_id: "x\nconnections".into(),
                ..ok.clone()
            },
            IkeParams {
                username: "u\"; }".into(),
                ..ok.clone()
            },
            IkeParams {
                password: "pa ss".into(),
                ..ok.clone()
            },
            IkeParams {
                password: "p#ss".into(),
                ..ok.clone()
            },
            IkeParams {
                password: String::new(),
                ..ok.clone()
            },
            IkeParams {
                dns: "dns.example".into(),
                ..ok.clone()
            },
        ] {
            assert!(ike::validate_ike(&bad).is_err(), "{bad:?}");
        }
        let mut p = up_ike_params();
        p.wg = Some(wg_params());
        assert!(
            validate(&p).is_err(),
            "WireGuard + IKEv2 together are refused"
        );
    }

    /// v0.5.3 regression: the node rule was added before `--initiate` and again by the second
    /// batch, and the kernel answered `RTNETLINK answers: File exists`. Whatever `up_ike` installs,
    /// every rule must occur exactly once, while the teardown still removes the node rule.
    #[test]
    fn ike_up_installs_the_node_rule_exactly_once() {
        let p = up_ike_params();
        let k = p.ike.clone().unwrap();
        let (first, second) = ike::ike_up_batches(&p, &k);
        let rule = "rule add priority 80 to 185.1.2.3/32 lookup main";
        let installed = format!("{first}{second}");
        assert_eq!(installed.matches(rule).count(), 1, "{installed}");
        assert!(
            first.contains(rule) && !second.contains(" priority 80 "),
            "{second}"
        );
        // no rule line at all is installed twice
        let mut seen = std::collections::HashSet::new();
        for l in installed.lines() {
            assert!(seen.insert(l.to_string()), "duplicated: {l}");
        }
        // the two batches together are exactly the full up set
        let mut a: Vec<&str> = installed.lines().collect();
        let full = route_batch(&p, true);
        let mut b: Vec<&str> = full.lines().collect();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b);
        // teardown (down / state.json / cleanup) still deletes the node rule, once
        let down = route_batch(&p, false);
        assert_eq!(
            down.matches("rule del priority 80 to 185.1.2.3/32 lookup main")
                .count(),
            1
        );
        // the non-IKE modes never touch it
        let w = ws_params("10.255.255.3", &["10.0.0.0/8"]);
        assert!(!route_batch(&w, true).contains(" priority 80 "));
    }

    #[test]
    fn ike_routing_keeps_the_node_outside_the_tunnel_and_the_resolver_inside() {
        let p = up_ike_params();
        let (_, dns) = validate(&p).unwrap();
        assert_eq!(dns.to_string(), "10.255.255.1");
        let up = route_batch(&p, true);
        assert!(
            up.contains("rule add priority 80 to 185.1.2.3/32 lookup main"),
            "{up}"
        );
        assert!(
            up.contains("rule add priority 85 to 10.255.255.0/24 lookup 7777"),
            "{up}"
        );
        assert!(route_batch(&p, false).contains("rule del priority 80 to 185.1.2.3/32 lookup main"));
        let ks = nft_killswitch(&p);
        assert!(
            ks.contains("ip daddr 185.1.2.3 accept"),
            "IKE/ESP must pass the kill switch: {ks}"
        );
        assert!(ks.contains("oifname \"sepehrike0\" accept"));
        let rt = nft_route(&p, None);
        assert!(rt.contains("ip daddr { 10.255.255.0/24 } accept"));
        let set = CidrSet::parse(&bypass_elements(&p).join("\n"));
        assert!(!set.contains("10.255.255.1".parse().unwrap()));
    }

    #[test]
    fn vip_and_state_are_read_from_swanctl_list_sas() {
        let out = "sepehr-ike: #1, ESTABLISHED, IKEv2, 0a1b2c3d4e5f6071_i* 1122334455667788_r\n  local  'wsuser123' @ 192.168.1.20[4500] [10.99.0.7]\n  remote 'us-east-001.whiskergalaxy.com' @ 185.1.2.3[4500]\n  AES_GCM_16-256/PRF_HMAC_SHA2_256/ECP_384\n";
        assert!(ike::parse_established(out));
        assert_eq!(ike::parse_vip(out), Some("10.99.0.7".parse().unwrap()));
        assert!(!ike::parse_established("sepehr-ike: #1, CONNECTING, IKEv2"));
        assert_eq!(ike::parse_vip("  local 'x' @ 192.168.1.20[4500]\n"), None);
    }

    #[test]
    fn the_ike_sa_state_is_read_from_swanctl_list_sas() {
        use ike::SaState;
        let up = "sepehr-ike: #3, ESTABLISHED, IKEv2, 0a1b2c3d4e5f6071_i* 1122334455667788_r\n  local  'wsuser123' @ 192.168.1.20[4500] [10.99.0.7]\n";
        assert_eq!(ike::sa_state_of(up), SaState::Established);
        // the server dropped the SA quietly: no SA left, or only a half-open / closing one
        assert_eq!(ike::sa_state_of(""), SaState::Down);
        assert_eq!(
            ike::sa_state_of("sepehr-ike: #4, CONNECTING, IKEv2, 0a1b_i* 0000_r\n"),
            SaState::Down
        );
        assert_eq!(
            ike::sa_state_of("sepehr-ike: #4, DELETING, IKEv2, 0a1b_i* 1122_r\n"),
            SaState::Down
        );
        // another connection's SA is not ours
        assert_eq!(
            ike::sa_state_of("other-conn: #1, ESTABLISHED, IKEv2, a_i* b_r\n"),
            SaState::Down
        );
        // the words of the helper's status
        assert_eq!(SaState::Established.as_str(), "established");
        assert_eq!(SaState::Down.as_str(), "down");
        assert_eq!(SaState::Unknown.as_str(), "unknown");
        // only `sepehrike*` interfaces are asked
        assert!(is_ike_iface("sepehrike0") && !is_ike_iface("sepehrwg0") && !is_ike_iface(""));
    }

    #[test]
    fn the_ca_bundle_is_split_and_errors_hide_credentials() {
        let b = "# comment\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let v = ike::split_pem(b);
        assert_eq!(v.len(), 2);
        assert!(v[0].contains("AAA") && !v[0].contains("BBB"));
        let k = ike_params();
        let e = ike::redact("auth failed for wsuser123 with S3cretPass-word", &k);
        assert!(
            !e.contains("S3cretPass-word") && !e.contains("wsuser123"),
            "{e}"
        );
        let dbg = format!("{k:?}");
        assert!(!dbg.contains("S3cretPass-word") && !dbg.contains("wsuser123"));
    }

    const NOISE: &str = "plugin 'test-vectors': failed to load - test_vectors_plugin_create not found and no plugin file available\nplugin 'curl': failed to load - curl_plugin_create not found and no plugin file available\n";

    #[test]
    fn a_load_that_exits_zero_but_registers_nothing_is_not_a_success() {
        // the v0.5.0 bug: exit 0, only plugin warnings, no connection loaded
        assert!(ike::load_outcome(NOISE).is_err());
        assert!(ike::load_outcome("").is_err());
        let e =
            ike::load_outcome(&format!("{NOISE}no connections found, 0 unloaded\n")).unwrap_err();
        assert!(
            e.contains("no connections found") && !e.contains("plugin"),
            "{e}"
        );
        let bad = "loading connection 'sepehr-ike' failed: invalid value for: proposals\n";
        assert!(ike::load_outcome(bad).is_err());
        let ok = format!("{NOISE}loaded connection 'sepehr-ike'\nloaded eap secret 'eap-sepehr'\nsuccessfully loaded 1 connections, 0 unloaded\n");
        assert!(ike::load_outcome(&ok).is_ok());
    }

    #[test]
    fn plugin_warnings_never_hide_the_real_error() {
        let t = format!("{NOISE}initiate failed: CHILD_SA config 'sepehr-child' not found\n");
        let c = ike::clean_swanctl_text(&t);
        assert_eq!(
            c,
            "initiate failed: CHILD_SA config 'sepehr-child' not found"
        );
        assert_eq!(ike::clean_swanctl_text(NOISE), "");
        assert!(ike::clean_swanctl_text(&"x".repeat(900)).chars().count() <= 645);
    }

    #[test]
    fn list_conns_must_show_the_connection_and_its_child() {
        let out = "sepehr-ike: IKEv2, no reauthentication, rekeying every 14400s\n  local:  %any\n  remote: 185.1.2.3\n  sepehr-child: TUNNEL, rekeying every 3600s\n    local:  dynamic\n";
        assert_eq!(ike::parse_conns(out), (true, true));
        assert_eq!(ike::parse_conns("sepehr-ike: IKEv2\n"), (true, false));
        assert_eq!(ike::parse_conns(NOISE), (false, false));
        assert_eq!(
            ike::parse_conns("other-sepehr-ike: IKEv2\n"),
            (false, false)
        );
    }

    #[test]
    fn charon_needs_the_eap_mschapv2_plugins() {
        let ok = "uptime: 5 seconds\nloaded plugins: charon aes sha2 md4 eap-mschapv2 eap-identity kernel-netlink\n";
        assert!(ike::missing_plugins(ok).is_empty());
        let bad = "loaded plugins: charon aes sha2 kernel-netlink\n";
        assert_eq!(
            ike::missing_plugins(bad),
            vec!["eap-mschapv2", ike::EAP_IDENTITY, ike::CRYPTO_PROVIDER]
        );
        assert!(ike::missing_plugins("uptime: 5 seconds\n").is_empty());
    }

    /// The real `swanctl --stats` of Ubuntu: no `md4` plugin, MD4/DES come from openssl/gcrypt.
    const UBUNTU_STATS: &str = "uptime: 2 hours, since Dec 08 04:11:02 2026\nworker threads: 16 of 16 idle, 5/0/0/0 working, job queue: 0/0/0/0, scheduled: 3\nloaded plugins: charon-systemd test-vectors ldap pkcs11 tpm aesni aes rc2 sha2 sha1 md5 mgf1 rdrand random nonce x509 revocation constraints pubkey pkcs1 pkcs7 pkcs12 pgp dnskey sshkey pem openssl gcrypt pkcs8 af-alg fips-prf gmp curve25519 agent chapoly xcbc cmac hmac kdf ctr ccm gcm drbg curl attr kernel-netlink resolve socket-default connmark vici updown eap-identity eap-mschapv2 xauth-generic counters\n";

    #[test]
    fn ubuntu_without_a_md4_plugin_is_healthy() {
        assert!(ike::missing_plugins(UBUNTU_STATS).is_empty());
    }

    #[test]
    fn any_md4_provider_is_enough() {
        for p in ["md4", "openssl", "gcrypt"] {
            let s = format!("loaded plugins: charon aes sha2 {p} eap-mschapv2 eap-identity vici\n");
            assert!(ike::missing_plugins(&s).is_empty(), "{p}");
        }
        // only the provider, a similar name is not enough
        let s = "loaded plugins: charon aes sha2 eap-mschapv2 eap-identity vici\n";
        assert_eq!(ike::missing_plugins(s), vec![ike::CRYPTO_PROVIDER]);
        // eap-mschapv2 is still a must, whatever provides the crypto
        let s = "loaded plugins: charon aes sha2 openssl gcrypt vici eap-identity\n";
        assert_eq!(ike::missing_plugins(s), vec!["eap-mschapv2"]);
    }

    #[test]
    fn eap_identity_is_checked_and_its_package_named() {
        // the real Ubuntu case of the v0.5.2 test: libcharon-extauth-plugins alone is not enough
        let s = "loaded plugins: charon aes sha2 openssl gcrypt vici eap-mschapv2\n";
        assert_eq!(ike::missing_plugins(s), vec![ike::EAP_IDENTITY]);
        let e = ike::missing_plugins_error(&[ike::EAP_IDENTITY]);
        assert!(
            e.contains("eap-identity")
                && e.contains("libcharon-extra-plugins")
                && e.contains("dnf")
                && e.contains("pacman"),
            "{e}"
        );
        assert!(!e.contains("MD4/DES"));
        assert!(sepehr_core::wsproto::INSTALL_HINT.contains("libcharon-extra-plugins"));
        assert!(sepehr_core::wsproto::INSTALL_HINT.contains("libcharon-extauth-plugins"));
    }

    #[test]
    fn a_long_failure_keeps_its_end_where_the_cause_is() {
        let mut t = String::new();
        for i in 0..40 {
            t.push_str(&format!("[IKE] IKE_SA_INIT step {i} routine line\n"));
        }
        t.push_str("initiate failed: establishing connection 'sepehr-ike' failed: EAP method EAP_MSCHAPV2 selected but not supported\n");
        let c = ike::clean_swanctl_text(&t);
        assert!(c.contains("IKE_SA_INIT step 0"), "{c}");
        assert!(
            c.ends_with("EAP method EAP_MSCHAPV2 selected but not supported"),
            "{c}"
        );
        assert!(c.chars().count() <= 645);
        // a short text is untouched
        assert_eq!(ike::clip_keep_tail("short"), "short");
    }

    #[test]
    fn plugin_error_names_the_right_packages() {
        let e = ike::missing_plugins_error(&["eap-mschapv2"]);
        assert!(
            e.contains("libcharon-extauth-plugins") && e.contains("dnf") && e.contains("pacman")
        );
        assert!(!e.contains("MD4/DES"));
        let e = ike::missing_plugins_error(&[ike::CRYPTO_PROVIDER]);
        assert!(
            e.contains("openssl")
                && e.contains("gcrypt")
                && e.contains("libstrongswan-standard-plugins")
        );
        assert!(!e.contains("libcharon-extauth-plugins"));
    }

    #[test]
    fn every_ike_ruleset_is_generated() {
        let p = up_ike_params();
        for text in [
            nft_route(&p, Some(990)),
            nft_main(&p),
            nft_main_replace(&p),
            nft_killswitch(&p),
        ] {
            assert!(!text.is_empty());
        }
        assert!(ike::is_ike_name("sepehrike0") && !ike::is_ike_name("sepehrwg0"));
    }

    #[test]
    fn dns_redirect_matches_only_the_virtual_resolver_and_both_transports() {
        let r = nft_dns_redirect(18185);
        assert!(r.starts_with("table ip sepehr_dns"), "{r}");
        assert!(r.contains("type nat hook output priority -100"), "{r}");
        assert!(
            r.contains("ip daddr 198.18.0.2 udp dport 53 redirect to :18185"),
            "{r}"
        );
        assert!(
            r.contains("ip daddr 198.18.0.2 tcp dport 53 redirect to :18185"),
            "{r}"
        );
        // nothing else is touched: no wildcard redirect of every DNS packet (that would loop the
        // resolver's own upstream queries into itself)
        assert_eq!(r.matches("redirect").count(), 2, "{r}");
        assert!(print_all_rulesets(false, true, false)
            .iter()
            .any(|(n, _)| *n == "dns-redirect"));
    }

    #[test]
    fn the_system_resolver_is_the_virtual_one_only_with_the_local_dns() {
        let dns: Ipv4Addr = "10.255.255.1".parse().unwrap();
        let mut p = ws_params("10.255.255.1", &["192.168.0.0/16"]);
        assert_eq!(
            system_dns(&p, dns),
            dns,
            "unchanged without the local resolver"
        );
        p.dns_local = Some(18185);
        assert_eq!(system_dns(&p, dns), sepehr_core::tunshim::VIRTUAL_DNS);
        // the tunnel's real resolver stays routed into the tunnel (the resolver's upstream)
        assert!(tunnel_internal(&p).iter().any(|c| c == "10.255.255.0/24"));
        assert!(route_batch(&p, true).contains("to 10.255.255.0/24 lookup"));
        // and it is still never marked for bypass
        assert!(nft_route(&p, None).contains("ip daddr { 10.255.255.0/24 } accept"));
    }

    #[test]
    fn local_dns_validation() {
        let mut p = ws_params("10.255.255.1", &["192.168.0.0/16"]);
        p.dns_local = Some(18185);
        assert!(validate(&p).is_ok());
        p.dns_local = Some(53);
        assert!(
            validate(&p).is_err(),
            "privileged / system ports are refused"
        );
        // a loop: the tunnel resolver IS the redirected address
        let mut p = ws_params("198.18.0.2", &["192.168.0.0/16"]);
        p.dns_local = Some(18185);
        assert!(validate(&p).is_err());
        // only for kernel tunnels
        let mut p = params();
        p.dns_local = Some(18185);
        assert!(validate(&p).is_err());
        // IKEv2 too
        let mut p = up_ike_params();
        p.dns_local = Some(18185);
        assert!(validate(&p).is_ok());
    }

    // ----------------------------------------------------------- v0.6.1 --

    #[test]
    fn bypass_packets_are_masqueraded_on_egress_for_every_tunnel_and_cleaned_up() {
        let mut wg_p = ws_params("10.255.255.1", &["192.168.0.0/16"]);
        wg_p.dns_local = Some(18185);
        let mut ike_p = up_ike_params();
        ike_p.dns_local = Some(18185);
        for p in [params(), wg_p, ike_p] {
            let rt = nft_route(&p, Some(990));
            assert!(rt.starts_with("table ip sepehr_rt"), "{rt}");
            assert!(
                rt.contains("type nat hook postrouting priority srcnat; policy accept;"),
                "{rt}"
            );
            assert!(
                rt.contains("meta mark 0xfe oifname != \"lo\" masquerade"),
                "{rt}"
            );
        }
        for (wg, ike) in [(false, false), (true, false), (false, true)] {
            for chain in [false, true] {
                let all = print_all_rulesets(chain, wg, ike);
                let rt = &all.iter().find(|(n, _)| *n == "route").unwrap().1;
                assert!(
                    rt.contains("meta mark 0xfe oifname != \"lo\" masquerade"),
                    "missing masquerade for wg={wg} ike={ike} chain={chain}"
                );
            }
        }
        // teardown_system drops `table ip sepehr_rt`, which holds both `route_out` and `postrouting`
        assert!(TEARDOWN_TABLES.contains(&("ip", NFT_RT)));
    }

    #[test]
    fn rp_filter_relax_handles_strict_all_or_strict_interface() {
        assert!(rp_needs_relax("1", false));
        assert!(rp_needs_relax("1", true));
        assert!(rp_needs_relax("0", true));
        assert!(!rp_needs_relax("0", false));
        assert!(!rp_needs_relax("2", false));
        assert!(!rp_needs_relax("2", true));
    }

    #[test]
    fn nm_connectivity_dropin_created_cleaned_and_isolated_from_dns_dropin() {
        let dir =
            std::env::temp_dir().join(format!("sepehr-nm-dropin-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // When NM is not active, no drop-in is written
        assert!(!nm_connectivity_pause_at(&dir, false, true));
        assert!(!dir.join(NM_CONNECTIVITY_DROPIN_NAME).exists());

        // When NM is active, 91-sepehr-connectivity.conf is created with exact contents
        assert!(nm_connectivity_pause_at(&dir, true, true));
        let conn_path = dir.join(NM_CONNECTIVITY_DROPIN_NAME);
        let dns_path = dir.join(NM_DROPIN_NAME);
        assert_eq!(
            fs::read_to_string(&conn_path).unwrap(),
            "[connectivity]\nenabled=false\n"
        );
        // Independent from 90-sepehr-dns.conf
        assert!(!dns_path.exists());

        // Enabling and disabling 90-sepehr-dns.conf must never remove or alter 91-sepehr-connectivity.conf
        assert!(nm_hands_off_at(&dir, true, true));
        assert!(dns_path.exists());
        assert_eq!(
            fs::read_to_string(&conn_path).unwrap(),
            "[connectivity]\nenabled=false\n"
        );
        assert!(nm_hands_off_at(&dir, true, false));
        assert!(!dns_path.exists());
        assert!(conn_path.exists());

        // Disabling connectivity pause removes 91-sepehr-connectivity.conf cleanly and is idempotent
        assert!(nm_connectivity_pause_at(&dir, false, false));
        assert!(!conn_path.exists());
        assert!(!nm_connectivity_pause_at(&dir, false, false));

        // Enabling connectivity pause must never touch 90-sepehr-dns.conf
        assert!(nm_hands_off_at(&dir, true, true));
        assert!(nm_connectivity_pause_at(&dir, true, true));
        assert!(nm_connectivity_pause_at(&dir, false, false));
        assert!(dns_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn up_wg_dns_plan_routes_through_localdns_when_enabled() {
        let dns: Ipv4Addr = "10.255.255.1".parse().unwrap();
        let mut p = ws_params("10.255.255.1", &["192.168.0.0/16"]);
        p.tun_name = "sepehrwg0".into();

        // When dns_local is set (plain Windscribe Kernel WG), up_wg must redirect DNS through localdns
        p.dns_local = Some(18185);
        let (redirect, sys_dns) = tunnel_dns_plan(&p, dns);
        assert_eq!(redirect, Some(18185));
        assert_eq!(sys_dns, sepehr_core::tunshim::VIRTUAL_DNS);
        let nft = nft_dns_redirect(redirect.unwrap());
        assert!(nft.contains("ip daddr 198.18.0.2 udp dport 53 redirect to :18185"));

        // When dns_local is None (e.g. via Aether bridge), keep tunnel DNS directly
        p.dns_local = None;
        assert_eq!(tunnel_dns_plan(&p, dns), (None, dns));
    }
}

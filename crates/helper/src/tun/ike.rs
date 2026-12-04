//! Windscribe IKEv2 through strongSwan (`swanctl` + charon), v0.5.0.
//!
//! Route-based: an XFRM interface (`sepehrike0`, `if_id`) carries the traffic, so the same policy
//! routing, bypass set, DNS guard, IPv6 rejection and kill switch as `sepehrwg0` apply.
//!
//! * The IKE/ESP packets to the node are routed to the main table by an `ip rule` (and let through
//!   the kill switch), so they never enter their own tunnel.
//! * The EAP password reaches `swanctl` through a pipe the root helper creates (`--file
//!   /dev/stdin`): no argv, no file; only if the pipe is refused a `0600` file is used for one command.
//! * Trust anchors: the system CA bundle, split into one PEM per certificate below `/run/sepehr/ca`.
use super::*;

pub const CONN: &str = "sepehr-ike";
pub const CHILD: &str = "sepehr-child";
/// `if_id` of the XFRM interface and of the child SA (in and out).
pub const IF_ID: u32 = 1513;
/// What the status reports as "handshake age" while the IKE SA is not established.
pub const DEAD_AGE: u64 = 100_000;
const CA_DIR: &str = "/run/sepehr/ca";
const FALLBACK_DIR: &str = "/etc/swanctl/conf.d";
const FALLBACK_FILE: &str = ".sepehr-ike.conf";
const BUNDLES: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
];
pub const IKE_PROPOSALS: &str = "aes256gcm16-prfsha256-ecp384,aes256gcm16-prfsha384-ecp384,aes256-sha256-ecp384,aes256-sha256-modp2048,default";
pub const ESP_PROPOSALS: &str =
    "aes256gcm16-ecp384,aes256gcm16,aes256-sha256-ecp384,aes256-sha256,default";

pub fn is_ike_name(name: &str) -> bool {
    name.starts_with("sepehrike")
}

fn plain_secret(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_graphic() && !"\"'\\#{}=;`$".contains(c))
}

/// Strict checks for everything that reaches `swanctl.conf` and the `ip` command lines.
pub fn validate_ike(k: &IkeParams) -> Result<()> {
    let ip: Ipv4Addr = k
        .server
        .parse()
        .map_err(|_| anyhow!("the IKEv2 server must be an IPv4 address"))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        bail!("invalid IKEv2 server address");
    }
    if k.remote_id.is_empty()
        || k.remote_id.len() > 128
        || !k
            .remote_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        bail!("invalid IKEv2 server identity");
    }
    if !plain_secret(&k.username) || !plain_secret(&k.password) {
        bail!("invalid IKEv2 credentials");
    }
    k.dns
        .parse::<Ipv4Addr>()
        .map_err(|_| anyhow!("invalid tunnel DNS"))?;
    Ok(())
}

/// The `swanctl.conf` for one session. Carries the password: pipe only, never logged.
pub fn conf(k: &IkeParams, cas: &[String]) -> String {
    let mut c = String::from("authorities {\n");
    for (i, f) in cas.iter().enumerate() {
        c.push_str(&format!("  sepehr{i} {{ cacert = {f} }}\n"));
    }
    c.push_str("}\n");
    c.push_str(&format!(
        "connections {{\n  {CONN} {{\n    version = 2\n    remote_addrs = {srv}\n    vips = 0.0.0.0\n    proposals = {IKE_PROPOSALS}\n    mobike = no\n    fragmentation = yes\n    dpd_delay = 20s\n    unique = replace\n    local {{\n      auth = eap-mschapv2\n      eap_id = \"{user}\"\n    }}\n    remote {{\n      auth = pubkey\n      id = {rid}\n    }}\n    children {{\n      {CHILD} {{\n        local_ts = dynamic\n        remote_ts = 0.0.0.0/0\n        if_id_in = {IF_ID}\n        if_id_out = {IF_ID}\n        esp_proposals = {ESP_PROPOSALS}\n        start_action = none\n        dpd_action = clear\n        close_action = none\n      }}\n    }}\n  }}\n}}\n",
        srv = k.server,
        user = k.username,
        rid = k.remote_id
    ));
    c.push_str(&format!(
        "secrets {{\n  eap-sepehr {{\n    id = \"{}\"\n    secret = \"{}\"\n  }}\n}}\n",
        k.username, k.password
    ));
    c
}

/// Split a PEM bundle into single certificates.
pub fn split_pem(bundle: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for l in bundle.lines() {
        if l.starts_with("-----BEGIN CERTIFICATE-----") {
            cur.clear();
        }
        if !cur.is_empty() || l.starts_with("-----BEGIN CERTIFICATE-----") {
            cur.push_str(l);
            cur.push('\n');
        }
        if l.starts_with("-----END CERTIFICATE-----") && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    out
}

/// Write the system trust anchors as one file per certificate; the paths for `authorities`.
fn ca_files() -> Vec<String> {
    let _ = fs::remove_dir_all(CA_DIR);
    let Some(text) = BUNDLES.iter().find_map(|b| fs::read_to_string(b).ok()) else {
        return vec![];
    };
    if fs::create_dir_all(CA_DIR).is_err() {
        return vec![];
    }
    let mut paths = Vec::new();
    for (i, pem) in split_pem(&text).iter().enumerate().take(400) {
        let f = format!("{CA_DIR}/{i}.pem");
        if fs::write(&f, pem).is_ok() {
            paths.push(f);
        }
    }
    paths
}

/// `swanctl <args>` with the text on stdin; the error text is scrubbed of the credentials.
fn swanctl_stdin(args: &[&str], input: &str, k: &IkeParams) -> std::result::Result<(), String> {
    use std::io::Write;
    let mut c = Command::new("swanctl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run swanctl: {e}"))?;
    if let Some(mut si) = c.stdin.take() {
        let _ = si.write_all(input.as_bytes());
    }
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // swanctl prints "loading ... failed" for a single bad item but exits 0
    if out.status.success() && !text.contains("loading connection")
        || text.contains("loaded connection")
    {
        return Ok(());
    }
    Err(redact(text.trim(), k))
}

pub fn redact(text: &str, k: &IkeParams) -> String {
    let mut t = text.to_string();
    for s in [&k.password, &k.username] {
        if !s.is_empty() {
            t = t.replace(s.as_str(), "<redacted>");
        }
    }
    t
}

fn load_conf(conf: &str, k: &IkeParams) -> Result<()> {
    let first = swanctl_stdin(
        &["--load-all", "--noprompt", "--file", "/dev/stdin"],
        conf,
        k,
    );
    let err = match first {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if !err.to_lowercase().contains("permission denied") {
        bail!("swanctl: {err}");
    }
    // a stricter AppArmor profile: one 0600 file in the directory swanctl may read, removed at once
    use std::os::unix::fs::OpenOptionsExt;
    fs::create_dir_all(FALLBACK_DIR)?;
    let f = Path::new(FALLBACK_DIR).join(FALLBACK_FILE);
    let _ = fs::remove_file(&f);
    {
        use std::io::Write;
        let mut h = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&f)?;
        h.write_all(conf.as_bytes())?;
    }
    let res = run(
        "swanctl",
        &["--load-all", "--noprompt", "--file", &f.to_string_lossy()],
    );
    let _ = fs::remove_file(&f);
    res.map(|_| ())
        .map_err(|e| anyhow!("swanctl: {}", redact(&format!("{e}"), k)))
}

fn charon_ready() -> bool {
    Command::new("swanctl")
        .arg("--stats")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// charon with the VICI plugin must answer; try the usual service names if it is not running.
fn ensure_charon() -> bool {
    if charon_ready() {
        return true;
    }
    for unit in [
        "strongswan",
        "strongswan-starter",
        "charon-systemd",
        "strongswan-swanctl",
    ] {
        let ok = Command::new("systemctl")
            .args(["start", unit])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            for _ in 0..30 {
                if charon_ready() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
    false
}

/// The virtual IP the server assigned: the last `[a.b.c.d]` of the `local` line of `--list-sas`.
pub fn parse_vip(out: &str) -> Option<Ipv4Addr> {
    out.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("local"))
        .find_map(|l| {
            let open = l.rfind('[')?;
            let close = l[open..].find(']')? + open;
            l[open + 1..close].parse::<Ipv4Addr>().ok()
        })
}

pub fn parse_established(out: &str) -> bool {
    out.lines()
        .any(|l| l.contains(CONN) && l.contains("ESTABLISHED"))
}

fn list_sas() -> Option<String> {
    let o = Command::new("swanctl")
        .args(["--list-sas", "--ike", CONN])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// "Handshake age" for the shared status: 0 while the SA is up, [`DEAD_AGE`] when it is not
/// (the session then treats the tunnel as dead, like a stale WireGuard handshake).
pub fn age() -> Option<u64> {
    let out = list_sas()?;
    Some(if parse_established(&out) { 0 } else { DEAD_AGE })
}

pub fn terminate() {
    let _ = Command::new("swanctl")
        .args(["--terminate", "--ike", CONN, "--force"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn cleanup() {
    let _ = fs::remove_dir_all(CA_DIR);
    let _ = fs::remove_file(Path::new(FALLBACK_DIR).join(FALLBACK_FILE));
}

/// IKEv2 backend: `sepehrike0` + the same policy routing, bypass set, IPv6/DNS guard and kill switch.
pub fn up_ike(p: &UpParams, k: &IkeParams, rp_all: Option<String>, dns: Ipv4Addr) -> Result<Tun> {
    if !have("swanctl") {
        rp_all_restore(rp_all.as_deref());
        bail!("strongSwan is unavailable: 'swanctl' (strongswan-swanctl) is not installed");
    }
    if !ensure_charon() {
        rp_all_restore(rp_all.as_deref());
        bail!("strongSwan is unavailable: the charon daemon (VICI) is not running");
    }
    let name = p.tun_name.clone();
    let result = (|| -> Result<Resolver> {
        let id = IF_ID.to_string();
        run(
            "ip",
            &[
                "link", "add", "dev", &name, "type", "xfrm", "dev", "lo", "if_id", &id,
            ],
        )
        .map_err(|e| {
            anyhow!("strongSwan is unavailable: kernel XFRM interfaces are missing: {e}")
        })?;
        load_conf(&conf(k, &ca_files()), k)?;
        // the IKE/ESP packets must reach the node outside the tunnel before the SA exists
        ip_batch(&server_rule(k, true), false)?;
        let out = run(
            "swanctl",
            &[
                "--initiate",
                "--ike",
                CONN,
                "--child",
                CHILD,
                "--timeout",
                "25",
            ],
        )
        .map_err(|e| anyhow!("IKEv2 did not connect: {}", redact(&format!("{e}"), k)))?;
        let _ = out;
        let sas = list_sas().unwrap_or_default();
        if !parse_established(&sas) {
            bail!("IKEv2 did not connect: the IKE SA is not established");
        }
        let vip = parse_vip(&sas).ok_or_else(|| anyhow!("the server assigned no virtual IP"))?;
        let _ = run("ip", &["addr", "add", &format!("{vip}/32"), "dev", &name]);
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
                "src",
                &vip.to_string(),
                "table",
                &TABLE.to_string(),
            ],
        )?;
        nft_apply(&nft_route(p, sepehr_gid()))?;
        ip_batch(&route_batch(p, true), false)?;
        nft_apply(&nft_main(p))?;
        if p.kill_switch {
            nft_apply(&nft_killswitch(p))?;
        }
        set_dns(&name, dns)
    })();
    match result {
        Ok(resolver) => {
            let _ = fs::write(
                Path::new(RUN_DIR).join("state.json"),
                serde_json::json!({"tun": name, "batch": route_batch(p, false), "rp_all": rp_all})
                    .to_string(),
            );
            Ok(Tun {
                hev: None,
                name,
                resolver,
                rp_all,
            })
        }
        Err(e) => {
            terminate();
            let _ = ip_batch(&server_rule(k, false), true);
            cleanup();
            teardown_system(&name, Some(&route_batch(p, false)), rp_all.as_deref());
            Err(e)
        }
    }
}

/// `ip rule` that keeps IKE/ESP to the node out of the tunnel (also part of [`route_batch`]).
pub fn server_rule(k: &IkeParams, add: bool) -> String {
    format!(
        "rule {} priority {} to {}/32 lookup main\n",
        if add { "add" } else { "del" },
        PRIO_IKE_SERVER,
        k.server
    )
}

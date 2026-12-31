//! Windscribe IKEv2 through strongSwan (`swanctl` + charon), v0.5.4.
//!
//! Route-based: an XFRM interface (`sepehrike0`, `if_id`) carries the traffic, so the same policy
//! routing, bypass set, DNS guard, IPv6 rejection and kill switch as `sepehrwg0` apply.
//!
//! * The IKE/ESP packets to the node are routed to the main table by an `ip rule` (and let through
//!   the kill switch), so they never enter their own tunnel.
//! * The EAP password reaches `swanctl` through a pipe the root helper creates (`--file
//!   /dev/stdin`): no argv, no file; only if the pipe is refused a `0600` file is used for one command.
//! * Trust anchors: the system CA bundle, split into one PEM per certificate below `/run/sepehr/ca`
//!   (written once and reused while the bundle is unchanged, v0.5.4)
//!   (a stricter AppArmor profile: `/etc/swanctl/x509ca/sepehr-N.pem`, removed right after the load).
//! * v0.5.1: a `swanctl --load-all` that exits 0 but registers nothing (the Ubuntu/Debian case, with
//!   `plugin '…': failed to load` warnings) is no longer taken for a success. The load is judged by its
//!   `loaded connection 'sepehr-ike'` line and then confirmed by `swanctl --list-conns` (connection and
//!   child); otherwise the next strategy is tried. Plugin warnings never hide the real error.
//! * v0.5.2: the plugin check no longer demands a literal `md4` plugin: MD4/DES for `eap-mschapv2` also
//!   come from `openssl` (legacy provider) or `gcrypt` on current Debian/Ubuntu/Fedora/Arch.
//! * v0.5.3: the node rule is installed once (before `--initiate`); the second batch no longer repeats it
//!   (`RTNETLINK answers: File exists`). `eap-identity` (Debian/Ubuntu `libcharon-extra-plugins`) is checked
//!   too, and a failed `swanctl --initiate` keeps the *end* of its output, where the real cause is.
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
/// Where `swanctl` itself may always read trust anchors (AppArmor allows `/etc/swanctl/**`).
const CA_ETC_DIR: &str = "/etc/swanctl/x509ca";
const CA_ETC_PREFIX: &str = "sepehr-";
const CA_LIMIT: usize = 1000;
const VICI_SOCKETS: [&str; 2] = ["/run/charon.vici", "/var/run/charon.vici"];
const BUNDLES: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
];
static LAST_AUTH_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub const IKE_PROPOSALS: &str = "aes256gcm16-prfsha256-ecp384,aes256gcm16-prfsha384-ecp384,aes256-sha256-ecp384,aes256-sha256-modp2048,default";
pub const ESP_PROPOSALS: &str =
    "aes256gcm16-ecp384,aes256gcm16,aes256-sha256-ecp384,aes256-sha256,default";

pub fn is_ike_name(name: &str) -> bool {
    name.starts_with("sepehrike")
}

fn plain_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_graphic() && !"\"'\\#{}=;`$".contains(c))
}

fn plain_secret(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_graphic())
}

/// Escape `\` and `"` for double-quoted values in `swanctl.conf`.
pub fn escape_swanctl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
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
    if !plain_username(&k.username) || !plain_secret(&k.password) {
        bail!("invalid IKEv2 credentials");
    }
    let dns: Ipv4Addr = k.dns.parse().map_err(|_| anyhow!("invalid tunnel DNS"))?;
    if dns.is_unspecified() || dns.is_multicast() || dns.is_loopback() {
        bail!("invalid tunnel DNS");
    }
    Ok(())
}

/// The `swanctl.conf` for one session. Carries the password: pipe only, never logged.
pub fn conf(k: &IkeParams, cas: &[String]) -> String {
    let user = escape_swanctl(&k.username);
    let pass = escape_swanctl(&k.password);
    let mut c = String::from("authorities {\n");
    for (i, f) in cas.iter().enumerate() {
        c.push_str(&format!("  sepehr{i} {{ cacert = {f} }}\n"));
    }
    c.push_str("}\n");
    c.push_str(&format!(
        "connections {{\n  {CONN} {{\n    version = 2\n    remote_addrs = {srv}\n    vips = 0.0.0.0\n    proposals = {IKE_PROPOSALS}\n    mobike = no\n    fragmentation = yes\n    dpd_delay = 20s\n    unique = replace\n    local {{\n      auth = eap-mschapv2\n      eap_id = \"{user}\"\n    }}\n    remote {{\n      auth = pubkey\n      id = {rid}\n    }}\n    children {{\n      {CHILD} {{\n        local_ts = dynamic\n        remote_ts = 0.0.0.0/0\n        if_id_in = {IF_ID}\n        if_id_out = {IF_ID}\n        esp_proposals = {ESP_PROPOSALS}\n        start_action = none\n        dpd_action = clear\n        close_action = none\n      }}\n    }}\n  }}\n}}\n",
        srv = k.server,
        rid = k.remote_id
    ));
    c.push_str(&format!(
        "secrets {{\n  eap-sepehr {{\n    id = \"{user}\"\n    secret = \"{pass}\"\n  }}\n}}\n"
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

/// Marker of a complete trust-anchor directory: the fingerprint of the bundle it was written from.
const CA_STAMP: &str = ".sepehr-ca-stamp";

/// Deterministic SHA-256 fingerprint of the certificates that go into the directory. Public data only.
fn ca_stamp(pems: &[String]) -> String {
    let joined = pems.join("\0");
    let digest = sepehr_core::updater::sha256_hex(joined.as_bytes());
    format!("{digest} {}", pems.len())
}

/// The trust anchors as one file per certificate; the paths for `authorities`.
/// `dir` is [`CA_DIR`] (files `N.pem`) or [`CA_ETC_DIR`] (files `sepehr-N.pem`).
///
/// v0.5.4: the files are written once. A directory that carries the stamp of the current system
/// bundle and all its files is reused as it is; only a changed bundle (or a damaged directory)
/// rewrites it.
fn ca_files(dir: &str, prefix: &str) -> Vec<String> {
    let Some(text) = BUNDLES.iter().find_map(|b| fs::read_to_string(b).ok()) else {
        remove_ca_files(dir, prefix);
        return vec![];
    };
    write_cas(&text, dir, prefix)
}

/// [`ca_files`] for a given bundle text. The stamp is only used for the private tmpfs directory
/// (`prefix` empty); below `/etc/swanctl` nothing but the certificates may lie around, and they are
/// removed again right after the load.
fn write_cas(text: &str, dir: &str, prefix: &str) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let all_pems = split_pem(text);
    if all_pems.len() > CA_LIMIT {
        crate::hlog!(
            "sepehr-helper: CA bundle has {} certificates; capping at {CA_LIMIT}",
            all_pems.len()
        );
    }
    let pems: Vec<String> = all_pems.into_iter().take(CA_LIMIT).collect();
    if pems.is_empty() {
        remove_ca_files(dir, prefix);
        return vec![];
    }
    let paths: Vec<String> = (0..pems.len())
        .map(|i| format!("{dir}/{prefix}{i}.pem"))
        .collect();
    let cached = prefix.is_empty();
    let stamp = ca_stamp(&pems);
    let stamp_file = Path::new(dir).join(CA_STAMP);
    if cached
        && fs::read_to_string(&stamp_file).ok().as_deref() == Some(stamp.as_str())
        && paths.iter().all(|f| Path::new(f).is_file())
    {
        return paths;
    }
    remove_ca_files(dir, prefix);
    if fs::create_dir_all(dir).is_err() {
        return vec![];
    }
    if cached {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }
    let mut written = Vec::new();
    for (f, pem) in paths.iter().zip(&pems) {
        if fs::write(f, pem).is_ok() {
            let _ = fs::set_permissions(f, fs::Permissions::from_mode(0o644));
            written.push(f.clone());
        }
    }
    if cached && written.len() == paths.len() {
        let _ = fs::write(&stamp_file, &stamp);
        let _ = fs::set_permissions(&stamp_file, fs::Permissions::from_mode(0o644));
    }
    written
}

/// Remove our trust-anchor files again (never anybody else's: only `<prefix>N.pem`).
fn remove_ca_files(dir: &str, prefix: &str) {
    if prefix.is_empty() {
        let _ = fs::remove_dir_all(dir);
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if is_our_ca_file(&n, prefix) || n == CA_STAMP {
            let _ = fs::remove_file(e.path());
        }
    }
}

fn is_our_ca_file(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|r| r.strip_suffix(".pem"))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// A `swanctl` plugin warning: harmless noise that must never be shown as "the" error.
fn is_plugin_noise(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("plugin '") && l.contains("failed to load")
}

/// The text of a failed `swanctl` call without the plugin warnings and empty lines, on one line.
/// When `k` is given, credentials are redacted **before** `clip_keep_tail()` so a secret straddling
/// the truncation boundary can never leak partially.
pub fn clean_swanctl_text_redacted(text: &str, k: &IkeParams) -> String {
    let scrubbed = redact(text, k);
    clean_swanctl_text(&scrubbed)
}

pub fn clean_swanctl_text(text: &str) -> String {
    let joined = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !is_plugin_noise(l))
        .collect::<Vec<_>>()
        .join("; ");
    clip_keep_tail(&joined)
}

/// Longest text of a swanctl error; the first [`KEEP_HEAD`] and the last [`KEEP_TAIL`] chars are kept.
const KEEP_HEAD: usize = 160;
const KEEP_TAIL: usize = 480;

/// A long text keeps its beginning and, above all, its **end**: for `swanctl --initiate` the first
/// lines are the routine IKE_SA_INIT exchange, the real cause is written last.
pub fn clip_keep_tail(text: &str) -> String {
    let n = text.chars().count();
    if n <= KEEP_HEAD + KEEP_TAIL {
        return text.to_string();
    }
    let head: String = text.chars().take(KEEP_HEAD).collect();
    let tail: String = text.chars().skip(n - KEEP_TAIL).collect();
    format!("{head} … {tail}")
}

/// Count how many `sepehrN` authorities `swanctl --load-all` confirmed as loaded.
pub fn loaded_authority_count(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            l.to_ascii_lowercase()
                .starts_with("loaded authority 'sepehr")
        })
        .count()
}

fn is_load_failure_line(line: &str) -> bool {
    let t = line.trim().to_ascii_lowercase();
    !t.is_empty()
        && !is_plugin_noise(&t)
        && ((t.starts_with("loading ") && t.contains("failed"))
            || t.contains("no authorities found")
            || t.contains("no secrets found"))
}

/// Did `swanctl --load-all` register the connection, authorities, and secret without any
/// non-plugin failure? Judged by its own output, never by exit status alone.
pub fn load_outcome_with(text: &str, k: Option<&IkeParams>) -> std::result::Result<(), String> {
    let lower = text.to_ascii_lowercase();
    let loaded_conn = lower
        .lines()
        .map(str::trim)
        .any(|l| l.starts_with(&format!("loaded connection '{CONN}'")));
    let auth_count = loaded_authority_count(&lower);
    let loaded_secret = lower
        .lines()
        .map(str::trim)
        .any(|l| l.starts_with("loaded eap secret"));
    let any_failed = text.lines().any(is_load_failure_line);
    if loaded_conn && auth_count > 0 && loaded_secret && !any_failed {
        return Ok(());
    }
    let clean = match k {
        Some(creds) => clean_swanctl_text_redacted(text, creds),
        None => clean_swanctl_text(text),
    };
    let reason = if any_failed {
        format!("swanctl reported load failure for '{CONN}'")
    } else if !loaded_conn {
        format!("swanctl loaded no connection '{CONN}'")
    } else if auth_count == 0 {
        "swanctl loaded 0 trust authorities".into()
    } else {
        "swanctl loaded no EAP secret".into()
    };
    Err(if clean.is_empty() {
        format!("{reason} (it printed nothing else)")
    } else {
        format!("{reason}: {clean}")
    })
}

#[cfg(test)]
pub fn load_outcome(text: &str) -> std::result::Result<(), String> {
    load_outcome_with(text, None)
}

/// Which of the names are in `swanctl --list-conns`: (the IKE connection, its child).
pub fn parse_conns(out: &str) -> (bool, bool) {
    let has = |name: &str| {
        out.lines()
            .map(str::trim_start)
            .any(|l| l.strip_prefix(name).is_some_and(|r| r.starts_with(':')))
    };
    (has(CONN), has(CHILD))
}

/// EAP-MSCHAPv2 first asks for the identity: the `eap-identity` plugin (Debian/Ubuntu: `libcharon-extra-plugins`).
pub const EAP_IDENTITY: &str = "eap-identity";

/// The name reported when charon has no crypto provider for the MD4/DES that EAP-MSCHAPv2 needs.
pub const CRYPTO_PROVIDER: &str = "md4|openssl|gcrypt";
/// Plugins that can provide MD4 (and DES) for `eap-mschapv2`. Older strongSwan builds ship a
/// separate `md4` plugin; current Debian/Ubuntu/Fedora/Arch get it from `openssl` (legacy provider)
/// or `gcrypt` (`wolfssl`/`botan` are accepted as well, so a healthy system is never turned away).
const MD4_PROVIDERS: [&str; 5] = ["md4", "openssl", "gcrypt", "wolfssl", "botan"];

/// What `charon` must have for EAP-MSCHAPv2: the `eap-mschapv2` plugin itself and *some* plugin that
/// provides MD4/DES (see [`MD4_PROVIDERS`]); a literal `md4` plugin is not required.
/// Empty when the list is not in the `--stats` text (then nothing is claimed).
pub fn missing_plugins(stats: &str) -> Vec<&'static str> {
    let Some(line) = stats
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("loaded plugins:"))
    else {
        return vec![];
    };
    let have: Vec<&str> = line["loaded plugins:".len()..].split_whitespace().collect();
    let mut missing = Vec::new();
    if !have.contains(&"eap-mschapv2") {
        missing.push("eap-mschapv2");
    }
    if !have.contains(&EAP_IDENTITY) {
        missing.push(EAP_IDENTITY);
    }
    if !MD4_PROVIDERS.iter().any(|p| have.contains(p)) {
        missing.push(CRYPTO_PROVIDER);
    }
    missing
}

/// The user-facing error for [`missing_plugins`], with the package to install per distribution.
pub fn missing_plugins_error(missing: &[&str]) -> String {
    let mut hints = Vec::new();
    if missing.contains(&"eap-mschapv2") {
        hints.push(
            "eap-mschapv2: Debian/Ubuntu: sudo apt install libcharon-extauth-plugins; Fedora: sudo dnf install strongswan; Arch: sudo pacman -S strongswan",
        );
    }
    if missing.contains(&EAP_IDENTITY) {
        hints.push(
            "eap-identity: Debian/Ubuntu: sudo apt install libcharon-extra-plugins; Fedora: sudo dnf install strongswan; Arch: sudo pacman -S strongswan",
        );
    }
    if missing.contains(&CRYPTO_PROVIDER) {
        hints.push(
            "MD4/DES provider (any one of md4, openssl, gcrypt): Debian/Ubuntu: sudo apt install libstrongswan-standard-plugins; Fedora/Arch: the strongswan package (openssl plugin)",
        );
    }
    format!(
        "strongSwan is unavailable: charon lacks the plugin(s) {} ({})",
        missing.join(", "),
        hints.join("; ")
    )
}

/// Advisory note when `openssl` is the only loaded MD4/DES provider: on OpenSSL 3 distributions,
/// EAP-MSCHAPv2 fails unless the OpenSSL legacy provider is enabled (or `gcrypt`/`md4` is loaded).
pub fn openssl_legacy_note(stats: &str) -> Option<&'static str> {
    let line = stats
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("loaded plugins:"))?;
    let have: Vec<&str> = line["loaded plugins:".len()..].split_whitespace().collect();
    let has_openssl = have.contains(&"openssl");
    let has_alt = ["md4", "gcrypt", "wolfssl", "botan"]
        .iter()
        .any(|p| have.contains(p));
    (has_openssl && !has_alt).then_some(
        "note: only the 'openssl' plugin provides MD4/DES for EAP-MSCHAPv2; on OpenSSL 3 ensure the legacy provider is enabled in openssl.cnf (or install gcrypt / libstrongswan-standard-plugins)",
    )
}

/// Is the connection (and its child) really known to charon now?
fn conn_registered() -> bool {
    for i in 0..6 {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
        let mut cmd = Command::new("swanctl");
        cmd.arg("--list-conns").env("LC_ALL", "C");
        let Ok(o) = run_cmd_timeout(&mut cmd, None, Duration::from_secs(5)) else {
            return false;
        };
        let (c, ch) = parse_conns(&String::from_utf8_lossy(&o.stdout));
        if c && ch {
            return true;
        }
    }
    false
}

/// `swanctl --load-all …` (the config on stdin when `input` is given). Ok only when the output shows
/// the connection, authorities, and secret loaded without failures; the error text is redacted
/// before clipping and stripped of plugin warnings.
fn swanctl_load(
    args: &[&str],
    input: Option<&str>,
    k: &IkeParams,
) -> std::result::Result<(), String> {
    let mut cmd = Command::new("swanctl");
    cmd.args(args).env("LC_ALL", "C");
    let out = run_cmd_timeout(&mut cmd, input.map(str::as_bytes), Duration::from_secs(20))
        .map_err(|e| format!("cannot run swanctl: {e:#}"))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    load_outcome_with(&text, Some(k))
}

/// Any `swanctl` call whose failure text is redacted before clipping and cleaned of plugin warnings.
fn swanctl_run(
    args: &[&str],
    k: &IkeParams,
    timeout: Duration,
) -> std::result::Result<String, String> {
    let mut cmd = Command::new("swanctl");
    cmd.args(args).env("LC_ALL", "C");
    let o = run_cmd_timeout(&mut cmd, None, timeout)
        .map_err(|e| format!("cannot run swanctl: {e:#}"))?;
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    if o.status.success() {
        return Ok(out);
    }
    let text = format!("{out}\n{}", String::from_utf8_lossy(&o.stderr));
    let clean = clean_swanctl_text_redacted(&text, k);
    let clean = if clean.is_empty() {
        format!(
            "exit status {} (swanctl printed only plugin warnings)",
            o.status.code().unwrap_or(-1)
        )
    } else {
        clean
    };
    Err(format!(
        "swanctl {} failed: {clean}",
        args.first().unwrap_or(&"")
    ))
}

pub fn redact(text: &str, k: &IkeParams) -> String {
    let mut t = text.to_string();
    let esc_pass = escape_swanctl(&k.password);
    for s in [k.password.as_str(), esc_pass.as_str(), k.username.as_str()] {
        if !s.is_empty() {
            t = t.replace(s, "<redacted>");
        }
    }
    t
}

/// Strategy 2: one `0600` file in the directory `swanctl` may read and the trust anchors below
/// `/etc/swanctl/x509ca`; everything is removed again at once.
fn load_via_file(k: &IkeParams) -> std::result::Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let cas = ca_files(CA_ETC_DIR, CA_ETC_PREFIX);
    if cas.is_empty() {
        return Err("no system CA certificates could be extracted for swanctl".into());
    }
    LAST_AUTH_COUNT.store(cas.len(), Ordering::Relaxed);
    let text = conf(k, &cas);
    let f = Path::new(FALLBACK_DIR).join(FALLBACK_FILE);
    let res = (|| -> std::result::Result<(), String> {
        fs::create_dir_all(FALLBACK_DIR).map_err(|e| format!("{FALLBACK_DIR}: {e}"))?;
        let _ = fs::remove_file(&f);
        {
            use std::io::Write;
            let mut h = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&f)
                .map_err(|e| format!("{}: {e}", f.display()))?;
            h.write_all(text.as_bytes())
                .map_err(|e| format!("{}: {e}", f.display()))?;
        }
        swanctl_load(
            &["--load-all", "--noprompt", "--file", &f.to_string_lossy()],
            None,
            k,
        )
    })();
    let registered = res.is_ok() && conn_registered();
    let _ = fs::remove_file(&f);
    remove_ca_files(CA_ETC_DIR, CA_ETC_PREFIX);
    match res {
        Ok(()) if registered => Ok(()),
        Ok(()) => Err(format!(
            "charon does not list '{CONN}' after loading {}",
            f.display()
        )),
        Err(e) => Err(e),
    }
}

/// Register `sepehr-ike` / `sepehr-child` in charon and prove it. Strategy 1 is the pipe
/// (`--file /dev/stdin`, no file with the password); if that loads nothing, fails on any authority
/// or secret, or charon does not list the connection afterwards, strategy 2 (a file) is tried.
fn load_conf(k: &IkeParams) -> Result<()> {
    let mut notes: Vec<String> = Vec::new();
    let cas = ca_files(CA_DIR, "");
    if cas.is_empty() {
        notes.push("pipe: no system CA certificates could be extracted".into());
    } else {
        LAST_AUTH_COUNT.store(cas.len(), Ordering::Relaxed);
        let text = conf(k, &cas);
        match swanctl_load(
            &["--load-all", "--noprompt", "--file", "/dev/stdin"],
            Some(&text),
            k,
        ) {
            Ok(()) if conn_registered() => return Ok(()),
            Ok(()) => notes.push(format!("pipe: charon does not list '{CONN}'")),
            Err(e) => notes.push(format!("pipe: {e}")),
        }
    }
    match load_via_file(k) {
        Ok(()) => return Ok(()),
        Err(e) => notes.push(format!("file: {e}")),
    }
    bail!(
        "swanctl could not register the IKEv2 connection in charon ({}); on Ubuntu/Debian check AppArmor (aa-status) and `journalctl -u strongswan`",
        notes.join(" | ")
    )
}

fn charon_ready() -> bool {
    run_status_timeout("swanctl", &["--stats"], Duration::from_secs(5))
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
        let ok = run_status_timeout("systemctl", &["start", unit], Duration::from_secs(10));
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
    out.lines().any(|l| {
        let t = l.trim_start();
        t.strip_prefix(CONN).is_some_and(|r| {
            r.starts_with(':')
                && r[1..]
                    .split(',')
                    .nth(1)
                    .is_some_and(|s| s.trim() == "ESTABLISHED")
        })
    })
}

/// Liveness of the IKE SA (v0.5.5), as the status reports it for `sepehrike*` interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaState {
    /// `swanctl --list-sas` shows the connection as `ESTABLISHED`.
    Established,
    /// The SA is gone (the server dropped it quietly, DPD cleared it) or charon no longer answers.
    Down,
    /// It could not be asked (`swanctl` is not there): no verdict, never a reason to reconnect.
    Unknown,
}

impl SaState {
    /// The word of the helper's status (`ike_sa`).
    pub fn as_str(self) -> &'static str {
        match self {
            SaState::Established => "established",
            SaState::Down => "down",
            SaState::Unknown => "unknown",
        }
    }
}

/// The verdict of a successful `swanctl --list-sas --ike sepehr-ike`: anything but an
/// `ESTABLISHED` line (no SA at all, `CONNECTING`, `DELETING`, ...) is a tunnel that carries nothing.
pub fn sa_state_of(out: &str) -> SaState {
    if parse_established(out) {
        SaState::Established
    } else {
        SaState::Down
    }
}

/// Ask charon. A `swanctl` that runs but fails means charon is gone (the SA with it); a `swanctl`
/// that cannot be started at all says nothing about the SA.
pub fn sa_state() -> SaState {
    let mut cmd = Command::new("swanctl");
    cmd.args(["--list-sas", "--ike", CONN]).env("LC_ALL", "C");
    match run_cmd_timeout(&mut cmd, None, Duration::from_secs(5)) {
        Err(_) => SaState::Unknown,
        Ok(o) if !o.status.success() => SaState::Down,
        Ok(o) => sa_state_of(&String::from_utf8_lossy(&o.stdout)),
    }
}

fn list_sas() -> Option<String> {
    let mut cmd = Command::new("swanctl");
    cmd.args(["--list-sas", "--ike", CONN]).env("LC_ALL", "C");
    let o = run_cmd_timeout(&mut cmd, None, Duration::from_secs(5)).ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// "Handshake age" for the shared status: 0 while the SA is up, [`DEAD_AGE`] when it is not
/// (the session then treats the tunnel as dead, like a stale WireGuard handshake).
pub fn age() -> Option<u64> {
    match sa_state() {
        SaState::Established => Some(0),
        SaState::Down => Some(DEAD_AGE),
        SaState::Unknown => None,
    }
}

/// Best-effort single VICI unload request (`unload-shared`, `unload-conn`, `unload-authority`)
/// so charon drops only Sepehr's objects without touching unrelated tunnels.
fn vici_unload(cmd_name: &str, key: &str, val: &str) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let Some(mut sock) = VICI_SOCKETS
        .iter()
        .find_map(|p| UnixStream::connect(p).ok())
    else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
    let mut body = Vec::with_capacity(2 + cmd_name.len() + 4 + key.len() + val.len());
    body.push(0); // CMD_REQUEST
    body.push(cmd_name.len() as u8);
    body.extend_from_slice(cmd_name.as_bytes());
    body.push(3); // KEY_VALUE
    body.push(key.len() as u8);
    body.extend_from_slice(key.as_bytes());
    body.extend_from_slice(&(val.len() as u16).to_be_bytes());
    body.extend_from_slice(val.as_bytes());
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    if sock.write_all(&frame).is_ok() {
        let mut hdr = [0u8; 4];
        let _ = sock.read_exact(&mut hdr);
    }
}

pub fn terminate() {
    let _ = run_status_timeout(
        "swanctl",
        &["--terminate", "--ike", CONN, "--force"],
        Duration::from_secs(10),
    );
    // Overwrite `eap-sepehr` in charon RAM and unload Sepehr's connection, secret, and authorities
    // so plaintext credentials never linger after disconnect.
    let mut scrub = Command::new("swanctl");
    scrub
        .args(["--load-creds", "--noprompt", "--file", "/dev/stdin"])
        .env("LC_ALL", "C");
    let _ = run_cmd_timeout(
        &mut scrub,
        Some(b"secrets {\n  eap-sepehr {\n    id = \"__sepehr_unloaded__\"\n    secret = \"0\"\n  }\n}\n"),
        Duration::from_secs(5),
    );
    vici_unload("unload-shared", "id", "eap-sepehr");
    vici_unload("unload-conn", "name", CONN);
    let auth_count = LAST_AUTH_COUNT.swap(0, Ordering::Relaxed).min(CA_LIMIT);
    for i in 0..auth_count {
        vici_unload("unload-authority", "name", &format!("sepehr{i}"));
    }
}

pub fn cleanup() {
    // `CA_DIR` (public certificates on tmpfs) is the trust-anchor cache of v0.5.4: it stays for the
    // next connection (see `ca_files`); only the copies below `/etc/swanctl` are removed again.
    remove_ca_files(CA_ETC_DIR, CA_ETC_PREFIX);
    let _ = fs::remove_file(Path::new(FALLBACK_DIR).join(FALLBACK_FILE));
}

/// IKEv2 backend: `sepehrike0` + the same policy routing, bypass set, IPv6/DNS guard and kill switch.
/// Note: strongSwan's default `install_routes`/`install_virtual_ip` may also add a VIP or a table-220
/// route; we override the VIP via `ip addr replace`, use priority 120 (< strongSwan's 220) for table
/// 7777, and apply our own DNS afterwards (restored on teardown).
pub fn up_ike(p: &UpParams, k: &IkeParams, rp_all: Option<String>, dns: Ipv4Addr) -> Result<Tun> {
    if !have("swanctl") {
        rp_all_restore(rp_all.as_deref());
        bail!("strongSwan is unavailable: 'swanctl' (strongswan-swanctl) is not installed");
    }
    if !ensure_charon() {
        rp_all_restore(rp_all.as_deref());
        bail!("strongSwan is unavailable: the charon daemon (VICI) is not running");
    }
    let mut legacy_note = None;
    if let Ok(stats) = swanctl_run(&["--stats"], k, Duration::from_secs(5)) {
        let missing = missing_plugins(&stats);
        if !missing.is_empty() {
            rp_all_restore(rp_all.as_deref());
            bail!("{}", missing_plugins_error(&missing));
        }
        legacy_note = openssl_legacy_note(&stats);
        if let Some(note) = legacy_note {
            crate::hlog!("sepehr-helper: {note}");
        }
    }
    let name = p.tun_name.clone();
    let batch_down = route_batch(p, false);
    save_state(&name, &batch_down, rp_all.as_deref(), None);
    let result = (|| -> Result<Resolver> {
        let id = IF_ID.to_string();
        if !Path::new("/sys/module/xfrm_interface").exists() {
            let _ = run_status_timeout(
                "modprobe",
                &["-q", "xfrm_interface"],
                Duration::from_secs(5),
            );
        }
        run(
            "ip",
            &[
                "link", "add", "dev", &name, "type", "xfrm", "dev", "lo", "if_id", &id,
            ],
        )
        .map_err(|e| {
            anyhow!("strongSwan is unavailable: kernel XFRM interfaces are missing: {e}")
        })?;
        load_conf(k)?;
        // the IKE/ESP packets must reach the node outside the tunnel before the SA exists
        // (a stale rule of a crashed run is dropped first, so the add can never hit `File exists`)
        let (server_up, rest_up) = ike_up_batches(p, k);
        let _ = ip_batch(&server_rule(k, false), true);
        ip_batch(&server_up, false)?;
        swanctl_run(
            &[
                "--initiate",
                "--ike",
                CONN,
                "--child",
                CHILD,
                "--timeout",
                "25",
            ],
            k,
            Duration::from_secs(40),
        )
        .map_err(|e| match legacy_note {
            Some(note) => anyhow!("IKEv2 did not connect: {e} ({note})"),
            None => anyhow!("IKEv2 did not connect: {e}"),
        })?;
        let sas = list_sas().unwrap_or_default();
        if !parse_established(&sas) {
            bail!("IKEv2 did not connect: the IKE SA is not established");
        }
        let vip = parse_vip(&sas).ok_or_else(|| anyhow!("the server assigned no virtual IP"))?;
        run(
            "ip",
            &["addr", "replace", &format!("{vip}/32"), "dev", &name],
        )?;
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
        nft_apply(&nft_main(p))?;
        if p.kill_switch {
            nft_apply(&nft_killswitch(p))?;
        }
        ip_batch(&rest_up, false)?;
        nm_connectivity_pause(true);
        setup_tunnel_dns(p, &name, dns)
    })();
    match result {
        Ok(resolver) => {
            save_state(&name, &batch_down, rp_all.as_deref(), None);
            Ok(Tun::new(TunBackend::Ike, None, name, resolver, rp_all))
        }
        Err(e) => {
            teardown_system(&name, Some(&batch_down), rp_all.as_deref());
            Err(e)
        }
    }
}

/// The two `ip -batch` files `up_ike` installs, in order: the node rule (before `swanctl --initiate`)
/// and the rest of the policy routing (after the SA is up). Together they hold every rule of
/// `route_batch(p, true)` exactly once: the node rule must not be in both (v0.5.3 fix).
pub fn ike_up_batches(p: &UpParams, k: &IkeParams) -> (String, String) {
    (server_rule(k, true), route_batch_base(p, true))
}

/// `ip rule` lines keeping only IKE (UDP 500/4500) and ESP to the node out of the tunnel
/// (part of the teardown set [`route_batch`], not of the second install batch).
pub fn server_rule(k: &IkeParams, add: bool) -> String {
    let verb = if add { "add" } else { "del" };
    let srv = &k.server;
    format!(
        "rule {verb} priority {PRIO_IKE_SERVER} to {srv}/32 ipproto udp dport 500 lookup main\n\
         rule {verb} priority {PRIO_IKE_SERVER} to {srv}/32 ipproto udp dport 4500 lookup main\n\
         rule {verb} priority {PRIO_IKE_SERVER} to {srv}/32 ipproto esp lookup main\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(n: usize) -> String {
        (0..n)
            .map(|i| {
                format!("-----BEGIN CERTIFICATE-----\nMIIB{i:04}\n-----END CERTIFICATE-----\n")
            })
            .collect()
    }

    fn temp(tag: &str) -> String {
        let d = std::env::temp_dir().join(format!("sepehr-ca-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d.to_string_lossy().into_owned()
    }

    #[test]
    fn the_trust_anchors_are_written_once_and_reused() {
        let dir = temp("reuse");
        let b = bundle(5);
        let first = write_cas(&b, &dir, "");
        assert_eq!(first.len(), 5);
        // a marker in the first file proves the second call does not rewrite it
        fs::write(&first[0], "SENTINEL").unwrap();
        let second = write_cas(&b, &dir, "");
        assert_eq!(first, second);
        assert_eq!(fs::read_to_string(&first[0]).unwrap(), "SENTINEL");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_bundle_or_a_damaged_directory_rewrites_the_files() {
        let dir = temp("rewrite");
        let first = write_cas(&bundle(4), &dir, "");
        // changed bundle: fewer certificates, stale files are gone
        let again = write_cas(&bundle(2), &dir, "");
        assert_eq!(again.len(), 2);
        assert!(!Path::new(&first[3]).exists());
        // damaged directory: a missing file triggers a rewrite
        fs::remove_file(&again[1]).unwrap();
        fs::write(&again[0], "SENTINEL").unwrap();
        let healed = write_cas(&bundle(2), &dir, "");
        assert_eq!(healed.len(), 2);
        assert!(healed.iter().all(|f| Path::new(f).is_file()));
        assert_ne!(fs::read_to_string(&healed[0]).unwrap(), "SENTINEL");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_etc_copies_are_never_cached_and_leave_no_marker() {
        let dir = temp("etc");
        let files = write_cas(&bundle(3), &dir, CA_ETC_PREFIX);
        assert_eq!(files.len(), 3);
        assert!(files[0].ends_with("sepehr-0.pem"));
        assert!(!Path::new(&dir).join(CA_STAMP).exists());
        remove_ca_files(&dir, CA_ETC_PREFIX);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}

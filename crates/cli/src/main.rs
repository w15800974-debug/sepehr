//! `sepehr` — command line client.
//!
//!   sepehr connect --mode chain --region DE --tun
//!   sepehr status | regions | disconnect | diagnose | logs | env | settings
//!   sepehr bypass <command>   (run one program outside the tunnel)
use anyhow::{anyhow, bail, Result};
use sepehr_core::config::{Mode, Routing, Settings};
use sepehr_core::session::{Phase, Session, Status};
use sepehr_core::{control, diagnose, paths, regions, sysproxy};
use serde_json::json;
use std::time::Duration;

const HELP: &str = "\
sepehr — Aether (+ Psiphon) client for Linux

USAGE:
  sepehr connect [OPTIONS]     bring the tunnel up (foreground; Ctrl-C disconnects)
  sepehr status [--json]       show the live state of the running session
  sepehr disconnect            stop the running session and restore all settings
  sepehr up [OPTIONS]          same as `connect`
  sepehr mode MODE             switch a running session LIVE (Aether is never dropped):
                               aether <-> chain, aether <-> aether-windscribe
  sepehr rotate                new Psiphon server / IP (Aether + Psiphon only, Aether stays up)
  sepehr update [--install]    check GitHub Releases; --install downloads, verifies SHA-256, installs
  sepehr reset-memory [--warp] wipe the smart memory (memory.json); --warp also resets the WARP identity
  sepehr regions [FILTER]      list the 56 Psiphon exit choices (Automatic + 55 countries)
  sepehr diagnose              run the built-in troubleshooting checks
  sepehr route-test DOMAIN     explain which lane handles DOMAIN with current settings
  sepehr ping                  run a quick 3-probe latency test (tunnel or direct)
  sepehr ike-status            show strongSwan / IKEv2 readiness and built-in fallback
  sepehr install-ike           install strongSwan IKEv2 prerequisites (helper / pkexec)
  sepehr lan                   show LAN sharing URL, credentials, and QR code
  sepehr logs [N] [-f]         last N sanitised log lines (-f follows live)
  sepehr env                   print `export` lines for terminals / XFCE
  sepehr bypass CMD [ARGS…]    run one program outside the tunnel (TUN: group 'sepehr'; proxy: no proxy env)
  sepehr settings              print the saved settings
  sepehr version

CONNECT OPTIONS:
  --mode MODE                  exactly four modes                                  [aether]
                                 aether            Aether only
                                 chain             Aether, then Psiphon
                                 windscribe        Windscribe alone (direct WireGuard; kernel in --tun)
                                 aether-windscribe Aether, then Windscribe (WireGuard over Aether's UDP)
  --ws-location ID             Windscribe data centre id (see `sepehr windscribe locations`); 0 = auto
  --ws-port N                  Windscribe WireGuard port: 443 (default), 80, 53, 123, 1194, 65142
  --ws-dns IPV4                resolver inside the Windscribe tunnel (default: the server's own)
  --ws-protocol auto|wireguard|ikev2
                               Windscribe protocol (v0.5.0). auto probes the network and picks;
                               IKEv2 needs --tun, Windscribe alone and strongSwan (swanctl)
  --ws-auto-switch on|off      move to the next saved account when the data runs out (default on)
  --ws-clean-path direct|aether
                               in aether-windscribe with AI Mode / Clean-IP rules: direct (default,
                               faster) or aether (tunnel Windscribe through Aether)
  --region CC                  Psiphon exit country (e.g. DE); omit or 'auto' = automatic
  --tun                        full-system TUN through sepehr-helper (needs install/Polkit)
  --proxy                      system proxy mode, no root                          [default]
  --port N                     local HTTP+SOCKS5 bridge port                       [18180]
  --no-system-proxy            do not touch the desktop proxy settings
  --lan-share                  also share the bridge on the LAN (random password, user 'sepehr')
  --lan-password PASS          password for LAN sharing
  --kill-switch                nftables kill switch (TUN mode)
  --anti-webrtc                refuse STUN/TURN for your user (proxy mode, needs helper)
  --no-iran-bypass             send Iranian sites through the tunnel as well
  --no-lan-share               disable LAN sharing
  --block-ads                  block ad/tracker domains
  --no-block-ads               disable ad/tracker blocking
  --no-kill-switch             disable nftables kill switch
  --fragment                   force TLS ClientHello fragmentation from the start
  --emergency / --no-emergency serverless emergency mode for very heavy filtering
  --bridge / --no-bridge       use the bridge servers listed in settings.json
  --ech [auto|BASE64]          enable Encrypted Client Hello (manual choice only)
  --no-ech                     disable Encrypted Client Hello
  --split-uid N                (TUN) let this uid bypass the tunnel (repeatable)
  --split-cidr CIDR            (TUN) let this destination bypass the tunnel (repeatable)
  --direct-domain DOMAIN       always connect to this domain (and subdomains) directly (repeatable)
  --block-domain DOMAIN        always refuse this domain (and subdomains) (repeatable)
  --clear-rules                clear saved custom domain/CIDR/UID split-tunnel rules
  --ai-mode                    AI Mode (v0.6.0): OpenAI, Claude, Gemini, Perplexity, Cursor, Copilot, Grok,
                               Midjourney... use the Clean-IP lane; with two engines everything else
                               leaves through Aether, so the Windscribe/Psiphon quota is kept for them
  --no-ai-mode                 disable AI Mode
  --aether-defaults            YouTube, Telegram and other heavy daily traffic always leave through Aether
  --aether-domain DOMAIN       always use the fast Aether lane for this domain (repeatable)
  --clean-domain DOMAIN        always use the Clean-IP lane (Windscribe / Psiphon) for this domain (repeatable)
  --ws-api-domain DOMAIN       extra fallback Windscribe API domain (repeatable, max 16)
  --dns IPV4                   (TUN) resolver for the virtual DNS, e.g. 1.1.1.1 (repeatable, max 4)
  --no-race                    try tactics one by one instead of the parallel race
  --no-reconnect               do not reconnect automatically
  --detach                     run in the background and return once connected
  --save                       save these options as the defaults

Windscribe account (v0.4.2):
  sepehr windscribe login --user NAME [--2fa CODE] [--via-aether]
                               the password is read from $SEPEHR_WS_PASSWORD or prompted; a CAPTCHA is shown as text
                               (type the digits; $SEPEHR_WS_CAPTCHA answers the first one for scripts)
                               (never a command-line argument); --via-aether sends the
                               login only through the running Aether proxy (filtered networks)
  sepehr windscribe login-hash   log in with an account hash ($SEPEHR_WS_HASH or prompted, never an argument)
  sepehr windscribe signup [--via-aether]
                               create a hashed (anonymous) account online; shows the CAPTCHA as text and
                               prints the user name, password and hash once
  sepehr windscribe accounts [--refresh]
                               saved accounts with plan and data usage (* = active; --refresh queries API)
  sepehr windscribe use ID     make a saved account the active one
  sepehr windscribe remove ID  delete a saved account
  sepehr windscribe status     plan, data used / quota, reset date (refreshes from the API)
  sepehr windscribe locations [QUERY]   countries and cities; PRO = needs a Pro account
  sepehr windscribe logout     ends the session and deletes the local files
";

fn main() {
    // run once at logon by Windows after a shutdown that left the system proxy on
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("recover-proxy") {
        if !sepehr_core::control::is_running_blocking() {
            sysproxy::recover(false);
        }
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let code = match rt.block_on(real_main()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sepehr: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

async fn real_main() -> Result<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    match cmd {
        "connect" | "up" => connect(rest).await,
        "status" => status(rest.iter().any(|a| a == "--json")).await,
        "disconnect" => disconnect().await,
        "mode" => mode_cmd(rest.first().map(|s| s.as_str())).await,
        "windscribe" => windscribe_cmd(rest).await,
        "rotate" => rotate_cmd().await,
        "update" => update_cmd(rest.iter().any(|a| a == "--install")).await,
        "reset-memory" => reset_memory_cmd(rest.iter().any(|a| a == "--warp")).await,
        "regions" => {
            regions_cmd(rest.first().map(|s| s.as_str()));
            Ok(0)
        }
        "diagnose" => diagnose_cmd().await,
        "route-test" => route_test_cmd(rest.first().map(|s| s.as_str())).await,
        "ping" => ping_cmd().await,
        "ike-status" => ike_status_cmd(),
        "install-ike" => install_ike_cmd().await,
        "lan" => lan_cmd().await,
        "logs" => logs(rest).await,
        "bypass" => bypass_cmd(rest),
        "env" => {
            let port = Settings::load().bridge_port;
            print!("{}", sysproxy::env_exports("127.0.0.1", port, port));
            Ok(0)
        }
        "settings" => {
            println!("{}", serde_json::to_string_pretty(&Settings::load())?);
            Ok(0)
        }
        "version" | "--version" | "-V" => {
            println!("sepehr {}", sepehr_core::VERSION);
            Ok(0)
        }
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(0)
        }
        other => {
            eprint!("unknown command '{other}'\n\n{HELP}");
            Ok(2)
        }
    }
}

/// Single-quote a word for `sh -c`.
#[cfg_attr(not(unix), allow(dead_code))]
fn shell_quote(a: &str) -> String {
    format!("'{}'", a.replace('\'', "'\\''"))
}

/// `sepehr bypass <command>`: run one program outside the tunnel.
///
/// * TUN mode: the helper marks every packet of group `sepehr` (nftables
///   `meta skgid`) so it takes the main routing table; `sg` starts the program
///   with that group (members of the group need no password).
/// * proxy mode: nothing is tunnelled for programs that ignore the proxy, so it is
///   enough to strip the proxy variables.
fn bypass_cmd(args: &[String]) -> Result<i32> {
    if args.is_empty() {
        bail!("usage: sepehr bypass <command> [arguments…]");
    }
    #[cfg(target_os = "linux")]
    let tun = sepehr_core::TUN_IFACES
        .iter()
        .any(|i| std::path::Path::new(&format!("/sys/class/net/{i}")).exists());
    #[cfg(not(target_os = "linux"))]
    let tun = false;
    #[cfg(target_os = "linux")]
    let mut cmd = if tun {
        let line = format!(
            "exec {}",
            args.iter()
                .map(|a| shell_quote(a))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let mut c = std::process::Command::new("sg");
        c.arg("sepehr").arg("-c").arg(line);
        c
    } else {
        let mut c = std::process::Command::new(&args[0]);
        c.args(&args[1..]);
        c
    };
    #[cfg(not(target_os = "linux"))]
    let mut cmd = {
        let _ = tun;
        let mut c = std::process::Command::new(&args[0]);
        c.args(&args[1..]);
        c
    };
    for v in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(v);
    }
    let st = cmd.status().map_err(|e| {
        anyhow!(
            "cannot start '{}': {e}{}",
            args[0],
            if tun {
                " (TUN bypass needs your user in the 'sepehr' group: sudo usermod -aG sepehr $USER)"
            } else {
                ""
            }
        )
    })?;
    Ok(st.code().unwrap_or(1))
}

fn parse_connect(args: &[String]) -> Result<(Settings, bool, bool)> {
    parse_connect_from(Settings::load(), args)
}

fn parse_connect_from(mut s: Settings, args: &[String]) -> Result<(Settings, bool, bool)> {
    let (mut detach, mut save) = (false, false);
    let mut i = 0;
    let val = |i: &mut usize, name: &str| -> Result<String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| anyhow!("{name} needs a value"))
    };
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let m = val(&mut i, "--mode")?;
                s.mode = match m.as_str() {
                    "aether-only" => Mode::Aether,
                    "aether+psiphon" => Mode::Chain,
                    "aether+windscribe" => Mode::AetherWindscribe,
                    other => Mode::parse(other).ok_or_else(|| {
                        anyhow!(
                            "unknown mode '{m}' (use aether, chain, windscribe or aether-windscribe)"
                        )
                    })?,
                }
            }
            "--ws-location" => {
                let id: i64 = val(&mut i, "--ws-location")?
                    .parse()
                    .map_err(|_| anyhow!("bad location id"))?;
                if id < 0 {
                    bail!("--ws-location must be 0 or positive");
                }
                s.windscribe_location = id;
            }
            "--ws-port" => {
                let p: u16 = val(&mut i, "--ws-port")?
                    .parse()
                    .map_err(|_| anyhow!("bad port"))?;
                if !sepehr_core::windscribe::WG_PORTS.contains(&p) {
                    bail!("the Windscribe WireGuard ports are 443, 80, 53, 123, 1194 and 65142");
                }
                s.windscribe_port = p;
            }
            "--ws-dns" => {
                let v = val(&mut i, "--ws-dns")?;
                let ip: std::net::Ipv4Addr = v
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("--ws-dns must be a valid IPv4 address"))?;
                if ip == std::net::Ipv4Addr::new(198, 18, 0, 2) {
                    bail!("--ws-dns cannot be 198.18.0.2 (the tunnel's internal virtual resolver)");
                }
                s.windscribe_dns = ip.to_string();
            }
            "--ws-api-domain" => {
                let raw = val(&mut i, "--ws-api-domain")?;
                let d = sepehr_core::config::normalize_domain(&raw);
                if !sepehr_core::config::valid_domain_rule(&d) {
                    bail!("--ws-api-domain '{raw}' is not a valid domain");
                }
                s.windscribe_api_domains.push(d);
            }
            "--ws-protocol" => {
                let v = val(&mut i, "--ws-protocol")?.to_lowercase();
                if !["auto", "wireguard", "ikev2"].contains(&v.as_str()) {
                    bail!("--ws-protocol must be auto, wireguard or ikev2");
                }
                s.windscribe_protocol = v;
            }
            "--ws-auto-switch" => {
                s.windscribe_auto_switch = match val(&mut i, "--ws-auto-switch")?.as_str() {
                    "on" | "yes" | "true" | "1" => true,
                    "off" | "no" | "false" | "0" => false,
                    _ => bail!("--ws-auto-switch takes on or off"),
                }
            }
            "--ws-clean-path" => {
                s.windscribe_direct_clean =
                    match val(&mut i, "--ws-clean-path")?.to_lowercase().as_str() {
                        "direct" => true,
                        "aether" => false,
                        _ => bail!("--ws-clean-path must be direct or aether"),
                    }
            }
            "--region" => {
                let r = val(&mut i, "--region")?;
                if r.eq_ignore_ascii_case("auto") {
                    s.region.clear();
                } else {
                    let n = regions::normalize(&r);
                    if n.is_empty() {
                        bail!("unknown region '{r}' — see `sepehr regions`");
                    }
                    s.region = n;
                }
            }
            "--emergency" => s.emergency = true,
            "--no-emergency" => s.emergency = false,
            "--bridge" => s.bridge_enabled = true,
            "--no-bridge" => s.bridge_enabled = false,
            "--tun" => s.routing = Routing::Tun,
            "--proxy" => s.routing = Routing::Proxy,
            "--port" => {
                let p: u16 = val(&mut i, "--port")?
                    .parse()
                    .map_err(|_| anyhow!("bad port"))?;
                if p < 1024 {
                    bail!("--port must be between 1024 and 65535");
                }
                s.bridge_port = p;
            }
            "--no-system-proxy" => s.set_system_proxy = false,
            "--lan-share" => s.lan_share = true,
            "--no-lan-share" => s.lan_share = false,
            "--lan-password" => s.lan_password = val(&mut i, "--lan-password")?,
            "--kill-switch" => s.kill_switch = true,
            "--no-kill-switch" => s.kill_switch = false,
            "--anti-webrtc" => s.anti_webrtc = true,
            "--no-iran-bypass" => s.bypass_iran = false,
            "--block-ads" => s.block_ads = true,
            "--no-block-ads" => s.block_ads = false,
            "--fragment" => s.fragment = true,
            "--ech" => {
                let next = args.get(i + 1).filter(|a| !a.starts_with("--")).cloned();
                if next.is_some() {
                    i += 1;
                }
                s.ech = Some(next.unwrap_or_else(|| "auto".into()));
            }
            "--no-ech" => s.ech = None,
            "--split-uid" => s.split_bypass_uids.push(
                val(&mut i, "--split-uid")?
                    .parse()
                    .map_err(|_| anyhow!("bad uid"))?,
            ),
            "--split-cidr" => {
                let c = val(&mut i, "--split-cidr")?;
                let c = c.trim().to_string();
                if !sepehr_core::config::valid_cidr(&c) {
                    bail!("--split-cidr '{c}' is not a valid IPv4 CIDR");
                }
                s.split_bypass_cidrs.push(c);
            }
            "--direct-domain" => s.split_direct_domains.push(val(&mut i, "--direct-domain")?),
            "--block-domain" => s.split_block_domains.push(val(&mut i, "--block-domain")?),
            "--clear-rules" => {
                s.split_bypass_uids.clear();
                s.split_bypass_cidrs.clear();
                s.split_direct_domains.clear();
                s.split_block_domains.clear();
                s.route_aether_domains.clear();
                s.route_clean_domains.clear();
            }
            "--ai-mode" => s.ai_mode = true,
            "--no-ai-mode" => s.ai_mode = false,
            "--aether-defaults" => s.route_aether_defaults = true,
            "--aether-domain" => s.route_aether_domains.push(val(&mut i, "--aether-domain")?),
            "--clean-domain" => s.route_clean_domains.push(val(&mut i, "--clean-domain")?),
            "--dns" => {
                let v = val(&mut i, "--dns")?;
                let ip: std::net::Ipv4Addr = v
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("--dns must be a valid IPv4 address"))?;
                if s.dns_servers.len() >= 4 {
                    bail!("--dns accepts at most 4 resolvers");
                }
                s.dns_servers.push(ip.to_string());
            }
            "--no-race" => s.race = false,
            "--no-reconnect" => s.auto_reconnect = false,
            "--detach" => detach = true,
            "--save" => save = true,
            "--foreground-child" => {}
            other => bail!("unknown option '{other}' — see `sepehr help`"),
        }
        i += 1;
    }
    Ok((s.sanitize(), detach, save))
}

fn describe(st: &Status) -> String {
    format!(
        "{:?}: {}{}",
        st.phase,
        st.message,
        if st.phase == Phase::Connected {
            format!(
                "  exit {} ({})  ping {:.0} ms",
                st.exit_ip, st.exit_country, st.ping_ms
            )
        } else {
            String::new()
        }
    )
}

/// `println!` panics when the terminal or pipe is gone, and release builds abort on panic: the
/// session would die before restoring the system proxy. Used while a session is live.
macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}
macro_rules! out_raw {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stdout(), $($arg)*);
    }};
}

/// How `--detach` hands the LAN share password to the background process.
const LAN_PASSWORD_ENV: &str = "SEPEHR_LAN_PASSWORD";

async fn connect(args: &[String]) -> Result<i32> {
    let (mut settings, detach, save) = parse_connect(args)?;
    if let Ok(p) = std::env::var(LAN_PASSWORD_ENV) {
        std::env::remove_var(LAN_PASSWORD_ENV); // not for the engines
        if p.len() >= 6 {
            settings.lan_password = p;
        }
    }
    if settings.mode.uses_windscribe() && sepehr_core::windscribe::Stored::load().is_none() {
        bail!("this mode needs a Windscribe account — run `sepehr windscribe login --user NAME` first");
    }
    if control::is_running().await {
        bail!("a session is already running — use `sepehr status` or `sepehr disconnect`");
    }
    if save {
        settings.save()?;
    }
    if detach {
        return detach_and_wait(args, &settings).await;
    }
    println!(
        "sepehr {} — mode {:?}, routing {:?}, exit {}",
        sepehr_core::VERSION,
        settings.mode,
        settings.routing,
        regions::name(&settings.region)
    );
    if sepehr_core::routes::smart_state(&settings, settings.mode)
        == sepehr_core::routes::SmartState::SingleEngine
    {
        println!(
            "note: AI Mode / Clean-IP rules need two engines to use a separate clean address. \
             With one engine everything simply uses it; for the full effect pick `--mode chain` \
             (Aether + Psiphon) or `--mode aether-windscribe` (Aether + Windscribe)."
        );
    }
    if settings.lan_share {
        println!(
            "LAN share password: {}  (user: sepehr, port {})",
            settings.lan_password,
            settings.bridge_port + 1
        );
    }
    let session = Session::start(settings.clone());
    let _guard = control::serve(
        session.subscribe(),
        session.cancel_handle(),
        session.commands(),
    )
    .await?;
    let mut rx = session.subscribe();
    let cancel = session.cancel_handle();
    let shutdown_sig = async {
        #[cfg(unix)]
        {
            if let (Ok(mut si), Ok(mut st)) = (
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()),
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()),
            ) {
                tokio::select! {
                    _ = si.recv() => {},
                    _ = st.recv() => {},
                    // closing the terminal must restore the system proxy too
                    _ = hangup() => {},
                }
                return;
            }
        }
        // closing the window, logoff and shutdown must restore the system proxy too
        #[cfg(windows)]
        {
            use tokio::signal::windows;
            if let (Ok(mut brk), Ok(mut close), Ok(mut off), Ok(mut down)) = (
                windows::ctrl_break(),
                windows::ctrl_close(),
                windows::ctrl_logoff(),
                windows::ctrl_shutdown(),
            ) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = brk.recv() => {},
                    _ = close.recv() => {},
                    _ = off.recv() => {},
                    _ = down.recv() => {},
                }
                // Windows kills us seconds after these events: the proxy cannot wait for
                // the session to wind down
                let _ = sysproxy::restore();
                return;
            }
        }
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::pin!(shutdown_sig);
    let mut last = String::new();
    let mut announced = false;
    loop {
        tokio::select! {
            _ = &mut shutdown_sig => { out!("\ndisconnecting…"); let _ = cancel.send(true); break; }
            r = rx.changed() => {
                if r.is_err() { break; }
                let st = rx.borrow().clone();
                let d = describe(&st);
                if d != last { out!("{d}"); last = d; }
                if st.phase == Phase::Connected && !announced {
                    announced = true;
                    out!("local bridge (HTTP + SOCKS5): {}", st.bridge);
                    if st.system_proxy { out!("system proxy: enabled (restored automatically on disconnect)"); }
                    else if !st.tun { out_raw!("{}", sysproxy::env_exports("127.0.0.1", settings.bridge_port, settings.bridge_port)); }
                    if st.tun { out!("TUN interface {} is up", sepehr_core::TUN_NAME); }
                }
                if st.phase == Phase::Idle && announced { break; }
                if st.phase == Phase::Error && !settings.auto_reconnect { break; }
            }
            _ = tokio::time::sleep(Duration::from_millis(500)), if session.is_finished() => break,
        }
    }
    let failed = session.status().phase == Phase::Error;
    session.stop().await;
    out!("disconnected");
    // scripts must see that the session ended on an error
    Ok(i32::from(failed))
}

async fn detach_and_wait(args: &[String], settings: &Settings) -> Result<i32> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(unix)]
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()?;
    let mut child_args: Vec<String> = vec!["connect".into()];
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--detach" {
            continue;
        }
        if a == "--lan-password" {
            skip_next = true;
            continue;
        }
        child_args.push(a.clone());
    }
    if settings.lan_share {
        println!(
            "LAN share password: {}  (user: sepehr, port {})",
            settings.lan_password,
            settings.bridge_port.saturating_add(1)
        );
    }
    paths::ensure_dir(&paths::data_dir())?;
    let mut log_opts = std::fs::OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    log_opts.mode(0o600);
    let log = log_opts.open(paths::log_file())?;
    let log2 = log.try_clone()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&child_args)
        .stdin(std::process::Stdio::null())
        .stdout(log)
        .stderr(log2)
        .env("SEPEHR_LOG_STDERR", "1");
    // through the environment: other users of this machine can read a command line
    if settings.lan_share {
        cmd.env(LAN_PASSWORD_ENV, &settings.lan_password);
    }
    #[cfg(unix)]
    // SAFETY: setsid between fork and exec is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_0200);
    }
    let child = cmd.spawn()?;
    println!(
        "started in the background (pid {}), waiting for the connection…",
        child.id()
    );
    let mut last = String::new();
    for _ in 0..600 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if let Ok(v) = control::request(json!({"cmd": "status"})).await {
            if let Ok(st) = serde_json::from_value::<Status>(v["status"].clone()) {
                let d = describe(&st);
                if d != last {
                    println!("{d}");
                    last = d;
                }
                match st.phase {
                    Phase::Connected => return Ok(0),
                    Phase::Error if !settings.auto_reconnect => return Ok(1),
                    _ => {}
                }
            }
        }
    }
    bail!("timed out; see {}", paths::log_file().display())
}

async fn status(json_out: bool) -> Result<i32> {
    match control::request(json!({"cmd": "status"})).await {
        Ok(v) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&v["status"])?);
                return Ok(0);
            }
            let st: Status = serde_json::from_value(v["status"].clone())?;
            println!("state      : {:?} — {}", st.phase, st.message);
            println!("mode       : {:?} / {:?}", st.mode, st.routing);
            if st.attached {
                println!("attached   : yes (pid {})", st.pid);
            }
            if !st.switching.is_empty() {
                println!("switching  : {}", st.switching);
            }
            if !st.notice.is_empty() {
                println!("notice     : {}", st.notice);
            }
            if st.phase == Phase::Connected {
                println!(
                    "chain      : stage1 {}{}",
                    if st.stage1 { "up" } else { "down" },
                    if st.mode == Mode::Chain || st.mode == Mode::AetherWindscribe {
                        format!(" → stage2 {}", if st.stage2 { "up" } else { "down" })
                    } else {
                        String::new()
                    }
                );
                if !st.smart.is_empty() {
                    println!(
                        "lanes      : {}  (direct {} · aether {} · clean {})",
                        st.smart, st.lane_direct, st.lane_aether, st.lane_clean
                    );
                } else {
                    println!(
                        "lanes      : direct {} · aether {} · clean {}",
                        st.lane_direct, st.lane_aether, st.lane_clean
                    );
                }
                println!("tactic     : {}", st.tactic);
                println!(
                    "exit       : {} ({}) {}",
                    st.exit_ip, st.exit_country, st.colo
                );
                if st.mode == Mode::Chain {
                    println!(
                        "psiphon    : selected {} / connected {}",
                        if st.region_selected.is_empty() {
                            "auto"
                        } else {
                            &st.region_selected
                        },
                        if st.region_connected.is_empty() {
                            "?"
                        } else {
                            &st.region_connected
                        }
                    );
                }
                if st.mode.uses_windscribe() {
                    let ike_cached = sepehr_core::windscribe::public_view()["ike_cached"]
                        .as_bool()
                        .map(|c| if c { "cached" } else { "uncached" })
                        .unwrap_or("unknown");
                    println!(
                        "windscribe : {} — {} ({}) on UDP {} [{}] (IKEv2 creds: {})",
                        st.ws_location,
                        if st.ws_proto == "ikev2" {
                            "IKEv2"
                        } else {
                            "WireGuard"
                        },
                        st.ws_engine,
                        st.ws_port,
                        if st.ws_via_aether {
                            "via Aether"
                        } else {
                            "direct"
                        },
                        ike_cached
                    );
                }
                if st.tun {
                    println!(
                        "tun shim   : dns {} · ads blocked {} · quic rejected {}",
                        st.dns_answered, st.ads_blocked, st.quic_rejected
                    );
                }
                println!("ping/jitter: {:.0} ms / {:.0} ms", st.ping_ms, st.jitter_ms);
                println!(
                    "speed      : ↓ {}  ↑ {}",
                    human(st.down_bps),
                    human(st.up_bps)
                );
                println!(
                    "transferred: ↓ {}  ↑ {}",
                    human(st.rx_total as f64).replace("/s", ""),
                    human(st.tx_total as f64).replace("/s", "")
                );
                println!(
                    "bridge     : {}  (HTTP + SOCKS5){}",
                    st.bridge,
                    if st.lan_share.is_empty() {
                        String::new()
                    } else {
                        format!("  LAN: {}", st.lan_share)
                    }
                );
                println!(
                    "routing    : {}",
                    if st.tun {
                        "TUN (sepehr0)"
                    } else if st.system_proxy {
                        "system proxy"
                    } else {
                        "manual proxy (see `sepehr env`)"
                    }
                );
                println!("uptime     : {} s", st.uptime_s);
            }
            Ok(0)
        }
        Err(_) => {
            println!("state      : Idle — no session is running");
            Ok(3)
        }
    }
}

fn human(b: f64) -> String {
    const U: [&str; 4] = ["B/s", "KB/s", "MB/s", "GB/s"];
    let (mut v, mut i) = (b, 0);
    while v >= 1024.0 && i < 3 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

async fn mode_cmd(m: Option<&str>) -> Result<i32> {
    let mode = m
        .and_then(Mode::parse)
        .ok_or_else(|| anyhow!("usage: sepehr mode aether|chain|windscribe|aether-windscribe"))?;
    if mode.uses_windscribe() && sepehr_core::windscribe::Stored::load().is_none() {
        bail!("this mode needs a Windscribe account — run `sepehr windscribe login --user NAME` first");
    }
    let m = mode.id();
    let r = control::request(json!({"cmd": "mode", "mode": m})).await?;
    if r["ok"] == true {
        let mut s = Settings::load();
        s.mode = mode;
        if let Err(e) = s.save() {
            eprintln!("warning: could not save mode to settings: {e}");
        }
        println!("switching to {m} (live) - watch it with `sepehr status`");
        Ok(0)
    } else {
        bail!("{}", r["error"].as_str().unwrap_or("the session refused"))
    }
}

#[cfg(unix)]
struct TermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

#[cfg(unix)]
impl TermiosGuard {
    fn disable_echo() -> Option<Self> {
        let fd = libc::STDIN_FILENO;
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is stdin and `orig` is a valid buffer for `termios`.
        let orig = unsafe {
            if libc::tcgetattr(fd, orig.as_mut_ptr()) != 0 {
                return None;
            }
            orig.assume_init()
        };
        let mut raw = orig;
        raw.c_lflag &= !libc::ECHO;
        // SAFETY: `raw` was initialized by `tcgetattr`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        Some(Self { fd, orig })
    }
}

#[cfg(unix)]
impl Drop for TermiosGuard {
    fn drop(&mut self) {
        // SAFETY: restores the original terminal attributes captured on construction.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

#[cfg(windows)]
struct TermiosGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
    mode: u32,
}

#[cfg(windows)]
impl TermiosGuard {
    fn disable_echo() -> Option<Self> {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        // SAFETY: querying and changing the mode of our own console input.
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0;
            if GetConsoleMode(handle, &mut mode) == 0
                || SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0
            {
                return None;
            }
            Some(Self { handle, mode })
        }
    }
}

#[cfg(windows)]
impl Drop for TermiosGuard {
    fn drop(&mut self) {
        // SAFETY: restores the mode captured on construction.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleMode(self.handle, self.mode);
        }
    }
}

fn read_secret(prompt: &str, hide: bool) -> Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    let tty = std::io::stdin().is_terminal();
    let _guard = if tty {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        if hide {
            TermiosGuard::disable_echo()
        } else {
            None
        }
    } else {
        None
    };
    let mut line = String::new();
    let r = std::io::stdin().lock().read_line(&mut line);
    drop(_guard);
    if tty && hide {
        eprintln!();
    }
    r?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

async fn ws_api_for(via_aether: bool) -> sepehr_core::windscribe::Api {
    let settings = Settings::load();
    let stage1 = sepehr_core::control::attached_status()
        .await
        .filter(|st| st.phase == Phase::Connected && st.stage1 && st.mode != Mode::Windscribe)
        .and_then(|st| st.stage1_addr.parse::<std::net::SocketAddr>().ok());
    sepehr_core::windscribe::Api::for_bridge(via_aether, stage1)
        .with_extra_domains(&settings.windscribe_api_domains)
}

fn print_ws_status() {
    let v = sepehr_core::windscribe::public_view();
    if v["logged_in"] != true {
        println!("Windscribe: not logged in");
        return;
    }
    println!(
        "Windscribe account : {}",
        v["username"].as_str().unwrap_or("")
    );
    println!(
        "Plan               : {}",
        v["plan"].as_str().unwrap_or("free")
    );
    println!("Data used          : {}", v["usage"].as_str().unwrap_or(""));
    if let Some(r) = v["last_reset"].as_str().filter(|r| !r.is_empty()) {
        println!("Last reset         : {r}");
    }
}

async fn windscribe_cmd(args: &[String]) -> Result<i32> {
    use sepehr_core::windscribe as ws;
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    let flag = |f: &str| rest.iter().any(|a| a == f);
    let opt = |f: &str| {
        rest.iter()
            .position(|a| a == f)
            .and_then(|i| rest.get(i + 1))
            .filter(|v| !v.starts_with("--"))
            .cloned()
    };
    match sub {
        "login" => {
            let user = match opt("--user") {
                Some(u) => u,
                None => read_secret("Windscribe username: ", false)?,
            };
            if user.trim().is_empty() {
                bail!("usage: sepehr windscribe login --user NAME [--2fa CODE] [--via-aether]");
            }
            let pass = match std::env::var("SEPEHR_WS_PASSWORD") {
                Ok(p) if !p.is_empty() => p,
                _ => read_secret("Password: ", true)?,
            };
            let api = ws_api_for(flag("--via-aether")).await;
            let mut code = opt("--2fa").unwrap_or_default();
            // a CAPTCHA answer given up front (scripts) is used for the first challenge only
            let mut preset_answer = std::env::var("SEPEHR_WS_CAPTCHA")
                .ok()
                .filter(|a| !a.is_empty());
            let mut step = api.login_begin(user.trim(), &pass, &code).await;
            let mut captchas = 0;
            loop {
                match step {
                    Ok(ws::LoginStep::Done(_)) => {
                        print_ws_status();
                        return Ok(0);
                    }
                    Ok(ws::LoginStep::Captcha { ticket, wrong }) => {
                        captchas += 1;
                        if captchas > 5 {
                            bail!("Windscribe: too many CAPTCHA attempts, try again later");
                        }
                        let ws::Challenge::Ascii { art } = &ticket.challenge else {
                            bail!("{}", ws::WsError::Captcha);
                        };
                        if wrong {
                            eprintln!("The CAPTCHA answer was wrong; here is a new one.");
                        }
                        let answer = match preset_answer.take() {
                            Some(a) => a,
                            None => {
                                eprintln!("\nWindscribe wants a CAPTCHA:\n\n{art}\n");
                                read_secret("Type the digits above: ", false)?
                            }
                        };
                        if answer.trim().is_empty() {
                            bail!("no CAPTCHA answer entered");
                        }
                        let sol = ws::Solution {
                            answer,
                            ..Default::default()
                        };
                        step = api
                            .login_solve((user.trim(), &pass, &code), &ticket, &sol)
                            .await;
                    }
                    Err(ws::WsError::Need2fa) if code.is_empty() => {
                        code = read_secret("2FA code: ", false)?;
                        if code.trim().is_empty() {
                            bail!("{}", ws::WsError::Need2fa);
                        }
                        step = api.login_begin(user.trim(), &pass, &code).await;
                    }
                    Err(e) => bail!("{e}"),
                }
            }
        }
        "status" => {
            if let Err(e) = ws_api_for(false).await.status().await {
                eprintln!("(could not refresh: {e})");
            }
            print_ws_status();
            Ok(0)
        }
        "locations" => {
            let inv = ws_api_for(false)
                .await
                .inventory(flag("--refresh"))
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let q = rest
                .iter()
                .find(|a| !a.starts_with("--"))
                .map(|s| s.to_lowercase());
            let premium = ws::Stored::load()
                .map(|s| s.info.is_premium)
                .unwrap_or(false);
            for l in &inv.locations {
                let loc_match = q.as_ref().map(|q| {
                    l.name.to_lowercase().contains(q) || l.country_code.to_lowercase().contains(q)
                });
                for d in l.datacenters.iter().filter(|d| d.status != 0) {
                    if let Some(q) = &q {
                        if !loc_match.unwrap_or(false)
                            && !d.city.to_lowercase().contains(q)
                            && !d.nick.to_lowercase().contains(q)
                        {
                            continue;
                        }
                    }
                    println!(
                        "{:>5}  {:<2}  {:<22} {} ({}){}",
                        d.id,
                        l.country_code,
                        l.name,
                        d.city,
                        d.nick,
                        if d.premium {
                            if premium {
                                "  [PRO]"
                            } else {
                                "  [PRO - locked]"
                            }
                        } else {
                            ""
                        }
                    );
                }
            }
            Ok(0)
        }
        "login-hash" => {
            let raw_hash = match std::env::var("SEPEHR_WS_HASH") {
                Ok(h) if !h.is_empty() => h,
                _ => read_secret("Account hash: ", true)?,
            };
            let hash = ws::normalize_account_hash(&raw_hash);
            if !ws::valid_account_hash(&hash) {
                bail!("Windscribe: the account hash is not valid (16 to 128 allowed characters)");
            }
            let official = ws::official_hash(&hash).unwrap_or_else(|| hash.clone());
            let api = ws_api_for(flag("--via-aether")).await;
            let mut preset_answer = std::env::var("SEPEHR_WS_CAPTCHA")
                .ok()
                .filter(|a| !a.is_empty());
            let mut step = api.login_hash_begin(&hash).await;
            let mut captchas = 0;
            loop {
                match step {
                    Ok(ws::LoginStep::Done(_)) => {
                        print_ws_status();
                        return Ok(0);
                    }
                    Ok(ws::LoginStep::Captcha { ticket, wrong }) => {
                        captchas += 1;
                        if captchas > 5 {
                            bail!("Windscribe: too many CAPTCHA attempts, try again later");
                        }
                        let ws::Challenge::Ascii { art } = &ticket.challenge else {
                            bail!("{}", ws::WsError::HashCaptcha);
                        };
                        if wrong {
                            eprintln!("The CAPTCHA answer was wrong; here is a new one.");
                        }
                        let answer = match preset_answer.take() {
                            Some(a) => a,
                            None => {
                                eprintln!("\nWindscribe wants a CAPTCHA:\n\n{art}\n");
                                read_secret("Type the digits above: ", false)?
                            }
                        };
                        if answer.trim().is_empty() {
                            bail!("no CAPTCHA answer entered");
                        }
                        let sol = ws::Solution {
                            answer,
                            ..Default::default()
                        };
                        step = api
                            .login_solve((&official, &official, ""), &ticket, &sol)
                            .await;
                    }
                    Err(e) => bail!("{e}"),
                }
            }
        }
        "signup" => {
            let api = ws_api_for(flag("--via-aether")).await;
            let (user, pass) = api.generate_credentials().await;
            let mut step = api.signup_begin((&user, &pass)).await;
            let mut captchas = 0;
            loop {
                match step {
                    Ok(ws::SignupStep::Done(_, made)) => {
                        println!("Hashed account created. Save these now — they are shown once:");
                        println!("  user     : {}", made.username);
                        println!("  password : {}", made.password);
                        println!("  hash     : {}", made.hash);
                        return Ok(0);
                    }
                    Ok(ws::SignupStep::Captcha { ticket, wrong }) => {
                        captchas += 1;
                        if captchas > 5 {
                            bail!("Windscribe: too many CAPTCHA attempts, try again later");
                        }
                        let ws::Challenge::Ascii { art } = &ticket.challenge else {
                            bail!("{}", ws::WsError::Captcha);
                        };
                        if wrong {
                            eprintln!("The CAPTCHA answer was wrong; here is a new one.");
                        }
                        eprintln!("\nWindscribe wants a CAPTCHA:\n\n{art}\n");
                        let answer = read_secret("Type the digits above: ", false)?;
                        if answer.trim().is_empty() {
                            bail!("no CAPTCHA answer entered");
                        }
                        let sol = ws::Solution {
                            answer,
                            ..Default::default()
                        };
                        step = api.signup_solve((&user, &pass), &ticket, &sol).await;
                    }
                    Err(e) => match ws::signup_refusal(&e) {
                        Some(why) => bail!("{e} — {why}"),
                        None => bail!("{e}"),
                    },
                }
            }
        }
        "accounts" => {
            if flag("--refresh") {
                let failed = sepehr_core::wsaccounts::refresh_all(&ws_api_for(false).await).await;
                if failed > 0 {
                    eprintln!("warning: could not refresh {failed} account(s)");
                }
            }
            let v = sepehr_core::wsaccounts::public_list();
            let list = v["accounts"].as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("no saved Windscribe accounts");
            }
            let gb = |b: i64| format!("{:.1} GB", b as f64 / 1_073_741_824.0);
            for a in list {
                let usage = if a["unlimited"].as_bool().unwrap_or(false) {
                    format!(
                        "{} / unlimited",
                        gb(a["traffic_used"].as_i64().unwrap_or(0))
                    )
                } else {
                    format!(
                        "{} / {}",
                        gb(a["traffic_used"].as_i64().unwrap_or(0)),
                        gb(a["traffic_max"].as_i64().unwrap_or(0))
                    )
                };
                let disabled = a["disabled"].as_bool().unwrap_or(false)
                    || matches!(a["status"].as_i64(), Some(2 | 3));
                let tag = if disabled {
                    "  [disabled]"
                } else if a["invalid"].as_bool().unwrap_or(false) {
                    "  [session expired]"
                } else if a["exhausted"].as_bool().unwrap_or(false) {
                    "  [no data left]"
                } else {
                    ""
                };
                println!(
                    "{} {}  {:<20} {:<7} {:<6} {}{}",
                    if a["active"].as_bool().unwrap_or(false) {
                        "*"
                    } else {
                        " "
                    },
                    a["id"].as_str().unwrap_or(""),
                    a["username"].as_str().unwrap_or(""),
                    a["kind"].as_str().unwrap_or(""),
                    a["plan"].as_str().unwrap_or(""),
                    usage,
                    tag
                );
            }
            Ok(0)
        }
        "use" => {
            let id = rest.first().cloned().unwrap_or_default();
            let st = sepehr_core::wsaccounts::activate(&id).map_err(|e| anyhow!("{e}"))?;
            println!("active account: {}", st.username);
            Ok(0)
        }
        "remove" => {
            let id = rest.first().cloned().unwrap_or_default();
            sepehr_core::wsaccounts::remove(&id);
            println!("removed {id}");
            Ok(0)
        }
        "logout" => {
            ws_api_for(false).await.logout().await;
            println!("logged out; local Windscribe files removed");
            Ok(0)
        }
        _ => {
            eprintln!("usage: sepehr windscribe login|login-hash|signup|accounts|use|remove|logout|status|locations");
            Ok(2)
        }
    }
}

async fn rotate_cmd() -> Result<i32> {
    let r = control::request(json!({"cmd": "rotate"})).await?;
    if r["ok"] == true {
        println!("rotating Psiphon (Aether stays up)");
        Ok(0)
    } else {
        bail!("{}", r["error"].as_str().unwrap_or("the session refused"))
    }
}

async fn update_cmd(install: bool) -> Result<i32> {
    // through the live bridge when connected, so it works under filtering
    let proxy = match control::attached_status().await {
        Some(st) if st.phase == Phase::Connected => st.bridge.parse().ok(),
        _ => None,
    };
    let info = sepehr_core::updater::check(proxy).await?;
    println!("current {}  latest {}", info.current, info.latest);
    if !info.newer {
        println!("you are up to date");
        return Ok(0);
    }
    println!("{}\n{}", info.html_url, info.notes);
    if !install {
        println!("run `sepehr update --install` to download, verify (SHA-256) and install");
        return Ok(0);
    }
    let last = std::sync::Mutex::new((None, -1i64));
    let report = move |e: sepehr_core::updater::UpdateEvent| {
        use sepehr_core::updater::Stage;
        let mut g = last.lock().unwrap_or_else(|x| x.into_inner());
        let label = match e.stage {
            Stage::Checking => "checking the release",
            Stage::Downloading => "downloading",
            Stage::Verifying => "verifying SHA-256",
            Stage::Installing if e.via == "pkexec" => "installing (authorization needed)",
            Stage::Installing => "installing",
            Stage::Ready => "ready - restart Sepehr",
            Stage::Error => "error",
        };
        if g.0 != Some(e.stage) {
            *g = (Some(e.stage), -1);
            eprintln!("[{}] {label}", e.file);
        }
        if e.stage == Stage::Downloading {
            // a line per 10 %: readable in a terminal and in a log
            let step = (e.percent / 10.0) as i64;
            if step > g.1 {
                g.1 = step;
                eprintln!(
                    "  {:>5.1} %  {:.1} / {:.1} MB  {:.1} MB/s",
                    e.percent,
                    e.downloaded as f64 / 1_048_576.0,
                    e.total as f64 / 1_048_576.0,
                    e.speed_bps / 1_048_576.0
                );
            }
        }
    };
    println!(
        "{}",
        sepehr_core::updater::download_and_install(&info, proxy, &report).await?
    );
    Ok(0)
}

async fn reset_memory_cmd(warp: bool) -> Result<i32> {
    if control::is_running().await {
        bail!("disconnect first (`sepehr disconnect`)");
    }
    let gone = sepehr_core::memory::reset(warp)?;
    println!(
        "removed: {}",
        if gone.is_empty() {
            "nothing".into()
        } else {
            gone.join(", ")
        }
    );
    Ok(0)
}

async fn disconnect() -> Result<i32> {
    match control::request(json!({"cmd": "disconnect"})).await {
        Ok(_) => {
            for _ in 0..60 {
                if !control::is_running().await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            println!("disconnected");
        }
        Err(_) => {
            // no live session: make sure a crashed one left nothing behind
            let fixed = sysproxy::recover(false);
            println!(
                "{}",
                if fixed {
                    "no session was running; the leftover system proxy was restored"
                } else {
                    "no session is running"
                }
            );
        }
    }
    Ok(0)
}

fn fa_country_name(code: &str) -> &'static str {
    match code {
        "" => "خودکار",
        "AL" => "آلبانی",
        "AM" => "ارمنستان",
        "BA" => "بوسنی و هرزگوین",
        "BY" => "بلاروس",
        "GE" => "گرجستان",
        "ID" => "اندونزی",
        "KZ" => "قزاقستان",
        "MK" => "مقدونیه شمالی",
        "RU" => "روسیه",
        "SI" => "اسلوونی",
        "AE" => "امارات",
        "AR" => "آرژانتین",
        "AT" => "اتریش",
        "AU" => "استرالیا",
        "BE" => "بلژیک",
        "BG" => "بلغارستان",
        "BR" => "برزیل",
        "CA" => "کانادا",
        "CH" => "سوئیس",
        "CL" => "شیلی",
        "CO" => "کلمبیا",
        "CY" => "قبرس",
        "CZ" => "چک",
        "DE" => "آلمان",
        "DK" => "دانمارک",
        "EE" => "استونی",
        "ES" => "اسپانیا",
        "FI" => "فنلاند",
        "FR" => "فرانسه",
        "GB" => "بریتانیا",
        "GR" => "یونان",
        "HK" => "هنگ‌کنگ",
        "HR" => "کرواسی",
        "HU" => "مجارستان",
        "IE" => "ایرلند",
        "IL" => "فلسطین اشغالی",
        "IN" => "هند",
        "IS" => "ایسلند",
        "IT" => "ایتالیا",
        "JP" => "ژاپن",
        "KR" => "کره جنوبی",
        "LT" => "لیتوانی",
        "LU" => "لوکزامبورگ",
        "LV" => "لتونی",
        "MD" => "مولداوی",
        "MX" => "مکزیک",
        "MY" => "مالزی",
        "NL" => "هلند",
        "NO" => "نروژ",
        "NZ" => "نیوزیلند",
        "PH" => "فیلیپین",
        "PL" => "لهستان",
        "PT" => "پرتغال",
        "RO" => "رومانی",
        "RS" => "صربستان",
        "SE" => "سوئد",
        "SG" => "سنگاپور",
        "SK" => "اسلواکی",
        "TH" => "تایلند",
        "TR" => "ترکیه",
        "TW" => "تایوان",
        "UA" => "اوکراین",
        "US" => "آمریکا",
        "VN" => "ویتنام",
        "ZA" => "آفریقای جنوبی",
        _ => "",
    }
}

fn norm_search(s: &str) -> String {
    s.to_lowercase()
        .replace('ي', "ی")
        .replace('ك', "ک")
        .replace(['\u{200c}', '\u{200f}'], "")
}

fn regions_cmd(filter: Option<&str>) {
    let f = filter.map(norm_search);
    for (code, name, flag) in regions::all() {
        let display_code = if code.is_empty() { "auto" } else { code };
        let fa = fa_country_name(code);
        if let Some(f) = &f {
            if !display_code.to_ascii_lowercase().contains(f)
                && !norm_search(name).contains(f)
                && !norm_search(fa).contains(f)
            {
                continue;
            }
        }
        println!("{:<5}{} {}", display_code, flag, name);
    }
}

async fn route_test_cmd(domain: Option<&str>) -> Result<i32> {
    let dom = domain.ok_or_else(|| anyhow!("usage: sepehr route-test <domain>"))?;
    let s = Settings::load();
    let mode = control::attached_status()
        .await
        .filter(|st| st.phase == Phase::Connected)
        .map(|st| st.mode)
        .unwrap_or(s.mode);
    let exp = sepehr_core::routes::RouteIndex::from_settings(&s)
        .explain_domain(dom, mode)
        .ok_or_else(|| anyhow!("invalid domain '{dom}'"))?;
    println!("domain : {}", exp.domain);
    println!("mode   : {}", mode.id());
    println!("lane   : {}", exp.lane);
    println!("verdict: {}", exp.verdict);
    println!("rule   : {}", exp.rule);
    if !exp.has_aether_lane {
        println!("note   : single-engine mode; Aether/Clean rules share the active engine");
    }
    Ok(0)
}

async fn ping_cmd() -> Result<i32> {
    let bridge: Option<std::net::SocketAddr> = control::attached_status()
        .await
        .filter(|st| st.phase == Phase::Connected)
        .and_then(|st| st.bridge.parse().ok());
    let via = if bridge.is_some() { "tunnel" } else { "direct" };
    let mut samples: Vec<Option<f64>> = Vec::with_capacity(3);
    for i in 0..3 {
        let s = match bridge {
            Some(addr) => sepehr_core::engine::ping_ms(addr).await,
            None => sepehr_core::engine::ping_direct().await,
        };
        samples.push(s);
        match s {
            Some(ms) => println!("probe {} ({via}): {ms:.1} ms", i + 1),
            None => println!("probe {} ({via}): timeout", i + 1),
        }
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }
    if let Some((avg, jitter, loss)) = diagnose::summarize_pings(&samples) {
        let ok = samples.iter().any(|x| x.is_some());
        if ok {
            let best = samples
                .iter()
                .flatten()
                .copied()
                .reduce(f64::min)
                .unwrap_or(avg);
            println!(
                "summary: avg {avg:.1} ms · best {best:.1} ms · jitter {jitter:.1} ms · loss {loss:.0}%"
            );
            Ok(0)
        } else {
            println!("summary: no reply (loss {loss:.0}%)");
            Ok(1)
        }
    } else {
        Ok(1)
    }
}

fn ike_status_cmd() -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        let r = sepehr_core::ikesetup::readiness();
        let userspace = sepehr_core::wsproto::ike_engine_available();
        println!(
            "strongswan installed : {}",
            if r.installed { "yes" } else { "no" }
        );
        println!(
            "strongswan ready     : {}",
            if r.ready { "yes" } else { "no" }
        );
        if !r.missing.is_empty() {
            println!("missing              : {}", r.missing.join(", "));
        }
        println!(
            "package manager      : {}",
            r.manager.map(|m| m.id()).unwrap_or("none")
        );
        println!(
            "can auto-install     : {}",
            if r.can_install { "yes" } else { "no" }
        );
        println!(
            "userspace fallback   : {}",
            if userspace { "yes" } else { "no" }
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        println!("built-in pure-Rust IKEv2 : ready (no external packages required)");
    }
    Ok(0)
}

async fn install_ike_cmd() -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        println!("installing strongSwan IKEv2 prerequisites…");
        let via = sepehr_core::ikesetup::install().await?;
        println!("installed via {via}");
    }
    #[cfg(not(target_os = "linux"))]
    {
        println!("built-in pure-Rust IKEv2 is already ready — nothing to install");
    }
    Ok(0)
}

fn gcd_usize(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a.max(1)
}

/// Decode `qrcode` crate SVG (`viewBox="0 0 W H"` + `M{x} {y}h{w}v{h}`) into a compact Unicode QR.
fn qr_svg_to_ascii(svg: &str) -> Option<String> {
    let vb_pos = svg.find("viewBox=\"")?;
    let vb_rest = &svg[vb_pos + 9..];
    let vb_end = vb_rest.find('"')?;
    let nums: Vec<usize> = vb_rest[..vb_end]
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect();
    if nums.len() != 4 || nums[2] == 0 || nums[3] == 0 {
        return None;
    }
    let (w, h) = (nums[2], nums[3]);
    let d_pos = svg.find(" d=\"")?;
    let d_rest = &svg[d_pos + 4..];
    let d_end = d_rest.find('"')?;
    let path = &d_rest[..d_end];

    let mut rects: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut step = gcd_usize(w, h);
    let mut rest = path;
    while let Some(m) = rest.find('M') {
        rest = &rest[m + 1..];
        let sp = rest.find(' ')?;
        let x: usize = rest[..sp].parse().ok()?;
        rest = &rest[sp + 1..];
        let hp = rest.find('h')?;
        let y: usize = rest[..hp].parse().ok()?;
        rest = &rest[hp + 1..];
        let vp = rest.find('v')?;
        let rw: usize = rest[..vp].parse().ok()?;
        rest = &rest[vp + 1..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let rh: usize = rest[..end].parse().ok()?;
        rest = &rest[end..];
        if rw > 0 && rh > 0 {
            step = gcd_usize(step, rw);
            step = gcd_usize(step, rh);
            rects.push((x, y, rw, rh));
        }
    }
    if rects.is_empty() {
        return None;
    }
    let gw = w / step;
    let gh = h / step;
    if gw > 200 || gh > 200 {
        return None;
    }
    let mut grid = vec![vec![false; gw]; gh];
    for (x, y, rw, rh) in rects {
        let (x0, y0) = (x / step, y / step);
        let (x1, y1) = (((x + rw) / step).min(gw), ((y + rh) / step).min(gh));
        for row in grid.iter_mut().take(y1).skip(y0) {
            for cell in row.iter_mut().take(x1).skip(x0) {
                *cell = true;
            }
        }
    }
    let mut out = String::new();
    let mut y = 0;
    while y < gh {
        for x in 0..gw {
            let top = grid[y][x];
            let bot = if y + 1 < gh { grid[y + 1][x] } else { false };
            out.push(match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
}

async fn lan_cmd() -> Result<i32> {
    let s = Settings::load();
    let active_pw = if !s.lan_password.trim().is_empty() {
        s.lan_password.clone()
    } else {
        String::new()
    };
    let info = sepehr_core::lan::info(s.bridge_port, &active_pw);
    if info.ip.is_empty() {
        bail!("no LAN IPv4 address found; connect to a local network or hotspot");
    }
    println!(
        "LAN sharing : {}",
        if s.lan_share {
            "enabled"
        } else {
            "disabled (run with --lan-share)"
        }
    );
    println!("address     : {}:{}", info.ip, info.port);
    println!("user        : {}", info.user);
    if active_pw.is_empty() {
        println!("password    : (not saved; generated on `sepehr connect --lan-share`)");
        return Ok(0);
    }
    println!("password    : {}", info.password);
    println!("url         : {}", info.url);
    if let Some(qr) = qr_svg_to_ascii(&info.qr_svg) {
        println!("\n{qr}");
    }
    Ok(0)
}

async fn diagnose_cmd() -> Result<i32> {
    let bridge = match control::request(json!({"cmd": "status"})).await {
        Ok(v) => serde_json::from_value::<Status>(v["status"].clone())
            .ok()
            .filter(|s| s.phase == Phase::Connected)
            .and_then(|s| s.bridge.parse().ok()),
        Err(_) => None,
    };
    let r = diagnose::run(bridge).await;
    for c in &r.checks {
        println!(
            "[{}] {:<26} {}",
            if c.ok { " ok " } else { "FAIL" },
            c.name,
            c.detail
        );
    }
    Ok(if r.all_ok() { 0 } else { 1 })
}

async fn logs(args: &[String]) -> Result<i32> {
    let follow = args.iter().any(|a| a == "-f" || a == "--follow");
    let n = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .and_then(|s| s.parse().ok())
        .unwrap_or(100usize);
    let fetch = |limit: usize| async move {
        let v = control::request(json!({"cmd": "logs", "n": limit})).await?;
        let lines: Vec<String> = v["logs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| l.as_str().map(String::from))
            .collect();
        Ok::<Vec<String>, anyhow::Error>(lines)
    };
    let mut prev = fetch(n).await?;
    for l in &prev {
        println!("{l}");
    }
    if !follow {
        return Ok(0);
    }
    let stop_sig = async {
        #[cfg(unix)]
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        {
            let _ = s.recv().await;
            return;
        }
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::pin!(stop_sig);
    loop {
        tokio::select! {
            _ = &mut stop_sig => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if let Ok(cur) = fetch(n.max(200)).await {
                    let overlap = (0..=prev.len().min(cur.len()))
                        .rev()
                        .find(|&k| prev[prev.len() - k..] == cur[..k])
                        .unwrap_or(0);
                    for l in &cur[overlap..] {
                        println!("{l}");
                    }
                    prev = cur;
                }
            }
        }
    }
    Ok(0)
}

/// Resolves on SIGHUP; never when the signal is ignored (`nohup`).
#[cfg(unix)]
async fn hangup() {
    // SAFETY: a null `act` only reads the current disposition into `old`.
    let ignored = unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    };
    if !ignored {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            s.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn parse_connect(args: &[String]) -> Result<(Settings, bool, bool)> {
        super::parse_connect_from(Settings::default(), args)
    }

    #[test]
    fn the_documented_example_parses() {
        let (s, detach, _) =
            parse_connect(&a(&["--mode", "chain", "--region", "de", "--tun"])).unwrap();
        assert_eq!(s.mode, Mode::Chain);
        assert_eq!(s.region, "DE");
        assert_eq!(s.routing, Routing::Tun);
        assert!(!detach);
    }

    #[test]
    fn v060_ai_mode_and_lane_options_parse_and_are_cleaned() {
        let (s, _, _) = parse_connect(&a(&[
            "--mode",
            "aether-windscribe",
            "--ai-mode",
            "--aether-defaults",
            "--aether-domain",
            "Fast.Example.NET",
            "--clean-domain",
            "*.bank.example.net",
            "--clean-domain",
            "bad domain; x",
        ]))
        .unwrap();
        assert!(s.ai_mode && s.route_aether_defaults);
        assert_eq!(s.route_aether_domains, vec!["fast.example.net"]);
        assert_eq!(s.route_clean_domains, vec!["bank.example.net"]);
        assert!(
            parse_connect(&a(&["--aether-domain"])).is_err(),
            "a value is required"
        );
    }

    #[test]
    fn the_four_modes_and_windscribe_options_parse() {
        for (flag, want) in [
            ("aether", Mode::Aether),
            ("chain", Mode::Chain),
            ("windscribe", Mode::Windscribe),
            ("aether-windscribe", Mode::AetherWindscribe),
        ] {
            let (s, _, _) = parse_connect(&a(&["--mode", flag])).unwrap();
            assert_eq!(s.mode, want, "{flag}");
        }
        let (s, _, _) = parse_connect(&a(&[
            "--mode",
            "aether-windscribe",
            "--tun",
            "--ws-location",
            "42",
            "--ws-port",
            "123",
            "--ws-dns",
            "9.9.9.9",
        ]))
        .unwrap();
        assert_eq!(s.windscribe_location, 42);
        assert_eq!(s.windscribe_port, 123);
        assert_eq!(s.windscribe_dns, "9.9.9.9");
    }

    #[test]
    fn bad_input_is_rejected() {
        assert!(parse_connect(&a(&["--region", "XX"])).is_err());
        assert!(parse_connect(&a(&["--mode", "tor"])).is_err());
        assert!(parse_connect(&a(&["--ws-port", "8080"])).is_err());
        assert!(parse_connect(&a(&["--bogus"])).is_err());
        assert!(parse_connect(&a(&["--port"])).is_err());
    }

    #[test]
    fn ech_is_opt_in() {
        let (s, _, _) = parse_connect(&a(&[])).unwrap();
        assert!(s.ech.is_none());
        let (s, _, _) = parse_connect(&a(&["--ech", "--tun"])).unwrap();
        assert_eq!(s.ech.as_deref(), Some("auto"));
        assert_eq!(s.routing, Routing::Tun);
    }

    #[test]
    fn shell_quote_is_injection_safe() {
        assert_eq!(shell_quote("firefox"), "'firefox'");
        assert_eq!(shell_quote("it's; rm -rf /"), "'it'\\''s; rm -rf /'");
    }

    #[test]
    fn bypass_needs_a_command() {
        assert!(bypass_cmd(&[]).is_err());
    }

    #[test]
    fn human_units() {
        assert_eq!(human(512.0), "512.0 B/s");
        assert_eq!(human(2048.0), "2.0 KB/s");
    }

    #[test]
    fn v061_ws_clean_path_parses() {
        let (d, _, _) = parse_connect(&a(&["--ws-clean-path", "direct"])).unwrap();
        assert!(d.windscribe_direct_clean);
        let (c, _, _) = parse_connect(&a(&["--ws-clean-path", "aether"])).unwrap();
        assert!(!c.windscribe_direct_clean);
        assert!(parse_connect(&a(&["--ws-clean-path", "bogus"])).is_err());
    }

    #[test]
    fn v0110_new_flags_and_validation() {
        let (s, _, _) = parse_connect(&a(&[
            "--ai-mode",
            "--no-ai-mode",
            "--block-ads",
            "--no-block-ads",
            "--kill-switch",
            "--no-kill-switch",
            "--ech",
            "--no-ech",
            "--lan-share",
            "--no-lan-share",
            "--ws-api-domain",
            "Mirror.Example.COM",
        ]))
        .unwrap();
        assert!(!s.ai_mode && !s.block_ads && !s.kill_switch && s.ech.is_none() && !s.lan_share);
        assert_eq!(s.windscribe_api_domains, vec!["mirror.example.com"]);
        assert!(parse_connect(&a(&["--ws-dns", "not-an-ip"])).is_err());
        assert!(parse_connect(&a(&["--ws-dns", "198.18.0.2"])).is_err());
        assert!(parse_connect(&a(&["--dns", "999.1.1.1"])).is_err());
        assert!(parse_connect(&a(&["--port", "80"])).is_err());
        assert!(parse_connect(&a(&["--split-cidr", "bad-cidr"])).is_err());
        assert!(parse_connect(&a(&["--ws-location", "-1"])).is_err());
        assert!(qr_svg_to_ascii(
            r##"<svg viewBox="0 0 2 2"><rect x="0" y="0" width="2" height="2" fill="#fff"/><path fill="#000" d="M0 0h1v1H0V0M1 1h1v1H1V1"/></svg>"##
        )
        .is_some());
    }
}

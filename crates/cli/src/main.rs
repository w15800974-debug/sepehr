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
  sepehr logs [N]              last N sanitised log lines of the running session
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
  --block-ads                  block ad/tracker domains
  --fragment                   force TLS ClientHello fragmentation from the start
  --ech [auto|BASE64]          enable Encrypted Client Hello (manual choice only)
  --split-uid N                (TUN) let this uid bypass the tunnel (repeatable)
  --split-cidr CIDR            (TUN) let this destination bypass the tunnel (repeatable)
  --direct-domain DOMAIN       always connect to this domain (and subdomains) directly (repeatable)
  --block-domain DOMAIN        always refuse this domain (and subdomains) (repeatable)
  --ai-mode                    AI Mode (v0.6.0): OpenAI, Claude, Gemini, Perplexity, Cursor, Copilot, Grok,
                               Midjourney... use the Clean-IP lane; with two engines everything else
                               leaves through Aether, so the Windscribe/Psiphon quota is kept for them
  --aether-defaults            YouTube, Telegram and other heavy daily traffic always leave through Aether
  --aether-domain DOMAIN       always use the fast Aether lane for this domain (repeatable)
  --clean-domain DOMAIN        always use the Clean-IP lane (Windscribe / Psiphon) for this domain (repeatable)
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
  sepehr windscribe accounts   saved accounts with plan and data usage (* = active)
  sepehr windscribe use ID     make a saved account the active one
  sepehr windscribe remove ID  delete a saved account
  sepehr windscribe status     plan, data used / quota, reset date (refreshes from the API)
  sepehr windscribe locations [QUERY]   countries and cities; PRO = needs a Pro account
  sepehr windscribe logout     ends the session and deletes the local files
";

fn main() {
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
        "logs" => logs(rest.first().and_then(|n| n.parse().ok()).unwrap_or(100)).await,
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
    let tun = std::path::Path::new("/sys/class/net/sepehr0").exists();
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
    let mut s = Settings::load();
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
                s.windscribe_location = val(&mut i, "--ws-location")?
                    .parse()
                    .map_err(|_| anyhow!("bad location id"))?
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
            "--ws-dns" => s.windscribe_dns = val(&mut i, "--ws-dns")?,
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
            "--tun" => s.routing = Routing::Tun,
            "--proxy" => s.routing = Routing::Proxy,
            "--port" => {
                s.bridge_port = val(&mut i, "--port")?
                    .parse()
                    .map_err(|_| anyhow!("bad port"))?
            }
            "--no-system-proxy" => s.set_system_proxy = false,
            "--lan-share" => s.lan_share = true,
            "--lan-password" => s.lan_password = val(&mut i, "--lan-password")?,
            "--kill-switch" => s.kill_switch = true,
            "--anti-webrtc" => s.anti_webrtc = true,
            "--no-iran-bypass" => s.bypass_iran = false,
            "--block-ads" => s.block_ads = true,
            "--fragment" => s.fragment = true,
            "--ech" => {
                let next = args.get(i + 1).filter(|a| !a.starts_with("--")).cloned();
                if next.is_some() {
                    i += 1;
                }
                s.ech = Some(next.unwrap_or_else(|| "auto".into()));
            }
            "--split-uid" => s.split_bypass_uids.push(
                val(&mut i, "--split-uid")?
                    .parse()
                    .map_err(|_| anyhow!("bad uid"))?,
            ),
            "--split-cidr" => s.split_bypass_cidrs.push(val(&mut i, "--split-cidr")?),
            "--direct-domain" => s.split_direct_domains.push(val(&mut i, "--direct-domain")?),
            "--block-domain" => s.split_block_domains.push(val(&mut i, "--block-domain")?),
            "--ai-mode" => s.ai_mode = true,
            "--aether-defaults" => s.route_aether_defaults = true,
            "--aether-domain" => s.route_aether_domains.push(val(&mut i, "--aether-domain")?),
            "--clean-domain" => s.route_clean_domains.push(val(&mut i, "--clean-domain")?),
            "--dns" => s.dns_servers.push(val(&mut i, "--dns")?),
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

async fn connect(args: &[String]) -> Result<i32> {
    let (settings, detach, save) = parse_connect(args)?;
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
        return detach_and_wait(args).await;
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
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut last = String::new();
    let mut announced = false;
    loop {
        tokio::select! {
            _ = sigint.recv() => { println!("\ndisconnecting…"); let _ = cancel.send(true); break; }
            _ = sigterm.recv() => { let _ = cancel.send(true); break; }
            r = rx.changed() => {
                if r.is_err() { break; }
                let st = rx.borrow().clone();
                let d = describe(&st);
                if d != last { println!("{d}"); last = d; }
                if st.phase == Phase::Connected && !announced {
                    announced = true;
                    println!("local bridge (HTTP + SOCKS5): {}", st.bridge);
                    if st.system_proxy { println!("system proxy: enabled (restored automatically on disconnect)"); }
                    else if !st.tun { print!("{}", sysproxy::env_exports("127.0.0.1", settings.bridge_port, settings.bridge_port)); }
                    if st.tun { println!("TUN interface {} is up", sepehr_core::TUN_NAME); }
                }
                if st.phase == Phase::Idle && announced { break; }
                if st.phase == Phase::Error && !settings.auto_reconnect { break; }
            }
            _ = tokio::time::sleep(Duration::from_millis(500)), if session.is_finished() => break,
        }
    }
    session.stop().await;
    println!("disconnected");
    Ok(0)
}

async fn detach_and_wait(args: &[String]) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()?;
    let mut child_args: Vec<String> = vec!["connect".into()];
    child_args.extend(args.iter().filter(|a| *a != "--detach").cloned());
    paths::ensure_dir(&paths::data_dir())?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths::log_file())?;
    let log2 = log.try_clone()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&child_args)
        .stdin(std::process::Stdio::null())
        .stdout(log)
        .stderr(log2)
        .env("SEPEHR_LOG_STDERR", "1");
    // SAFETY: setsid between fork and exec is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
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
                    Phase::Error => return Ok(1),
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
                    println!(
                        "windscribe : {} — {} ({}) on UDP {}",
                        st.ws_location,
                        if st.ws_proto == "ikev2" {
                            "IKEv2"
                        } else {
                            "WireGuard"
                        },
                        st.ws_engine,
                        st.ws_port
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
    let m = mode.id();
    let r = control::request(json!({"cmd": "mode", "mode": m})).await?;
    if r["ok"] == true {
        println!("switching to {m} (live) - watch it with `sepehr status`");
        Ok(0)
    } else {
        bail!("{}", r["error"].as_str().unwrap_or("the session refused"))
    }
}

fn read_secret(prompt: &str, hide: bool) -> Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    let tty = std::io::stdin().is_terminal();
    if tty {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        if hide {
            let _ = std::process::Command::new("stty").arg("-echo").status();
        }
    }
    let mut line = String::new();
    let r = std::io::stdin().lock().read_line(&mut line);
    if tty && hide {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    r?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

async fn ws_api_for(via_aether: bool) -> sepehr_core::windscribe::Api {
    let bridge = sepehr_core::control::attached_status()
        .await
        .filter(|st| st.phase == Phase::Connected)
        .and_then(|st| st.bridge.parse::<std::net::SocketAddr>().ok());
    sepehr_core::windscribe::Api::for_bridge(via_aether, bridge)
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
                if let Some(q) = &q {
                    if !l.name.to_lowercase().contains(q)
                        && !l.country_code.to_lowercase().contains(q)
                    {
                        continue;
                    }
                }
                for d in l.datacenters.iter().filter(|d| d.status != 0) {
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
            let hash = match std::env::var("SEPEHR_WS_HASH") {
                Ok(h) if !h.is_empty() => h,
                _ => read_secret("Account hash: ", true)?,
            };
            ws_api_for(flag("--via-aether"))
                .await
                .login_hash(&hash)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            print_ws_status();
            Ok(0)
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
                    if a["invalid"].as_bool().unwrap_or(false) {
                        "  [session expired]"
                    } else if a["exhausted"].as_bool().unwrap_or(false) {
                        "  [no data left]"
                    } else {
                        ""
                    }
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

fn regions_cmd(filter: Option<&str>) {
    let f = filter.map(|s| s.to_ascii_lowercase());
    for (code, name, flag) in regions::all() {
        if let Some(f) = &f {
            if !code.to_ascii_lowercase().contains(f) && !name.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        println!(
            "{:<5}{} {}",
            if code.is_empty() { "auto" } else { code },
            flag,
            name
        );
    }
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

async fn logs(n: usize) -> Result<i32> {
    let v = control::request(json!({"cmd": "logs", "n": n})).await?;
    for l in v["logs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l.as_str())
    {
        println!("{l}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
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
}

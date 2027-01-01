# Architecture and decisions

## What was studied (QW-AI-Code/Aether_Desktop, core Aether 2.4.0)
`smart_plus/{brain,plan,scheduler,memory,network}.rs`, `readiness.rs`, `engine.rs`, `psiphon.rs`, `psiphon_health.rs`, `exit_regions.rs`,
`uplink.rs`, `uplink_policy.rs`, `smart_routes.rs`, `share.rs`, `procguard.rs`, `tun.rs`, `sysproxy.rs`, plus `assets/psiphon/server_entries.txt` and
`assets/routing/*`. The Aether 2.4.0 `help` output was used to pin the real flags (`--mark`, `--fragment*`, `--noize`, `--gool`, `--mim`, `--h2/--h3`, `--bind`, `--config`).

## What was kept, changed, dropped
| Reference (Windows) | Sepehr (Linux) |
|---|---|
| Smart planner / brain / memory | `plan.rs` (tactics, planner, brain, scoring) + `memory.rs` (per-network). Same verdicts and rules; race uses **two lanes on `aether-race.toml`** (separate from the session `aether.toml`, avoiding Cloudflare's `connect-ip status 400`). A lane that is merely slower never counts as a failure. |
| Readiness gate | `signals.rs` + `engine::wait_ready`: needs `socks5 server listening on` **and** a real SOCKS5 greeting; stops instantly when the process exits. Open port ≠ ready. |
| Connection self-test | Smart Connection Gate (`engine::connection_gate`): HTTP 204 + HTTPS `cdn-cgi/trace` through the output port before announcing "connected". |
| `psiphon.rs`, `psiphon_health.rs` | `psiphon.rs`: `UpstreamProxyUrl socks5://127.0.0.1:1819` always, never `-listenInterface`, port from `ListeningSocksProxyPort`, config **outside** the datastore dir, region fallback = drop the `EgressRegion` key + fresh datastore, `PsiphonHealth` (REP 0x02 burst → rotate **only** stage 2 with `DisableReplay` + affinity grace 0, grace window so a rotation is not death). |
| `exit_regions.rs` | `regions.rs`, same 56 entries, `normalize` is the only gate to the JSON. |
| `smart_routes.rs` | `routes.rs`: suffix `HashSet` for domains, merged IPv4 ranges + binary search; applied in the bridge, in front of Psiphon. |
| `uplink*.rs` | `uplink.rs`: RTT-vs-baseline AIMD controller; the bridge's upload copy loops obey its rate. |
| `share.rs` (HTTP+SOCKS bridge, LAN share) | `bridge.rs`: one port, first byte `0x05` ⇒ SOCKS5 else HTTP; LAN share only with a password, LAN guests cannot reach private ranges. |
| `procguard.rs` (Job objects) | `procguard.rs`: `PR_SET_PDEATHSIG(SIGKILL)` + own process group, `/proc/net/tcp*` → inode → `/proc/<pid>/fd` → `/proc/<pid>/exe` port reclaim that only kills our own executables. |
| WinINET proxy | `sysproxy.rs`: gsettings / kwriteconfig5/6 + env exports; backup file written first, `recover()` on every start. |
| Wintun | `sepehr-helper` + hev-socks5-tunnel. |
| Tor, Xray/V2Ray/Napsternet, AI chat, Windows installer, GeoIP, Zero Trust | **dropped** |

## Process model
```
sepehr / sepehr-desktop (user)            sepehr-helper (root, CAP_NET_ADMIN/NET_RAW, Unix socket)
  Session ── aether :1819  (--mark 0xff in TUN mode)       ◄── JSON lines, SO_PEERCRED auth, connection = lease
         ├── psiphon :dyn (chain)                            Up: hev-socks5-tunnel, ip rule/route, resolvectl|resolv.conf, nft
         ├── bridge  :18180 (HTTP+SOCKS5, routes, uplink)    Down / lease closed / crash: everything is undone
         └── shim    :18181 (TUN + chain only)
```
The GUI/CLI never run as root. The helper validates every argument (no shell), locates `hev-socks5-tunnel` only in root-owned directories,
and refuses any non-loopback relay.

## TUN details
* `ip rule add priority 100 fwmark 0xff lookup main` — Aether (run with `--mark 0xff`) bypasses the TUN, so no loop. `--mark` needs CAP_NET_ADMIN: packages
  `setcap cap_net_admin+ep` Aether; otherwise the helper grants it to a user-owned copy.
* Policy: split-tunnel uids (priority 95) and packets marked `0xfe` (priority 90) → main; everything else → table 7777 → `sepehr0`.
  LAN/Iran/split CIDRs are **not** `ip rule`s any more: one nftables `interval` set (`table ip sepehr_rt`, `type route hook output`, kernel O(log N)) sets `meta mark 0xfe`
  on matching packets (engine sockets with mark 0xff are never touched). The same table holds a timeout set filled by the shim from DNS answers of Iranian domains
  (**DNS-aware bypass**, acknowledged before the answer reaches the app) and a `meta skgid <sepehr>` rule behind `sepehr bypass <cmd>`.
* `rp_filter`: `sepehr0` gets `rp_filter=0`; if `all.rp_filter=1` it is loosened to 2 while the tunnel is up (the effective value is the max) and restored on teardown/crash cleanup.
* DNS without systemd-resolved: `/etc/resolv.conf` is replaced, a NetworkManager runtime drop-in (`rc-manager=unmanaged`) is installed and a guard thread re-asserts the file if something rewrites it.
* **Psiphon + TUN trap**: Psiphon only understands SOCKS `CONNECT`. hev sends all UDP (hence DNS) as `UDP ASSOCIATE`. The *shim* (`tunshim.rs`) answers it:
  UDP :53 → DNS-over-TCP **inside** Psiphon (no leak, small cache), `AAAA` → NODATA, ads → NXDOMAIN, UDP :443 dropped (plus an nft `reject` for an instant ICMP unreachable) so browsers fall back to TCP.
  IPv6 is rejected by nftables on the TUN path. The system resolver is pointed at 198.18.0.2 (in the TUN subnet) via `resolvectl`, with a `/etc/resolv.conf` fallback that is restored afterwards.
* Optional kill switch: dedicated nft table, allows only `lo`, `sepehr0`, mark 0xff, LAN and DHCP.
* **Kill switch between two tunnels** (`Request::Hold { permit, dns }`). On a reconnect the session keeps its helper connection and asks it to swap the kill switch for the *hold* rules in one nft transaction and then remove the tunnel. Out: `lo`, split-tunnelled users, Aether's mark, the `permit` addresses (bridge server, direct Windscribe API and node), LAN, DHCP. Port 53 is dropped (LAN router included) unless a name has to be resolved (bridge host name, Windscribe alone) or two attempts have failed. Windows uses a second dynamic WFP session that permits Sepehr's programs; Android keeps the `VpnService` interface open. `Up` lifts the hold, `Down` or a closed connection lifts everything.
  Limits: the rules are a lease, so they go when Sepehr or the helper exits or crashes, and when a session gives up (auto-reconnect off). On Linux, Psiphon's own sockets (a carrier of emergency mode) carry no mark and stay blocked during a reconnect; the other carriers work. Addresses are resolved while connecting: if the Windscribe API or a bridge host moves to new addresses during an outage, disconnect and connect again.
* **Bridge loopback port:** SOCKS5 username/password, random per session (`AETHER_UPSTREAM`, never argv).
* **Polkit fallback:** `pkexec sepehr-helper authorize` admits the authenticated user to the running helper until it restarts.
* Anti-WebRTC (proxy mode): STUN/TURN ports refused for the user.
* **Both modes** now route hev through the shim (0.1.0 skipped it for Aether-only, which left `198.18.0.2:53` unanswered — a system-wide DNS black hole).
  In Aether-only mode the shim answers DNS itself and relays every other UDP datagram, unchanged, to Aether's own SOCKS5 `UDP ASSOCIATE` (QUIC keeps working).

## v0.3.0 additions

**Live commands.** `Session` owns an `mpsc` command channel (`Command::SetMode`, `Command::Rotate`). `monitor()` selects over cancel, network events, commands and the 1 s tick.
Hot-add (`hot_add_psiphon`): start Psiphon on its own port (upstream `socks5://127.0.0.1:1819`) → move `egress` → run the connection gate (roll back on failure) →
`Shim::set_udp_upstream(None)` → helper `SetChain{chain:true}`. Hot-remove is the mirror image; Psiphon is stopped last so in-flight Aether flows are never cut.
One `Health` object is shared by the bridges and whichever Psiphon instance exists, so the bridges need no rebuild.
`SetChain` is atomic on the kernel side: `table inet sepehr` + `delete table inet sepehr` + the new table in one `nft -f` transaction.

**Helper lease.** `State.conns` counts authorised connections; `should_exit(once, conns, tun_active)` is the only exit rule of a `--once` helper. The pump's second connection is therefore harmless.
`monitor()` calls `Request::Status` every 3 s in TUN mode (`tun_health_verdict`).

**Single instance / background.** `tauri-plugin-single-instance` is the first plugin. The window is created at runtime (`WebviewWindowBuilder`, `windows: []` in `tauri.conf.json`);
`CloseRequested` is not prevented, so the WebView is destroyed, and `RunEvent::ExitRequested{code: None}` is prevented to keep the tray alive. `set_ui_visible(false)` lengthens the probe period.
`sysproxy::recover` runs only when `control::is_running_blocking()` is false.

**Updater.** `updater.rs`: `check()` → `parse_release()`; `download_and_install()` downloads `SHA256SUMS.txt` and the asset (HTTPS, GitHub hosts only, size caps), `verify_file()` must pass, then
`pkexec apt-get/dpkg` / `pkexec rpm -U` / `rename()` over `$APPIMAGE`. While connected the requests use `socks5h://<bridge>`.

**LAN QR.** `lan.rs`: `local_ip()` (UDP connect trick, no packet sent) + `qrcode` crate rendered to an inline SVG; no network involved.

**Routing settings.** `split_direct_domains` / `split_block_domains` feed `RouteIndex.user_direct/user_block`; `dns_servers` feed `Shim::build_with_resolvers`.

**CI.** `sepehr-helper print-nft [--chain] <name>` prints every generated ruleset; CI runs `nft -c -f` on each inside a fresh network namespace.

## Known limits (v0.3.0)
x86_64 only; the AppImage depends on the host WebKitGTK. Domain bypass in TUN mode trusts the shim's (tunnelled) DNS answer for Iranian domains, so
CDN addresses shared with foreign sites can become direct for 15 minutes. `sepehr bypass` in TUN mode needs `sg` and membership of the group `sepehr`.
`netwatch.rs` is event-driven where possible (`ip monitor`, logind `PrepareForSleep` via `gdbus`, which needs no root) with route + clock polling as the fallback.

## v0.4.0: Windscribe

```text
 windscribe (TUN)            you ── sepehrwg0 (kernel WireGuard, MTU 1420) ──────────────────────► Windscribe ► web
 windscribe (proxy/fallback) app ► bridge ► userspace WG (boringtun + smoltcp SOCKS5) ── UDP ────► Windscribe ► web
 aether_windscribe (TUN)     you ── sepehrwg0 (MTU 1280) ► 127.0.0.1 relay ─ SOCKS5 UDP ASSOCIATE ► Aether ► Windscribe ► web
 aether_windscribe (proxy)   app ► bridge ► userspace WG ► relay ─ SOCKS5 UDP ASSOCIATE ► Aether ► Windscribe ► web
```

Modules (all in `sepehr-core` unless noted):

| module | role |
| --- | --- |
| `windscribe.rs` | API client (login/2FA, session, locations, `WgConfigs`), session file `0600`, redaction |
| `wsmode.rs` | the Windscribe stage of a session: config fetch, kernel-vs-userspace choice, port search, `UpParams` for `sepehrwg0`, interface counters |
| `wgudp.rs` | local UDP relay; direct or SOCKS5 `UDP ASSOCIATE` through Aether; destination port is switchable; re-associates when Aether restarts its carrier |
| `wgstack.rs` | userspace WireGuard: `boringtun::Tunn` + `smoltcp` (IP medium) + SOCKS5 server; DNS inside the tunnel; handshake age for health |
| `session.rs` | `establish` (stage 1 optional, stage 2 = Psiphon or Windscribe), `hot_add/remove_windscribe`, `switch_kind` planner, kernel/userspace monitoring |
| `sepehr-helper` `tun.rs` | `up_wg` (`ip link add … type wireguard`, `wg setconf <if> /dev/stdin` fed through a root-owned pipe (no secret file, no argv; `/etc/wireguard` file fallback), table 7777, `sepehr_rt`, guard, `sepehr_ks`), `wg_endpoint`, handshake age in `Status` |

Decisions:
- **Kernel first.** With `--tun` the kernel carries the packets; the local bridge and the shim are not started at all
  for `windscribe`. The WireGuard socket carries fwmark 0xff, so it can never loop into the tunnel.
- **Fallback is automatic** when `wg` or the module is missing (`kernel_possible()` and the helper's “unavailable”
  error). In the userspace fallback TUN the hev TUN is used with the userspace engine as egress (chain-style: IPv6
  and QUIC are rejected) and the node's IP is excluded from the TUN (`keep_direct`) because no marked process exists.
- **Hot-switch** (`Aether ↔ Aether + Windscribe`) never touches stage 1. Proxy/userspace: the egress `RwLock` moves
  after the gate passes. Kernel: the helper replaces hev by `sepehrwg0` (and back); a failure restores the old TUN
  from `Live.tun_params`, and only if that fails the session reconnects (`SwitchFail.restart`).
- **Ports** are searched at session level (`search_ports`): the handshake is the success criterion; the kernel
  peer is moved with `wg set … endpoint`, the relay by `Relay::set_port`.
- Secrets: private/preshared keys only cross the root-only helper socket and reach `wg` through a pipe the helper creates
  (`wg setconf <if> /dev/stdin`, v0.4.3): never argv, never a file under `/run/sepehr` (Ubuntu's AppArmor profile for `wg`
  only lets it open files below `/etc/wireguard`; a root-owned pipe is allowed). Only if the pipe is also refused with
  `Permission denied` is a `0600` file used inside `/etc/wireguard` for one command and deleted at once. `wg`'s error text is
  scrubbed of both keys; `Debug`/log redaction hides them; the password is never stored.
- Other `wg` calls (`wg show <if> latest-handshakes`, `wg set <if> peer <pub> endpoint <ip:port>`) open no file at all —
  they only use netlink with `CAP_NET_ADMIN` and a public key — so the AppArmor profile does not affect them;
  `ip link add/del/set` and `modprobe` have no profile.

### Windscribe API contract (v0.4.2)

Taken from `Windscribe/wsnet` and `Windscribe/Desktop-App` (v2.26.x), then checked against the live API:
`Authorization: Bearer <session_auth_hash | 0>` on every call; `platform` (`linux_deb_x64`) and `app_version` in the
query (GET/DELETE) or the form (POST); empty values dropped; login = `AuthToken/login` → `secure_token` +
`secure_token_sig` → `POST /Session`. `time` + `client_auth_hash` + `session_auth_hash` parameters (wsnet <= 2.16.14)
remain only as an automatic retry when the API answers "Missing client authentication values".

**CAPTCHA (v0.4.2).** `AuthToken/login` is sent with `captcha_type=ascii` (what the official Linux CLI does) and the answer is
`{data: {token, captcha: {type: "ascii", ascii_art: <base64>, style}}}`; without the parameter the server returns a slider puzzle
(`{type: "image", background, slider, top}`, base64 PNGs). Both are supported: `windscribe::Challenge`. The solution goes into
`POST /Session` as `captcha_solution` (+ `captcha_trail[x|y][i]`, 3 decimals, last 50 points, for the slider) next to
`secure_token` / `secure_token_sig`. A wrong answer is `708 Invalid CAPTCHA solution` → `Api::login_solve` fetches a fresh challenge
(`LoginStep::Captcha { wrong: true }`). Flow: `login_begin` → (`Captcha` → user → `login_solve`)* → session. The GUI keeps the
credentials of a waiting login in memory only (`App::ws_pending`, dropped on success / failure / cancel; kept after a network error so
the answer can be re-sent); commands `ws_login`, `ws_login_captcha`, `ws_login_captcha_new`, `ws_login_cancel`. The text CAPTCHA is a
`<pre>`; the slider moves two elements with `transform` only (no filters, no animation loop). Images are validated as base64 in the
core before they reach the page (CSP `img-src data:`).

## Known limits (v0.4.0)
Windscribe was only exercised against fake nodes in CI (no account available while developing). Userspace WireGuard
carries TCP and in-tunnel DNS only. Kernel WireGuard needs `wireguard-tools` and the module.

## v0.5.0

**Bypass vs. tunnel resolver.** `bypass_elements()` = `bypass_cidrs − tunnel_internal(p)` (+ `keep_direct`); `tunnel_internal` = the
tunnel's resolver `/32` and, for Windscribe, `10.255.255.0/24`. The `route_out` chain starts with `ip daddr {internal} accept`, and
`route_batch` adds `ip rule priority 85 to <internal> lookup 7777` (priorities: 80 IKE server → main, 85 tunnel internal → table 7777,
90 bypass mark, 95 uid, 100 engine mark, 120 tunnel table).

**IKEv2** (`crates/helper/src/tun/ike.rs`): `ip link add sepehrike0 type xfrm dev lo if_id 1513`; `swanctl --load-all --file /dev/stdin`
(pipe; `0600` file in `/etc/swanctl/conf.d` only if refused); `swanctl --initiate`; the virtual IP from `--list-sas`; default route
`dev sepehrike0 src <vip> table 7777`; then the same nft/ip rules, DNS and kill switch as `sepehrwg0`. `Status.wg_handshake_age` is
`0`/`100000` for an established/dead IKE SA so the session's health check is shared. `wsproto.rs` decides (`resolve`, `pick`) and probes.

**Accounts** (`wsaccounts.rs`): vault + mirror of the active account into `windscribe.json` (`Stored::save` syncs), so older code paths
are unchanged. `wsmode::with_account_failover` wraps `wg_config` / `ike_config`; `monitor()` re-checks the quota every 5 minutes.

## v0.5.1

**IKEv2 load is proven, not assumed.** `swanctl --load-all` exits 0 when it loads nothing, so `ike::load_conf` never trusts the exit
status: `load_outcome` needs `loaded connection 'sepehr-ike'` in the output and `conn_registered` needs `swanctl --list-conns` to list
`sepehr-ike:` and `sepehr-child:`. Strategy 1 is the pipe (`--file /dev/stdin`), strategy 2 a `0600` file in `/etc/swanctl/conf.d` with
the trust anchors as `/etc/swanctl/x509ca/sepehr-N.pem` (readable under the Ubuntu/Debian AppArmor profile); both are removed right
after the load and by `cleanup`. `clean_swanctl_text` strips `plugin '…': failed to load` lines from the error shown to the user;
`missing_plugins` checks `swanctl --stats` for `eap-mschapv2`/`md4`. **Hashes:** `windscribe::normalize_account_hash` accepts the
official `authHash` (= `session_auth_hash`) as pasted (`Bearer …`, `authHash=…`, quotes) before `login_hash`.

## v0.5.4

**The raced Aether instance is the session.** `race()` returns `(Tactic, Engine)`: the winner keeps running on its race port
(`18191`/`18192`) and `establish` takes `stage1 = engine.addr()` for everything that used to assume `1819` (bridges, relay, Psiphon
upstream, `hot_add_*`). **Windscribe:** `wsmode::connect` fetches the WireGuard config only when WireGuard is (or may become) the
protocol; the last working port lives in `windscribe-wg-port` (`0600`) and leads `ordered_ports`; the Auto probe is
`wsproto::probe_wireguard_ports` over `probe_ports` (cached, first, 443, 80; max 3). **IKEv2:** `ike::write_cas` stamps `/run/sepehr/ca`
so the trust anchors are written once per bundle.

## v0.5.3

**One owner per `ip rule`.** The node rule (`PRIO_IKE_SERVER`) belongs to the connect phase of `up_ike`: it is added before
`swanctl --initiate` (after a best-effort delete of a stale copy) and `ike::ike_up_batches` guarantees that the later batch
(`route_batch_base`) does not repeat it. Teardown uses `route_batch(p, false)`, which includes the node rule, so `down`, `state.json`
and the error path still remove it. `missing_plugins` also demands `eap-identity`; `clean_swanctl_text` keeps head and tail of long
texts (`clip_keep_tail`).

## v0.5.2

**Plugin check follows the crypto, not a name.** `ike::missing_plugins` wants `eap-mschapv2` plus one MD4/DES provider out of
`md4`, `openssl`, `gcrypt`, `wolfssl`, `botan` (current distributions have no `md4` plugin; OpenSSL's legacy provider or libgcrypt does
the work). `ike::missing_plugins_error` names the package per distribution. The real Ubuntu `--stats` line is a unit test.

## Updater and IKEv2 setup (v0.5.6)

```text
GUI/CLI ── run_update ──► check ─► download (ProgressTracker, update-progress events) ─► SHA-256 ─► install
                                                                                            │
                         ┌───────────── Request::InstallUpdate {path,name,tag,proxy} ◄─────┤ (helper socket)
                         │   validate name/tag/newer ─► open_package (O_NOFOLLOW, owner, perms) ─► copy+hash into
                         │   /var/lib/sepehr/updates (root) ─► official SHA256SUMS.txt (helper fetches) ─► compare
                         │   ─► systemd-run --wait --pipe sh -c 'apt-get install … "$1"' sh <staged>
                         └── unavailable (no socket / not authorized / old helper / cannot verify / cannot run) ─► pkexec
```

* `Reporter` is a plain `Fn(UpdateEvent)`: the GUI turns it into the `update-progress` Tauri event, the CLI prints lines. Every
  failure becomes `Stage::Error`, so no front end stays on a half-finished step.
* The helper never trusts the client: see `crates/helper/src/update.rs` (the flow) and `updater::{validate_update_request,
  open_package, copy_and_hash, check_hash}` (the pure, tested rules). `REJECT_PREFIX` errors are final; the other prefixes
  (`not authorized`, `bad request`, `helper cannot verify: `, `helper cannot run: `) mean "use pkexec".
* `Request::InstallIke` has no parameters. `ikesetup::install_script(pm)` is constant text per package manager; the same text runs
  in the helper (through `systemd-run`) and in the `pkexec sh -c` fallback. `ikesetup::readiness()` reads the plugin files from
  disk because charon's VICI socket is root-only.


## Smart DNS routing on the kernel tunnels (v0.5.7)

```text
app ──DNS udp/tcp──► 198.18.0.2:53 ─(sepehr_dns: nat output, redirect)─► 127.0.0.1:18185  localdns::LocalResolver
app ──data─────────► kernel ─► sepehrwg0 / sepehrike0                         │ NXDOMAIN: ads, split_block, CNAME-cloaked trackers
                                                                              │ NODATA: AAAA, HTTPS/SVCB of direct names
                                                                              │ else UDP(+TCP on TC) to 10.255.255.x *inside the tunnel*
                                                                              ▼
                                      RouteIndex::direct_ips ─► bypass_tx ─► helper BypassAdd ─► nft @dyn_bypass4 (ack before the reply)
```

* Only Windscribe alone (`no_bridge`, i.e. `kernel && !use_aether`) uses it. `wsmode::local_dns_port(settings, tunnel_dns, via_aether)`
  decides, both for the helper parameters (`UpParams.dns_local`) and for `session::finish_establish`, so they cannot disagree.
  Hev modes keep the shim (`tunshim`), which now uses the same `direct_ips` rule.
* The helper (`tun::nft_dns_redirect`, table `ip sepehr_dns`, dropped by `teardown_system`) matches **only** `198.18.0.2`, port 53,
  UDP and TCP. The resolver talks to the tunnel's real resolver (never `198.18.0.2`: `validate` and `local_dns_port` refuse it), whose
  range stays routed into the tunnel (`tunnel_internal`) and out of every bypass set, and the existing DNS guard rejects any other port-53
  traffic leaving a non-tunnel interface: no loop, no leak for a non-direct name.
* `RouteIndex::direct_ips(host, cnames, ips)`: a direct *name* (Iranian list or `split_direct_domains`, also through a CNAME) donates all
  its addresses (Iranian site behind Cloudflare); any other name donates only the addresses inside `iran_cidr` (Iranian-hosted site on a
  foreign-looking domain). Blocked names never donate.
* `session::bypass_tx_wanted`: the dynamic set exists when `bypass_iran` **or** `split_direct_domains` is non-empty.
* `assets/routing/iran_domains.txt` / `iran_cidr.txt` were rebuilt (see the file headers for the sources); `routes.rs` tests pin what they must contain.
* Not covered: Aether + Windscribe on Kernel WireGuard still hands the system resolver to Windscribe (the hot switch Aether -> Aether + Windscribe
  would also need to start/stop the resolver live).


## Three-lane routing and AI Mode (v0.6.0)

```text
                          RouteIndex::judge_host(name) / judge_ip(addr)        Verdict
 blocked (ads, split_block) ─► Block                                           Block
 user rules  (split_direct / route_clean / route_aether, most specific wins)   Direct | Clean | Aether
 AI Mode     (ai_domains.txt)                                                  Clean
 Iran bypass (iran_domains / iran_cidr)                                        Direct
 daily       (daily_domains.txt, daily_cidr.txt; route_aether_defaults)        Aether
 nothing matched                                                               Proxy  (= the mode's default)
                                              │
                    RouteIndex::lane_for(verdict, has_aether)
                                              ▼
   Direct ─► connect straight         Aether ─► Aether's SOCKS5 (stage 1)      Clean ─► egress (Windscribe / Psiphon)
                                       (only with two engines, else = Clean;
                                        retries on Clean when Aether is unreachable)
```

* Two engines = `Mode::Chain` and `Mode::AetherWindscribe` (`routes::has_aether_lane`). `BridgeConfig.aether` is the shared
  `Arc<RwLock<Option<SocketAddr>>>` of the Aether lane: `Some(stage1)` with two engines, `None` with one. `session::sync_aether_lane`
  re-points it after every live switch; `Plan.aether_lane` hands the same object to every bridge and to the shim.
* `Settings::default_to_aether()` (AI Mode or Clean-IP domains on) makes unmatched traffic take the Aether lane with two engines; without
  it the v0.5.x default (everything through the second engine) stays. The category toggles never change the default on their own.
* **Proxy mode** sees names (SOCKS5h / CONNECT), so `judge_host` decides. **TUN mode** hands the bridge addresses, so the shim records the
  lane of each DNS answer (`RouteIndex::learn_answer` → `LaneMap`, 30 min, 50k entries) and `judge_ip` consults it; Clean-IP is never
  downgraded on a shared CDN address. With a smart default the shim resolves through Aether first (`Shim::dns_hops`).
* Kernel WireGuard cannot split lanes (it sends everything to Windscribe, no bridge on the path), so `wsmode::kernel_allowed(settings,
  via_aether)` is false whenever `smart_state` is `ThreeLane` next to Aether: the userspace engine behind the bridge and the hev TUN
  are used instead (connect and the Aether → Aether + Windscribe hot switch). Windscribe alone / IKEv2 keep the kernel path: one engine.
* The helper is untouched: it only ever sees the Direct lane (`bypass_cidrs`, `@dyn_bypass4`).
* The connection gate hosts are pinned to the clean egress so the exit IP shown is the clean one.
* Compatibility: all new settings are `serde(default)`; a v0.5.x file loads with every new feature off and behaves identically.


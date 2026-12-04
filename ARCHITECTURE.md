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
* Optional kill switch: dedicated nft table, allows only `lo`, `sepehr0`, mark 0xff, LAN and DHCP. Anti-WebRTC (proxy mode): STUN/TURN ports refused for the user.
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
`netwatch.rs` is event-driven where possible (`ip monitor`, logind `PrepareForSleep` via `busctl`) with route + clock polling as the fallback.


## Windscribe (0.4.0 work in progress)

```text
 login/status/locations  ──►  core::windscribe::Api ──direct──► api.windscribe.com
                                      └─(filtered)─► Aether SOCKS5 127.0.0.1:1819 ─► api.windscribe.com
 TUN, Windscribe direct  ──►  helper UpParams.wg ──► sepehrwg0 (kernel WireGuard, MTU 1420, fwmark 0xff)
                              table 7777 · sepehr_rt bypass · sepehr nft guard · sepehr_ks kill switch
```
Planned (not yet implemented): userspace WireGuard for proxy mode, WireGuard over Aether SOCKS5 UDP ASSOCIATE.

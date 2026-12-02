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
* Policy: LAN/Iran CIDRs and split-tunnel uids (priority 90/95) → main; everything else → table 7777 → `sepehr0`.
* **Psiphon + TUN trap**: Psiphon only understands SOCKS `CONNECT`. hev sends all UDP (hence DNS) as `UDP ASSOCIATE`. The *shim* (`tunshim.rs`) answers it:
  UDP :53 → DNS-over-TCP **inside** Psiphon (no leak, small cache), `AAAA` → NODATA, ads → NXDOMAIN, UDP :443 dropped (plus an nft `reject` for an instant ICMP unreachable) so browsers fall back to TCP.
  IPv6 is rejected by nftables on the TUN path. The system resolver is pointed at 198.18.0.2 (in the TUN subnet) via `resolvectl`, with a `/etc/resolv.conf` fallback that is restored afterwards.
* Optional kill switch: dedicated nft table, allows only `lo`, `sepehr0`, mark 0xff, LAN and DHCP. Anti-WebRTC (proxy mode): STUN/TURN ports refused for the user.
* In **Aether-only TUN** mode hev talks to Aether directly (it supports UDP); ad blocking at DNS level is a chain-mode feature.

## Known limits (v0.1.0)
x86_64 only; Iranian-domain bypass in TUN mode works by destination CIDR (domain bypass needs the proxy bridge); the AppImage depends on the host WebKitGTK.
Reconnect on network change / resume uses route + clock polling (`netwatch.rs`), not D-Bus.

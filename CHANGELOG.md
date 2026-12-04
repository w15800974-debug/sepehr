# Changelog

## Unreleased — work towards 0.4.0 (Windscribe)

This branch is **not a release**: the Windscribe connection engines are not finished (see "Still open").

### Fixed
- **`[hidden]` never won against `.btn { display:inline-flex }` / `.row { display:flex }`**, so `#btn-rotate`
  (even in Aether-only / disconnected) and `#row-ech`, `#row-lanpw` were always visible. `style.css` now has
  `[hidden] { display: none !important; }` and `check.js` fails if it is removed.
- Persian translations (`msgFa`) for `Aether could not establish a tunnel: abandoned early: UDP carrier silent`
  and for every Windscribe error (wrong password, 2FA needed / wrong, rate limit, disabled account, expired
  session, CAPTCHA, key limit, quota used up, network error, not logged in).

### Added
- `crates/core/src/windscribe.rs` — Windscribe account/API client in pure Rust, modelled on the open-source
  `Windscribe/Desktop-App` and `Windscribe/wsnet`: login with 2FA (errors 1340/1341), `SessionStatus`
  (free/Pro, `traffic_used`/`traffic_max`, reset date), logout, locations + nodes (free vs Pro data centres),
  `WgConfigs/init` + `WgConfigs/connect`, client-address derivation from `HashedCIDR`, key generation.
  Direct first, then through the local Aether SOCKS5 port when the network is filtered (`Route::Aether` for
  "log in via Aether"). Session file `~/.local/share/sepehr/windscribe.json` is written with mode 0600; the
  password is never stored; private keys / session hash are redacted from `Debug` and from `log::redact`.
- `sepehr windscribe login | logout | status | locations`.
- `sepehr-helper`: **Kernel WireGuard backend** for the TUN path (`UpParams.wg`): `sepehrwg0` (`ip link add … type
  wireguard`, `wg set` with key *files* in `/run/sepehr` (0600, deleted at once), `fwmark`), same table 7777,
  fwmark loop guard, `sepehr_rt` Iran/LAN bypass, IPv6/DNS guard and `sepehr_ks` kill switch as `sepehr0`.
  Needs `wireguard-tools` (`wg`). `print-nft --wg` + CI now validate every ruleset for `sepehrwg0` too.

### Still open (not implemented in this branch)
- `Mode::Windscribe` / `Mode::AetherWindscribe` in `sepehr-core`'s session (the helper backend above is not
  driven by a session yet), so there are no `--mode windscribe` flags and no tray / home-page selector.
- Userspace WireGuard (boringtun + TCP/IP stack) for system-proxy mode and as fallback without the kernel module.
- WireGuard over Aether's SOCKS5 UDP ASSOCIATE (MTU 1280) and the live Aether ↔ Aether + Windscribe switch.
- GUI: Windscribe account card, location tab, Tauri commands.
- Direct netlink instead of `wg`; `wireguard-tools` is not yet listed in the packages.
- The public Windscribe sources contain **no** alternate "CircumventCensorship" API domains (only
  `api.windscribe.com`); `Api::extra_domains` is the hook, the real fallback is Aether.
- The login endpoint may demand a CAPTCHA (the official app solves it in its UI); this is reported as such.
- None of the Windscribe endpoints were exercised against the live service (no account available).

## 0.3.0

### Fixed (bugs found in 0.2.0)
- **`sepehr-helper --once` (pkexec) killed a live TUN**: the DNS-bypass pump opens a second helper connection; when it closed, `exit(0)` took the whole helper down and left the TUN, nftables (and the kill switch) and `/etc/resolv.conf` behind. The helper now counts authorised connections and a `--once` helper exits only when no connection *and* no TUN owner remain (`should_exit`, unit-tested).
- **No single-instance lock**: launching the desktop entry again while the app sat in the tray opened a second instance whose `sysproxy::recover()` switched the live session's system proxy off. Single-instance (`tauri-plugin-single-instance`) now raises/rebuilds the first window, and `recover()` runs on start and on exit **only if no session (GUI or CLI, via the control socket) is alive**.
- **TUN health was never watched**: `monitor()` now polls the helper (`Status`, `relay_alive`) and reconnects (or fails clearly) when hev-socks5-tunnel or the helper lease dies, so the UI no longer says "connected" over a dead tunnel.
- **env box** now follows `bridge_port` live (`env_for` command); the copy button copies the new text.
- **Diagnostics:** the duplicated helper-socket check is gone; the "QUIC rejected" counter is hidden in Aether-only + TUN (QUIC is relayed through Aether there).

### Performance (CPU / GPU / RAM)
- **Closing the window destroys the WebView** (WebKitWebProcess + GPU compositor exit). Only the Rust backend and tray stay; *Show* (or launching again) rebuilds the window and re-attaches it to the live session.
- Removed `backdrop-filter` from all cards (flat translucent cards + hairline border + light shadow), `filter: drop-shadow` and the 60 fps `stroke-dashoffset` animation of the chain diagram, `background-attachment: fixed`, and the infinite `breathe` animation. The ring only spins while connecting/reconnecting.
- `visibilitychange`: when the window is hidden/minimised the poll and log timers stop and CSS animations pause.
- `#s-flag` is rebuilt only when the exit country changes (it was rebuilt every second); texts and sparklines are written only when the value changed.
- Tray loop reads settings from memory (no `settings.json` every second) and wakes every 3 s when no window exists.
- Latency probes (monitor and uplink controller) run every 25 s instead of 5 s when the window is hidden and the link is quiet.

### New
- **Live hot-switch Aether ↔ Aether + Psiphon** without dropping Aether (`SetChain` helper command, live egress, shim UDP relay on/off, QUIC reject rule on/off, rollback on failure). Home switch, tray menu, `sepehr mode aether|chain` and control socket.
- **Change server / IP** button, tray item and `sepehr rotate` (stage 2 only).
- **In-app updater** (Settings, `sepehr update [--install]`): GitHub Releases, install type detection, mandatory SHA-256 against `SHA256SUMS.txt`, `pkexec` or atomic AppImage replace, manual download link.
- **Home quick country chip** (flag + name, "Automatic") that opens the Regions tab.
- **LAN sharing card** with the real LAN IP, user, password, copy buttons and an offline SVG QR code.
- **Split tunnelling** by IP/CIDR/domain (direct or block) and **DNS server choice** (Cloudflare, Google, Quad9, AdGuard, custom).
- **Persian status and error messages**, and a **smart-memory reset** button (`memory.json`, optional WARP identity; `sepehr reset-memory [--warp]`).
- Persian name of the country code `IL` is shown as «فلسطین اشغالی» (the technical code is unchanged).
- CI validates every generated nftables ruleset with `nft -c` on a real kernel and runs the UI checks.

### Tests added
Hot-switch (shim UDP relay, `SetChain` nft batch, control-socket commands), updater (semver, SHA-256 vector, mismatch/unlisted refusal, asset choice, URL trust), `--once` exit rule, TUN health verdict, LAN QR, UI checks (`apps/desktop/ui/check.js`).

## 0.2.0

### Fixed (critical)
- **DNS black hole in Aether-only + TUN**: hev-socks5-tunnel talked straight to Aether, so the virtual resolver `198.18.0.2` was never answered and system DNS died. The shim is now in the path in both modes (DNS answered locally, other UDP relayed to Aether's UDP ASSOCIATE). Unit tests included.
- **.deb/.rpm/install.sh**: `sepehr-helper.socket` is now enabled and started, the installing user (`$SUDO_USER`, `$PKEXEC_UID`, or the only logged-in user) is added to the group `sepehr`, with a clear message.
- **Thousands of `ip rule`s for the Iran bypass** replaced by one nftables `interval` set that marks packets (`table ip sepehr_rt`, `route` hook, merged non-overlapping CIDRs). Bypassed traffic now also survives the kill switch.
- **rp_filter**: `sepehr0` gets `rp_filter=0` and `all.rp_filter` 1→2 while connected, restored on teardown and crash cleanup.

### Fixed (audit)
- Helper lifted the anti-WebRTC block whenever *any* client disconnected; now only its owner can.
- The shim port (18181) is reclaimed from stale processes of ours after a crash.
- Aether-only TUN now counts traffic (bridge stats) like the other modes.

### New
- Tabbed UI (Home, Regions, Settings, Diagnostics): glow-ring connect button, animated chain diagram, status card with sparklines, tunshim counters, 56 regions with SVG flags + favourites + Persian/English search, modern toggle switches, collapsible advanced settings, dark/light theme, Persian (RTL)/English, bundled Vazirmatn font, SVG icons, live coloured log with filter and a sanitised report copy.
- One-click health check: DNS leak, virtual resolver, ping/jitter/packet loss, WebRTC, helper access, helper socket and setcap.
- System tray: icon colour follows the state (idle/connecting/connected/error), menu with show, connect/disconnect, mode switch and quit. Closing the window minimises to the tray without disconnecting.
- GUI attaches to a session owned by the CLI (live status, disconnect, logs).
- DNS-aware Iran bypass in TUN mode (shim → nft dynamic set).
- NetworkManager hardening when systemd-resolved is off (runtime drop-in + guard).
- `netwatch`: rtnetlink via `ip monitor` and logind `PrepareForSleep` via `busctl`, polling as fallback.
- Tauri CSP: `default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:` (+ `font-src 'self'`, IPC `connect-src`).
- `sepehr bypass <command>`: run one program outside the tunnel.
- Settings: `favorites`, `theme`.

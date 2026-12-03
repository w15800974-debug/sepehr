# Changelog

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

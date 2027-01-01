# Changelog

## v0.14.0 — 2027-01-01 — "Lapis & Turquoise" redesign, faster connects and audit fixes

### New look (Linux, Windows and Android)
* A completely new identity: a lapis night sky with indigo-violet actions, turquoise for "connected" and saffron for transitions, in a matching dark and light theme.
* The Connect screen is built around one large orbital button with an astrolabe ring: a comet turns only while connecting or disconnecting, and the ring turns turquoise once connected.
* Desktop: a slim floating navigation rail, connection modes as icon tiles beside the button, and rounded cards for the exit passport, AI Mode, live path, lanes and speeds.
* Android: a floating touch dock, a larger connect button and 2×2 mode tiles.
* New app icon, tray icons, Android adaptive icon and quick-settings tile: an orbital "S" with a saffron star.
* Persian (RTL, bundled Vazirmatn) and English (LTR) checked on both platforms. Everything stays offline.

### Performance: connect and reconnect
* When the tactic this network already proved is ready first, the race no longer waits 2.5–3.5 s for the other lane. If that lane then fails the connection gate, the stopped rival gets its turn.
* A single ready lane goes straight to the connection gate (10 s) instead of first running the quality probes and the 400 KB test download, which only serve to order two lanes.
* The connection gate runs its HTTP and HTTPS probes at the same time (both must still pass), saving one round trip through the tunnel.
* Engine readiness, race and Psiphon polling intervals are shorter.
* Windows TUN: address, MTU and metric are set with the IP Helper API instead of three `netsh.exe` runs (`netsh` remains the fallback).

### Performance: throughput and latency
* Userspace WireGuard / IKEv2: the first 64 connections get a 1 MiB receive and 256 KiB send window (was 256 / 128 KiB). In a local benchmark with a 200 ms round trip one download went from 9 to 36 Mbit/s. The per-connection queues are now 32 chunks instead of 256, and more out-of-order segments are kept after a loss.
* Windows TUN: Nagle's algorithm is off, so the tail of a response no longer waits for Windows' delayed ACK (up to 200 ms).

### Performance: DNS
* TUN DNS reuses its connections to the resolvers (one tunnel round trip per lookup instead of two).
* A resolver or hop that is silent for 900 ms is overtaken by the next one, instead of waiting for its timeouts. With two engines a slow lookup can therefore also go through the second one.
* An expired answer is served at once (TTL 30 s, for at most 10 minutes) while it is fetched again; negative answers are never served stale.
* Kernel tunnel resolver: a lost query is sent again after 0.7 s instead of 1.5 s.

### Fixed (Windows audit)
* After a shutdown or logoff while connected, the system proxy stayed pointed at the dead local port ("no internet") until Sepehr was opened again; it is now restored at the next logon. Closing the CLI console window restores it too.
* Resume from sleep / hibernation was never detected, so the tunnel was not rebuilt after waking up.
* TUN without the kill switch asked for UAC again on every automatic reconnect; the helper is now reused.
* Kill switch: the addresses permitted during a reconnect were silently ignored, and a failed hold could make the next one fail too.
* TUN: fragmented UDP datagrams were forwarded corrupted; LAN discovery (multicast / broadcast) was sent to the proxy; new UDP flows were dropped once 256 were open.
* TUN: disconnecting no longer deletes routes that existed before Sepehr; bypass routes are journaled before they are added.
* A stale `ctl.json` whose port another program took over made Sepehr think a session was running.
* LAN sharing showed the tunnel address instead of the machine's LAN address in TUN mode.
* `sepehr.exe` no longer echoes typed passwords.
* The WebView2 check in diagnostics no longer passes after the runtime was uninstalled.

### Security (Windows audit)
* The helper's named pipe is limited to the launching user, SYSTEM and Administrators, refuses remote clients and name squatting, and no longer falls back to the default ACL.
* The TUN route journal moved from `%ProgramData%` (which any local user could pre-create and control) to `HKLM`.
* The elevated helper only reads (and deletes) its own launch files, bounds input from an unauthenticated client, validates values passed to `netsh` and runs it from System32.
* Only the `sepehr-helper.exe` next to the app is elevated, never one found through `PATH`.
* The installer calls `taskkill.exe` by its System32 path (a planted copy in the download folder would have run elevated) and validates the version string.

### Fixed (Android audit)
* A stop that reached hev-socks5-tunnel while it was not running made the next tunnel exit at once.
* Network handling follows only the network that carries traffic; with Wi-Fi and mobile data both up the tunnel no longer reconnects repeatedly. A network switch is no longer lost to the debounce.
* The per-network tactic memory uses a stable network name, so it is reused after rejoining a network.
* Races between stop, revoke, restart and a new start could orphan a session, leave the relay running or stop the new session.
* Disconnect is no longer queued behind slow commands; settings are saved in order.
* Quick Settings tile follows the connection while the panel is open, and a tap during startup stops it.
* Always-on / lockdown warnings work on Android 12+.
* The ongoing notification can no longer be re-posted after disconnect; tile and notification texts follow the in-app language.
* The native library unwinds on panic, so a panic no longer kills the whole app.

### Security (Android audit)
* App data is excluded from device-to-device transfer.
* The WebView loads bundled assets only (CSP, network requests refused); copied passwords and hashes are marked sensitive.
* Signing out of Windscribe drops a pending CAPTCHA login or sign-up.
* The native build fails if a library is not 16 KB page aligned.

### Fixed (shared core audit, second pass)
* A connect that failed at the connection check left the uplink controller spinning on a CPU core.
* IKEv2 one-click install (apt) reported success when both the install and `apt-get update` failed.
* Account vault: a damaged file is moved aside instead of overwritten; logout, save and "session expired" are atomic; logging in with a full vault no longer leaves the previous account active.
* Bridge: an IP address sent as a SOCKS5 domain name follows the IP rules and the LAN guard; stopping the bridge closes its open connections.
* Windows: a PAC script (`AutoConfigURL`) no longer overrides the system proxy (restored on disconnect).
* A damaged `settings.json` can no longer put a password into the log through the parser's message.
* Persian status text shows the translated exit country (IL: «فلسطین اشغالی»); the English name of IL is "Occupied Palestine".

### Security (shared core audit)
* **Kill switch stays up while reconnecting** (crash, network change, sleep, mode change, live switch). Before, the rules were removed until the new tunnel was up. The helper now holds traffic (`Hold`): only loopback, the LAN, DHCP, Aether's marked sockets / Sepehr's programs and the reconnect's own destinations get out. Android keeps the VPN interface open and replaces it without a gap.
* The upstream bridge's loopback port requires a random per-session login, passed to Aether through the environment.
* Users outside the `sepehr` group get a Polkit prompt instead of "not authorized".
* `connect --detach` no longer puts the LAN share password on the command line.
* Windscribe: a late API answer can no longer restore a logged-out account or clear the newly selected one.
* Updater: a URL with userinfo can no longer pose as GitHub. Logs: quoted secrets with spaces are hidden whole.

### Fixed (shared core audit)
* Userspace WireGuard: an expired session was reported as "no handshake yet", so a dead tunnel stayed "connected".
* Engine output with invalid UTF-8 no longer closes the engine's pipe.
* Disconnect interrupts a running mode switch or Psiphon rotation.
* Windows: a UDP reset no longer ends the TUN's UDP/DNS relay.
* A failed CLI session exits with status 1.

### Added
* **Serverless emergency mode** (desktop, Android, `--emergency`): MASQUE H2/H3, `--handshake-via` through Psiphon, gool over NAT64, mim, thorough scan, `gfw` noise and patient timeouts; raw WireGuard is left out. In Aether-only proxy mode (and on Android) Psiphon alone is the last resort. Off by default.
* **Upstream bridge server** with fallback list: built-in SSH tunnel (password login, host key pinned on first use), SOCKS5 and HTTP(S) proxies. TCP only; UDP ASSOCIATE is refused so nothing leaks around the bridge. Passwords are redacted from logs and reports.

### Changed
* Engines: Aether 2.5.0 (its `--gool` now leaves through a public NAT64 abroad by default) and psiphon-tunnel-core `2956a96b` (QUIC noise profiles).

### Fixed
* Connecting no longer waits up to 12 s on a filtered Windscribe API when a usable cache exists; while connected, signed-in API calls go through the tunnel only.
* Kernel WireGuard / IKEv2: the connection gate no longer depends on the just re-pointed system resolver.
* The "IKEv2 needs TUN" warning is logged once.

### Fixed (Linux and shared core audit)
* Helper: SIGTERM/SIGINT were ignored until another client connected (`accept` retries on `EINTR`), so stopping the service ended in SIGKILL.
* Helper: a second instance can no longer take over the socket and clean up the live tunnel.
* Helper: the `/etc/resolv.conf` backup survives a reboot (`/var/lib/sepehr`), and a failed backup aborts the DNS change.
* Helper: teardown commands (`nft`, `ip`, `nmcli`, `systemctl`, `resolvectl`) have timeouts.
* Resume from sleep is detected without root (`gdbus` instead of `busctl monitor`) and reconnects once.
* TUN with a packaged Aether no longer depends on `getcap` being in `PATH`; an updated engine of the same size replaces the old user copy.
* Upstream bridge: a slow destination no longer switches servers or drops the SSH session; a server that forbids forwarding is skipped; HTTP `CONNECT` rejects names with control characters; SSH login and channel open have their own timeouts.
* System proxy: the user's original settings are kept when an earlier backup could not be restored; restored as well when a stuck session has to be aborted.
* IPC: a request cut short by a caller's timeout can no longer hand its late answer to the next one; IKEv2 bring-up gets enough time.
* Local bridge, DNS resolver and control socket no longer spin when `accept` fails; the control client times out.
* Closing the terminal or pipe of `sepehr connect` no longer aborts it before the system proxy is restored.
* pkexec helper: its stderr is read for as long as it runs (after 64 KiB the closed pipe could kill the TUN relay), and logging to a closed stderr can no longer abort it.
* Desktop: programs started through "bypass" are reaped; the tray AI Mode toggle is serialised with connect.
* A newly created hashed Windscribe account is no longer logged unmasked.

## 0.13.1 — Windows TUN fixes and cross-platform stability audit

### Fixed (all platforms)
* Userspace WireGuard/IKEv2 stack: a download that lasted more than 30 s after the application closed its sending side was cut off.
* Userspace WireGuard/IKEv2 stack: connections reset by the server with unread data were never freed and could fill all 384 slots.
* Auto-reconnect no longer sits out its back-off (up to 60 s) after the network returns or the device wakes up.

### Fixed (Android)
* The VPN no longer dies when the system reclaims the WebView renderer in the background.
* A lost quit signal could leave `hev-socks5-tunnel` running after a cancel or revoke, so the next connection failed.
* Losing every network and getting one back now triggers a reconnect.
* The universal APK had a lower `versionCode` than the 0.13.0 per-ABI APKs, so switching to it was refused as a downgrade.
* The in-app updater no longer offers the x86_64 APK to 32-bit x86 devices.

### Fixed (Linux)
* System proxy mode: logging out, shutting down or closing the terminal left the desktop proxy pointing at a dead port.

### Fixed (Windows)
* **Full-tunnel mode stopped with a Windows error dialog on PCs without the VC++ Redistributable.** Only the desktop app had the C runtime linked statically; `sepehr-helper.exe`, `sepehr.exe` and `aether.exe` needed `VCRUNTIME140.dll`. All binaries now link it statically and packaging refuses one that does not.
* A helper that cannot start (UAC refused, blocked by antivirus, early exit) is reported inside the app instead of a system dialog followed by a 60 s wait.
* **Reconnect loop right after the tunnel came up**: the physical route was looked up with a route query that answered with our own adapter.
* A tunnel whose capture routes cannot be installed now fails instead of showing "connected"; a dead helper or relay is detected while connected.
* TUN relay: event driven (throughput was limited by the Windows timer), TCP half-close, failed UDP flows are rebuilt, reader thread joined before the adapter is closed.
* Kill switch: addresses added to the bypass list at run time are now permitted by the firewall too.
* Aether and Psiphon no longer stay behind (holding their ports) after the app crashes or is killed.
* The updater never started the installer (it needs elevation) and just closed the app; the portable ZIP is now selected correctly for paths with spaces.
* Installer and uninstaller stop the helper and engines and restore the system proxy.

### Security (Windows)
* The elevated helper loads `wintun.dll` only from its own directory and exits if no client connects.

### Build
* Manual runs of the release workflow build packages with the version from `Cargo.toml`.

## 0.13.0 — Native Windows 10/11 (x64) Support & Linux IKEv2 Polish

### Fixed — Linux Windscribe IKEv2 Real-Log Issues
* **Eliminated 10 s `gate attempt 1` timeout on Linux IKEv2 (`crates/core/src/session.rs`, `engine.rs`, `localdns.rs`)**:
  * Fixed a singleflight race in `LocalResolver::answer()` that could drop the leader sender between lock acquisitions and return spurious `SERVFAIL` on concurrent queries, and tightened the first upstream DNS attempt timeout (`1.5 s` before `2.5 s` retry).
  * Replaced the cached global client inside `engine::connection_gate_direct()` with a fresh non-pooled client so sockets from a previous interface/tunnel are never reused.
  * Added a short silent dataplane readiness probe (`engine::wait_kernel_dataplane(8s)`) and parallel local DNS warm-up (`cp.cloudflare.com` and `www.cloudflare.com`) before running the connection gate after kernel tunnel bring-up, plus `Plan.local_dns_active` tracking when `localdns` starts early before `Request::Up`. Reduced post-attempt-0 retry pause from `2 s` to `500 ms`.
* **Eliminated duplicate warning and wasted retry on disabled Windscribe accounts (`crates/core/src/wsmode.rs`, `wsaccounts.rs`)**:
  * Introduced `AccountFailoverError` so typed `WsError` causes stay accessible through `anyhow::Error::chain()`, updated `is_account_limit()` and `should_fallback_to_aether()` to inspect the full error chain, and added `wsaccounts::switch_to_next_from()` to return immediately when no other account exists (skipping redundant `refresh_all()`).
  * `with_account_failover()` now stops immediately with a single clear message when no alternative account has data left, and `connect_with_api_aether()` no longer falls back from IKEv2 to WireGuard when the failure is a disabled/quota account error.

### Added — Full Native Windows 10/11 (x64) Support
* **All 4 connection modes & 3-lane smart routing on Windows**: `Aether`, `Aether + Psiphon`, `Windscribe` (pure-Rust WireGuard + pure-Rust IKEv2 — no `wireguard-tools`, strongSwan, or `hev-socks5-tunnel` needed), and `Aether + Windscribe`, with Smart 3-Lane Routing, AI Mode, Iran bypass, and DNS-level ad blocking.
* **System Proxy (no admin) & Crash-Safe Wintun TUN (`crates/core/src/sysproxy.rs`, `winnet.rs`, `crates/helper/src/win_*.rs`)**:
  * System proxy edits `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` with full backup/restore and WinINet refresh notifications (`InternetSetOptionW`).
  * Privileged helper `sepehr-helper.exe` launches on demand via UAC (`runas`) over a token-authenticated Named Pipe with parent-PID watchdog, dynamically loads official signed `wintun.dll` `0.14.1` (SHA-256 verified), runs a pure-Rust `smoltcp` L3-to-SOCKS5 relay to `tunshim`, installs journaled IP Helper routes (cleaned by `sepehr-helper.exe cleanup`), and arms a `FWPM_SESSION_FLAG_DYNAMIC` Windows Filtering Platform session that the kernel automatically removes on exit, crash, or power loss.
* **Windows Desktop UI, Tray & Packaging (`apps/desktop/`, `scripts/build-engines-win.ps1`, `scripts/package-win.ps1`)**:
  * Preserves the Celestial Gold dark/light design system, Persian RTL / English LTR (`FA_COUNTRIES.IL = "فلسطین اشغالی"`), smart tray icon, and SHA-256-verified updater (`Sepehr-<v>-windows-x64-setup.exe` NSIS installer + `sepehr-<v>-windows-x64-portable.zip`).
  * Added Windows icon (`icon.ico`), WebView2/Wintun diagnostics, Windows physical-interface polling watcher (`netwatch.rs`), loopback token-authenticated control IPC (`control.rs`), and Windows-safe `procguard.rs` process groups.
* **Unified CI & Multi-Platform Release (`ci.yml`, `release.yml`, `docs/`)**:
  * Added `windows-latest` CI and release jobs alongside Linux and Android, producing one unified `SHA256SUMS.txt` covering Linux (`.AppImage`, `.deb`, `.rpm`, `.tar.gz`), Windows (`-setup.exe`, `-portable.zip`), 4 signed Android APKs, and `THIRD_PARTY_NOTICES.md`.
  * Updated the `docs/` download hub for Windows 10/11 (x64) alongside Linux and Android.
  * Bumped Android version to `0.13.0` (`baseVersionCode = 1300`).

## 0.12.0 — Celestial Gold UI/UX Redesign (Linux Desktop & Android)

### Redesigned from Scratch — Unified **Celestial Gold** Design System
* **Signature Dual Themes across both platforms**: Warm deep charcoal-obsidian (`#0A0D14` / `#111621`) paired with brushed brass-gold (`#E5B85B`), serene turquoise connected status (`#2DD4BF`), deep cobalt secondary (`#3B6EF5` / `#6E98FF`), balanced amber transitions (`#F59E42`), and coral errors/blocks (`#F26D7D`) — plus a high-contrast **Warm Ivory & Antique Bronze** light theme (`#F6F3EC` / `#FFFEFB` / `#9A6B16` / `#0D7A6E`).
* **Coordinated App & Tray Icons (`scripts/gen-tray-icons.py`, `apps/desktop/src-tauri/icons/`, `apps/android/app/src/main/res/`)**: Regenerated supersampled desktop app icons (`icon.png`, `128x128.png`, `32x32.png`), all four system tray icons (`tray-{idle,connecting,connected,error}.png`), Android adaptive launcher drawables (`ic_launcher_background.xml`, `ic_launcher_foreground.xml`), and matched Android cold-start/system bar colors (`styles.xml`, `MainActivity.kt`).
* **Unified Navigation & Bilingual Naming**: Aligned all five primary tabs across Linux Desktop and Android (**اتصال / سرورها / مسیریابی / تنظیمات / عیب‌یابی** in RTL Persian, **Connect / Servers / Routing / Settings / Diagnostics (Diag)** in LTR English) while preserving `FA_COUNTRIES.IL = "فلسطین اشغالی"` in both Psiphon and Windscribe lists.
* **Linux Desktop Workstation (`apps/desktop/ui/`)**:
  * Redesigned the side rail (`224px`, collapsing to a bottom dock below `780px`) with a live tunnel status mini-card (`#rail-status`) displaying phase, mode, routing scope, and exit country flag across every tab.
  * Streamlined single-row header with active view title (`#topbar-view-title`), status pill, and quick theme/language switchers.
  * Rebalanced the 12-column Home grid (`7+5` starting at `900px`) so `Connected` and `Disconnect` stay side-by-side at default `960×740` and the full mission-control cockpit (Hero, Exit Passport, AI Mode, Topology, 3-Lane Matrix, Ping/Download/Upload sparklines) fits comfortably above the fold at `1280×800`.
  * Added crisp geometric `#i-home` shield-check icon, `accent-color` theme styling on checkboxes, clean RTL Bidi load pill formatting (`بار 24٪`), and zero-overhead GPU-light styling (zero `backdrop-filter`, `drop-shadow()`, `background-attachment: fixed`, `stroke-dashoffset`, or native `<select>`).
* **Android Mobile Experience (`apps/android/app/src/main/assets/ui/`)**:
  * Thumb-first centered circular **Celestial Gold** power orb framed by a horizon arc, compact 2×2 architecture mode cards, crisp AI Mode strip, zero-overflow packet path rail, and hidden scrollbar matching real WebView behavior.
  * Split `#view-routing` into three sticky pill sub-tabs (**هوشمند / قوانین / برنامه‌ها** | **Smart / Rules / Apps**) with a spacious 2×2 rule destination grid, full-width app search bar, and unrestricted per-app list without nested scroll traps.
  * Separated Windscribe Transport into its own card below the account card (keeping the quick login card lean when logged out), added mirrored Appearance controls (`#seg-theme`, `#seg-lang`), fixed single-row saved-account action buttons on `360px` screens, synchronized `#btn-connect` `aria-label` across languages, and used proper Unicode arrows (`←` / `→`).
  * Updated Android version to `0.12.0` (`baseVersionCode = 1200`).

### Preserved & Verified
* Zero behavioral changes to the Rust core (`crates/core`, `crates/helper`, `crates/cli`, `crates/sepehr-android`) — 100% of connection modes, Windscribe multi-account/CAPTCHA/IKEv2/WireGuard, Smart 3-Lane Routing, Split Tunneling (`include`/`exclude`), diagnostics, logs, LAN sharing, and in-app updater contracts remain intact.
* Updated both `apps/desktop/ui/check.js` and `apps/android/app/src/main/assets/ui/check.js` with Celestial Gold token, rail/sub-tab, version, and scroll-trap guards; visually verified across `1280×800`, `960×740`, `520×840`, `390×844`, and `360×780` in both themes and languages with zero console errors or horizontal overflow.

## 0.11.1 — Android Pure-Rust IKEv2 `IKE_AUTH` Compatibility Fix

### Fixed — Pure-Rust Userspace IKEv2 (`crates/core/src/ikestack.rs`, `ikecrypto.rs`)
* **Matched strongSwan `IDi` / `IDr` encoding in `IKE_AUTH` Msg 1 (commit `5c4caef`)**:
  * Replaced unconditional `ID_RFC822_ADDR` (type `3`) with `build_id_for_peer()` matching strongSwan's `identification_create_from_string()`: `ID_IPV4_ADDR` (`1`) for IPv4 literals, `ID_RFC822_ADDR` (`3`) only when `@` is present, and `ID_FQDN` (`2`) for plain Windscribe usernames and server hostnames.
  * Added `PL_IDR` (`IDr`) to `IKE_AUTH` Msg 1 carrying `cfg.remote_id` (matching Linux `swanctl.conf` `remote { id = <node.host> }`) so Windscribe strongSwan responders select the matching peer configuration/certificate instead of rejecting with `NOTIFY_AUTHENTICATION_FAILED`.
* **Actionable stage-by-stage `IKE_AUTH` diagnostics (zero secrets logged)**:
  * Logs `IKE_SA_INIT ok (enc, prf, dh, port, nat_t, cookie)`, `IKE_AUTH msg1 sent (idi_type, idr_type, remote_id, port)`, structural payload summaries (`describe_payloads`), `IKE_AUTH server verified`, and EAP step transitions without ever logging usernames, passwords, nonces, keys, or MSK.
  * Updated `check_auth_notifies_at(stage, ...)` to extract sanitized `EAP_FAILURE` / `MSCHAPV2_FAILURE` details before generic `NOTIFY_AUTHENTICATION_FAILED`, and to report the exact exchange stage (`IKE_AUTH msg1`, `after EAP-Identity`, `after EAP-MSCHAPv2 Response`, `after MSCHAPv2 Success Ack`, `final MSK AUTH`).
* **Strengthened tests**: Added RFC 3079 `mschapv2_derive_msk` byte-layout verification, `build_id_for_peer` and `check_auth_notifies_at` unit tests, and upgraded the E2E mock responder to reproduce `INVALID_KE_PAYLOAD (19 -> 31)`, enforce `IDi`/`IDr` types, and verify the client's `AUTH_SHARED_KEY_MIC` over the retried DH-31 `IKE_SA_INIT`.

## 0.11.0 — Root-Cause Windscribe/IKEv2 Fix, Hardened Pure-Rust IKEv2, Security & Unified Linux + Android Release

### Fixed — Windscribe & IKEv2 Reliability (Linux & Android)
* **Fixed `api.windscribe.com` / `ServerCredentials` / `WgConfigs/connect` failures (`crates/core/src/windscribe.rs`, `wsmode.rs`, `session.rs`, `wsaccounts.rs`)**:
  * In `Aether + Windscribe (direct)` (`windscribe_direct_clean: true`), `session.rs` previously passed `None` instead of the real winning Aether stage-1 SOCKS5 port (`stage1_addr`), so `wsmode::api_for(None)` hit a dead `127.0.0.1:1819` socket. `session.rs` now passes `ws_api_aether = engine.is_some().then_some(stage1)` independently of data-plane routing, and adds `Status.stage1_addr` so Desktop, Android, and CLI `ws_api_for()` route API calls through the live Aether stage-1 port (including `18191`/`18192` race ports) rather than the Clean-IP bridge.
  * Added encrypted/private caching of `ike_user`, `ike_pass`, and `ike_fetched_at` on `Stored` (redacted in `Debug`, preserved on `upsert()`, exposed as `ike_cached` in `public_view()` / `public_list()`), so IKEv2 connects offline/during API censorship using previously fetched credentials just like WireGuard uses its cached inventory.
  * Added a global pooled `reqwest::Client`, a 60 s negative direct-reachability cache (reset on `NetworkChanged`/`Resumed`), and `format_reqwest_error()` walking `.source()` chains so underlying TLS/DNS/reset errors are no longer hidden behind `"error sending request"`.
  * Added user-configurable `windscribe_api_domains` mirrors, concurrent `wsaccounts::refresh_all()` (`Semaphore(4)`, process-local `VAULT_LOCK`, snapshot-then-merge), rejection of suspended accounts on `activate()`, and automatic active-account cleanup when invalidated.
* **Fixed Android `#ws-via-aether` & mode parity (`apps/android/app/src/main/assets/ui/`, `crates/core/src/wsmode.rs`)**: Unchecked `#ws-via-aether` by default (auto-disabled when stage 1 is not connected) so first-time logins work without hanging, and fixed `use_aether` in `wsmode.rs` to check `settings.mode == Mode::AetherWindscribe` so direct+AI mode never launches IKEv2 unexpectedly.
* **Pure-Rust userspace IKEv2 + automatic Linux fallback (includes commit `46606c6`, `crates/core/src/ikecrypto.rs`, `ikestack.rs`, `wsmode.rs`, `wsproto.rs`)**: Shipped a pure-Rust RFC 7296 / RFC 3948 / RFC 7383 IKEv2 + ESP-in-UDP engine (EAP-MSCHAPv2, X.509/RFC 7427 verification, SKF reassembly, Child SA rekey, DPD, NAT-T keepalives) for rootless Android and as an automatic Linux fallback when strongSwan is absent or fails (`ike_engine_available()` now returns `true` everywhere), with `start_early_local_dns()` launching `localdns` *before* `Request::Up` so DNS works immediately without waiting up to 42 s.
* **Hardened strongSwan backend (`crates/helper/src/tun/ike.rs`, `crates/core/src/ikesetup.rs`)**: `load_outcome_with()` now rejects failed authority/secret loads (restoring AppArmor Strategy 2 fallback), redacts secrets *before* clipping, escapes `plain_secret` safely, fingerprints CA bundles with SHA-256, scrubs `eap-sepehr` and unloads Sepehr-only objects via VICI on disconnect, adds `libstrongswan-standard-plugins` to `.deb` `Recommends` and install hints, and exposes `Readiness.md4_provider`.

### Hardened — Pure-Rust IKEv2 Cryptography & Protocol Security (`crates/core/src/ikecrypto.rs`, `ikestack.rs`)
* Replaced ad-hoc AES/MODP-2048 code with audited `aes` + `cbc` (cached `AesCbcKey` schedule) and `crypto-bigint` Montgomery arithmetic with RFC 6989 peer public-key validation, dropped unused `hmac` dependency, added `zeroize` (`Zeroizing`) across key/PRF/MSCHAPv2 buffers, replaced deprecated `ring` slice compare with constant-time XOR verification, and offloaded MODP-2048 math via `spawn_blocking`.
* Fixed critical/high protocol issues: strict post-`IKE_SA_INIT` rejection of plaintext packets, version `0x20` and `28 + sk_len == total_len` checks, bounded 2-slot SKF reassembly (`MAX_FRAG_COUNT = 64`, `MAX_FRAG_BYTES = 64 KiB`), `NOTIFY_COOKIE` & capped `INVALID_KE_PAYLOAD` retries, NAT-D verification before floating to UDP/4500, explicit `EapState` state machine with `pending_msk` promotion only after verified `MSCHAPV2_SUCCESS` and `ms_len >= 4`/`21` bounds checks, RFC 7427 SHA-1 downgrade rejection and strict DER `AlgorithmIdentifier`/`RSASSA-PSS-params` + leaf SPKI curve detection, 1024-bit anti-replay window advancing *only* after authenticated decryption, deterministic AEAD explicit IVs with `MAX_ESP_SEQ` / `MAX_IKE_MSG_ID` teardown guards, exact `pending_dpd` retransmission, strict `DELETE` matching (`out_spi`/`prev_out_spi`) with reciprocal DELETE, PFS-preserving single-proposal `CREATE_CHILD_SA`, and `mtu <= 1320` clamping.

### Improved — Speed, Stability & Security (`crates/core/`, `crates/helper/`, `crates/sepehr-android/`)
* **Faster Aether racing & failover (`crates/core/src/session.rs`, `engine.rs`, `plan.rs`)**: Runs `udp_probe()` + `quic_probe()` concurrently, quarantines damaged Aether identity files (`quarantine_damaged_identities`), tracks per-tactic disguise keys via `plan::memory_key(&t)`, probes `greeting_ok()` in parallel, bounds races by remaining `STAGE1_DEADLINE`, keeps runner-up engines alive through `connection_gate()`, skips duplicate gates, and uses `free_loopback_port()` / `PSIPHON_LOCAL_PORT = 0` for conflict-free ports.
* **Core networking & data plane (`bridge.rs`, `netstack.rs`, `wgstack.rs`, `wgudp.rs`, `localdns.rs`, `tunshim.rs`)**: Added 512-connection cap & Aether lane circuit breaker in `bridge.rs`, IPv4-mapped/CGNAT/link-local `is_private()` checks, reduced `netstack.rs` TCP buffers (`256 KiB RX / 128 KiB TX`) with RX buffer recycling, fast TXID-matched DNS errors & bounded cache eviction, `wgstack.rs` full `decapsulate` loop & fixed `stats.rx` counting, `wgudp.rs` `stop`-aware backoff & source IP checks, `SystemRandom` for keys/ephemeral IDs, and `config.rs` corrupt `settings.json` backup + strict domain/CIDR/UID caps (still allowing `localhost`).
* **Helper privilege-escalation & lifecycle hardening (`crates/helper/src/main.rs`, `tun.rs`, `packaging/`)**: Hardened `GrantMarkCap` to root-owned `/usr/libexec/sepehr/aether` or caller-owned `~/.local/share/sepehr/bin/aether` with `O_NOFOLLOW`, `nlink == 1`, `mode & 0o022 == 0`, ancestor checks, ELF magic, exact SHA-256 verification against `SEPEHR_AETHER_SHA256`, and zero-TOCTOU `fsetxattr`; restricted `tun_name` to `TUN_IFACES`, replaced passwd/group parsing with `getpwuid_r`/`getgrnam_r`/`getgrouplist`, added 2 MiB line cap + 32-thread cap + `SIGTERM`/`SIGINT` cleanup + secret wiping, `BypassAdd` UID ownership verification, `TunBackend` state tracking, aligned `nft_route`/`nft_killswitch` rules (DHCP/multicast/`198.18.0.2`), atomic `resolv.conf` handling, and safe upgrade behavior in `deb-postinst`/`install.sh`/`sepehr-helper.service` (no `AmbientCapabilities`, `UMask=0022`, `LimitNOFILE=65536`, preserves active helper during upgrade).
* **Log redaction, diagnostics, updater & Android runtime (`log.rs`, `diagnose.rs`, `updater.rs`, `sysproxy.rs`, `netwatch.rs`, `procguard.rs`, `lan.rs`, `paths.rs`, `crates/sepehr-android/`)**: Added `log::open_log_file()` (`0o600`, 5 MiB rotation), `log::set_sink()` to Android logcat, broader secret/IPv6 redaction, concurrent `diagnose::run_with_context()` with real helper ping/version & Private DNS checks, `updater::sha256_reader()` + ancestor directory checks + exit-code handling, `sysproxy` `flock` locking, `netwatch` flap debouncing, `lan` `getifaddrs` selection & percent-encoded URLs, `procguard` `getpgid` safety, and Android `HevRunner::request_quit` / `TunCoordinator::cancel_pending` + `signal_exit_fast` race fixes and `android_log_sink`.

### Added & Polished — Desktop UI, Android UI & CLI
* **Desktop (`apps/desktop/`)**: Updated `ws_api_for()` to use `stage1_addr`, added `ws_login_hash` CAPTCHA flow, `run_bypass_app` (`sg sepehr`), `ack_notice` persistence, `set_system_proxy` toggle, `windscribe_api_domains` input, `ike_cached` badge, Smart Tray v2 (status line + AI toggle + notifications), window geometry persistence, `color-scheme: dark`/`light`, `:focus-visible`, `color-mix` fallbacks, and fixed `#rule-dest` test regex in `check.js`.
* **Android (`apps/android/`)**: Unchecked `#ws-via-aether` by default with live `syncWsViaState()`, password-masked `#ws-hash`, `invoke()` timeouts, `MSG_FA`/`MSG_EN` function replacers (zero literal `$1`), `isLive` guards, `Always-On` / `Lockdown` / `Private DNS` warning banner, `#ai-note`, `#rt-chips`, `#priority-strip`, editable `lan_password` + `HTTP / SOCKS5` copy fields, `split_bypass_mode` (`exclude`/`include`), Iranian app preset chips, full installed-app list (removed 250-item cap), `ike_cached` badges, `windscribe_api_domains`, battery optimization status/button, Quad9/AdGuard DNS, `#sw-race`, WARP reset, in-app update check, report sharing, and `st_disconnecting`/`sw_rotating` states.
* **CLI (`crates/cli/src/main.rs`)**: Fixed `ws_api_for()` and `bypass_cmd()` for all `TUN_IFACES`, replaced `stty` with RAII `TermiosGuard`, added interactive CAPTCHA loop for `windscribe login-hash`, added `--no-*`/`--clear-rules`/`--ws-api-domain` flags with strict validation, hermetic CLI unit tests, and new subcommands: `route-test`, `ping`, `ike-status`, `install-ike`, `windscribe accounts --refresh`, `logs [N] -f`, and `lan` (with Unicode QR code).

### CI & Unified Release (`.github/workflows/release.yml`, `.github/actions/build-android/action.yml`, `scripts/`)
* Re-enabled mandatory signed Android APK builds on `refs/tags/v*.*.*` alongside Linux packages (`.AppImage`, `.deb`, `.rpm`, `.tar.gz`), publishing a single unified `SHA256SUMS.txt` including `THIRD_PARTY_NOTICES.md`.
* Upgraded CI Go to `1.26` with `-checklinkname=0`, pinned `PSIPHON_COMMIT` fail-loudly checks, replaced gawk-only `strtonum` with `python3` 16 KB ELF alignment verification, exported `SEPEHR_AETHER_SHA256` for `sepehr-helper`, hardened keystore cleanup (`if: always()`, `tr -d '[:space:]'`), added `AETHER_TAG` support in `scripts/gen-notices.py`, and fixed `baseVersionCode = 1100` (`versionName = "0.11.0"`).

## 0.10.2 — Linux NetworkManager Wi-Fi Fix, Kernel WireGuard LocalDNS, Lifecycle & UI Polish

### Fixed — Linux TUN Connectivity & Smart DNS (`crates/helper/src/tun.rs`, `crates/helper/src/tun/ike.rs`)
* **Eliminated Ubuntu/GNOME Wi-Fi `?` icon in TUN mode**: Added an independent runtime NetworkManager drop-in (`/run/NetworkManager/conf.d/91-sepehr-connectivity.conf` with `[connectivity]\nenabled=false\n`) via `nm_connectivity_pause(on: bool)` completely separate from `nm_hands_off` / `systemd-resolved`, applied across all three TUN backends (`up`, `up_wg`, `ike::up_ike`), removed on disconnect (`Tun::down` / `Drop` / `teardown_system`) and `cleanup_stale()` with `nmcli general reload conf` plus non-blocking `nmcli networking connectivity check` refresh, and covered by unit tests verifying isolation from `90-sepehr-dns.conf`.
* **Fixed `up_wg()` bypassing smart local DNS in Kernel WireGuard TUN (`crates/helper/src/tun.rs`)**: Unified all three TUN bring-ups around `setup_tunnel_dns` (`apply_dns_redirect(p)?; set_dns(&name, system_dns(p, dns))`) so plain Windscribe Kernel WireGuard (`sepehrwg0`) properly routes DNS through `localdns` (`198.18.0.2`), instead of bypassing Iran-domain split DNS and ad blocking.
* **Hardened stale cleanup & failed-setup teardown (`crates/helper/src/tun.rs`)**: Added a `Drop` guard on `Tun`, ensured `teardown_system()` always cleans any partial `/etc/resolv.conf` backup and NetworkManager drop-ins, and updated `cleanup_stale()` to clean `sepehr0`, `sepehrwg0`, `sepehrike0`, and leftover nftables/drop-ins even if no `state.json` was written.

### Fixed — Linux Core, Diagnostics & Desktop Lifecycle (`crates/core/`, `apps/desktop/src-tauri/src/main.rs`)
* **Tunnel interface exclusion in network monitoring (`crates/core/src/lib.rs`, `netwatch.rs`, `memory.rs`)**: Excluded all Sepehr TUN interfaces (`sepehr0`, `sepehrwg0`, `sepehrike0`) from default-gateway fingerprinting so Kernel WireGuard / IKEv2 bring-ups no longer register as physical network changes.
* **Multi-TUN DNS & resolver checks in diagnostics (`crates/core/src/diagnose.rs`)**: Updated Linux TUN diagnostics to inspect whichever interface of `sepehr0`, `sepehrwg0`, or `sepehrike0` is active rather than only `sepehr0`.
* **Session status resets & desktop lifecycle locking (`crates/core/src/session.rs`, `apps/desktop/src-tauri/src/main.rs`)**: Cleared stale connection telemetry across reconnect attempts and `finish()` error states, serialized desktop connect/disconnect/toggle/live-mode transitions via `op_lock`, ensured `connect` cleans up a newly spawned `Session` if `control::serve` fails, persisted live mode switches only after success, and converted `restart_app` to an async command with `shutdown_async`.

### Polished — Linux Desktop UI (`apps/desktop/ui/`)
* **Light theme contrast & control visibility**: Improved `--text-3`, `--warn`, active mode pills, and unchecked `.switch` track/knob contrast under `[data-theme="light"]`, and replaced the yellow warning fill on unlimited Windscribe quota bars (`.bar.unl`) with calm green/teal styling.
* **Dropdown, Bidi & layout fixes**: Aligned `#dns-dd-menu` options consistently in both RTL and LTR and added viewport-aware menu placement while preserving Escape/outside-click dismissal; removed forced `dir="ltr"` on `#topo-summary`; prevented orphan separators in `.priority-strip`; avoided mid-word splits in `#log`; disabled Smart Memory reset buttons while connected; omitted trailing colons when `install_hint` is empty; avoided `404` on `AUTO` flags; showed the sign-in hint cleanly when switching logged-out to Windscribe; and hardened `copyText()` fallback for WebKitGTK.

### Changed — Release Workflow (`.github/workflows/release.yml`)
* Scoped `v*.*.*` tag releases to build and publish Linux x86_64 artifacts only (`.AppImage`, `.deb`, `.rpm`, `.tar.gz`, and Linux-only `SHA256SUMS.txt`), while preserving `.github/workflows/android.yml` and keeping optional Android APK packaging behind manual `workflow_dispatch` (`include_android: false` by default).

## 0.10.1 — Android Real-Device Linker, Notification Permission & VPN Lifecycle Fixes

### Fixed — Android Native Runtime & Child Process Linking
* **Bundled `libc++_shared.so` & `$ORIGIN` RPATH (`scripts/build-android-libs.sh`, `apps/android/app/src/main/java/org/sepehr/app/NativeCore.kt`)**: Copied NDK `libc++_shared.so` into `jniLibs/<abi>/` for `arm64-v8a`, `armeabi-v7a`, and `x86_64`, added `-Wl,-rpath,$ORIGIN` to Rust Android link flags, preloaded `c++_shared` before `sepehr_android`, and verified all `NEEDED` entries with `llvm-readelf -d`. This resolves the `CANNOT LINK EXECUTABLE ".../libaether.so": cannot locate symbol "_ZNSt6__ndk122__libcpp_verbose_abortEPKcz"` failure on real Android devices.
* **Child `LD_LIBRARY_PATH` propagation (`crates/core/src/paths.rs`, `engine.rs`, `psiphon.rs`)**: Prepended each engine binary's `nativeLibraryDir` parent directory to `LD_LIBRARY_PATH` when spawning `libaether.so` and `libpsiphon.so` on Android.

### Fixed — Android Notification Permission (`POST_NOTIFICATIONS`) & Resume Sync
* **Eliminated startup prompt race & silent denial lock (`MainActivity.kt`, `AppBridge.kt`, `apps/android/app/src/main/assets/ui/app.js`, `check.js`)**: Removed the automatic `requestInitialNotificationsIfNeeded()` call from `onCreate()`, unified permission checking via `isNotificationAllowed()` (`NotificationManagerCompat.areNotificationsEnabled()` + Android 13+ `POST_NOTIFICATIONS`), tracked `asked_notif_perm` + rationale + `<350 ms` silent-suppression detection to open `Settings.ACTION_APP_NOTIFICATION_SETTINGS` (with `ACTION_APPLICATION_DETAILS_SETTINGS` fallback) reliably, added `MainActivity.onResume()` -> `window.__onAndroidResume`, and debounced notification permission buttons.

### Fixed — Android VPN Service, `hev-socks5-tunnel` FD Lifecycle & Diagnostics
* **Preserved `SepehrVpnService` across transient `Phase::Error` (`crates/sepehr-android/src/lib.rs`)**: Fixed the session watcher so `coord.signal_exit()` is only sent when the session task actually ends (`rx.changed().await.is_err()` or `stopSession`), keeping auto-reconnect alive across temporary failures and guarding transitions with `session_op` + `session_gen`.
* **Fixed `dup_fd` leak & startup/stop race in `hev-socks5-tunnel` (`crates/sepehr-android/src/hev.rs`, `tun_bridge.rs`)**: Closed duplicated `tun_fd` after `hev_socks5_tunnel_main_from_str` returns (upstream does not close externally supplied `tun_fd`), prevented early `stop()` from racing thread startup, cached `dlopen`/`dlsym` symbols, and unblocked pending `up_cv`/`down_cv` waiters on exit/revocation.
* **Hardened `SepehrVpnService`, `SepehrTileService`, `MainActivity` & WebView UI (`SepehrVpnService.kt`, `SepehrTileService.kt`, `MainActivity.kt`, `AppBridge.kt`, `style.css`)**: Synchronized `SepehrVpnService` start/stop generations (preventing Reconnect races and ensuring `ackTunDown` runs immediately), called `enterForeground` promptly for Always-On VPN / `START_STICKY` restarts, localized foreground notification & Quick Settings tile subtitles, guarded `vpnConsentLauncher` against concurrent calls and `AppBridge.reply` against destroyed activities, added WebRTC/STUN `VpnService`-accurate diagnostic wording plus `libc++_shared.so` check in `crates/core/src/diagnose.rs`, and improved mobile WebView scrolling (`min-height: 0`, `overscroll-behavior`).

## 0.10.0 — Official Android Release (Rootless VpnService, 3-Lane Routing & Mobile UI)

### Added — Native Android Client (`crates/sepehr-android/`, `apps/android/`)
* **Rootless Android 8.0–16 support (`minSdk 26`, `targetSdk 35`)**: Full APK builds for `arm64-v8a`, `armeabi-v7a`, `x86_64`, plus `sepehr-android-universal.apk` with `16 KB` ELF alignment (`-Wl,-z,max-page-size=16384`) for Android 15/16 compatibility.
* **W^X-compliant native execution (`jniLibs/<abi>/lib*.so`, `useLegacyPackaging = true`)**: Packages `libaether.so`, `libpsiphon.so`, `libhev_socks5_tunnel.so`, and `libsepehr_android.so` inside `applicationInfo.nativeLibraryDir` so Aether, Psiphon, and `hev-socks5-tunnel` execute reliably on Android 10–16 without `Permission denied`.
* **JNI Bridge & in-process TUN relay (`crates/sepehr-android/`)**: Exposes `NativeCore` JNI entrypoints (`libsepehr_android.so`), spawns/stops rootless sessions via `Session::start_android`, runs `hev_socks5_tunnel_main_from_str` in-process on a duplicated `tun_fd`, and reports live `Status`, diagnostics, ping, domain route testing, LAN sharing, and Windscribe account operations.
* **`SepehrVpnService` & `SepehrTileService`**: Rootless `VpnService` with strict loop prevention (`addDisallowedApplication(packageName)`), per-app split tunneling (`split_bypass_packages` persistence), `excludeRoute` on Android 13+ with bridge direct routing fallback on Android 8–12, foreground notification with live speed + Disconnect action, Quick Settings tile, and Always-On VPN support.
* **Mobile-First Bilingual UI (`apps/android/app/src/main/assets/ui/`)**: Offline `WebViewAssetLoader` UI in Persian (RTL default) and English (LTR) with *Astral Nocturne* / *Porcelain Daylight* themes, 4-mode cockpit, AI Mode quick toggle, live 3-lane matrix, sparklines, installed-app split tunneling picker, interactive ASCII + touch slider CAPTCHA, and live log/diagnostics viewer.

### Changed — Cross-Platform Core (`crates/core/`)
* Separated Linux-desktop modules (`control`, `ikesetup`, `ipc`, `sysproxy`, `updater`, D-Bus/netlink `netwatch`, `sepehr-helper` socket checks) cleanly under `#[cfg(target_os = "linux")]` while enabling shared Aether, Psiphon, userspace WireGuard (`wgstack` — `boringtun` + `smoltcp`), `bridge`, `tunshim`, Windscribe auth/CAPTCHA/accounts, and `0600` private storage under Android `filesDir`.
* Added Android directory overrides (`paths::set_app_dirs`), Android network-key/change bridge (`memory::set_network_key`, `netwatch::notify_network_changed`), `Settings::split_bypass_packages` validation/deduplication, and `AndroidTun` + `Session::start_android`.

### CI & Releases (`.github/workflows/android.yml`, `release.yml`, `ci.yml`)
* Automated cross-compilation of `libaether.so`, `libpsiphon.so`, `libhev_socks5_tunnel.so`, `libsepehr_android.so`, and signed Android APKs alongside Linux `.deb`, `.rpm`, `.AppImage`, `.tar.gz`, and unified `SHA256SUMS.txt` in GitHub Releases.

## 0.9.0 — Architectural Bento Cockpit UI & Linux WebKitGTK Root-Cause Fixes

### Redesigned from Scratch — Bento Cockpit UI (`apps/desktop/ui/index.html`, `style.css`, `app.js`, `i18n.js`)
* **Sculpted Architectural Hero Command Cockpit**: Replaced the legacy circular dial with a wide phase-reactive Hero Command Stage featuring an integrated status emblem, crisp status & diagnostic readout, sculpted **Power Action Capsule** (`#btn-connect`), phase-reactive gradient luminescence, GPU-light CSS wave sweep during connecting/connected states, a 2×2 connection architecture deck, and Tunnel Scope selector.
* **Flush 12-Column Symmetric Bento Grid (1920×1080 & 520×840)**: Engineered a zero-void 12-column desktop Bento Grid (`max-width: 1380px`) pairing the Hero Cockpit with the **Network Exit Passport** and **AI Mode** card at matched height, followed by a full-width horizontal **Topology Capsule Rail**, equal-height **Live 3-Lane Matrix** and **Telemetry Sparklines**, and multi-column Bento layouts across **Servers**, **Routing**, **Settings**, and **Diagnostics** — collapsing cleanly to a single-column stack with bottom dock below `780px`.
* **Sleek Horizontal Topology Capsule Rail (`#chain-topo`)**: Replaced the stretched SVG circles with crisp HTML/SVG node capsules (`You` ↔ `Aether` ↔ `Windscribe / Psiphon` ↔ `Web`) with directional RTL/LTR arrows and compact metadata pills that never clip or overflow.
* **Signature Dual Themes ("Astral Nocturne" & "Porcelain Daylight")**: Rich surface hierarchy, subtle radial ambient depth, `Vazirmatn` typography with `tabular-nums`, and WebKitGTK-light animations (`transform` & `opacity` only, paused when hidden or reduced-motion).

### Fixed — Linux WebKitGTK Rendering & Telemetry Accuracy (`apps/desktop/ui/`)
* **Eliminated all white-on-white native `<select>` dropdowns**: Replaced every `<select>` (`ws-port`, `ws-proto`, `ws-clean-path`, and `dns-sel`) with tactile segmented pill groups and a custom accessible dropdown (`#dns-dd`) styled strictly with explicit theme surface/text colors.
* **Locked down accidental whole-page text selection**: Enforced `user-select: none` and `-webkit-user-select: none` across `html, body` and non-selectable UI chrome/hidden SVG sprites, selectively enabling `user-select: text` / `-webkit-user-select: text` solely on inputs, live logs, terminal `env` box, route test results, diagnostics details, and copyable IPs/credentials.
* **Fixed IKEv2 engine label & 3-Lane text wrapping (`wsEngineLabel`)**: `ws_engine === "ikev2"` and `ws_proto === "ikev2"` now accurately report **Linux kernel** («هستهٔ لینوکس») instead of falling back to userspace, and `.lane-tile small` wraps cleanly without ellipsis clipping (`IKEv2 :500 · هستهٔ لینوکس`).

### Verified (`apps/desktop/ui/check.js`)
* Updated `check.js` to enforce zero native `<select>` elements, `-webkit-user-select: none` / `user-select: none` coverage, zero `.innerHTML =`, `wsEngineLabel` IKEv2 kernel checks, i18n parity across 338 keys, unified custom rule validation, GPU rules, and `MSG_FA` accuracy.

## 0.8.0 — ground-up UI/UX redesign & unified Routing

### Redesigned — modern desktop UI/UX & dual-theme design system (`apps/desktop/ui/index.html`, `style.css`, `app.js`, `i18n.js`)
* **Ground-up visual architecture**: Introduced the **Obsidian Horizon** dark theme and **Alabaster Sky** light theme with crisp hairline borders, balanced surface hierarchy, local `Vazirmatn` typography with `tabular-nums`, and full RTL/LTR logical CSS support.
* **5-tab navigation dock**: Streamlined top command bar (`#pill`, quick theme & language buttons) and responsive navigation dock (bottom bar below `780px`, inline-start side rail at `>= 780px`) across **Home**, **Servers**, **Routing**, **Settings**, and **Diagnostics**.
* **Uncluttered Home cockpit**: Sculpted orbital Hero Power Control (`#ring`, `#btn-connect`), 4-mode & Proxy/TUN deck, one-tap AI Mode quick toggle (`#ai-home`), Exit Country/IP header with one-click copy (`#btn-copy-ip`), Live 3-Lane Pipeline (`Direct` / `Aether` / `Clean-IP`), dynamic hop topology diagram (`#chain-svg`), and live SVG sparklines for Ping/Jitter (`quick_ping_test`) and Download/Upload rates.
* **WebKitGTK-light performance**: Zero `backdrop-filter`, zero `drop-shadow()`, zero `background-attachment: fixed`, zero `stroke-dashoffset`, zero idle animations, `visibilitychange` timer suspension, and zero `.innerHTML =` usage.

### Unified — Smart Routing & Split Tunneling (`apps/desktop/ui/`)
* **Single dedicated Routing tab (`#view-routing`)**: Merged the previously separate Smart Routing and Split Tunneling sections into one unified view with a visual rule-precedence bar, four one-click switches (**AI Mode**, **Iran bypass**, **YouTube/Telegram on Aether**, **Ad & tracker blocking**), Windscribe Clean-IP path selector (`ws-clean-path`), and instant Domain Route Tester (`test_domain_route`).
* **Unified 4-destination custom rules**: Enter any domain or IPv4/CIDR and assign it to **Direct** (`split_direct_domains` / `split_bypass_cidrs` in TUN mode), **Aether** (`route_aether_domains`), **Clean-IP** (`route_clean_domains`), or **Block** (`split_block_domains`), with cross-lane deduplication, IP/CIDR destination validation, and filter pills with live counts while keeping all Rust `Settings` fields 100% backwards-compatible.

### Verified (`apps/desktop/ui/check.js`)
* Updated `check.js` to validate the 5-tab layout, unified Routing tab, `applyUnifiedRule` CIDR/domain normalization & cross-lane deduplication, i18n parity, GPU/security guards, and `MSG_FA` rules.

## 0.7.0 — stability, performance, and UI/UX overhaul

### Fixed — helper lifecycle, post-update restart, race-port routing, QUIC & UI clarity
* **Helper socket preserved across package upgrades (`packaging/deb-prerm`, `packaging/deb-postinst`, `packaging/install.sh`, `scripts/package.sh`)**: `deb-prerm` and RPM `%preun` now clean up and disable `sepehr-helper.socket`/`sepehr-helper.service` only on full package removal (`remove|purge` for `.deb`, `$1 = 0` for `.rpm`). Post-install scripts (`deb-postinst`, `install.sh`, RPM `%post`) enable and restart `sepehr-helper.socket` and `try-restart sepehr-helper.service` immediately so updated helper binaries take effect cleanly without extra Polkit prompts.
* **In-app restart after upgrade (`apps/desktop/src-tauri/src/main.rs`)**: `restart_app` prefers `$APPIMAGE` when present, strips Linux `/proc/self/exe`'s `" (deleted)"` suffix after package replacement (`resolve_restart_binary` / `clean_deleted_exe_path`), and waits cleanly (up to 10 s for the current PID to exit and release its single-instance lock) before `exec`ing the new binary.
* **Windscribe via Aether under parallel race mode (`crates/core/src/windscribe.rs`, `apps/desktop/src-tauri/src/main.rs`, `crates/cli/src/main.rs`, `crates/core/src/session.rs`)**: Added `windscribe::Api::for_bridge(via_aether, active_bridge)` and updated all GUI & CLI Windscribe API commands (and background auto-switch quota checks) to route via the live session bridge (`st.bridge`) when connected, falling back to `STAGE1_PORT` otherwise.
* **QUIC/UDP coordination (`crates/core/src/session.rs`)**: Explicit `shim_no_udp(chain, ws_userspace)` passed cleanly into both `shim_udp_upstream` and `UpParams.chain`, plus synchronized `tun_params.chain` state on live `SetChain` hot-switches.
* **Private config file permissions (`crates/core/src/paths.rs`, `crates/core/src/config.rs`)**: Shared `paths::write_private` used by `Settings::save()` (`save_to`) enforces atomic `0o600` file permissions before `rename`, safeguarding `lan_password`.
* **Accurate disconnect, TUN relay, and Stage 2 status messages (`crates/core/src/session.rs`, `apps/desktop/ui/app.js`)**: Dedicated `MSG_FA` translation for `the IKEv2 SA is gone` prior to generic `Windscribe stopped answering`, updated `TUN relay` messages to «رابط تونل», removed 5 duplicate `MSG_FA` rules, and introduced `windscribe_stage_text` distinguishing `stage 2: Windscribe (direct, WireGuard)…` from `through Aether`.

### Performance — userspace WireGuard throughput & fast direct port selection
* **Userspace WireGuard engine (`crates/core/src/wgstack.rs`, `crates/core/src/wgudp.rs`, `crates/core/src/bridge.rs`, `crates/core/src/dns.rs`)**: Raised smoltcp TCP windows to 1 MiB RX / 512 KiB TX with 1 ms ACK delay, 256-slot channels, 64 KiB relay buffers, pooled packet buffers, fast-path `try_send` & batched TX/RX loops, immediate Noise handshake wakeup notification, zero-alloc SOCKS5 UDP header framing (`write_socks_udp`), 2 MiB OS UDP buffers (`tune_udp_socket`), `TCP_NODELAY` on direct bridge connections, and 90 s / 4096-entry DNS caching.
* **Fast direct multi-port WireGuard probing (`crates/core/src/wsmode.rs`, `crates/core/src/session.rs`)**: Added `fast_probe_direct_port` probing `[cached, 443, 80]` concurrently in `Aether + Windscribe (direct)` (both initial `connect_wg` and live `hot_add_windscribe` after `keep_direct` TUN setup) so blocked port 443 no longer stalls connections before failing over to fast port 80.

### Added — modern GPU-light UI/UX redesign & diagnostics tools (`apps/desktop/ui/*`, `crates/core/src/routes.rs`, `apps/desktop/src-tauri/src/main.rs`)
* **Refreshed dark & light visual design**: Zero-filter GPU-light CSS polish, compact quick Theme & Language buttons in the header, favorites-only region filter, one-click Exit IP copy, and `Escape` keyboard shortcuts.
* **Live 3-Lane Pipeline home card & telemetry**: Shows live status and counts of Direct / Aether / Clean-IP lanes along with active Windscribe protocol, port, and direct-vs-Aether path (`Status.ws_via_aether`).
* **Lightweight SVG Ping/Jitter chart & Quick Ping (`quick_ping_test`)**: Inline SVG sparkline displaying live and on-demand ping/jitter/avg/best samples.
* **One-click Domain Routing Tester (`test_domain_route`, `RouteIndex::explain_domain`)**: Instant rule-by-rule domain routing preview in Settings showing the target lane (`Direct`, `Aether`, `Clean-IP`, `Blocked`) and matched rule reason.

## 0.6.2 — updater permissions fix under default Linux `umask 0002`

### Fixed — in-app updater rejected downloaded packages on desktop Linux (`crates/core/src/updater.rs`, `crates/helper/src/update.rs`, `apps/desktop/ui/app.js`)
* On distributions whose default user `umask` is `0002` (Ubuntu, Debian, Fedora), `download_to()` created `.deb`/`.rpm` files with `0664` (group-writable) and pre-existing `updates/` cache directories could remain group-writable (`0775`), causing `sepehr-helper` (`updater::open_package`) to reject the update with `update rejected: the package is writable by other users` / `the package directory is writable by other users`.
* `install_inner()` (`prepare_cache_dir`) now explicitly enforces `0700` on `cache_dir()` (`~/.local/share/sepehr/updates`), and `download_to()` opens `dest` with mode `0600` and explicitly sets `0600` on the open file handle (fixing both fresh downloads and pre-existing `0664` files).
* `open_package` still strictly rejects any group-writable (`0o020`) or world-writable (`0o002`) file or directory.
* Updater errors and `sepehr-helper` package rejections are logged with their exact reason (`with_error_event` / `helper/update.rs`), and the Persian UI error message (`MSG_FA`) now preserves the exact rejection reason from the helper.
* Updated `updater::tests` to run cleanly under `umask 0002` without needing `umask 022`, and added a dedicated test covering `prepare_cache_dir` + `download_to` + `open_package` under `0775`/`0664` modes.

## 0.6.1 — TUN bypass masquerade fix and direct Windscribe for Clean-IP / AI Mode

### Fixed — Iranian sites and direct destinations in TUN mode (`crates/helper/src/tun.rs`, `crates/core/src/tunshim.rs`, `crates/core/src/session.rs`)
* **Postrouting SNAT (`masquerade`) for `BYPASS_MARK` (`0xfe`)**: because `ip rule` priority `PRIO_TUN` (`120`) sends unmarked `connect()` lookups to table `7777`, bypassed sockets start with the TUN's virtual source IP (`198.18.0.1`, `100.64.x.x`, or the IKEv2 VIP) before `nft_route` (`route_out`) marks them `0xfe` and re-routes them to `main`. Added `chain postrouting` (`type nat hook postrouting priority srcnat; policy accept; meta mark 0xfe oifname != "lo" masquerade`) inside `table ip sepehr_rt` so all bypassed traffic across `sepehr0`, `sepehrwg0` and `sepehrike0` takes the physical interface's real IP on egress and is cleaned up completely on disconnect or crash recovery.
* **Strict `rp_filter` handling**: `rp_all_relax` now also detects interfaces with `rp_filter=1` when `all/rp_filter` is `0`, loosening `all/rp_filter` to `2` for the session and restoring the previous value on teardown so masqueraded return packets are never dropped.
* **TUN DNS direct-bypass safety (`tunshim.rs`, `session.rs`)**: `tunshim` now returns `NODATA` for `HTTPS`/`SVCB` queries of `Direct` domains (matching `localdns`) so address hints cannot bypass `@dyn_bypass4` before the `A` record is injected, blocks CNAME-cloaked tracker aliases, and `bypass_pump` only records IPs as seen after `BypassAdd` succeeds.

### Added — direct Windscribe option for Clean-IP / AI Mode (`config.rs`, `wsmode.rs`, `session.rs`, `cli`, `apps/desktop/ui`)
* New `Settings.windscribe_direct_clean` (`serde(default)`, default `true`). When in `Mode::AetherWindscribe` with three-lane routing active (`SmartState::ThreeLane`, e.g. AI Mode or Clean-IP rules), Windscribe connects **directly** by default (no double tunnel through Aether, lower latency for AI/Clean-IP traffic, while Aether still runs alongside for everyday traffic). Set to `false` ("Through Aether") in Settings → Smart routing (or CLI `--ws-clean-path aether`) on networks that block direct WireGuard.
* **TUN + Proxy compatibility**: `wsmode::kernel_allowed` and `wsproto` keep the userspace WireGuard engine behind the local bridge whenever three-lane routing is active in `Mode::AetherWindscribe` (even when Windscribe connects directly), and `plan.keep_direct` includes `endpoint_ip/32` so WireGuard UDP packets never loop into `sepehr0`. Includes automatic fallback to Aether with a clear one-shot notice if direct Windscribe cannot connect due to network filtering.
* Bilingual UI selector (fa RTL / en LTR) in Settings → Smart routing (`#ws-clean-path`) and reconnect-banner tracking.

## 0.6.0 — smart three-lane routing (Direct / Aether / Clean-IP) and one-click AI Mode

The main milestone of the 0.5.x series: every destination now leaves through exactly one of **three lanes**, in both System-proxy and
full-TUN mode, and one switch (**AI Mode**) puts the AI services on a clean address without spending the Windscribe/Psiphon data
on everyday traffic.

### Added — three-lane routing engine (`crates/core/src/routes.rs`, `bridge.rs`, `tunshim.rs`, `session.rs`)
* **Direct**: Iranian sites and the user's direct domains (no tunnel). **Aether**: fast, unmetered everyday traffic (YouTube, Telegram,
  ordinary browsing). **Clean-IP**: AI services and IP-sensitive sites, through Windscribe or Psiphon.
* Explicit rule priority, the first hit wins: **blocked / ads → the user's own rules → AI Mode → Iran bypass → the ready daily category →
  the default route of the current mode** (`RouteIndex::judge_host` / `judge_ip`). Among the user's own rules the most specific
  (longest) suffix wins; an identical rule in several lists goes Direct > Clean-IP > Aether.
* `RouteIndex::lane_for(verdict, has_aether)` maps a verdict onto the engines that really exist, `routes::aether_lane_for(mode, stage1)`
  says where the Aether lane is. **Two engines** (Aether + Windscribe, Aether + Psiphon): all three lanes are live, the Aether lane is
  Aether's own SOCKS5, so that traffic never touches the clean engine's quota; with AI Mode or Clean-IP rules on, traffic that matches
  no rule takes the Aether lane too (`Settings::default_to_aether`). **One engine** (Aether alone, Windscribe alone): there is no second
  lane, Aether and Clean-IP verdicts quietly use the one egress and nothing fails.
* An Aether lane that cannot be reached (Aether down, refused, timeout) retries once on the clean egress instead of dropping the
  connection. The connection gate (`cp.cloudflare.com`, `www.cloudflare.com`) always uses the clean egress, so the shown exit IP is the clean one.
* **TUN mode really works with the lanes**: the tunnel hands the bridge IP addresses, not names, so the shim now learns the lane of every
  DNS answer whose name (or CNAME target) is an Aether / Clean-IP name (`RouteIndex::learn_answer`, `LaneMap`: 30 min TTL, bounded,
  Clean-IP never downgraded on a shared CDN address) and `judge_ip` uses it. With a smart default the shim resolves names **through
  Aether** (then the egress as a fallback), so DNS costs no clean-engine data. Telegram's address blocks are recognised by IP.
* Aether + Windscribe in TUN used to prefer Kernel WireGuard, which sends *all* system traffic to Windscribe with no bridge on the data
  path. When the lanes are wanted, `wsmode::kernel_allowed` is false and the userspace engine behind the bridge (hev TUN) is used, exactly
  as in proxy mode (also on the Aether → Aether + Windscribe live switch). Setups without any smart option keep Kernel WireGuard as before.
* The Aether lane follows live switches (`session::sync_aether_lane`), `Status` gained `smart` (`""`/`three`/`single`) and the lane
  counters `lane_direct` / `lane_aether` / `lane_clean`; `Stats` counts `via_aether` / `via_clean`.
* The helper needed no change: the lanes live above it (bridge + shim), the nftables and `ip rule` sets keep carrying only the Direct lane.

### Added — AI Mode and the ready lists (`assets/routing/`)
* `ai_domains.txt` (OpenAI/ChatGPT/Sora, Anthropic/Claude, Gemini/AI Studio/NotebookLM/Vertex, Perplexity, Cursor, GitHub Copilot and
  Microsoft Copilot, xAI/Grok, Midjourney, Mistral, Poe, Character.AI, ... with their auth/API/CDN hosts; deliberately **no** broad names
  such as `google.com` or `github.com`), `daily_domains.txt` (YouTube, Telegram, messengers, social networks, streaming, Wikipedia) and
  `daily_cidr.txt` (Telegram data centres). Each can be overridden in `~/.local/share/sepehr/routing/`.
* New settings, all `serde(default)`: `ai_mode`, `route_aether_defaults`, `route_aether_domains`, `route_clean_domains` (the Direct lane keeps
  using `split_direct_domains`). A v0.5.x `settings.json` loads unchanged and behaves exactly as before; unknown keys are ignored in both
  directions. The lists are cleaned and capped at 1000 entries each.
* CLI: `--ai-mode`, `--aether-defaults`, `--aether-domain D`, `--clean-domain D`; a one-line note when only one engine runs.

### Added — UI (`apps/desktop/ui`)
* A one-click **AI Mode** switch on the home page, kept in step with the one at the top of the new **Smart routing** card in Settings
  (fa RTL / en LTR). The card has the ready categories (AI services → Clean-IP, Iranian sites → Direct, YouTube/Telegram/daily → Aether),
  and custom domains for each of the three lanes with input cleaning (URL, port, `*.` are stripped) and validation; a domain lives in one lane.
* With one engine and AI Mode / a Clean-IP rule on, a short polite hint suggests Aether + Windscribe or Aether + Psiphon (one-tap
  buttons), never an error. The live per-lane connection counters show with two engines.

### Fixed — wrong protocol in the live connection text (`app.js`, `i18n.js`)
`/^connecting to Windscribe/` always became «در حال اتصال به ویندسکرایب (WireGuard)…», even for IKEv2 or Auto. The core line names the real
protocol; the UI now shows WireGuard, IKEv2 or «حالت خودکار» accordingly (and a line without a protocol never claims WireGuard); the
status tile no longer falls back to "WireGuard" when the protocol is unknown. `check.js` runs the translator on all of these lines.

### Tests
Priority order, AI-domain matching, list sanity (no broad entries, no overlap with the Iran list), single-engine fallback, two-engine lanes
with real fake engines through the bridge, dead Aether lane fallback, TUN DNS lane learning and DNS-through-Aether, `kernel_allowed`,
v0.5.7 settings compatibility (read, write back, disk round trip, unknown keys), CLI flags, and the UI translator/validator.

## 0.5.7 — smart routing and Iranian bypass in Kernel TUN (DNS-only resolver, comprehensive Iran database)

### Fixed/Added — DNS-only resolver for `sepehrwg0` and `sepehrike0` (`crates/core/src/localdns.rs`, `crates/helper/src/tun.rs`)
With **Windscribe alone + TUN** (WireGuard or IKEv2, no bridge) the system resolver used to talk straight to Windscribe's server, so
`block_ads`, `split_block_domains`, `split_direct_domains` and the Iranian bypass of *names* did nothing in Kernel TUN. Now:
* the data path is unchanged: application -> kernel -> `sepehrwg0` / `sepehrike0`, no userspace proxy;
* DNS goes through a very light resolver on `127.0.0.1:18185` (UDP + TCP). The helper gives the system the virtual resolver `198.18.0.2` and a
  new nft table `ip sepehr_dns` (`nat output`, `redirect`) steers **only** that address, port 53, to the resolver;
* ads and `split_block_domains` (and trackers hiding behind a blocked CNAME) are answered **NXDOMAIN** immediately; AAAA and the HTTPS/SVCB
  records of direct names get NODATA (no IPv6 in the tunnel, and address hints would skip the injected A answer);
* every other query is forwarded to the tunnel's own resolver **through the tunnel** (UDP, TCP when truncated, SERVFAIL when it is unreachable),
  so a non-direct name never leaves outside the tunnel and the existing DNS guard stays in force. A resolver equal to `198.18.0.2` is refused
  (loop); the redirect never matches the resolver's own upstream traffic;
* the addresses of direct names are put into `@dyn_bypass4` **before** the reply reaches the application (acknowledged through the pump).
New `UpParams.dns_local` (serde default, old clients keep working), `wsmode::local_dns_port`, CI ruleset `dns-redirect` (`nft -c`).

### Added — smart detection on DNS answers (`routes.rs`, `tunshim.rs`)
`RouteIndex::direct_ips(name, cnames, ips)`: (1) a name in the Iranian list or `split_direct_domains` - or whose CNAME chain reaches one - sends
**all** its addresses direct, which is how an Iranian site behind Cloudflare/another foreign CDN is found; (2) any other name whose returned
address lies inside `iran_cidr` is direct on its own (Iranian-hosted site on any domain). The hev shim uses the same rule. New
`dns::answer_cnames` / `dns::servfail`.

### Changed — Iran database (`assets/routing/`)
* `iran_domains.txt`: ~23 -> ~300 suffix rules (`.ir` and the IDN `.ایران` by TLD, plus Iranian services on .com/.net/.org/.io: Digikala, Snapp,
  Tapsi, Divar, Torob, Sheypoor, payment gateways, banks, brokers and exchanges, insurance, news agencies, universities, messengers,
  Arvan and other Iranian clouds/ISPs...), merged with the v2fly `category-ir` list (MIT).
* `iran_cidr.txt`: 1335 -> 1762 collapsed IPv4 blocks (ipverse RIR delegations + ipdeny + the old seed); private, CGNAT, `198.18/15` and multicast
  ranges are excluded on purpose.

### Fixed — `bypass_tx` condition (`session.rs`)
The dynamic injection channel was created only when `bypass_iran` was on. It now exists whenever `bypass_iran` **or** `split_direct_domains` is
non-empty (`bypass_tx_wanted` / `make_bypass_tx`), so a user who turned the Iranian bypass off but listed their own direct domains gets them direct.

### Known limit
Aether + Windscribe on Kernel WireGuard still lets the system resolver talk to Windscribe directly (the data path has no shim there).

## 0.5.6 — 2026-12-13 (live updater with no second password prompt, one-click IKEv2 prerequisites)

### Added — live update progress (`crates/core/src/updater.rs`, `apps/desktop`)
The in-app updater reports every step as an `update-progress` event: **check → download → SHA-256 → install → ready**. The download
carries the exact percent, MB downloaded of MB total and the speed in MB/s (a 2-second sliding average, throttled to ~10 events a
second by the pure `ProgressTracker`; the size falls back to the asset size of the release when the server sends no length). The
Settings card shows a five-step indicator with a bar and the numbers, in Persian (RTL) and English (LTR). Errors (no internet,
stalled link after 30 s, hash mismatch, no authorization) arrive as a `stage: "error"` event with a clear message in both languages;
the buttons are always released (a backend `Busy` guard and a UI `updLock(false)` on every error path), and a window that was closed
and re-opened mid-update re-attaches to the running job. New **Restart Sepehr** button (`restart_app`): the new version starts one
second later so the single-instance lock is gone, the session is stopped cleanly first. Redirects may only lead to GitHub hosts; the
checksum list is read into memory (no `SHA256SUMS.txt` left in a user-writable cache); `sepehr update --install` prints the same
steps in the terminal.

### Added — password-free install through `sepehr-helper` (`Request::InstallUpdate`)
No sudo password is stored anywhere. `.deb`/`.rpm` updates are handed to the helper, which trusts nothing the client says:
* the name must be an official `sepehr_X.Y.Z_amd64.deb` / `sepehr-X.Y.Z-1.x86_64.rpm`, the tag `vX.Y.Z` must match it, and the
  version must be **newer** than the installed one (no downgrade through the privileged path);
* the path must be absolute and canonical (no `..`, `.`, `//`, NUL), the file name must equal the package name, the directory must
  be a real directory (not a symlink) owned by the caller or root and not writable by others; the file is opened with `O_NOFOLLOW`
  and must be a regular, single-link, caller-owned file that nobody else can write;
* the package is **copied into the root-owned `/var/lib/sepehr/updates` while it is hashed** (so the hash is of the bytes that get
  installed - no check/use window), `SHA256SUMS.txt` is fetched by the helper itself from
  `github.com/w15800974-debug/sepehr/releases/download/<tag>/` (redirects restricted to GitHub hosts) and the hashes must be equal;
* the package manager runs from a transient `systemd-run` unit - outside the helper's own sandbox (small capability set,
  `NoNewPrivileges`), which `dpkg`/`rpm` cannot work in, and so that an upgrade restarting the helper cannot kill it. If the helper
  connection drops, the client waits for the installed version to change instead of guessing.
If the helper is missing, the user is not authorized, the helper is older than the app, it cannot reach GitHub or `systemd-run`
refuses, the updater falls back to the previous `pkexec` path automatically. A refusal on principle (`update rejected: …`) is final.

### Added — one-click IKEv2 prerequisites (`crates/core/src/ikesetup.rs`, `Request::InstallIke`)
When strongSwan or one of its plugins (`eap-mschapv2`, `eap-identity`, an MD4 provider) is missing, the Windscribe protocol row shows
**Install IKEv2 prerequisites** with the live state *installing / ready / error*. The package manager is detected (apt, dnf,
pacman) and a **constant** script installs `strongswan-swanctl charon-systemd libcharon-extauth-plugins libcharon-extra-plugins
libstrongswan-standard-plugins` (apt; `strongswan` for dnf and pacman) and restarts strongSwan; the request has no parameters, so
nothing can be injected. The readiness is read from the plugin files on disk (charon's VICI socket is root-only) and an unknown
plugin layout is never accused. Helper first, `pkexec sh -c <the same script>` as the fallback.

### Packaging (`scripts/package.sh`)
The `.deb` now *Recommends* `strongswan-swanctl, charon-systemd, libcharon-extauth-plugins, libcharon-extra-plugins`, the `.rpm`
*Recommends* `strongswan`, so fresh installs have IKEv2 ready.

### Tests
Progress arithmetic (exact percent, never above 100 %, sliding speed, throttling), a local HTTP server for the streamed download
(monotonic percent, 100 % at the end, dead link → error, size limit), official package names and versions (traversal, wrong arch,
pre-release, `..`), tag/name/newer-version rules, loopback-only proxy, canonical-path rules, symlinked file and directory,
hard link, foreign owner, writable file/directory, FIFO-like and empty files, SHA-256 of the copy (match, swapped file, unlisted
file, upper-case list, size limit), `Send`-ness of the flows (Tauri spawns them), package-manager detection, the constant
install scripts, missing-plugin and readiness rules, the helper's `systemd-run` argument layout, one-install-at-a-time lock,
IPC tags. UI checks cover the five steps, the events, the unlock-on-error rule and the new strings in both languages.

## 0.5.5 — 2026-12-12 (both kinds of account hash, IKE SA liveness, LAN share in every mode)

### Fixed — hashed login accepts the official hash too (`crates/core/src/windscribe.rs`)
`login_hash` only sent `GET /Session`, which takes Sepehr's own `session_auth_hash` but answers `701 SessionInvalid` to the
hash of windscribe.com/signup (`0x` + 32 hex digits). Both kinds are now accepted: `GET /Session` is tried first and its answer is
returned as it is; on a 701 for a hash of the official shape the official hashed login runs, as in Windscribe's own apps (the
hash is the user name *and* the password of `AuthToken/login` + `POST /Session`, app-version ladder included). A CAPTCHA, 2FA,
rate-limit or ban comes back as a clear error (`WsError::HashCaptcha`, `Need2fa`, ...); `login_hash_begin` hands the CAPTCHA to
a UI that can solve it. The hash is never logged: the account of an official hash is shown as `hash …abcd`.

### Improved — IKE_SA liveness in the helper and the monitor (`crates/helper`, `crates/core/src/session.rs`)
`Request::Status` now reports `ike` and `ike_sa` (`established` / `down` / `unknown`, from `swanctl --list-sas --ike sepehr-ike`)
for `sepehrike*` interfaces, next to `wg_handshake_age`. The monitor asks every 2 s on IKEv2 (3 s otherwise) and reconnects after two
dead reports in a row (a rekey may show one), so a server that drops the SA quietly is noticed fast. An unanswerable `swanctl` is
"unknown" and never a reason to reconnect; a failing `swanctl` (charon gone) is "down".

### Fixed — `lan_share` with Windscribe alone on the kernel tunnel (`crates/core/src/session.rs`, `bridge.rs`)
`!no_bridge` kept the LAN share silently off in "Windscribe alone + TUN". With it on, a light stand-alone proxy
(`bridge::start_direct`) now listens on `0.0.0.0` (password required, as always); it has no upstream, its connections are opened
directly and leave through the kernel tunnel. Ads stay blocked, LAN guests cannot reach private addresses (a name resolving into the
LAN is refused too). The LAN share works in all four connection modes.

### Tests
Official-hash detection, the dual-login decision and the hash masking; the IKE SA states of `swanctl --list-sas` and the status
verdict; the direct bridge (no upstream, ad block, LAN password).

## 0.5.4 — 2026-12-11 (faster connect: raced Aether instance reused, Windscribe port cache, lighter IKEv2 CA handling)

### Improved — Aether race: the winner is used as it is (`crates/core/src/session.rs`)
The winning lane of the stage-1 race (on `18191`/`18192`) is no longer killed and started again on `1819`. Its engine, already
connected and measured, becomes the session's stage 1; `Engine::addr()` is the SOCKS5 address handed to the bridges, the UDP relay,
Windscribe-through-Aether and Psiphon (`stage1` is no longer a constant). Only the losing lanes are stopped, and the 400 ms
"let the edge forget the race" pause is gone. A single candidate (no race) still runs on `1819`.

### Improved — Windscribe connect speed (`crates/core/src/wsmode.rs`, `wsproto.rs`)
* The last WireGuard port that worked is cached in `windscribe-wg-port` (next to the other state files, mode `0600`, written
  atomically, only ports of `WG_PORTS` are accepted) and tried first on the next connection. A port the user chose explicitly
  (anything but the default 443) is still respected.
* An explicit **IKEv2** choice goes straight to IKEv2: `fetch_config` (the WireGuard API call) is only made if IKEv2 cannot be
  prepared or fails.
* **Auto:** `probe_wireguard_ports` probes 443, the cached port and the key alternative 80 at once; the first port that answers wins
  and is remembered, the others are dropped.

### Improved — IKEv2 trust anchors (`crates/helper/src/tun/ike.rs`)
`ca_files()` no longer writes and deletes up to 400 `.pem` files on every connection. The files below `/run/sepehr/ca` (public
certificates on tmpfs) are written once, stamped with a fingerprint of the system bundle and reused until the bundle changes or the
directory is damaged. The `/etc/swanctl/x509ca` copies of the file fallback stay temporary (removed right after the load).

### Fixed — status/log line of the Windscribe stage
`connecting to Windscribe (WireGuard)…` was printed whatever protocol was chosen. It now names the selected protocol
(`WireGuard`, `IKEv2` or `Auto`); through Aether it stays WireGuard (IKEv2 needs Windscribe alone).

### Fixed — `packaging/sepehr-helper.service`
`ProtectKernelModules=yes` is removed: it stopped the kernel from auto-loading `wireguard` / `xfrm_interface` on systems where the
module was not loaded yet. The unit still has no `CAP_SYS_MODULE`.

### Improved — size of four flags (`apps/desktop/ui/flags/`)
`rs.svg` (178 KB), `mx.svg` (83 KB), `es.svg` (79 KB) and `hr.svg` (30 KB) are now simple hand-written SVGs of about 1 KB each
(`viewBox="0 0 640 480"`, the national colours kept).

### Tests
Unit tests for the WireGuard port cache (private file, foreign ports refused, order, probe set), the CA cache (reused, rewritten
on change/damage, `/etc` copies never cached) and the protocol name in the log line.

## 0.5.3 — 2026-12-10 (IKEv2: duplicate `ip rule` fix)

### Fixed — IKEv2: `RTNETLINK answers: File exists` right after a successful handshake
In the real v0.5.2 test on Ubuntu, authentication and the IKEv2 connection to Windscribe succeeded, but the helper then stopped with
`ikev2 failed: ip -4 -batch /run/sepehr/up.batch failed: RTNETLINK answers: File exists` (`up.batch:5`).

**Cause.** `up_ike` installs `rule add priority 80 to <node>/32 lookup main` before `swanctl --initiate`, and the second install
(`route_batch(p, true)`) contained the very same rule again, so the kernel refused the duplicate and the whole tunnel was torn down.

**Fix.** The node rule (`PRIO_IKE_SERVER`) is installed exactly once. `route_batch(p, true)` is split into `route_batch_base` (everything
except the node rule) and the node rule; `ike::ike_up_batches` returns the two install batches `up_ike` runs. The teardown set
(`route_batch(p, false)`, `state.json`, the error path, `down`) still deletes the node rule. A rule left by a crashed run is dropped
before the first add. Unit test `ike_up_installs_the_node_rule_exactly_once` guards against any duplicated rule.

### Fixed — IKEv2: the `eap-identity` plugin
Besides `libcharon-extauth-plugins` (`eap-mschapv2`), EAP-MSCHAPv2 needs `eap-identity` from `libcharon-extra-plugins` on Debian/Ubuntu.
The plugin check now requires it and names the package (Fedora/Arch: `strongswan`); `INSTALL_HINT` and the Persian UI messages list it.

### Improved — error text of `swanctl --initiate`
Long error texts keep their beginning **and their end** (the real cause is printed last) instead of only the first 500 characters, which
were the routine IKE_SA_INIT lines. Passwords and user names stay redacted.

## 0.5.2 — 2026-12-09 (IKEv2 plugin check fix for Ubuntu/Debian)

### Fixed — IKEv2: `charon lacks the plugin(s) md4`
On Ubuntu, v0.5.1 stopped before connecting: `ikev2 failed: strongSwan is unavailable: charon lacks the plugin(s) md4`, although
`swanctl --stats` listed `eap-mschapv2`, `openssl`, `gcrypt` and `vici`.

**Cause.** `ike::missing_plugins` required the literal plugin name `md4`. Current Debian/Ubuntu/Fedora/Arch strongSwan builds have no
separate `md4` plugin: the MD4/DES for `eap-mschapv2` come from `openssl` (legacy provider) or `gcrypt`.

**Fix.** The check now needs `eap-mschapv2` and any one MD4 provider (`md4`, `openssl`, `gcrypt`; `wolfssl`/`botan` are accepted as
well). A real gap is reported with the matching packages (Debian/Ubuntu `libcharon-extauth-plugins` / `libstrongswan-standard-plugins`,
Fedora `strongswan`, Arch `strongswan`). Unit tests cover the real Ubuntu `swanctl --stats` output, each provider alone and the
messages. No other obstacle was found on the IKEv2 path.

## 0.5.1 — 2026-12-08 (IKEv2 connection registration fix)

### Fixed — IKEv2: `CHILD_SA config 'sepehr-child' not found`
In the real v0.5.0 test on Linux WireGuard (direct and through Aether), hashed accounts and account switching all worked, but IKEv2
failed with `swanctl --initiate … failed: … plugin '…' failed to load … initiate failed: CHILD_SA config 'sepehr-child' not found`
and the session fell back to WireGuard.

**Cause.** `swanctl_stdin` decided with `out.status.success() && !text.contains("loading connection") || text.contains("loaded
connection")`. `swanctl --load-all --noprompt --file /dev/stdin` exits `0` when it loads nothing (the input is unreadable under the
distribution's AppArmor profile, a broken plugin, …), so the helper took *nothing loaded* for a success: the file fallback never ran,
`sepehr-ike` / `sepehr-child` never reached charon and `--initiate` failed. The harmless `plugin '…': failed to load` warnings were the
first lines of the error text and hid the real cause.

**Fix** (`crates/helper/src/tun/ike.rs`).
- A load only counts when swanctl prints `loaded connection 'sepehr-ike'` (`load_outcome`), and it is then **proved** with
  `swanctl --list-conns` (the connection *and* `sepehr-child` must be listed, `conn_registered`). Anything else tries the next strategy.
- Two strategies: (1) the pipe `--file /dev/stdin` (no file with the password); (2) a `0600` file in `/etc/swanctl/conf.d` and the trust
  anchors as `/etc/swanctl/x509ca/sepehr-N.pem` (paths a stricter Ubuntu/Debian AppArmor profile lets `swanctl` read), both removed at
  once, also by `cleanup`. The final error lists what each strategy said.
- `clean_swanctl_text` drops the `plugin '…': failed to load` warnings from every swanctl error shown to the user (and from the
  `--initiate` error); credentials stay redacted.
- Before the tunnel is built, `swanctl --stats` is checked for the charon plugins EAP-MSCHAPv2 needs (`eap-mschapv2`, `md4`); if they
  are missing the error says `sudo apt install libcharon-extauth-plugins` (Persian text in the UI) and WireGuard is used.
- `modprobe xfrm_interface` is tried before the XFRM link is created and by the `.deb`/`.rpm` post-install and `install.sh`
  (`ProtectKernelModules=yes` stays: the kernel auto-loads the module itself, the unit never needs `CAP_SYS_MODULE`).

### Added
- **Official 32-character hash.** `normalize_account_hash` reduces what a user pastes (quotes, `Bearer …`, `Authorization: Bearer …`,
  `authHash=…`, `session_auth_hash: …`) to the bare hash. It is the `authHash` of the official apps (= their `session_auth_hash`), which
  `login_hash` sends as `Authorization: Bearer <hash>` to `GET /Session`, exactly like Windscribe/Desktop-App's login with an auth hash.
  The GUI and `sepehr windscribe login-hash` use it; the hash is still stored only in the `0600` vault and never logged.
- Tests: load outcome (the exact v0.5.0 case), plugin-noise filtering, `--list-conns` parsing, charon plugin check, pasted-hash forms.

## 0.5.0 — 2026-12-07 (Windscribe TUN fix, IKEv2 + Auto, several accounts, hashed accounts)

### Fixed — Windscribe in TUN mode stuck at «checking the connection with a real request…»
In Proxy mode Aether + Windscribe connected in 3 s, but with the full TUN (`sepehrwg0`) the WireGuard handshake succeeded and the
connection test then timed out (`gate attempt 1 failed: … cp.cloudflare.com/generate_204 … operation timed out`).

**Cause.** Windscribe's resolver inside the tunnel (`10.255.255.1` / `.3`, returned as `cfg.dns`) is in `10.0.0.0/8`, and the whole
`10.0.0.0/8` is in the bypass list (nft set `@bypass4`). Every DNS packet to it was marked `0xfe`, routed through the main table (outside
`sepehrwg0`) and then refused by the DNS-leak guard (`oifname != "sepehrwg0" udp dport 53 reject`). In addition `wsmode.rs` ignored
`cfg.dns` and always used the constant `10.255.255.1`.

**Fix.**
- The helper carves the tunnel resolver and Windscribe's `10.255.255.0/24` out of every bypass set (`CidrSet::subtract`), puts
  `ip daddr {…} accept` first in the `route_out` chain (never marked, whatever the sets contain) and adds an `ip rule … to <resolver range>
  lookup 7777` (priority 85) so even split-tunnel users reach it through the tunnel. Same for `sepehrwg0`, `sepehrike0` and the hev TUN's
  virtual resolver rules are unchanged.
- `wsmode::dns_for(settings, cfg.dns)`: the user's DNS, else the server's own resolver, else `10.255.255.1`.

### Added
- **IKEv2 next to WireGuard, plus Auto.** Protocol choice «خودکار / WireGuard / IKEv2» (`--ws-protocol`). IKEv2 uses strongSwan
  (`swanctl`, EAP-MSCHAPv2 credentials from `ServerCredentials?type=ikev2`, server identity = node host name, system CA bundle) with a
  route-based XFRM interface `sepehrike0`, so it shares the WireGuard policy routing: Kill Switch, DNS guard, IPv6 rejection and the
  Iran/LAN/split bypass. IKE/ESP to the node is routed to the main table and allowed through the kill switch. TUN mode and «ویندسکرایب خالی»
  only; in proxy mode, behind Aether or without strongSwan the session transparently uses WireGuard and shows a Persian/English notice
  (with the exact packages to install). **Auto** probes a userspace WireGuard handshake and a raw `IKE_SA_INIT` on the current network and
  picks the reachable and faster protocol (WireGuard unless IKEv2 is ≥ 25 % quicker); each is the fallback of the other.
- **Several Windscribe accounts + auto-switch.** `wsaccounts.rs`: vault `windscribe-accounts.json` (`0600`), per-account WireGuard keys,
  plan and data used; add / activate / remove / refresh. When the active account is out of data (or its session is gone) at connect time —
  or while connected (checked every 5 minutes) — Sepehr activates the next account that has data and reconnects. Pro / unlimited first,
  then the most data left.
- **Hashed (anonymous) accounts.** Log in with the account hash (`GET /Session` with the hash as the Bearer token), or create one online
  (`AuthToken/signup` → in-app CAPTCHA → `POST /Users` with a generated user name and password); the hash is shown once for copying. Server
  refusals (rate limit, attestation, limits) are reported clearly.
- GUI: account list, hash field, «ساخت حساب هَش‌شده», protocol picker, auto-switch toggle; CLI: `windscribe accounts|use|remove|login-hash|signup`,
  `--ws-protocol`, `--ws-auto-switch`.
- CI: `print-nft --ike` is parsed by `nft -c` as well.

### Security / privacy
- Passwords, account hashes, `session_auth_hash`, WireGuard keys and IKEv2 credentials are never logged or printed (`Debug` is redacted;
  `swanctl` gets its configuration through a pipe, its errors are scrubbed). Account / session files are `0600`.

### Tests
- Regression: the tunnel resolver in `10.0.0.0/8` is never bypassed (set, nft rule, ip rule; Windscribe `.1`, `.2`, `.3` and a custom resolver),
  `CidrSet::subtract`, `swanctl.conf`, IKE validation, routing and kill-switch rules, `list-sas` parsing, the `IKE_SA_INIT` probe, protocol
  choice and fall-back rules, the account vault (selection, secrecy, `0600`), hashed login / sign-up parsing and redaction.

Unchanged: the four connection modes, Proxy and TUN, the GPU/CPU diet, WebView teardown on tray close, no Quick Presets / auto-start,
«فلسطین اشغالی» for `IL`, Linux only.

Known limits: IKEv2, hashed sign-up and account switching were verified by unit tests and `nft -c`, not against a live Windscribe account.

## 0.4.3 — 2026-12-06 (Kernel WireGuard under AppArmor)

Bug-fix release: connecting to Windscribe in Kernel WireGuard mode (`sepehrwg0`) failed on current Ubuntu with
`wg set sepehrwg0 private-key /run/sepehr/wg.key … failed: fopen: Permission denied`. Login, the CAPTCHA, the server list
and the WireGuard key request already worked in 0.4.2.

### Cause
Recent Ubuntu releases ship an enforcing AppArmor profile for `/usr/bin/wg` (`/etc/apparmor.d/wg`). It only lets `wg` open
files below `/etc/wireguard` and grants no `dac_override`, so even the root helper's `wg` could not `fopen`
`/run/sepehr/wg.key` / `wg.psk`.

### Fixed
- The helper no longer gives `wg` any file path under `/run/sepehr`. The interface is configured with
  `wg setconf sepehrwg0 /dev/stdin`, the configuration (private key, `FwMark`, peer with preshared key, endpoint, allowed IPs,
  keepalive) being written to a **pipe created by the root helper**. Such a pipe is accepted by the AppArmor profile, and it
  works unchanged on Fedora, Arch, Debian and every system without AppArmor. No user ever has to edit
  `/etc/apparmor.d`. As a bonus the secrets no longer touch the disk at all.
- Safety net: if a (stricter) profile also refuses the pipe with `Permission denied`, the helper falls back to a `0600`
  file inside `/etc/wireguard` (the one place the profile allows), used for a single `wg setconf` and removed immediately
  (the directory too, when the helper had to create it). Leftovers from a crash or from 0.4.2 are removed by `cleanup`.
- Reviewed the later steps: `wg show <if> latest-handshakes` and `wg set <if> peer <pub> endpoint <ip:port>` (port search /
  hot switch) open no file and only use netlink, `ip link add/set/del` and `modprobe` have no profile — no similar limit exists.

### Security / privacy
- The private key and the preshared key are still never on a command line (argv) and never logged. `wg`'s own error text
  (which can echo a key) is scrubbed of both keys before it becomes an error message.

### Tests
- New unit tests: the `wg setconf` text (FwMark, endpoint, keepalive, optional preshared key, no keys rejected by `setconf`),
  redaction of both keys from `wg` errors, and the location of the fallback file.

Unchanged: the four connection modes, Proxy and TUN, the GPU/CPU diet, WebView teardown on tray close, no Quick
Presets / auto-start, «فلسطین اشغالی» for `IL`, Linux only.


## 0.4.2 — 2026-12-05 (Windscribe CAPTCHA login)

Bug-fix release: logging in to Windscribe failed with *«ویندسکرایب برای ورود کپچا خواسته است که در برنامه قابل حل نیست»*
(`Windscribe: login needs a CAPTCHA`) because the API now asks for a CAPTCHA on (almost) every login and v0.4.1 could only
report it.

### Fixed
- **The CAPTCHA is shown inside Sepehr and the login continues.** Following `Windscribe/wsnet` and `Windscribe/Desktop-App`
  (`authTokenLogin`, `buildCaptchaParams`, the CLI's ASCII CAPTCHA) and checked against the live API:
  - `POST /AuthToken/login` now sends `captcha_type=ascii`; the answer carries `captcha.ascii_art` (base64 text drawing of
    four digits). The GUI shows it in a monospace box, the user types the digits.
  - If the server returns the slider puzzle anyway (`background`, `slider`, `top`), the GUI shows it too: drag the piece, the answer
    (offset in background pixels) and the pointer trail are sent on release, like the official client.
  - The answer goes into `POST /Session` as `captcha_solution` (+ `captcha_trail[x|y][i]`) next to `secure_token` / `secure_token_sig`.
  - A wrong answer (`708 Invalid CAPTCHA solution`) or an expired token simply yields a new CAPTCHA (also a «کپچای جدید» button).
  - An optional 2FA field sits next to the CAPTCHA so a 2FA account does not have to solve it twice.
- **CLI**: `sepehr windscribe login` prints the CAPTCHA as text and asks for the digits (`$SEPEHR_WS_CAPTCHA` answers the first one in scripts).
- CAPTCHA data is validated before it reaches the page (base64 only, size limits, control characters stripped from the text art).
- Persian (`msgFa`) and English strings for the new UI; the error for an unsupported CAPTCHA kind is reworded.

### Security / privacy
- A waiting login keeps the password in memory only, never on disk, and drops it on success, failure and cancel. Password, session
  token, secure token and WireGuard keys are still never logged; the session file is still written with mode `0600`.

### Tests
- New unit tests: the live ASCII CAPTCHA answer, slider answers and rejection of non-base64 images, unknown CAPTCHA kinds, `708`
  wrong-answer detection, `captcha_*` form fields (3-decimal trail, last 50 points, non-finite values), redacted `Debug` of tickets.
- `check.js` verifies the CAPTCHA elements, the commands used by the page and that the CAPTCHA UI stays flat (no filters/shadows).

Unchanged: the four connection modes, Proxy and TUN, the GPU/CPU diet, WebView teardown on tray close, no Quick
Presets / auto-start, «فلسطین اشغالی» for `IL`, Linux only.

## 0.4.1 — 2026-12-04 (Windscribe login fix)

Bug-fix release: logging in to Windscribe with v0.4.0 failed immediately with
`Windscribe: API error 500: Missing client authentication values.`

### Fixed
- **Every API request now carries `Authorization: Bearer <session_auth_hash>`; requests without a session
  (login, `AuthToken/login`) send wsnet's default `Bearer 0`.** v0.4.0 sent no header on login, which the API
  answers with the 500 above. Verified against `Windscribe/wsnet` (`BaseRequest::bearerToken_ = "0"`) and the
  live API (no header → 500; any Bearer → the request is evaluated, e.g. `701` for a fake session).
- **Login follows the official client**: `POST /AuthToken/login` (username) → `secure_token`, then `POST /Session`
  with `secure_token` and `secure_token_sig = SHA-256(secure_token + salt)` (the API's own `token_sig` equals this
  value). A CAPTCHA answer is reported as such instead of a cryptic failure.
- **Empty parameters are dropped** like wsnet does: an empty `2fa_code` is rejected by the API (`502`, "2fa code is
  too short"); it is now only sent when the user typed a code.
- **`platform` and `app_version`** now match the official Linux client (`linux_deb_x64` / `linux_deb_arm64`,
  `2.26.6`; v0.4.0 sent `linux` / `2.14.0`, older than the release that dropped `client_auth_hash`). If the API
  answers `1337 Unexpected client version`, the login retries with the next official version.
- **Legacy client authentication as a safety net**: if the API still answers "Missing client authentication
  values" to the Bearer form, the request is repeated once the way wsnet <= 2.16.14 sent it
  (`time` + `client_auth_hash = MD5(shared key + time)` + `session_auth_hash` parameter). New dependency: `md-5`.
- Persian (`msgFa`) translations for the raw API errors 500 / 502 / 708 / 1337 and a generic "API error N".

### Tests
- New unit tests: RFC 1321 MD5 vectors, `client_auth_hash` and `secure_token_sig` vectors, required parameters
  and headers of Session / Inventory / WgConfigs requests, empty-`2fa_code` handling, and parsing of Session,
  AuthToken, Inventory and `WgConfigs/init` answers in the wsnet / Desktop-App shape.

Unchanged: the four connection modes, Proxy and TUN, the GPU/CPU diet, WebView teardown on tray close, no Quick
Presets / auto-start, «فلسطین اشغالی» for `IL`, Linux only, `0600` session file, no secrets in logs or `Debug`.

## 0.4.0 — 2026-12-04 (Windscribe)

Exactly **four** connection modes now: Aether only, Aether + Psiphon, **Windscribe only** and **Aether + Windscribe**.

### Added
- **`windscribe` mode (direct, near-zero overhead).** TUN: **Kernel WireGuard** `sepehrwg0` (MTU 1420) brought up by
  `sepehr-helper` — the data path is the kernel: no `hev-socks5-tunnel`, no local bridge. Same policy routing as
  before: table 7777, fwmark loop guard for the WireGuard socket, Iran + LAN bypass in `table ip sepehr_rt`,
  IPv6/DNS leak guard, `sepehr_ks` kill switch, DNS = Windscribe's resolver (or the user's choice). Keys travel
  only over the root-only helper socket and live in `0600` files under `/run/sepehr` for one `wg set` call.
  Live statistics come from `/sys/class/net/sepehrwg0/statistics/{rx,tx}_bytes`; `monitor()` also watches the
  interface and the WireGuard handshake age (a handshake older than 200 s reconnects).
- **Userspace WireGuard** (`wgstack.rs`: `boringtun` + `smoltcp` + a local SOCKS5 server). It is the engine for
  **system-proxy mode (no root)** and the **automatic fallback** when the `wireguard` module or `wg` is missing.
  Its SOCKS5 port is the egress of the existing bridge (HTTP + SOCKS5, Iran bypass, ad blocking). DNS names are
  resolved *inside* the tunnel.
- **`aether_windscribe` mode (indirect, anti-DPI).** Aether comes up first with the same brain; Windscribe's
  WireGuard UDP packets then travel through **Aether's own SOCKS5 `UDP ASSOCIATE`** (`wgudp.rs`, inner MTU 1280,
  no TCP-over-TCP) via a local UDP relay. Works with the kernel interface (TUN) and the userspace engine (proxy).
- **Alternative ports:** the chosen port first (443 by default), then 80, 53, 123, 1194 and 65142 until the
  handshake completes (kernel: `wg set … endpoint` through the new helper command `wg_endpoint`; via Aether:
  the relay's destination port changes).
- **Live hot-switch Aether ↔ Aether + Windscribe** with Aether (stage 1) untouched: proxy mode swaps the bridge
  egress; TUN swaps hev-socks5-tunnel for `sepehrwg0` (and back). On any failure it rolls back to the previous
  mode; only if the TUN cannot be restored does the session reconnect. Every other change of mode reconnects.
- **UI:** four-mode selector, chain diagram *You ← Windscribe ← Web* (direct) and *You ← Aether ← Windscribe ←
  Web*, Windscribe account card (login with username/password, 2FA step, “log in through Aether”, plan, data-use
  bar or “unlimited”, refresh, log out; it appears on Home when a Windscribe mode is chosen without login),
  location list (Persian/English search, flags, favourites, Pro badge/lock for free accounts, WireGuard port
  choice), Windscribe DNS setting, tray entries for all four modes. Israel is «فلسطین اشغالی» in every list.
- **CLI:** `sepehr up` (alias of `connect`), `--mode windscribe|aether-windscribe`, `--ws-location`, `--ws-port`,
  `--ws-dns`, `sepehr mode windscribe|aether-windscribe`, and `sepehr windscribe login|logout|status|locations`.
- `crates/core/src/windscribe.rs`: account/API client (login + 2FA, SessionStatus, locations, WgConfigs).
- Flags and Persian names for ten more Windscribe countries (AL, AM, BA, BY, GE, ID, KZ, MK, RU, SI).
- Packages recommend `wireguard-tools`.

### Fixed
- **`[hidden]` never won against `.btn { display:inline-flex }` / `.row { display:flex }`**, so `#btn-rotate`
  (even in Aether-only / disconnected) and `#row-ech`, `#row-lanpw` were always visible. `style.css` now has
  `[hidden] { display: none !important; }` and `check.js` fails if it is removed.
- Persian translations (`msgFa`) for the Aether UDP-carrier error and for every Windscribe error.
- **Fast Aether crashes lost their real reason** (a race: `wait_ready` saw the dead process before the stderr reader
  delivered the last line, which also made `readiness_gate_ignores_an_open_but_silent_port_and_stops_on_exit` flaky on CI);
  it now waits up to 400 ms for the fatal line.
- The tray's “change server” item is only enabled for Aether + Psiphon (it replaces Psiphon only).
- Anti-WebRTC (which blocks the user's UDP) is not applied together with a Windscribe mode, because the
  WireGuard engine itself needs UDP.

### Tests / CI
- New unit tests: userspace tunnel end-to-end (handshake + SOCKS5 CONNECT through boringtun/smoltcp against a fake
  node), SOCKS5 UDP ASSOCIATE relay (and port change), WireGuard parameters (`sepehrwg0`, MTU 1420/1280, DNS,
  endpoint, fwmark), routing/nft built from the session's own parameters, port search, handshake age parsing, the
  live-switch planner and rollback semantics, four-mode config round trips, CLI flags, UI product rules.
- CI validates every ruleset of both `sepehr0` and `sepehrwg0` (aether and chain flavour) with
  `sudo unshare -n nft -c -f`.

### Known limits
- The Windscribe endpoints were exercised only against fakes (no Windscribe account was available while
  developing); the login may demand a CAPTCHA, which is reported as such.
- Kernel WireGuard needs `wireguard-tools` (`wg`) and the module; without them the userspace engine is used.
- The userspace engine carries TCP (and in-tunnel DNS); UDP/QUIC from applications is dropped in proxy mode as
  it is with Psiphon. Kernel WireGuard carries everything.
- Windscribe-only on Kernel WireGuard has no local bridge, so LAN sharing is not available in that combination.
- The public Windscribe sources contain no alternate API domains; Aether is the fallback route to the API.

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

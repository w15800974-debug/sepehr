# Sepehr — سپهر

A **native Linux client** for [Aether](https://github.com/CluvexStudio/Aether) with an optional
[Psiphon](https://github.com/CluvexStudio/psiphon-tunnel-core) second hop. Rust workspace, no Electron, no simulator:
everything here is real code that CI builds on `ubuntu-latest`.

```
Aether only        you ──► Aether (MASQUE h3/h2 · WireGuard · gool · mim, anti-DPI) ──► Internet
Aether + Psiphon   you ──► Aether (anti-DPI hop) ──► Psiphon (clean exit IP, choose the country) ──► Internet
```

* **Two routing modes** — *System proxy* (GNOME/Cinnamon via `gsettings`, KDE Plasma 5/6 via `kwriteconfig`, no root)
  and *TUN* (a real layer-3 interface `sepehr0`, MTU 1280, through the small privileged `sepehr-helper`).
* **Smart anti-DPI brain** — fair parallel race of a WireGuard and a MASQUE lane on separate identities, per-network memory,
  `UDP_SILENT / TLS_RESET / SCAN_EMPTY / TCP_BLOCKED / API_BLOCKED / IDENTITY_DAMAGED` detection, automatic fragmentation on TLS reset,
  early UDP abandon (~7 s), a real readiness gate (never "port open") and a real HTTP/HTTPS Smart Connection Gate before "connected".
* **Psiphon exit country** — 56 choices (Automatic + 55 countries), validated, with automatic fallback to *Automatic*; always `UpstreamProxyUrl socks5://127.0.0.1:1819`.
* **CLI** and **GUI** (Tauri v2): tabbed UI (Home · Regions · Settings · Diagnostics), glow-ring connect button, live chain diagram and
  sparklines, 56 regions with SVG flags and favourites, dark/light theme, Persian RTL / English (bundled Vazirmatn font), dynamic tray icon.
* **Background by design** — closing the window minimises to the tray and keeps the tunnel; *Quit* in the tray menu is the only exit.
  The GUI also **attaches** to a session started by the CLI (live status, disconnect).
* `sepehr bypass <command>` runs a single program outside the tunnel.

## Install

Download from the [Releases](../../releases) page: `.deb`, `.rpm`, `.tar.gz` (with `install.sh` / `uninstall.sh`) or `.AppImage`
(the AppImage needs `libwebkit2gtk-4.1` on the host and is for the GUI in proxy mode; for TUN mode install the `.deb`/`.rpm`/`.tar.gz`
so Polkit can authorise the root-owned helper). Verify with `SHA256SUMS.txt`.
The packages enable `sepehr-helper.socket` and add the installing user to the group `sepehr` (log in again once), so TUN mode connects without a prompt.

> **Compatibility:** v0.2.0 is built on GitHub's `ubuntu-latest` (Ubuntu 24.04, glibc 2.39), so it needs glibc ≥ 2.38 — Ubuntu 24.04+, Debian 13, Fedora 39+, Arch and similar. Older distros (Debian 12, Ubuntu 22.04) need a build on an older base; this is on the roadmap together with aarch64.

```bash
sudo apt install ./sepehr_0.2.0_amd64.deb          # Debian/Ubuntu
sudo dnf install ./sepehr-0.2.0-1.x86_64.rpm       # Fedora
tar xzf sepehr-0.2.0-linux-x86_64.tar.gz && cd sepehr-0.2.0-linux-x86_64 && sudo ./install.sh
```

## CLI

```bash
sepehr connect --mode chain --region DE --tun      # Aether → Psiphon(DE), whole system through sepehr0
sepehr connect --mode aether                       # Aether only, system proxy
sepehr connect --mode chain --detach               # run in the background
sepehr status [--json]    sepehr regions [filter]    sepehr disconnect
sepehr diagnose           sepehr logs                sepehr env
sepehr bypass firefox     # one program outside the tunnel (TUN: via group 'sepehr')
```

## Build from source

```bash
cargo test --workspace
scripts/build-engines.sh       # aether (Rust), psiphon-tunnel-core (Go, CGO_ENABLED=0), hev-socks5-tunnel (C)
cargo build --release -p sepehr-cli -p sepehr-helper
cargo build --release -p sepehr-desktop --features custom-protocol
scripts/package.sh v0.2.0
```

Linux x86_64 only for v0.2.0 (aarch64 is planned). See [ARCHITECTURE.md](ARCHITECTURE.md) for every design decision and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (published with each release) for licenses. psiphon-tunnel-core is GPL-3.0 and runs as a separate process.

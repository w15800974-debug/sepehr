<p align="center">
  🌐 <a href="https://w15800974-debug.github.io/sepehr/"><b>وب‌سایت رسمی سپهر · Official website</b></a>
  — https://w15800974-debug.github.io/sepehr/
</p>

# Sepehr — سپهر

[فارسی](#فارسی) · [English](#english)

---

## فارسی

**سپهر** یک کلاینت **بومی لینوکس و اندروید** برای [Aether (اتر)](https://github.com/CluvexStudio/Aether) است که حالت‌های اختیاری
[Psiphon (سایفون)](https://github.com/CluvexStudio/psiphon-tunnel-core) و Windscribe را هم دارد. هستهٔ مشترک به زبان Rust نوشته شده (با واسط Tauri v2 در دسکتاپ لینوکس و Kotlin + JNI در اندروید؛ بدون Electron و بدون روت).
همهٔ بسته‌های لینوکس (`.deb`، `.rpm`، `.AppImage`، `.tar.gz`) و فایل‌های اندروید (`.apk` برای `arm64-v8a`، `armeabi-v7a` و `x86_64`) در GitHub Actions ساخته می‌شوند.

```
اتر خالی        شما ──► Aether (ضد DPI: MASQUE · WireGuard · gool · mim) ──► اینترنت
اتر + سایفون    شما ──► Aether (گام ضد DPI) ──► Psiphon (IP خروجی تمیز، انتخاب کشور) ──► اینترنت
ویندسکرایب خالی شما ──► Windscribe (WireGuard) ──► اینترنت
اتر + ویندسکرایب شما ──► Aether ──► Windscribe (WireGuard) ──► اینترنت
```

### امکانات

- **چهار حالت اتصال:** «اتر خالی»، «اتر + سایفون»، «ویندسکرایب خالی» و «اتر + ویندسکرایب»؛ ۵۶ منطقهٔ خروجی برای سایفون و فهرست لوکیشن‌های ویندسکرایب.
- **دو روش مسیریابی در هر چهار حالت:** *پروکسی سیستم* (بدون root) و *تونل کامل TUN*؛ موتور تونل بسته به حالت اتصال انتخاب می‌شود.
- **سوییچ زنده:** از v0.3.0 جابه‌جایی میان اتر و اتر + سایفون بدون قطع Aether ممکن است؛ در v0.4.0 جابه‌جایی میان اتر و اتر + ویندسکرایب هم بدون قطع Aether انجام می‌شود.
- **تعویض سرور / تغییر IP:** فقط سایفون عوض می‌شود، Aether قطع نمی‌شود.
- **به‌روزرسانی داخل برنامه:** بررسی آخرین ریلیز GitHub (در حال اتصال، از طریق پل محلی)، دانلود، **بررسی اجباری SHA-256** و نصب (`pkexec` برای deb/rpm، جایگزینی اتمی برای AppImage).
- **اشتراک LAN:** IP واقعی شبکهٔ محلی، نام کاربری، گذرواژه و **QR Code آفلاین (SVG محلی)** برای گوشی.
- **Split Tunneling و DNS:** IP/CIDR یا دامنهٔ مستقیم/مسدود؛ انتخاب DNS (Cloudflare، Google، Quad9، AdGuard یا سفارشی) در حالت TUN.
- **مغز هوشمند ضد DPI:** مسابقهٔ موازی WireGuard و MASQUE، حافظهٔ هر شبکه، تشخیص `UDP_SILENT / TLS_RESET / …`، گیت اتصال واقعی HTTP/HTTPS پیش از «متصل».
- **پس‌زمینه:** بستن پنجره اتصال را قطع نمی‌کند؛ WebView کاملاً نابود می‌شود (مصرف GPU/RAM پس‌زمینه ≈ صفر) و فقط بک‌اند Rust و آیکون Tray زنده می‌مانند. خروج کامل فقط از «خروج / Quit» در منوی Tray است.
- **تک‌نمونه‌ای:** اجرای دوبارهٔ برنامه فقط پنجرهٔ نمونهٔ اول را نشان می‌دهد.
- **اندروید بومی بدون نیاز به روت (اندروید ۸.۰ تا ۱۵/۱۶):** پشتیبانی کامل از `VpnService`، ویندسکرایب کاربری (`boringtun` + `smoltcp`) بدون نیاز به ماژول کرنل، حالت ۳ مسیره و هوش مصنوعی (AI Mode)، بای‌پس برنامه‌های نصب‌شده (همراه بانک، اسنپ و ...)، نوتیفیکیشن پایدار با دکمهٔ قطع سریع، کاشی Quick Settings و Always-On VPN؛ آمادهٔ نصب روی پردازنده‌های `arm64-v8a` (اکثر گوشی‌های جدید)، `armeabi-v7a` (گوشی‌های قدیمی‌تر ۳۲ بیتی) و `x86_64` (تبلت/شبیه‌ساز).
- رابط فارسی (RTL) و انگلیسی (LTR)، تم تاریک/روشن، فونت Vazirmatn، عیب‌یابی یک‌کلیکی و لاگ زنده.

> این پروژه عمداً **Tor، Xray/V2Ray، کانفیگ دستی، چت هوش مصنوعی، پروفایل‌های آماده و شروع خودکار هنگام بوت** ندارد.

### نصب

از صفحهٔ [Releases](../../releases) فایل مناسب را بگیرید و با `SHA256SUMS.txt` بررسی کنید.

#### اندروید (Android 8.0–16، بدون نیاز به روت)

از صفحهٔ [Releases](../../releases) فایل `.apk` متناسب با گوشی خود را دانلود و نصب کنید (و در صورت تمایل با `SHA256SUMS.txt` بررسی کنید):

- `sepehr-android-arm64-v8a.apk` — پیشنهادی برای اکثر گوشی‌های مدرن ۶۴ بیتی
- `sepehr-android-armeabi-v7a.apk` — برای گوشی‌های قدیمی‌تر ۳۲ بیتی
- `sepehr-android-x86_64.apk` — برای شبیه‌سازها و تبلت‌های x86_64
- `sepehr-android-universal.apk` — نسخهٔ جامع شامل هر سه معماری

#### لینوکس

```bash
# Debian / Ubuntu (پیشنهادی؛ شامل Polkit برای TUN)
sudo apt install ./sepehr_0.14.0_amd64.deb

# Fedora
sudo dnf install ./sepehr-0.14.0-1.x86_64.rpm

# tar.gz (با install.sh / uninstall.sh)
tar xzf sepehr-0.14.0-linux-x86_64.tar.gz && cd sepehr-0.14.0-linux-x86_64 && sudo ./install.sh

# AppImage (فقط GUI؛ نیازمند libwebkit2gtk-4.1 روی سیستم)
chmod +x Sepehr-0.14.0-x86_64.AppImage && ./Sepehr-0.14.0-x86_64.AppImage
```

بسته‌ها `sepehr-helper.socket` را فعال می‌کنند و کاربر نصب‌کننده را به گروه `sepehr` اضافه می‌کنند (یک بار خارج و وارد شوید).
برای حالت TUN، نصب `.deb`/`.rpm`/`.tar.gz` لازم است تا Polkit بتواند helper متعلق به root را تأیید کند؛ AppImage برای پروکسی سیستم مناسب است.

> **سازگاری:** ریلیز روی Ubuntu 24.04 (glibc 2.39) ساخته می‌شود؛ یعنی glibc ≥ 2.38 لازم است (Ubuntu 24.04+، Debian 13، Fedora 39+، Arch).

### شرایط فیلترینگ خیلی سنگین

* **حالت اضطراری بدون سرور:** یک کلید در صفحهٔ اتصال (یا `--emergency`). همهٔ روش‌های ضد DPI اتر و سایفون را یک‌جا و با صبر بیشتر امتحان می‌کند.
* **پل اضطراری با سرور:** در تنظیمات، یک یا چند سرور به ترتیب فالبک وارد کنید: تونل SSH (بدون نصب چیزی روی سرور، فقط نام کاربری و رمز)، یا پروکسی SOCKS5 / HTTP(S). پل فقط TCP دارد و سپهر خودکار مسیرهای سازگار را انتخاب می‌کند. رمز در `settings.json` (فقط برای کاربر خودتان خواندنی) ذخیره می‌شود و در لاگ نمی‌آید.

### پروکسی سیستم یا TUN؟

| | پروکسی سیستم | تونل کامل (TUN) |
|---|---|---|
| نیاز به root | خیر | از طریق `sepehr-helper` (Polkit / systemd) |
| پوشش | برنامه‌هایی که پروکسی سیستم را رعایت می‌کنند | همهٔ برنامه‌ها (لایهٔ ۳) |
| DNS | برنامه‌های آگاه از پروکسی نام دامنه را به پل می‌دهند | ریزالور مجازی `198.18.0.2` داخل تونل، بدون نشت |
| Kill Switch / UDP | ندارد | Kill Switch با nftables؛ در «اتر خالی» UDP/QUIC از Aether عبور می‌کند، در «اتر + سایفون» QUIC رد می‌شود تا مرورگر به TCP برگردد |
| مناسب برای | استفادهٔ سبک، مرورگر | بازی/برنامه‌هایی که پروکسی را نادیده می‌گیرند |

### سوییچ زندهٔ اتر ↔ سایفون

- **اتر خالی → اتر + سایفون:** مرحلهٔ ۱ (Aether) دست‌نخورده می‌ماند؛ سایفون با `UpstreamProxyUrl socks5://127.0.0.1:1819` بالا می‌آید، گیت اتصال را رد می‌کند، سپس egress زنده جابه‌جا می‌شود. در TUN رلهٔ UDP خاموش و قانون `udp dport 443 reject` با فرمان `SetChain { chain: true }` در helper اضافه می‌شود. در صورت خطا همه‌چیز به اتر خالی برمی‌گردد.
- **اتر + سایفون → اتر خالی:** فقط سایفون متوقف می‌شود، egress به Aether برمی‌گردد، رلهٔ UDP دوباره فعال و قانون QUIC برداشته می‌شود (`SetChain { chain: false }`).
- در UI پیام‌های «در حال افزودن سایفون… / در حال بازگشت به اتر…» نمایش داده می‌شود.

```bash
sepehr mode chain      # اضافه کردن سایفون به نشست در حال اجرا
sepehr mode aether     # بازگشت به اتر خالی
sepehr rotate          # سرور/IP جدید سایفون (Aether قطع نمی‌شود)
```

### به‌روزرسانی خودکار

تنظیمات ← «به‌روزرسانی برنامه» ← «بررسی نسخه جدید». نوع نصب (`.deb` / `.rpm` / AppImage) خودکار تشخیص داده می‌شود،
فایل و `SHA256SUMS.txt` دانلود می‌شوند و **بدون تطابق SHA-256 هیچ نصبی انجام نمی‌شود**. دانلود فقط از آدرس‌های HTTPS خود GitHub مجاز است.
برای نصب دستی لینک مستقیم دانلود قابل کپی است. در CLI: `sepehr update` و `sepehr update --install`.

### دستورات CLI

```bash
sepehr connect --mode chain --region DE --tun      # اتر ← سایفون(آلمان)، کل سیستم از sepehr0
sepehr connect --mode aether                       # اتر خالی، پروکسی سیستم
sepehr connect --mode chain --detach               # اجرا در پس‌زمینه
sepehr connect --direct-domain example.ir --block-domain ads.example.com --dns 1.1.1.1
sepehr status [--json]      sepehr disconnect       sepehr logs [N]
sepehr mode aether|chain|windscribe|aether-windscribe
sepehr rotate               sepehr update [--install]
sepehr regions [filter]     sepehr diagnose         sepehr env
sepehr reset-memory [--warp]                        # پاک‌سازی حافظهٔ هوشمند (و هویت WARP)
sepehr bypass firefox       # یک برنامه خارج از تونل
sepehr settings             sepehr version
```

گزینه‌های `connect`: `--mode`, `--region`, `--tun`/`--proxy`, `--port`, `--no-system-proxy`, `--lan-share`, `--lan-password`,
`--kill-switch`, `--anti-webrtc`, `--no-iran-bypass`, `--block-ads`, `--fragment`, `--ech`, `--split-uid`, `--split-cidr`,
`--direct-domain`, `--block-domain`, `--dns`, `--no-race`, `--no-reconnect`, `--detach`, `--save`.

### عیب‌یابی رایج

| مشکل | راه‌حل |
|---|---|
| TUN وصل نمی‌شود: «authorization was refused» | تأیید Polkit را بپذیرید یا کاربر را به گروه `sepehr` اضافه کنید و دوباره وارد شوید. |
| پورت پل اشغال است | در تنظیمات پیشرفته پورت دیگری بدهید؛ کادر env همان لحظه به‌روز می‌شود. |
| بعد از قطع، اینترنت مستقیم بسته ماند | Kill Switch فعال بوده؛ `sepehr disconnect` یا `sudo sepehr-helper cleanup`. |
| پروکسی سیستم پاک نشد | `sepehr disconnect` (پشتیبان پروکسی بازگردانده می‌شود). |
| «اتصال برقرار شد ولی پاسخ نیامد» | شبکه فیلتر است؛ تب عیب‌یابی ← اجرای تست؛ در صورت نیاز «پاک‌سازی حافظهٔ هوشمند». |
| AppImage باز نمی‌شود | `libwebkit2gtk-4.1` را نصب کنید. |

### نکات امنیتی

- GUI و CLI هرگز با root اجرا نمی‌شوند. `sepehr-helper` هر آرگومان را اعتبارسنجی می‌کند (بدون shell)، `hev-socks5-tunnel` را فقط از مسیرهای متعلق به root اجرا می‌کند و رلهٔ غیر loopback را رد می‌کند.
- اتصال به helper یک «اجاره» است: با بسته شدن اتصال مالک (یا کرش)، TUN، nftables، مسیرها و DNS برگردانده می‌شوند. helper با `--once` تا وقتی اتصالی یا TUN فعالی هست خارج نمی‌شود.
- اشتراک LAN فقط با نام کاربری و گذرواژه است. اگر گذرواژه کوتاه باشد یک گذرواژهٔ تصادفی ساخته می‌شود.
- به‌روزرسانی: HTTPS فقط به GitHub، SHA-256 اجباری، فایل تأییدنشده حذف می‌شود.
- CSP برنامه: `default-src 'self'`؛ بدون کد یا منبع از راه دور.

### ساخت از سورس

```bash
cargo test --workspace
node apps/desktop/ui/check.js
node apps/android/app/src/main/assets/ui/check.js
scripts/build-engines.sh       # aether (Rust)، psiphon-tunnel-core (Go)، hev-socks5-tunnel (C)
cargo build --release -p sepehr-cli -p sepehr-helper
cargo build --release -p sepehr-desktop --features custom-protocol
scripts/package.sh v0.14.0

# اندروید (نیازمند Android SDK 35 + NDK 27.2 + cargo-ndk + Go؛ به‌طور خودکار در GitHub Actions اجرا می‌شود)
scripts/build-android-libs.sh
cd apps/android && gradle :app:assembleRelease
```

---

## English

**Sepehr** is a **native Linux & Android client** for [Aether](https://github.com/CluvexStudio/Aether), with optional
Psiphon and Windscribe connection modes. Shared Rust core (`crates/core`) powers Tauri v2 on Linux desktop and Kotlin + JNI (`sepehr-android`) on rootless Android.
Every Linux package (`.deb`, `.rpm`, `.AppImage`, `.tar.gz`) and signed Android `.apk` (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `universal`) is built cleanly by GitHub Actions on `ubuntu-latest`.

```
Aether only        you ──► Aether (MASQUE h3/h2 · WireGuard · gool · mim, anti-DPI) ──► Internet
Aether + Psiphon   you ──► Aether (anti-DPI hop) ──► Psiphon (clean exit IP, choose the country) ──► Internet
Windscribe only    you ──► Windscribe (WireGuard) ──► Internet
Aether + Windscribe you ──► Aether ──► Windscribe (WireGuard) ──► Internet
```

### Features

- **Four connection modes:** *Aether only*, *Aether + Psiphon*, *Windscribe only* and *Aether + Windscribe*, with 56 Psiphon exit regions and a separate Windscribe location list.
- **Two routing methods in all four modes:** *System proxy* (no root) and a full TUN tunnel; the tunnel engine depends on the selected mode.
- **Live mode switching:** since v0.3.0, Aether stays up when switching between Aether and Aether + Psiphon; v0.4.0 adds the same live switch between Aether and Aether + Windscribe.
- **Change server / IP:** rotates only Psiphon; Aether stays up.
- **In-app updater:** checks GitHub Releases (through the local bridge while connected), downloads, **enforces SHA-256** and installs (`pkexec` for deb/rpm, atomic replace for AppImage).
- **LAN sharing:** real LAN address, user, password and an **offline QR code** (locally generated SVG).
- **Split tunnelling and DNS:** direct/blocked IPs, CIDRs and domains; DNS choice (Cloudflare, Google, Quad9, AdGuard, custom) in TUN mode.
- **Smart anti-DPI brain:** parallel WireGuard/MASQUE race, per-network memory, failure classification, a real HTTP/HTTPS gate before "connected".
- **Background by design:** closing the window **destroys the WebView** (≈ zero background GPU/RAM) while the Rust backend and tray keep the tunnel alive. *Quit* in the tray is the only exit.
- **Single instance:** launching the app again just raises the first window.
- **Native Rootless Android Client (Android 8.0–16 / API 26–35):** `VpnService` TUN + userspace WireGuard (`boringtun` + `smoltcp`), 3-lane smart routing + AI Mode, per-app split tunneling, live notification speed/disconnect action, Quick Settings tile, Always-On VPN, and APKs for `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `universal`.
- Persian (RTL) and English (LTR) UI, dark/light theme, bundled Vazirmatn font, one-click diagnostics, live log.

> By design there is **no Tor, Xray/V2Ray, manual config, AI chat, quick presets or auto-start on boot**.

### Install

Download from [Releases](../../releases) and verify with `SHA256SUMS.txt`.

#### Android (Android 8.0–16, rootless)

Download the `.apk` matching your device from [Releases](../../releases) and verify with `SHA256SUMS.txt`:

- `sepehr-android-arm64-v8a.apk` — recommended for modern 64-bit phones
- `sepehr-android-armeabi-v7a.apk` — legacy 32-bit ARM devices
- `sepehr-android-x86_64.apk` — x86_64 emulators & tablets
- `sepehr-android-universal.apk` — universal build bundling all three ABIs

#### Linux

```bash
sudo apt install ./sepehr_0.14.0_amd64.deb                  # Debian/Ubuntu (recommended; Polkit for TUN)
sudo dnf install ./sepehr-0.14.0-1.x86_64.rpm               # Fedora
tar xzf sepehr-0.14.0-linux-x86_64.tar.gz && cd sepehr-0.14.0-linux-x86_64 && sudo ./install.sh
chmod +x Sepehr-0.14.0-x86_64.AppImage && ./Sepehr-0.14.0-x86_64.AppImage   # GUI only; needs libwebkit2gtk-4.1
```

The packages enable `sepehr-helper.socket` and add the installing user to the group `sepehr` (log in again once).
TUN mode needs the `.deb`/`.rpm`/`.tar.gz` so Polkit can authorise the root-owned helper; the AppImage suits system-proxy mode.

> **Compatibility:** built on Ubuntu 24.04 (glibc 2.39) → glibc ≥ 2.38 (Ubuntu 24.04+, Debian 13, Fedora 39+, Arch).

### Very heavy filtering

* **Serverless emergency mode:** one switch on the Connect page (or `--emergency`) that tries every anti-DPI means of Aether and Psiphon, patiently.
* **Upstream bridge server:** in Settings, list one or more servers tried in order: an SSH tunnel (nothing to install on the server, just user name and password) or a SOCKS5 / HTTP(S) proxy. A bridge carries TCP only and Sepehr picks compatible paths. The password is kept in `settings.json` (readable by your user only) and never logged.

### System proxy vs TUN

| | System proxy | Full tunnel (TUN) |
|---|---|---|
| Root | no | via `sepehr-helper` (Polkit / systemd) |
| Coverage | programs that honour the system proxy | every program (layer 3) |
| DNS | proxy-aware apps hand domain names to the bridge | virtual resolver `198.18.0.2` inside the tunnel, no leak |
| Kill switch / UDP | none | nftables kill switch; Aether-only relays UDP/QUIC through Aether, Aether + Psiphon rejects QUIC so browsers fall back to TCP |

### Live hot-switch

- **Aether → Aether + Psiphon:** stage 1 is untouched; Psiphon comes up with `UpstreamProxyUrl socks5://127.0.0.1:1819`, passes the connection gate, then the egress `Arc<RwLock<SocketAddr>>` is switched live. In TUN the shim's UDP relay is disabled and the helper adds `udp dport 443 reject` via `SetChain { chain: true }`. On any failure everything rolls back to Aether only.
- **Aether + Psiphon → Aether:** only Psiphon stops, the egress returns to Aether, the UDP relay is re-enabled and the QUIC rule lifted (`SetChain { chain: false }`).

### Auto-update

Settings → *App updates* → *Check for updates*. The install type (`.deb` / `.rpm` / AppImage) is detected, the package and `SHA256SUMS.txt` are downloaded and **nothing is installed unless the SHA-256 matches**. Downloads are limited to GitHub's own HTTPS hosts. A direct download link is offered for manual installs. CLI: `sepehr update [--install]`.

### CLI

```bash
sepehr connect --mode chain --region DE --tun
sepehr connect --mode aether
sepehr connect --mode chain --detach
sepehr connect --direct-domain example.ir --block-domain ads.example.com --dns 1.1.1.1
sepehr status [--json]   sepehr disconnect   sepehr logs [N]
sepehr mode aether|chain|windscribe|aether-windscribe
sepehr rotate       sepehr update [--install]
sepehr regions [filter]  sepehr diagnose     sepehr env
sepehr reset-memory [--warp]                 sepehr bypass firefox
sepehr settings          sepehr version
```

### Troubleshooting

| Problem | Fix |
|---|---|
| TUN: "authorization was refused" | Accept the Polkit prompt, or add your user to group `sepehr` and log in again. |
| Bridge port busy | Choose another port in Advanced settings; the env box updates immediately. |
| Direct internet stays closed after a crash | The kill switch was on: `sepehr disconnect` or `sudo sepehr-helper cleanup`. |
| System proxy not restored | `sepehr disconnect` restores the backup. |
| "Tunnel is up but no response" | The network is filtered; run the Diagnostics test, optionally clear the smart memory. |
| AppImage does not start | Install `libwebkit2gtk-4.1`. |

### Security notes

- The GUI and CLI never run as root. `sepehr-helper` validates every argument (no shell), only runs `hev-socks5-tunnel` from root-owned directories and refuses non-loopback relays.
- The helper connection is a lease: when the owner closes (or crashes) the TUN, nftables, routes and DNS are undone. A `--once` helper never exits while a connection or a TUN is alive.
- LAN sharing always needs a username and password (a random one is generated if yours is short).
- Updates: HTTPS to GitHub only, mandatory SHA-256, unverified files are deleted.
- App CSP is `default-src 'self'`; no remote code or assets.

### Build from source

```bash
cargo test --workspace
node apps/desktop/ui/check.js
scripts/build-engines.sh       # aether (Rust), psiphon-tunnel-core (Go), hev-socks5-tunnel (C)
cargo build --release -p sepehr-cli -p sepehr-helper
cargo build --release -p sepehr-desktop --features custom-protocol
scripts/package.sh v0.6.0
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and [CHANGELOG.md](CHANGELOG.md). Licenses: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (published with each release);
psiphon-tunnel-core is GPL-3.0 and runs as a separate process.

### Windscribe v0.5.0: IKEv2 + Auto, several accounts, hashed accounts

```bash
sepehr up --mode windscribe --tun --ws-protocol auto|wireguard|ikev2   # auto = probe this network, then pick
sepehr windscribe accounts | use ID | remove ID          # several accounts; * marks the active one
sepehr windscribe login-hash                              # hash from $SEPEHR_WS_HASH or a hidden prompt
sepehr windscribe signup                                  # create a hashed (anonymous) account online (CAPTCHA as text)
sepehr up --ws-auto-switch off                            # default on: next account with data when one runs out
```

- **v0.6.0 (smart three-lane routing + AI Mode):** every destination leaves through exactly one lane - **Direct** (Iranian sites and your own domains), **Aether** (fast, unmetered YouTube/Telegram/everyday traffic) or **Clean-IP** (Windscribe or Psiphon, for AI services and IP-sensitive sites) - in both System-proxy and TUN mode. One switch, **AI Mode** (home page, mirrored in Settings → Smart routing), puts OpenAI/ChatGPT, Claude, Gemini, Perplexity, Cursor, Copilot, Grok, Midjourney... on the Clean-IP lane while everything else leaves through Aether, so the Windscribe data goes only to what needs it. Priority: blocked/ads → your own rules → AI Mode → Iran bypass / ready categories → the mode's default. With one engine (Aether alone, Windscribe alone) nothing breaks: everything uses that engine and the UI suggests Aether + Windscribe / Aether + Psiphon. Settings: `ai_mode`, `route_aether_defaults`, `route_aether_domains`, `route_clean_domains` (v0.5.x files load unchanged). CLI: `--ai-mode --aether-defaults --aether-domain D --clean-domain D`. Also fixed: the home status line said "WireGuard" while connecting with IKEv2/Auto.
- **v0.5.7 (smart routing in Kernel TUN):** Windscribe alone on `sepehrwg0` / `sepehrike0` keeps its data in the kernel, and its DNS now goes through a very light local resolver (`127.0.0.1:18185`, reached because the helper `redirect`s the virtual resolver `198.18.0.2:53` to it). Ads and `split_block_domains` get NXDOMAIN at once; the answers of Iranian / `split_direct_domains` names and every answer inside `iran_cidr` go into the kernel's `@dyn_bypass4` set before the application sees them; everything else is forwarded to Windscribe's resolver through the tunnel (no DNS leak). `iran_domains.txt` (~300 suffix rules) and `iran_cidr.txt` (~1760 blocks) were rebuilt, an Iranian site behind Cloudflare is found by name, and `bypass_tx` now also exists when only `split_direct_domains` is set.
- **v0.5.6 (live updater, one-click IKEv2):** the in-app updater shows check → download → SHA-256 → install → ready with percent, MB and MB/s, and installs `.deb`/`.rpm` through `sepehr-helper` without asking for the password again (the helper re-validates the package name, version, path - no symlinks, no traversal - and the SHA-256 of its own root-owned copy against the official `SHA256SUMS.txt`; `pkexec` remains the automatic fallback). When strongSwan or its plugins are missing, Windscribe's protocol row offers **Install IKEv2 prerequisites** (apt / dnf / pacman, then strongSwan is restarted); the `.deb` now *Recommends* them.
- **v0.5.5 (faster connect):** the winner of the Aether race is used directly instead of being restarted on 1819; the last working Windscribe WireGuard port is cached (`0600`) and tried first, an explicit IKEv2 choice skips the WireGuard config call, and Auto also probes the cached port and port 80; IKEv2 trust anchors are written once instead of on every connection; the log line names the real protocol; `ProtectKernelModules=yes` was removed from the helper unit; four flags shrank from ~370 KB to ~3 KB.
- **v0.5.3 fix (IKEv2):** after a successful IKEv2 handshake the helper added the node's `ip rule` (priority 80) a second time and the kernel answered `RTNETLINK answers: File exists`, which closed the tunnel. The rule is now installed once (and still removed on teardown). The plugin check also requires `eap-identity` (Debian/Ubuntu: `sudo apt install libcharon-extra-plugins`, besides `libcharon-extauth-plugins`), and a failed `swanctl --initiate` keeps the end of its output, where the real cause is.
- **v0.5.2 fix (IKEv2, Ubuntu/Debian):** v0.5.1 refused healthy systems with `charon lacks the plugin(s) md4`. Current strongSwan packages have no separate `md4` plugin: the MD4/DES that `eap-mschapv2` needs come from `openssl` (legacy provider) or `gcrypt`. The plugin check now requires `eap-mschapv2` plus *any one* of `md4`/`openssl`/`gcrypt` (`wolfssl`/`botan` are accepted too), and when something really is missing it names the right package for Debian/Ubuntu, Fedora and Arch.
- **v0.5.1 fix (IKEv2):** `swanctl --load-all` exits 0 even when it loaded nothing, so v0.5.0 reported `CHILD_SA config 'sepehr-child' not found`. The helper now requires `loaded connection 'sepehr-ike'`, proves it with `swanctl --list-conns`, retries through a file/`/etc/swanctl/x509ca` (AppArmor-friendly), hides `plugin '…' failed to load` noise and tells you to install `libcharon-extauth-plugins` when charon lacks `eap-mschapv2`/`md4`. `login-hash` also accepts the official 32-character hash pasted as `Bearer …` / `authHash=…`.
- **Fix (TUN, Windscribe):** the tunnel's resolver (`10.255.255.x`) lies inside the `10.0.0.0/8` LAN bypass range, so DNS was
  routed outside `sepehrwg0` and blocked by the DNS-leak guard; the connection test timed out after 20 s. The resolver (and
  Windscribe's `10.255.255.0/24`) is now carved out of every bypass set and always routed into the tunnel; the server's own resolver
  (`cfg.dns`) is used unless you set a custom one.
- **IKEv2** (strongSwan, route-based XFRM interface `sepehrike0`): TUN mode + «ویندسکرایب خالی» only, with Kill Switch, DNS guard, IPv6
  rejection and the Iran/LAN split like WireGuard. Needs `strongswan-swanctl charon-systemd libcharon-extauth-plugins libcharon-extra-plugins` (Debian/Ubuntu),
  `strongswan` (Fedora/Arch). In proxy mode, behind Aether, or without strongSwan the session uses WireGuard and tells you why.
- **Auto** compares a userspace WireGuard handshake with an `IKE_SA_INIT` round trip on your network and takes the reachable and faster
  one (WireGuard unless IKEv2 is clearly quicker); either protocol is the fallback of the other.
- **Accounts:** add, activate, remove, refresh; plan and data used per account; **auto-switch** moves to the next account that has data
  (at connect time and every few minutes while connected). Stored in `windscribe-accounts.json` (mode `0600`).
- **Hashed accounts:** log in with the account hash, or create one in the app (generated name + password, Windscribe's CAPTCHA); the
  hash is shown once for copying. Windscribe may refuse sign-ups on some networks; the message says so.

### Windscribe (v0.4.0, login fixed in v0.4.1 and v0.4.2, Kernel WireGuard + AppArmor fixed in v0.4.3)

Four modes: **aether**, **chain** (Aether + Psiphon), **windscribe** and **aether-windscribe**.

```bash
sepehr windscribe login --user NAME          # password from $SEPEHR_WS_PASSWORD or a hidden prompt; a CAPTCHA is shown as text
sepehr windscribe status | locations | logout
sepehr up --mode windscribe --tun            # Kernel WireGuard sepehrwg0 (MTU 1420), no proxy on the data path
sepehr up --mode aether-windscribe --tun     # WireGuard UDP through Aether's SOCKS5 UDP ASSOCIATE (MTU 1280)
sepehr up --mode windscribe --ws-location 12 --ws-port 443
sepehr mode aether-windscribe                # live switch from Aether, Aether stays up
```

- `--tun` uses Kernel WireGuard (needs `wireguard-tools` + the module) and falls back to the userspace engine
  automatically; the default system-proxy mode needs no root at all (userspace WireGuard behind the local bridge).
- If port 443 does not answer, 80, 53, 123, 1194 and 65142 are tried automatically.
- v0.4.1 fixes the login error `API error 500: Missing client authentication values.` (Bearer header, secure token, current `app_version`).
- v0.4.2 solves the login wall `Windscribe needs a CAPTCHA`: the GUI (and the CLI) now show Windscribe's CAPTCHA — digits drawn
  as text, or the slider puzzle if the server insists — and send the answer like the official client does. A wrong answer just gives a new one.
- Free accounts can only use free locations; the GUI shows the plan and the data used (e.g. 2.4 GB / 10 GB).

### فارسی — v0.5.0: IKEv2 و حالت خودکار، چند حساب، حساب هَش‌شده

- **v0.6.0 (مسیریابی هوشمند سه‌مسیره + حالت هوش مصنوعی):** هر مقصد دقیقاً از یک مسیر می‌گذرد - **مستقیم** (سایت‌های ایرانی و دامنه‌های شما)، **اتر** (یوتیوب، تلگرام و وب‌گردی عادی، سریع و نامحدود) یا **آی‌پی تمیز** (ویندسکرایب یا سایفون، برای سرویس‌های هوش مصنوعی و سایت‌های حساس به آی‌پی) - هم در پروکسی سیستم و هم در TUN. یک کلید، **حالت هوش مصنوعی** (صفحهٔ خانه و تنظیمات ← مسیریابی هوشمند)، ChatGPT/OpenAI، Claude، Gemini، Perplexity، Cursor، Copilot، Grok، Midjourney و... را روی آی‌پی تمیز می‌گذارد و بقیهٔ ترافیک از اتر می‌رود؛ پس حجم ویندسکرایب فقط خرج چیزی می‌شود که لازم دارد. اولویت: مسدود/تبلیغات ← قواعد شما ← حالت هوش مصنوعی ← بای‌پس ایران/دسته‌های آماده ← مسیر پیش‌فرض حالت. با یک موتور (اتر خالی، ویندسکرایب خالی) هیچ‌چیز خراب نمی‌شود: همه‌چیز از همان موتور می‌رود و رابط «اتر + ویندسکرایب» یا «اتر + سایفون» را پیشنهاد می‌کند. تنظیمات جدید: `ai_mode`، `route_aether_defaults`، `route_aether_domains`، `route_clean_domains` (فایل‌های v0.5.x بدون تغییر خوانده می‌شوند). CLI: `--ai-mode --aether-defaults --aether-domain D --clean-domain D`. اصلاح: متن وضعیت صفحهٔ خانه هنگام اتصال با IKEv2/Auto اشتباهاً «WireGuard» می‌نوشت.
- **v0.5.7 (مسیریابی هوشمند در Kernel TUN):** حالت «ویندسکرایب تنها» روی `sepehrwg0` / `sepehrike0` همچنان داده را مستقیم از کرنل می‌برد، اما DNS آن از یک resolver محلی بسیار سبک می‌گذرد (`127.0.0.1:18185`؛ helper آدرس مجازی `198.18.0.2:53` را به آن `redirect` می‌کند). تبلیغات و `split_block_domains` فوراً NXDOMAIN می‌گیرند؛ IPهای برگشتی دامنه‌های ایرانی / `split_direct_domains` و هر پاسخی که داخل `iran_cidr` باشد پیش از رسیدن به برنامه در `@dyn_bypass4` ثبت می‌شود؛ بقیه از طریق خود تونل به resolver ویندسکرایب می‌روند (بدون نشت DNS). فایل‌های `iran_domains.txt` (حدود ۳۰۰ قاعده) و `iran_cidr.txt` (حدود ۱۷۶۰ بلوک) بازسازی شدند، سایت ایرانی پشت Cloudflare با نام شناخته می‌شود و `bypass_tx` حالا وقتی فقط `split_direct_domains` پر باشد هم ساخته می‌شود.
- **v0.5.6 (آپدیتر زنده، IKEv2 یک‌کلیکی):** آپدیتر برنامه مراحل بررسی ← دانلود ← SHA-256 ← نصب ← آمادگی را با درصد، مگابایت و MB/s نشان می‌دهد و بسته‌های `.deb`/`.rpm` را از طریق `sepehr-helper` بدون پرسیدن دوبارهٔ رمز نصب می‌کند (هلپر خودش نام و نسخهٔ بسته، مسیر - بدون symlink و path traversal - و SHA-256 نسخهٔ root-owned را با `SHA256SUMS.txt` رسمی می‌سنجد؛ در نبود هلپر خودکار به `pkexec` برمی‌گردد). اگر strongSwan یا افزونه‌هایش ناقص باشد، ردیف پروتکل ویندسکرایب دکمهٔ **نصب پیش‌نیازهای IKEv2** را نشان می‌دهد (apt / dnf / pacman و سپس ری‌استارت strongSwan)؛ بستهٔ `.deb` این پیش‌نیازها را Recommends می‌کند.
- **v0.5.5 (اتصال سریع‌تر):** برندهٔ مسابقهٔ اتر مستقیم استفاده می‌شود و دوباره روی ۱۸۱۹ راه نمی‌افتد؛ آخرین پورت WireGuard موفق ویندسکرایب (با دسترسی ۰۶۰۰) ذخیره و اول امتحان می‌شود، انتخاب صریح IKEv2 دیگر fetch_config وایرگارد را صدا نمی‌زند و حالت Auto پورت کش‌شده و پورت ۸۰ را هم می‌سنجد؛ گواهی‌های ریشهٔ IKEv2 فقط یک بار نوشته می‌شوند؛ متن لاگ نام پروتکل واقعی را می‌گوید؛ `ProtectKernelModules=yes` از سرویس helper حذف شد؛ حجم چهار پرچم از حدود ۳۷۰ کیلوبایت به حدود ۳ کیلوبایت رسید.
- **رفع باگ v0.5.3 (IKEv2):** پس از برقراری موفق IKEv2، helper قانون `ip rule` سرور (اولویت ۸۰) را بار دوم اضافه می‌کرد و کرنل با `RTNETLINK answers: File exists` تونل را می‌بست. حالا این قانون فقط یک بار نصب می‌شود (و هنگام قطع همچنان حذف می‌شود). بررسی افزونه‌ها حالا `eap-identity` را هم می‌خواهد (Debian/Ubuntu: `sudo apt install libcharon-extra-plugins` علاوه بر `libcharon-extauth-plugins`) و اگر `swanctl --initiate` خطا بدهد، انتهای خروجی (علت واقعی) حفظ می‌شود.
- **رفع باگ v0.5.2 (IKEv2، اوبونتو/دبیان):** نسخهٔ v0.5.1 سیستم‌های سالم را با خطای `charon lacks the plugin(s) md4` رد می‌کرد. در بسته‌های جدید strongSwan پلاگین جداگانه‌ای به نام `md4` وجود ندارد و MD4/DES موردنیاز `eap-mschapv2` از پلاگین `openssl` (با legacy provider) یا `gcrypt` تأمین می‌شود. حالا وجود `eap-mschapv2` به‌همراه *یکی از* `md4`/`openssl`/`gcrypt` کافی است (`wolfssl`/`botan` هم پذیرفته می‌شوند) و اگر واقعاً چیزی نباشد، بستهٔ مناسب برای دبیان/اوبونتو، فدورا و آرچ پیشنهاد می‌شود.
- **رفع باگ v0.5.1 (IKEv2):** `swanctl --load-all` حتی وقتی چیزی لود نکند با کد ۰ خارج می‌شود و در v0.5.0 به خطای `CHILD_SA config 'sepehr-child' not found` می‌رسید. حالا helper عبارت `loaded connection 'sepehr-ike'` را لازم می‌داند، با `swanctl --list-conns` ثبتِ واقعی در charon را بررسی می‌کند، در صورت نیاز با فایل (سازگار با AppArmor) دوباره تلاش می‌کند، هشدارهای `plugin '…' failed to load` را از پیام خطا حذف می‌کند و اگر افزونهٔ `eap-mschapv2` نباشد نصب `libcharon-extauth-plugins` را پیشنهاد می‌دهد. ورود با هَش ۳۲ کاراکتری رسمی (حتی با `Bearer …` یا `authHash=…`) هم پذیرفته می‌شود.
- **رفع باگ TUN ویندسکرایب:** DNS داخلی تونل (`10.255.255.x`) درون رنج بایپس `10.0.0.0/8` بود و بیرون از `sepehrwg0` مسیریابی و توسط محافظ نشت DNS
  مسدود می‌شد؛ «آزمایش اتصال» بعد از ۲۰ ثانیه تایم‌اوت می‌داد. حالا DNS تونل (و رنج `10.255.255.0/24`) از همهٔ لیست‌های بایپس کم می‌شود و همیشه
  داخل تونل می‌رود؛ DNS خود سرور (`cfg.dns`) استفاده می‌شود مگر DNS سفارشی بدهید.
- **IKEv2** با strongSwan (رابط XFRM به نام `sepehrike0`): فقط در TUN و «ویندسکرایب خالی»، با Kill Switch، محافظ DNS، جلوگیری از نشت IPv6 و تفکیک ایران/LAN.
  بسته‌های لازم: `strongswan-swanctl charon-systemd libcharon-extauth-plugins libcharon-extra-plugins` (Debian/Ubuntu) یا `strongswan` (Fedora/Arch). در حالت پروکسی، پشت اتر یا بدون
  strongSwan از WireGuard استفاده می‌شود و دلیلش با پیام روشن گفته می‌شود.
- **خودکار (Auto):** هندشیک WireGuard و رفت‌وبرگشت IKE_SA_INIT روی شبکهٔ فعلی سنجیده می‌شود و پروتکلِ در دسترس و سریع‌تر انتخاب می‌شود؛ هرکدام پشتیبان دیگری است.
- **چند حساب:** افزودن، فعال‌سازی، حذف و بروزرسانی؛ نمایش پلن و حجم هر حساب؛ **سوییچ خودکار** با تمام شدن حجم (هنگام اتصال و هر چند دقیقه در حین اتصال) به حساب بعدیِ دارای حجم می‌رود.
  فایل `windscribe-accounts.json` با مجوز `0600` ذخیره می‌شود.
- **حساب هَش‌شده:** ورود با هَش، یا ساخت حساب هَش‌شده داخل برنامه (نام و رمز تصادفی + کپچای ویندسکرایب)؛ هَش فقط یک بار برای کپی نمایش داده می‌شود.
  اگر ویندسکرایب روی شبکهٔ شما ساخت حساب را محدود کند، پیام شفاف نشان داده می‌شود.

### فارسی — ویندسکرایب (v0.4.0؛ اصلاح ورود در v0.4.1 و v0.4.2؛ اصلاح Kernel WireGuard با AppArmor در v0.4.3)

چهار حالت اتصال: **اتر خالی**، **اتر + سایفون**، **ویندسکرایب خالی** و **اتر + ویندسکرایب**.

- **ویندسکرایب خالی:** در حالت TUN مستقیم از Kernel WireGuard (رابط `sepehrwg0` با MTU=1420) عبور می‌کند؛ نه پل محلی، نه
  hev-socks5-tunnel؛ افت سرعت عملاً صفر. اگر ماژول کرنل نبود خودکار به موتور userspace (boringtun) برمی‌گردد.
  در حالت پروکسی سیستم (بدون روت) از موتور userspace پشت همان پل محلی (بایپس ایران و مسدودسازی تبلیغات) استفاده می‌شود.
- **اتر + ویندسکرایب:** اول اتر با مغز ضد-DPI بالا می‌آید، سپس بسته‌های UDP ی WireGuard ویندسکرایب از
  `UDP ASSOCIATE` ی SOCKS5 خود اتر عبور می‌کنند (MTU=1280، بدون TCP-over-TCP).
- پورت‌های جایگزین (۸۰، ۵۳، ۱۲۳، ۱۱۹۴، ۶۵۱۴۲) در صورت پاسخ ندادن ۴۴۳ خودکار امتحان می‌شوند.
- سوییچ زنده بین «اتر خالی» و «اتر + ویندسکرایب» بدون قطع شدن اتر؛ در صورت خطا به حالت قبل برمی‌گردد.
- **کپچای ورود (v0.4.2):** وقتی ویندسکرایب هنگام ورود کپچا می‌خواهد، سپهر خودش آن را داخل برنامه نشان می‌دهد (اعداد به‌صورت متن، یا پازل کشویی
  اگر سرور بخواهد)؛ اعداد را بنویسید و تأیید کنید. پاسخ اشتباه فقط یک کپچای تازه می‌آورد. در CLI هم همین‌طور است.
- حساب ویندسکرایب (تب تنظیمات): ورود با نام کاربری/رمز/کد 2FA، گزینهٔ «ورود از طریق اتر»، نمایش پلن و حجم مصرفی.
- کد IL در همهٔ فهرست‌ها در فارسی «فلسطین اشغالی» نمایش داده می‌شود.

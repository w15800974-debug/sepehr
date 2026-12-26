/* Sepehr official website — vanilla JS, no dependencies. */
'use strict';
(function () {
  var doc = document, root = doc.documentElement;
  var $ = function (s, r) { return (r || doc).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || doc).querySelectorAll(s)); };
  var el = function (tag, cls, txt) { var e = doc.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };
  var NS = 'http://www.w3.org/2000/svg';
  var svgEl = function (tag, attrs) { var e = doc.createElementNS(NS, tag); for (var k in attrs) e.setAttribute(k, attrs[k]); return e; };
  var sleep = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  var rand = function (a, b) { return a + Math.random() * (b - a); };
  var randi = function (a, b) { return Math.floor(rand(a, b + 1)); };
  var reduce = !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);
  var REPO = 'w15800974-debug/sepehr';
  var REPO_URL = 'https://github.com/' + REPO;
  var RELEASES = REPO_URL + '/releases/latest';
  var FALLBACK_VER = '0.13.0';

  /* ================= i18n ================= */
  var lang = root.lang === 'en' ? 'en' : 'fa';
  var langHooks = [];
  var EN = {
    skip: 'Skip to content', brand: 'Sepehr',
    nav_sim: 'Routing simulator', nav_modes: 'Modes', nav_feat: 'Features', nav_dl: 'Download', nav_faq: 'FAQ',
    badge: 'Official Linux + Windows + Android release',
    h1a: 'Native, open-source', h1b: 'smart circumvention', h1c: 'for Linux, Windows & Android',
    lead: 'Sepehr is a native Linux, Windows 10/11 (x64) & rootless Android (8–16) client for Aether, with optional Psiphon and Windscribe modes, smart 3-lane routing and a one-click AI Mode — shared Rust core.',
    cta_dl: 'Download latest release', cta_gh: 'View on GitHub',
    lg_direct: 'Direct', lg_aether: 'Aether', lg_clean: 'Clean-IP', lg_block: 'Blocked',
    st_modes: 'connection modes', st_lanes: 'smart lanes', st_regions: 'Psiphon regions', st_open: 'fully open source',
    mk_exit: 'Exit passport', mk_rotate: 'Change IP',
    m_aether: 'Aether only', m_chain: 'Aether + Psiphon', m_ws: 'Windscribe only', m_aews: 'Aether + Windscribe',
    sc_proxy: 'System proxy', sc_tun: 'Full TUN tunnel', ai_mode: 'AI Mode',
    demo: 'Interactive demo', fc1: 'Kill Switch on', fc2: 'AI Mode',
    sim_eyebrow: 'Smart 3-lane routing', sim_title: 'Watch every packet find its lane',
    sim_sub: 'Pick a domain or type your own. Sepehr checks the rules in priority order and sends traffic Direct, via Aether, Clean-IP or drops it.',
    sim_go: 'Show the route', sim_auto: 'Autoplay',
    n_you: 'Your device', n_router: 'Sepehr router', n_web: 'Internet',
    lb_direct: 'Direct', lb_direct_s: 'No circumvention', lb_aether: 'Aether', lb_aether_s: 'Anti-DPI · unmetered',
    lb_clean: 'Clean-IP', lb_clean_s: 'Windscribe · Psiphon', lb_block: 'Blocked', lb_block_s: 'Ads & trackers',
    mo_eyebrow: 'Four modes · two network methods', mo_title: 'Every mode is a different chain',
    mo_sub: 'Switching live between Aether and Aether + Psiphon or Aether + Windscribe never drops Aether.',
    sc_title: 'System proxy or full TUN tunnel?', sc_sub: 'All four modes support both. See what happens to each app’s traffic.',
    ap_browser: 'Browser', ap_tg: 'Telegram', ap_game: 'Game / CLI',
    ft_eyebrow: 'Real features up to v0.13.0', ft_title: 'Everything a serious client needs',
    ft_sub: 'From WireGuard and IKEv2 engines to a 5-step updater — all in one light, native app.',
    b1_t: 'WireGuard & IKEv2 engines', b1_p: 'WireGuard on the Linux kernel or a fast userspace stack (256 KiB RX / 128 KiB TX windows, 2 MiB UDP buffers), plus IKEv2 via strongSwan with built-in pure-Rust fallback.',
    b2_t: 'One-click AI Mode', b2_p: 'AI services leave through a clean IP without spending Windscribe or Psiphon data on everything else.',
    b3_t: 'Smart fastest-port probe', b3_p: 'Direct Windscribe probes the cached port, 443 and 80 concurrently — a blocked 443 no longer stalls the connection.',
    b4_t: 'Multi-account auto-switch', b4_p: 'Keep several Windscribe accounts and jump to the next automatically when data runs out. Hash login and anonymous accounts included.',
    b5_t: 'Live 5-step updater', b5_p: 'No repeated password prompts and mandatory SHA-256 verification — an unverified file is never installed.',
    b6_t: 'Share internet over LAN', b6_p: 'User, password and an offline QR code connect your phone to Sepehr in seconds.',
    b7_t: 'Featherweight', b7_p: 'Closing the window destroys the WebView; only the Rust backend and tray icon remain — background GPU/RAM ≈ zero.',
    b8_t: 'Kill Switch & Anti-WebRTC', b8_p: 'nftables Kill Switch, WebRTC leak prevention and a virtual 198.18.0.2 resolver inside the tunnel — no DNS leaks.',
    b9_t: 'One-click domain route tester', b9_p: 'Type any domain and see which rule and which lane it gets.', b9_btn: 'Test',
    b10_t: 'Live ping & speed charts', b10_p: 'Light SVG sparklines for ping, jitter and download/upload rates — without weighing the UI down.',
    b11_t: 'Open, native, transparent', b11_p: 'Rust + Tauri v2 under the MIT license. The GUI and CLI never run as root, and the privileged helper validates every argument. App CSP: default-src \'self\'.', b11_btn: 'Browse the source',
    dl_eyebrow: 'Download & install', dl_title: 'Latest release, straight from GitHub',
    dl_sub: 'Release info is read live from GitHub Releases. If the API is rate-limited, the releases page is used instead.',
    dl_latest: 'Latest release', dl_all: 'All files on GitHub', copy: 'Copy',
    dl_note: 'Windows 10/11 (x64): NSIS installer (.exe) or Portable (.zip) — system proxy needs no admin; TUN uses Wintun with dynamic WFP auto-cleanup. Android (rootless, API 26–35): install the APK matching your device (arm64-v8a for most phones). Linux packages enable sepehr-helper.socket and add your user to the sepehr group (Ubuntu 24.04+ / glibc >= 2.38).',
    cli_t: 'A complete CLI for power users',
    faq_eyebrow: 'Frequently asked', faq_title: 'Honest and transparent',
    q1: 'What exactly is Sepehr?', a1: 'A native Linux, Windows 10/11 & Android client for Aether (anti-DPI with MASQUE, WireGuard, gool and mim) with optional Psiphon and Windscribe modes, sharing a Rust core across Tauri v2 and rootless Android VpnService.',
    q2: 'What does it deliberately not have?', a2: 'Tor, Xray/V2Ray, manual configs, an AI chat, preset profiles and autostart at boot — deliberately left out to stay simple and dependable.',
    q3: 'Do I need root/admin for TUN?', a3: 'System proxy mode needs no admin on Linux or Windows, and Android TUN is completely rootless (VpnService). On Linux TUN uses sepehr-helper (Polkit/systemd); on Windows TUN uses sepehr-helper.exe (Wintun + dynamic WFP session that auto-cleans on exit or crash).',
    q4: 'Are downloaded files verified?', a4: 'Yes. Releases publish SHA256SUMS.txt covering Linux, Windows and Android builds, and the desktop updater verifies SHA-256 before installing.',
    q5: 'Which distributions does it run on?', a5: 'Linux releases are built on Ubuntu 24.04, so glibc ≥ 2.38 is required (Ubuntu 24.04+, Debian 13, Fedora 39+, Arch). Windows releases target Windows 10/11 x64.',
    foot_tag: 'Native, open-source, smart Linux, Windows & Android circumvention.',
    f_repo: 'GitHub repository', f_rel: 'Releases', f_chg: 'Changelog', f_iss: 'Report an issue', f_lic: 'MIT license',
    f_copy: '© 2026 Sepehr contributors · MIT license', f_font: 'Vazirmatn font (OFL) · made with ♥ for Linux, Windows & Android'
  };
  var D = {
    st_idle: ['قطع', 'Off'], st_conn: ['در حال اتصال', 'Connecting'], st_on: ['متصل', 'Connected'],
    ms_ready: ['آمادهٔ اتصال', 'Ready to connect'], ms_conn: ['در حال اتصال…', 'Connecting…'], ms_on: ['متصل و ایمن', 'Connected & protected'],
    ms_sub_idle: ['دکمهٔ روشن/خاموش را بزنید', 'Press the power button'],
    sg1: ['مرحلهٔ ۱: راه‌اندازی Aether (ضد DPI)…', 'Stage 1: starting Aether (anti-DPI)…'],
    sg2: ['مسابقهٔ موازی WireGuard و MASQUE…', 'Racing WireGuard and MASQUE in parallel…'],
    sg3c: ['مرحلهٔ ۲: Psiphon (انتخاب کشور)…', 'Stage 2: Psiphon (choosing the country)…'],
    sg3w: ['مرحلهٔ ۲: Windscribe (WireGuard)…', 'Stage 2: Windscribe (WireGuard)…'],
    sg4: ['گیت اتصال واقعی HTTP/HTTPS…', 'Real HTTP/HTTPS connection gate…'],
    sg_live: ['سوییچ زنده — Aether قطع نشد', 'Live switch — Aether stayed up'],
    exit_aether: ['Aether · ضد DPI', 'Aether · anti-DPI'], exit_ws: ['Windscribe · مستقیم', 'Windscribe · direct'],
    hint_idle: ['برای امتحان، روی دکمهٔ روشن/خاموش بزنید؛ حالت و روش شبکه را عوض کنید.', 'Press power to try it — then change the mode and network method.'],
    hint_single_ai: ['با یک موتور، ترافیک Aether و Clean-IP از همان خروجی می‌رود. برای آی‌پی تمیز جدا «اتر + ویندسکرایب» یا «اتر + سایفون» را بزنید.', 'With one engine, Aether and Clean-IP traffic share the same egress. Pick Aether + Windscribe or Aether + Psiphon for a separate clean IP.'],
    hint_three: ['سه‌مسیره فعال است: ChatGPT، Claude و Gemini از آی‌پی تمیز می‌روند و بقیه از Aether.', '3-lane routing is live: ChatGPT, Claude and Gemini use the clean IP, everything else uses Aether.'],
    hint_noai: ['حالت هوش مصنوعی خاموش است؛ ترافیک روزمره از Aether می‌رود.', 'AI Mode is off; everyday traffic leaves through Aether.'],
    hint_tun: ['TUN: همهٔ برنامه‌ها از sepehr0 می‌گذرند و Kill Switch فعال است.', 'TUN: every app goes through sepehr0 and the Kill Switch is armed.'],
    hop_you: ['شما', 'You'], hop_web: ['اینترنت', 'Internet'],
    hs_aether: ['MASQUE · WG · gool · mim', 'MASQUE · WG · gool · mim'], hs_psiphon: ['IP خروجی تمیز', 'clean exit IP'], hs_ws: ['WireGuard · IKEv2', 'WireGuard · IKEv2'],
    r0: ['تبلیغات و ردیاب‌ها', 'Ads & trackers'], r1: ['قوانین دلخواه شما', 'Your own rules'], r2: ['حالت هوش مصنوعی', 'AI Mode'],
    r3: ['دور زدن ایران', 'Iran bypass'], r4: ['دستهٔ روزانهٔ آماده', 'Ready daily category'], r5: ['مسیر پیش‌فرض حالت', 'Default route of the mode'],
    ln_direct: ['مستقیم', 'Direct'], ln_aether: ['اتر · Aether', 'Aether'], ln_clean: ['آی‌پی تمیز', 'Clean-IP'], ln_blocked: ['مسدود', 'Blocked'],
    ld_direct: ['سایت ایرانی است؛ بدون هیچ فیلترشکنی، مستقیم و با کمترین تأخیر به مقصد می‌رود.', 'An Iranian site — it goes straight to the destination, no tunnel, lowest latency.'],
    ld_aether: ['ترافیک روزمره از Aether می‌گذرد: سریع، ضد DPI و نامحدود؛ بدون مصرف حجم ویندسکرایب یا سایفون.', 'Everyday traffic leaves through Aether: fast, anti-DPI and unmetered — no Windscribe/Psiphon data spent.'],
    ld_clean: ['این سرویس آی‌پی تمیز می‌خواهد؛ از ویندسکرایب (اتصال مستقیم) یا سایفون می‌رود و فقط همین ترافیک از حجم کم می‌کند.', 'This service wants a clean address — it leaves via Windscribe (direct) or Psiphon, and only this traffic spends data.'],
    ld_blocked: ['تبلیغ یا ردیاب است؛ پیش از خروج از دستگاه رها می‌شود و هیچ حجمی مصرف نمی‌کند.', 'An ad or tracker — dropped before it leaves your machine, costing no data.'],
    le_direct: ['بدون تونل', 'no tunnel'], le_aether: ['Aether SOCKS5', 'Aether SOCKS5'], le_clean: ['Windscribe / Psiphon', 'Windscribe / Psiphon'], le_blocked: ['black-hole', 'black-hole'],
    rule_lbl: ['قانون', 'rule'], sim_bad: ['دامنهٔ معتبر وارد کنید (مثل example.com)', 'Enter a valid domain (e.g. example.com)'],
    sim_note: ['فرض شبیه‌ساز: دو موتور (اتر + ویندسکرایب)', 'Simulator assumes two engines (Aether + Windscribe)'],
    copied: ['کپی شد ✓', 'Copied ✓'], copy_fail: ['کپی نشد', 'Could not copy'],
    acc_out: ['تمام', 'out'], acc_act: ['فعال', 'active'],
    up1: ['بررسی ریلیز', 'Check release'], up2: ['دانلود', 'Download'], up3: ['راستی‌آزمایی SHA-256', 'Verify SHA-256'], up4: ['نصب', 'Install'], up5: ['راه‌اندازی مجدد', 'Restart'],
    dl_btn: ['دانلود', 'Download'], dl_page: ['صفحهٔ ریلیز', 'Release page'], dl_loading: ['در حال خواندن…', 'Loading…'],
    os_win_setup: ['ویندوز ۱۰/۱۱ (نصب‌کننده)', 'Windows 10/11 (Setup)'],
    os_win_port: ['ویندوز ۱۰/۱۱ (Portable)', 'Windows 10/11 (Portable)'],
    os_apk_arm64: ['اندروید arm64-v8a', 'Android arm64-v8a'],
    os_apk_armv7: ['اندروید armeabi-v7a', 'Android 32-bit'],
    os_apk_x86_64: ['اندروید x86_64', 'Android x86_64'],
    os_apk_univ: ['اندروید جامع', 'Android Universal'],
    os_deb: ['Debian / Ubuntu', 'Debian / Ubuntu'], os_rpm: ['Fedora / RHEL', 'Fedora / RHEL'], os_app: ['AppImage', 'AppImage'], os_tar: ['Portable', 'Portable'],
    it_sums: ['بررسی SHA-256', 'Verify SHA-256'],
    cli1: ['اتر ← سایفون (آلمان)، کل سیستم از sepehr0', 'Aether → Psiphon (Germany), the whole system via sepehr0'],
    cli2: ['اتر خالی با پروکسی سیستم', 'Aether only with the system proxy'],
    cli3: ['سوییچ زندهٔ حالت بدون قطع Aether', 'Live mode switch without dropping Aether'],
    cli4: ['سرور/IP جدید سایفون؛ Aether قطع نمی‌شود', 'New Psiphon server/IP; Aether stays up'],
    cli5: ['به‌روزرسانی با بررسی اجباری SHA-256', 'Update with mandatory SHA-256 verification'],
    cli6: ['عیب‌یابی یک‌کلیکی', 'One-click diagnostics'],
    scope_proxy_note: ['مرورگر و تلگرام از پروکسی می‌گذرند؛ برنامه‌ای که پروکسی را نادیده بگیرد مستقیم (و بدون حفاظت) می‌رود.', 'Browser and Telegram go through the proxy; an app that ignores it leaves directly — unprotected.'],
    scope_tun_note: ['همهٔ برنامه‌ها — حتی بازی و CLI — از رابط sepehr0 می‌گذرند.', 'Every app — even games and CLI tools — goes through the sepehr0 interface.'],
    dr0: ['نیاز به root', 'Needs root'], dr1: ['پوشش', 'Coverage'], dr2: ['DNS', 'DNS'], dr3: ['Kill Switch / UDP', 'Kill Switch / UDP'], dr4: ['مناسب برای', 'Best for'],
    dp0: ['خیر', 'No'], dp1: ['برنامه‌هایی که پروکسی سیستم را رعایت می‌کنند', 'Apps that honour the system proxy'],
    dp2: ['نام دامنه به پل داده می‌شود', 'Domain names are handed to the bridge'], dp3: ['ندارد', 'None'], dp4: ['استفادهٔ سبک و مرورگر', 'Light use and browsing'],
    dt0: ['از طریق sepehr-helper (Polkit / systemd)', 'Through sepehr-helper (Polkit / systemd)'], dt1: ['همهٔ برنامه‌ها (لایهٔ ۳)', 'Every app (layer 3)'],
    dt2: ['ریزالور مجازی 198.18.0.2 داخل تونل، بدون نشت', 'Virtual resolver 198.18.0.2 inside the tunnel, no leaks'],
    dt3: ['Kill Switch با nftables؛ UDP/QUIC در «اتر خالی» از Aether می‌گذرد', 'nftables Kill Switch; UDP/QUIC rides Aether in “Aether only”'],
    dt4: ['بازی و برنامه‌هایی که پروکسی را نادیده می‌گیرند', 'Games and apps that ignore proxies'],
    rt_empty: ['یک دامنه بنویسید و «تست» را بزنید.', 'Type a domain and press “Test”.'],
    mode_n1: ['اتر خالی', 'Aether only'], mode_n2: ['اتر + سایفون', 'Aether + Psiphon'], mode_n3: ['ویندسکرایب خالی', 'Windscribe only'], mode_n4: ['اتر + ویندسکرایب', 'Aether + Windscribe'],
    md_aether: ['فقط Aether؛ سریع، نامحدود و ضد DPI. در TUN، UDP/QUIC هم از Aether می‌گذرد.', 'Aether alone: fast, unmetered and anti-DPI. In TUN, UDP/QUIC rides Aether as well.'],
    md_chain: ['Aether گام ضد DPI است و Psiphon آی‌پی خروجی تمیز با انتخاب کشور می‌دهد.', 'Aether is the anti-DPI hop and Psiphon provides a clean exit IP in the country you choose.'],
    md_ws: ['اتصال مستقیم به Windscribe با WireGuard یا IKEv2.', 'A direct connection to Windscribe over WireGuard or IKEv2.'],
    md_aews: ['Aether گام اول و Windscribe گام دوم؛ مسیریابی هوشمند هر سه مسیر را فعال می‌کند.', 'Aether is hop one and Windscribe hop two; smart routing brings all three lanes to life.'],
    mb_aether: [['ضد DPI: MASQUE · WireGuard · gool · mim', 'Anti-DPI: MASQUE · WireGuard · gool · mim'], ['مسابقهٔ موازی WireGuard و MASQUE', 'Parallel WireGuard vs MASQUE race'], ['حافظهٔ هر شبکه و تشخیص UDP_SILENT / TLS_RESET', 'Per-network memory, UDP_SILENT / TLS_RESET detection'], ['گیت اتصال واقعی HTTP/HTTPS پیش از «متصل»', 'Real HTTP/HTTPS gate before “Connected”']],
    mb_chain: [['۵۶ منطقهٔ خروجی برای سایفون', '56 Psiphon exit regions'], ['سوییچ زنده از/به اتر خالی، بدون قطع Aether', 'Live switch from/to Aether only, Aether stays up'], ['تغییر IP: فقط سایفون عوض می‌شود', 'Change IP: only Psiphon rotates'], ['در TUN، QUIC رد می‌شود تا مرورگر به TCP برگردد', 'In TUN, QUIC is rejected so browsers fall back to TCP']],
    mb_ws: [['WireGuard کرنل یا userspace پرسرعت', 'Kernel or fast userspace WireGuard'], ['IKEv2 با نصب تک‌کلیکی strongSwan', 'IKEv2 with one-click strongSwan setup'], ['پروب سریع‌ترین پورت (۴۴۳ / ۸۰)', 'Fastest-port probe (443 / 80)'], ['چندحسابی با سوییچ خودکار', 'Multi-account with auto-switch']],
    mb_aews: [['ویندسکرایب در حالت سه‌مسیره مستقیم وصل می‌شود', 'Windscribe connects directly in 3-lane mode'], ['سوییچ زنده از/به اتر خالی، بدون قطع Aether', 'Live switch from/to Aether only, Aether stays up'], ['ترافیک روزمره از Aether می‌رود و حجم ویندسکرایب نمی‌سوزد', 'Daily traffic rides Aether — no Windscribe data burned'], ['API ویندسکرایب هم از پل Aether عبور می‌کند', 'Windscribe API calls also go through the Aether bridge']]
  };
  var t = function (k) { var v = D[k]; return v ? v[lang === 'en' ? 1 : 0] : k; };

  function applyLang(l, silent) {
    lang = l === 'en' ? 'en' : 'fa';
    root.lang = lang; root.dir = lang === 'en' ? 'ltr' : 'rtl';
    $$('[data-i18n]').forEach(function (n) {
      var k = n.getAttribute('data-i18n');
      if (n.dataset.fa == null) n.dataset.fa = n.textContent;
      n.textContent = (lang === 'en' && EN[k] != null) ? EN[k] : n.dataset.fa;
    });
    $$('.brand-name small').forEach(function (s) { s.textContent = lang === 'en' ? 'سپهر' : 'Sepehr'; });
    var lbl = $('#langLbl'); if (lbl) lbl.textContent = lang === 'en' ? 'فا' : 'EN';
    doc.title = lang === 'en' ? 'Sepehr — native, open-source Linux, Windows & Android circumvention' : 'سپهر — فیلترشکن بومی، متن‌باز و هوشمند لینوکس، ویندوز و اندروید | Sepehr';
    try { localStorage.setItem('sepehr-lang', lang); } catch (e) {}
    if (!silent) langHooks.forEach(function (f) { f(); });
  }
  function toast(msg) {
    var n = $('#toast'); if (!n) return;
    n.textContent = msg; n.classList.add('show');
    clearTimeout(toast.tm); toast.tm = setTimeout(function () { n.classList.remove('show'); }, 1800);
  }

  /* ================= theme ================= */
  var themeHooks = [];
  function setTheme(th) {
    root.setAttribute('data-theme', th);
    var m = $('meta[name="theme-color"]'); if (m) m.setAttribute('content', th === 'light' ? '#f3f6fd' : '#04060d');
    try { localStorage.setItem('sepehr-theme', th); localStorage.setItem('sepehr-theme-set', '1'); } catch (e) {}
    themeHooks.forEach(function (f) { f(); });
  }

  /* ================= ticker ================= */
  var vis = typeof WeakMap !== 'undefined' ? new WeakMap() : null;
  var io = ('IntersectionObserver' in window) ? new IntersectionObserver(function (es) {
    es.forEach(function (e) { vis.set(e.target, e.isIntersecting); });
  }, { rootMargin: '120px' }) : null;
  var tickers = [], lastT = performance.now();
  function isVis(n) { return !n || !io || vis.get(n) !== false; }
  function watch(n) { if (io && n) { vis.set(n, true); io.observe(n); } }
  function addTicker(fn, target) { watch(target); tickers.push({ fn: fn, target: target }); }
  function every(ms, fn, target) {
    watch(target);
    return setInterval(function () { if (!doc.hidden && isVis(target)) fn(); }, ms);
  }
  function loop(now) {
    var dt = Math.min(0.05, (now - lastT) / 1000); lastT = now;
    if (!doc.hidden) for (var i = 0; i < tickers.length; i++) { var tk = tickers[i]; if (isVis(tk.target)) tk.fn(dt, now); }
    requestAnimationFrame(loop);
  }

  /* ================= packet engine (SVG) ================= */
  function makePackets(layer, paths) {
    var list = [];
    function spawn(name, o) {
      o = o || {}; var p = paths[name]; if (!p) return;
      var col = 'rgb(var(--' + (o.color || 'aether') + '-rgb))', r = o.r || 5;
      var g = svgEl('g'), halo = svgEl('circle', { r: r * 2, opacity: '.28' }), core = svgEl('circle', { r: r });
      halo.style.fill = col; core.style.fill = col; g.appendChild(halo); g.appendChild(core); layer.appendChild(g);
      list.push({ g: g, p: p, len: p.getTotalLength(), t: 0, dur: o.dur || 1.7, stop: 1, burst: !!o.burst, end: o.end, color: col, kind: 'pkt' });
    }
    function burst(x, y, col) {
      var c = svgEl('circle', { cx: x, cy: y, r: 6, fill: 'none', 'stroke-width': 3 }); c.style.stroke = col; layer.appendChild(c);
      list.push({ g: c, t: 0, dur: .6, kind: 'fx' });
    }
    function step(dt) {
      for (var i = list.length - 1; i >= 0; i--) {
        var k = list[i]; k.t += dt / k.dur;
        if (k.kind === 'fx') {
          if (k.t >= 1) { layer.removeChild(k.g); list.splice(i, 1); continue; }
          k.g.setAttribute('r', 6 + k.t * 26); k.g.setAttribute('opacity', 1 - k.t); continue;
        }
        var f = Math.min(k.t, 1), e = f < .5 ? 2 * f * f : 1 - Math.pow(-2 * f + 2, 2) / 2;
        var pt = k.p.getPointAtLength(k.len * k.stop * (0.55 * f + 0.45 * e));
        k.g.setAttribute('transform', 'translate(' + pt.x.toFixed(1) + ' ' + pt.y.toFixed(1) + ')');
        if (k.t >= 1) {
          if (k.burst) burst(pt.x, pt.y, k.color);
          layer.removeChild(k.g); list.splice(i, 1); if (k.end) k.end();
        }
      }
    }
    return { spawn: spawn, step: step, burst: burst };
  }

  /* ================= nav / scroll / reveal ================= */
  function initChrome() {
    var nav = $('#nav'), links = $('#navLinks'), menu = $('#menuBtn'), prog = $('#progress');
    var lastY = 0, ticking = false;
    function onScroll() {
      var y = window.scrollY, h = root.scrollHeight - innerHeight;
      prog.style.transform = 'scaleX(' + (h > 0 ? Math.min(1, y / h) : 0) + ')';
      nav.classList.toggle('scrolled', y > 20);
      var open = links.classList.contains('open');
      nav.classList.toggle('hide', !open && y > 500 && y > lastY + 6);
      if (y < lastY - 4 || y < 500) nav.classList.remove('hide');
      lastY = y; ticking = false;
    }
    window.addEventListener('scroll', function () { if (!ticking) { ticking = true; requestAnimationFrame(onScroll); } }, { passive: true });
    onScroll();
    menu.addEventListener('click', function () {
      var o = links.classList.toggle('open'); menu.setAttribute('aria-expanded', o ? 'true' : 'false');
    });
    $$('a', links).forEach(function (a) { a.addEventListener('click', function () { links.classList.remove('open'); menu.setAttribute('aria-expanded', 'false'); }); });
    $('#langBtn').addEventListener('click', function () { applyLang(lang === 'fa' ? 'en' : 'fa'); });
    $('#themeBtn').addEventListener('click', function () { setTheme(root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); });

    // active section link
    if (io) {
      var map = {};
      $$('a', links).forEach(function (a) { map[a.getAttribute('href').slice(1)] = a; });
      var so = new IntersectionObserver(function (es) {
        es.forEach(function (e) { if (e.isIntersecting) { $$('a', links).forEach(function (a) { a.classList.remove('act'); }); var a = map[e.target.id]; if (a) a.classList.add('act'); } });
      }, { rootMargin: '-45% 0px -50% 0px' });
      Object.keys(map).forEach(function (id) { var s = doc.getElementById(id); if (s) so.observe(s); });
    }

    // reveal
    var rv = $$('.reveal');
    rv.forEach(function (n) { n.style.setProperty('--rd', n.getAttribute('data-delay') || 0); });
    if (io) {
      var ro = new IntersectionObserver(function (es) {
        es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add('in'); ro.unobserve(e.target); } });
      }, { threshold: .12, rootMargin: '0px 0px -40px 0px' });
      rv.forEach(function (n) { ro.observe(n); });
    } else rv.forEach(function (n) { n.classList.add('in'); });

    // counters
    var counters = $$('[data-count]');
    function runCount(n) {
      var to = +n.getAttribute('data-count'), t0 = performance.now(), d = 1400;
      (function f(now) { var p = Math.min(1, (now - t0) / d); n.textContent = Math.round(to * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(f); })(t0);
    }
    if (io && !reduce) {
      var co = new IntersectionObserver(function (es) { es.forEach(function (e) { if (e.isIntersecting) { runCount(e.target); co.unobserve(e.target); } }); });
      counters.forEach(function (n) { n.textContent = '0'; co.observe(n); });
    }

    // spotlight
    $$('.card,.dlc').forEach(function (c) {
      c.addEventListener('pointermove', function (e) {
        var r = c.getBoundingClientRect();
        c.style.setProperty('--mx', (e.clientX - r.left) + 'px'); c.style.setProperty('--my', (e.clientY - r.top) + 'px');
      });
    });

    // mock tilt
    var demo = $('.hero-demo'), mock = $('#mock');
    if (demo && window.matchMedia && matchMedia('(hover:hover) and (pointer:fine)').matches && !reduce) {
      demo.addEventListener('pointermove', function (e) {
        var r = demo.getBoundingClientRect(), x = (e.clientX - r.left) / r.width - .5, y = (e.clientY - r.top) / r.height - .5;
        mock.style.setProperty('--ry', (x * 7).toFixed(2) + 'deg'); mock.style.setProperty('--rx', (-y * 6).toFixed(2) + 'deg');
      });
      demo.addEventListener('pointerleave', function () { mock.style.setProperty('--ry', '0deg'); mock.style.setProperty('--rx', '0deg'); });
    }
  }

  /* ================= hero canvas ================= */
  function initHero() {
    var cv = $('#heroCanvas'); if (!cv || !cv.getContext) return;
    var ctx = cv.getContext('2d'); if (!ctx) return;
    var hero = $('.hero'), w = 0, h = 0, dpr = 1, pts = [], links = [], pk = [], cols = [], base = '150,170,230';
    var mouse = { x: -9999, y: -9999 }, spawnT = 0;
    function readColors() {
      var cs = getComputedStyle(root);
      var g = function (v) { return cs.getPropertyValue(v).trim().split(/\s+/).join(','); };
      cols = [g('--direct-rgb'), g('--aether-rgb'), g('--clean-rgb')]; base = g('--node-rgb') || base;
    }
    function resize() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = cv.clientWidth; h = cv.clientHeight; cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var n = Math.max(28, Math.min(w < 700 ? 46 : 100, Math.floor(w * h / 15000)));
      pts = [];
      for (var i = 0; i < n; i++) pts.push({ x: rand(0, w), y: rand(0, h), vx: rand(-.18, .18), vy: rand(-.18, .18), r: rand(1, 2.2) });
    }
    readColors(); resize(); themeHooks.push(function () { readColors(); if (reduce) frame(0); });
    window.addEventListener('resize', function () { resize(); if (reduce) frame(0); });
    hero.addEventListener('pointermove', function (e) { var r = cv.getBoundingClientRect(); mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top; });
    hero.addEventListener('pointerleave', function () { mouse.x = mouse.y = -9999; });
    var LD = 135, LD2 = LD * LD;
    function frame(dt) {
      ctx.clearRect(0, 0, w, h);
      var i, j, a, b, dx, dy, d2;
      for (i = 0; i < pts.length; i++) {
        a = pts[i];
        if (!reduce) {
          a.x += a.vx * dt * 60; a.y += a.vy * dt * 60;
          dx = a.x - mouse.x; dy = a.y - mouse.y; d2 = dx * dx + dy * dy;
          if (d2 < 14000 && d2 > 1) { var f = (1 - d2 / 14000) * .9; a.x += dx / Math.sqrt(d2) * f; a.y += dy / Math.sqrt(d2) * f; }
          if (a.x < -10) a.x = w + 10; else if (a.x > w + 10) a.x = -10;
          if (a.y < -10) a.y = h + 10; else if (a.y > h + 10) a.y = -10;
        }
      }
      links.length = 0; ctx.lineWidth = 1;
      for (i = 0; i < pts.length; i++) {
        a = pts[i];
        for (j = i + 1; j < pts.length; j++) {
          b = pts[j]; dx = a.x - b.x; dy = a.y - b.y; d2 = dx * dx + dy * dy;
          if (d2 < LD2) {
            ctx.strokeStyle = 'rgba(' + base + ',' + ((1 - d2 / LD2) * .28).toFixed(3) + ')';
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
            if (links.length < 400) links.push([a, b]);
          }
        }
        dx = a.x - mouse.x; dy = a.y - mouse.y; d2 = dx * dx + dy * dy;
        if (d2 < 22500) {
          ctx.strokeStyle = 'rgba(' + cols[1] + ',' + ((1 - d2 / 22500) * .6).toFixed(3) + ')';
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
        }
      }
      ctx.fillStyle = 'rgba(' + base + ',.75)';
      for (i = 0; i < pts.length; i++) { a = pts[i]; ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, 6.2832); ctx.fill(); }
      if (reduce) return;
      spawnT += dt;
      if (spawnT > .22 && links.length && pk.length < 26) { spawnT = 0; var L = links[randi(0, links.length - 1)]; pk.push({ a: L[0], b: L[1], t: 0, s: rand(.5, 1.1), c: cols[randi(0, 2)] }); }
      for (i = pk.length - 1; i >= 0; i--) {
        var p = pk[i]; p.t += dt * p.s;
        if (p.t >= 1) { pk.splice(i, 1); continue; }
        var x = p.a.x + (p.b.x - p.a.x) * p.t, y = p.a.y + (p.b.y - p.a.y) * p.t;
        var tx = p.a.x + (p.b.x - p.a.x) * Math.max(0, p.t - .18), ty = p.a.y + (p.b.y - p.a.y) * Math.max(0, p.t - .18);
        var gr = ctx.createLinearGradient(tx, ty, x, y); gr.addColorStop(0, 'rgba(' + p.c + ',0)'); gr.addColorStop(1, 'rgba(' + p.c + ',.95)');
        ctx.strokeStyle = gr; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(tx, ty); ctx.lineTo(x, y); ctx.stroke();
        ctx.fillStyle = 'rgba(' + p.c + ',.25)'; ctx.beginPath(); ctx.arc(x, y, 6, 0, 6.2832); ctx.fill();
        ctx.fillStyle = 'rgb(' + p.c + ')'; ctx.beginPath(); ctx.arc(x, y, 2.4, 0, 6.2832); ctx.fill();
      }
    }
    if (reduce) { frame(0); return; }
    addTicker(frame, hero);
  }

  /* ================= sparkline helper ================= */
  function drawSpark(svg, data, min, max) {
    var line = $('.line', svg), area = $('.area', svg); if (!line) return;
    var vb = svg.viewBox.baseVal, W = vb.width, H = vb.height, n = data.length, pad = 4;
    var pts = data.map(function (v, i) { return [(i / (n - 1)) * W, H - pad - ((v - min) / (max - min || 1)) * (H - pad * 2)]; });
    var d = pts.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join(' ');
    line.setAttribute('d', d); area.setAttribute('d', d + ' L' + W + ' ' + H + ' L0 ' + H + ' Z');
  }
  function walk(arr, base, spread, lo, hi) {
    var last = arr.length ? arr[arr.length - 1] : base;
    var v = Math.max(lo, Math.min(hi, last + rand(-spread, spread) + (base - last) * .12)); arr.push(v); if (arr.length > 40) arr.shift(); return v;
  }

  /* ================= hero mockup ================= */
  function initMock() {
    var box = $('#mock'); if (!box) return;
    var S = { state: 'idle', mode: 'aether', scope: 'proxy', ai: true, t0: 0, D: 0, A: 0, C: 0, ping: [], region: 0, busy: 0 };
    var REGIONS = ['DE', 'NL', 'SE', 'CH', 'JP', 'CA', 'FR', 'GB'];
    var BASEPING = { aether: 42, chain: 118, ws: 64, aews: 96 };
    var HOPS = { aether: ['you', 'aether', 'web'], chain: ['you', 'aether', 'psiphon', 'web'], ws: ['you', 'windscribe', 'web'], aews: ['you', 'aether', 'windscribe', 'web'] };
    var HC = { you: 'direct', aether: 'aether', psiphon: 'clean', windscribe: 'clean', web: 'direct' };
    var topo = $('#mkTopo'), power = $('#mkPower');
    var two = function () { return S.mode === 'chain' || S.mode === 'aews'; };
    function pad(n) { return (n < 10 ? '0' : '') + n; }

    function renderTopo() {
      topo.textContent = '';
      var arr = HOPS[S.mode];
      arr.forEach(function (k, i) {
        var n = el('span', 'tnode', k === 'you' ? t('hop_you') : k === 'web' ? t('hop_web') : k === 'aether' ? 'Aether' : k === 'psiphon' ? 'Psiphon' : 'Windscribe');
        n.style.setProperty('--c', 'var(--' + HC[k] + '-rgb)'); n.dataset.k = k; topo.appendChild(n);
        if (i < arr.length - 1) { var l = el('span', 'tlink'); l.style.setProperty('--c', 'var(--' + HC[arr[i + 1]] + '-rgb)'); l.appendChild(el('i')); topo.appendChild(l); }
      });
      topo.classList.toggle('live', S.state === 'connected');
      $$('.tnode', topo).forEach(function (n) { n.classList.toggle('act', S.state === 'connected'); });
    }
    function exitInfo() {
      if (S.mode === 'chain') { var c = REGIONS[S.region % REGIONS.length]; return [c + ' · Psiphon', '185.' + randi(10, 250) + '.•••.•••']; }
      if (S.mode === 'ws' || S.mode === 'aews') return [t('exit_ws'), '149.' + randi(10, 250) + '.•••.•••'];
      return [t('exit_aether'), '162.159.•••.•••'];
    }
    function hint() {
      var k;
      if (S.state === 'idle') k = 'hint_idle';
      else if (!S.ai) k = 'hint_noai';
      else k = two() ? 'hint_three' : 'hint_single_ai';
      $('#mkHint').textContent = t(S.scope === 'tun' && S.state === 'connected' && k === 'hint_three' ? 'hint_tun' : k);
    }
    var info = ['—', '—'];
    function render() {
      box.dataset.state = S.state;
      $('#mkPillTx').textContent = S.state === 'idle' ? t('st_idle') : S.state === 'connecting' ? t('st_conn') : t('st_on');
      var st = $('#mkStatus'), sub = $('#mkSub');
      if (S.state === 'idle') { st.textContent = t('ms_ready'); sub.textContent = t('ms_sub_idle'); }
      else if (S.state === 'connecting') { st.textContent = t('ms_conn'); sub.textContent = t(S.stage || 'sg1'); }
      else { st.textContent = t('ms_on'); sub.textContent = t('mode_n' + ({ aether: 1, chain: 2, ws: 3, aews: 4 }[S.mode])) + ' · ' + (S.scope === 'tun' ? 'TUN' : 'Proxy'); }
      var on = S.state === 'connected';
      $('#mkCountry').textContent = on ? info[0] : '—'; $('#mkIp').textContent = on ? info[1] : '—';
      $('#mkRotate').disabled = !(on && S.mode === 'chain');
      var dash = '—';
      $('#mkD').textContent = on && two() ? S.D : dash; $('#mkA').textContent = on && two() ? S.A : dash; $('#mkC').textContent = on && two() ? (S.ai ? S.C : 0) : dash;
      if (!on) { $('#mkPing').textContent = $('#mkDown').textContent = $('#mkUp').textContent = dash; }
      power.setAttribute('aria-label', on ? 'Disconnect' : 'Connect');
      renderTopo(); hint();
    }
    function setStage(k) { S.stage = k; if (S.state === 'connecting') $('#mkSub').textContent = t(k); }
    function connect() {
      if (S.state !== 'idle') return;
      var id = ++S.busy; S.state = 'connecting'; S.stage = 'sg1'; render();
      var seq = ['sg1', 'sg2'];
      if (S.mode === 'chain') seq.push('sg3c'); else if (S.mode === 'ws') { seq = ['sg3w']; } else if (S.mode === 'aews') seq.push('sg3w');
      seq.push('sg4');
      (async function () {
        for (var i = 0; i < seq.length; i++) { setStage(seq[i]); await sleep(reduce ? 80 : 700); if (id !== S.busy) return; }
        S.state = 'connected'; S.t0 = Date.now(); S.D = S.A = S.C = 0; S.ping = []; info = exitInfo(); render(); tick();
      })();
    }
    function disconnect() { S.busy++; S.state = 'idle'; render(); }
    power.addEventListener('click', function () { if (S.state === 'idle') connect(); else disconnect(); });
    function setMode(m) {
      var prev = S.mode; if (m === prev) return; S.mode = m;
      $$('.mk-mode').forEach(function (b) { var o = b.dataset.mode === m; b.classList.toggle('on', o); b.setAttribute('aria-checked', o ? 'true' : 'false'); });
      if (S.state === 'connected') {
        var id = ++S.busy, live = prev !== 'ws' && m !== 'ws';
        S.state = 'connecting'; S.stage = live ? 'sg_live' : (m === 'ws' ? 'sg3w' : 'sg1'); render();
        if (live) toast(t('sg_live'));
        setTimeout(function () { if (id !== S.busy) return; S.state = 'connected'; S.t0 = Date.now(); S.D = S.A = S.C = 0; S.ping = []; info = exitInfo(); render(); tick(); }, reduce ? 50 : 1100);
      } else render();
    }
    $$('.mk-mode').forEach(function (b) { b.addEventListener('click', function () { setMode(b.dataset.mode); }); });
    $$('.mk-scope').forEach(function (b) {
      b.addEventListener('click', function () { S.scope = b.dataset.scope; $$('.mk-scope').forEach(function (x) { x.classList.toggle('on', x === b); }); render(); });
    });
    $('#mkAi').addEventListener('click', function () {
      S.ai = !S.ai; var b = $('#mkAi'); b.classList.toggle('on', S.ai); b.setAttribute('aria-checked', S.ai ? 'true' : 'false'); render();
    });
    $('#mkRotate').addEventListener('click', function () {
      if (S.state !== 'connected' || S.mode !== 'chain') return;
      S.region++; info = exitInfo(); S.ping = []; render(); toast(t('sg_live'));
    });
    function tick() {
      if (S.state !== 'connected') return;
      var el_ = Date.now() - S.t0, s = Math.floor(el_ / 1000);
      $('#mkTimer').textContent = pad(Math.floor(s / 3600)) + ':' + pad(Math.floor(s / 60) % 60) + ':' + pad(s % 60);
      var p = walk(S.ping, BASEPING[S.mode], 9, 18, 260);
      $('#mkPing').textContent = Math.round(p) + ' ms';
      $('#mkDown').textContent = rand(18, 64).toFixed(1) + ' Mb'; $('#mkUp').textContent = rand(4, 22).toFixed(1) + ' Mb';
      drawSpark($('#mkSpark'), S.ping.length > 1 ? S.ping : [p, p], 0, 200);
      if (two()) {
        S.D += randi(0, 3); S.A += randi(1, 6); if (S.ai) S.C += randi(0, 3);
        $('#mkD').textContent = S.D; $('#mkA').textContent = S.A; $('#mkC').textContent = S.ai ? S.C : 0;
      }
    }
    every(900, tick, box);
    langHooks.push(function () { info = S.state === 'connected' ? exitInfo() : info; render(); });
    render();
  }

  /* ================= simulator ================= */
  var ADS_RE = /(^|\.)(doubleclick\.net|googlesyndication\.com|googleadservices\.com|google-analytics\.com|scorecardresearch\.com|adnxs\.com|taboola\.com|outbrain\.com|hotjar\.com|yektanet\.com|tapsell\.ir|adsterra\.com)$/;
  var AI_L = ['openai.com', 'chatgpt.com', 'oaistatic.com', 'anthropic.com', 'claude.ai', 'gemini.google.com', 'aistudio.google.com', 'notebooklm.google.com', 'perplexity.ai', 'cursor.com', 'cursor.sh', 'githubcopilot.com', 'copilot.microsoft.com', 'x.ai', 'grok.com', 'midjourney.com', 'mistral.ai', 'poe.com', 'character.ai'];
  var IR_L = ['digikala.com', 'aparat.com', 'filimo.com'];
  var DAILY_L = ['youtube.com', 'youtu.be', 'googlevideo.com', 'ytimg.com', 'telegram.org', 't.me', 'telegram.me', 'instagram.com', 'whatsapp.com', 'twitter.com', 'x.com', 'facebook.com', 'netflix.com', 'wikipedia.org', 'spotify.com', 'reddit.com', 'discord.com'];
  function sfx(h, list) { for (var i = 0; i < list.length; i++) { if (h === list[i] || h.slice(-list[i].length - 1) === '.' + list[i]) return true; } return false; }
  function normHost(v) {
    v = String(v || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/^\*\./, '').split(/[\/?#]/)[0].replace(/:\d+$/, '').replace(/^www\./, '');
    return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(v) ? v : null;
  }
  function classify(h, ai) {
    if (ADS_RE.test(h) || /^(ads?|analytics|tracker|track|metrics)\./.test(h)) return { lane: 'blocked', rule: 0 };
    if (ai && sfx(h, AI_L)) return { lane: 'clean', rule: 2 };
    if (/\.ir$/.test(h) || sfx(h, IR_L)) return { lane: 'direct', rule: 3 };
    if (sfx(h, DAILY_L)) return { lane: 'aether', rule: 4 };
    return { lane: 'aether', rule: 5 };
  }
  var LCOL = { direct: 'direct', aether: 'aether', clean: 'clean', blocked: 'block' };
  var SITES = [
    ['ChatGPT', 'chatgpt.com'], ['Claude', 'claude.ai'], ['Gemini', 'gemini.google.com'], ['YouTube', 'youtube.com'], ['Telegram', 'web.telegram.org'],
    [['دیجی‌کالا', 'Digikala'], 'digikala.com'], [['بانک ملی', 'Bank Melli'], 'bmi.ir'], [['تبلیغات', 'Ads'], 'doubleclick.net']
  ];
  var siteName = function (s) { return Array.isArray(s[0]) ? s[0][lang === 'en' ? 1 : 0] : s[0]; };

  function initSim() {
    var svg = $('#simSvg'); if (!svg) return;
    var paths = {}; $$('.lane-path', svg).forEach(function (p) { paths[p.dataset.lane] = p; });
    var pk = makePackets($('#simPackets'), paths);
    var S = { ai: true, auto: true, host: null, id: 0, idle: 0, lane: null, amb: 0, cnt: { direct: 0, aether: 0, clean: 0, blocked: 0 } };
    var chips = $('#simChips'), input = $('#simInput');
    var cEl = { direct: $('#cD'), aether: $('#cA'), clean: $('#cC'), blocked: $('#cB') };

    function renderChips() {
      chips.textContent = '';
      SITES.forEach(function (s) {
        var c = classify(s[1], S.ai), b = el('button', 'chip' + (S.host === s[1] ? ' on' : ''));
        b.type = 'button'; b.style.setProperty('--c', 'var(--' + LCOL[c.lane] + '-rgb)'); b.dataset.host = s[1];
        b.appendChild(el('i')); b.appendChild(el('span', '', siteName(s)));
        b.addEventListener('click', function () { S.idle = 0; run(s[1]); });
        chips.appendChild(b);
      });
    }
    function bump(l) { S.cnt[l]++; var n = cEl[l]; n.textContent = S.cnt[l]; n.classList.remove('bump'); void n.offsetWidth; n.classList.add('bump'); }
    function arrive(l) { return function () { bump(l); }; }
    function sendOne(lane, dur) {
      var o = { color: LCOL[lane], dur: dur || 1.6, end: arrive(lane) };
      if (lane === 'blocked') o.burst = true;
      pk.spawn(lane, o);
    }
    function setActive(lane) {
      S.lane = lane; svg.classList.toggle('has-active', !!lane);
      $$('.lane-path,.lane-box', svg).forEach(function (n) { n.classList.toggle('active', n.dataset.lane === lane); });
    }
    function renderTrace(res, upto, hit) {
      var tr = $('#simTrace'); tr.textContent = '';
      for (var i = 0; i < 6; i++) {
        var s = el('div', 'tr-step'); s.appendChild(el('em', '', i + 1)); s.appendChild(el('span', '', t('r' + i)));
        s.style.setProperty('--c', 'var(--' + LCOL[res.lane] + '-rgb)');
        if (i === 1 && i < res.rule) s.classList.add('pass');
        if (i < upto) s.classList.add(i === res.rule ? 'hit' : 'pass');
        else if (i === upto) s.classList.add('now');
        else if (hit) s.classList.add('skp');
        if (hit && i === res.rule) s.classList.add('hit'), s.classList.remove('now');
        tr.appendChild(s);
      }
    }
    function renderResult(host, res) {
      var r = $('#simResult'); r.textContent = ''; r.style.setProperty('--c', 'var(--' + LCOL[res.lane] + '-rgb)');
      var h4 = el('h4'); h4.appendChild(el('i')); h4.appendChild(el('span', '', t('ln_' + res.lane))); r.appendChild(h4);
      var c = el('code', '', host); r.appendChild(c);
      r.appendChild(el('p', '', t('ld_' + res.lane)));
      var meta = el('div', 'meta'); meta.appendChild(el('span', '', t('rule_lbl') + ': ' + t('r' + res.rule))); meta.appendChild(el('span', '', t('le_' + res.lane)));
      r.appendChild(meta);
      r.style.animation = 'none'; void r.offsetWidth; r.style.animation = '';
    }
    async function run(raw) {
      var host = normHost(raw);
      if (!host) { toast(t('sim_bad')); return; }
      var id = ++S.id; S.host = host; var res = classify(host, S.ai);
      renderChips(); setActive(null); $('#simResult').textContent = '';
      for (var i = 0; i <= res.rule; i++) {
        renderTrace(res, i, false); await sleep(reduce ? 0 : 230); if (id !== S.id) return;
      }
      renderTrace(res, res.rule, true); renderResult(host, res); setActive(res.lane);
      var n = res.lane === 'blocked' ? 5 : 8;
      for (var k = 0; k < n; k++) { if (id !== S.id) return; sendOne(res.lane, 1.5); await sleep(150); }
    }
    S.run = run;
    $('#simForm').addEventListener('submit', function (e) { e.preventDefault(); S.idle = 0; run(input.value); });
    $('#simAi').addEventListener('click', function () {
      S.ai = !S.ai; var b = $('#simAi'); b.classList.toggle('on', S.ai); b.setAttribute('aria-checked', S.ai ? 'true' : 'false');
      S.idle = 0; renderChips(); if (S.host) run(S.host);
    });
    $('#simAuto').addEventListener('click', function () {
      S.auto = !S.auto; var b = $('#simAuto'); b.classList.toggle('on', S.auto); b.setAttribute('aria-checked', S.auto ? 'true' : 'false');
    });
    $$('.lane-box,.lane-path', svg).forEach(function (n) {
      n.addEventListener('click', function () {
        var lane = n.dataset.lane, pick = { direct: 'digikala.com', aether: 'youtube.com', clean: 'claude.ai', blocked: 'doubleclick.net' }[lane];
        if (lane === 'clean' && !S.ai) { S.ai = true; var b = $('#simAi'); b.classList.add('on'); b.setAttribute('aria-checked', 'true'); }
        S.idle = 0; run(pick);
      });
    });
    var autoI = 0, started = false;
    addTicker(function (dt) {
      if (!started) { started = true; run(SITES[1][1]); return; }
      S.idle += dt; S.amb += dt;
      pk.step(dt);
      if (S.lane && S.amb > .75) { S.amb = 0; sendOne(S.lane, 1.7); }
      if (S.auto && S.idle > 4.8) { S.idle = 0; autoI = (autoI + 1) % SITES.length; run(SITES[autoI][1]); }
    }, svg);
    langHooks.push(function () {
      renderChips();
      if (S.host) { var res = classify(S.host, S.ai); renderTrace(res, res.rule, true); renderResult(S.host, res); }
    });
    renderChips();
  }

  /* ================= modes + scope ================= */
  function initModes() {
    var tabs = $('#modeTabs'), hops = $('#modeHops'), info = $('#modeInfo'); if (!tabs) return;
    var ORDER = ['aether', 'chain', 'ws', 'aews'];
    var HOPS = { aether: ['you', 'aether', 'web'], chain: ['you', 'aether', 'psiphon', 'web'], ws: ['you', 'windscribe', 'web'], aews: ['you', 'aether', 'windscribe', 'web'] };
    var ICON = { you: 'monitor', aether: 'bolt', psiphon: 'shield', windscribe: 'lock', web: 'globe' };
    var COLOR = { you: 'direct', aether: 'aether', psiphon: 'clean', windscribe: 'clean', web: 'direct' };
    var SUB = { aether: 'hs_aether', psiphon: 'hs_psiphon', windscribe: 'hs_ws' };
    var cur = 'aether', first = true;
    function icon(name) { var s = svgEl('svg', { 'class': 'ic' }), u = svgEl('use'); u.setAttribute('href', '#i-' + name); s.appendChild(u); return s; }
    function render() {
      tabs.textContent = '';
      ORDER.forEach(function (m, i) {
        var b = el('button', 'mtab' + (m === cur ? ' on' : '')); b.type = 'button'; b.setAttribute('role', 'tab'); b.setAttribute('aria-selected', m === cur ? 'true' : 'false');
        b.appendChild(el('span', 'num', i + 1));
        var d = el('span'); d.appendChild(el('b', '', t('mode_n' + (i + 1)))); d.appendChild(el('small', '', { aether: 'Aether', chain: 'Aether → Psiphon', ws: 'Windscribe', aews: 'Aether → Windscribe' }[m])); b.appendChild(d);
        b.addEventListener('click', function () { cur = m; first = false; render(); });
        tabs.appendChild(b);
      });
      hops.textContent = ''; var arr = HOPS[cur];
      arr.forEach(function (k, i) {
        var h = el('div', 'hop'); h.style.setProperty('--c', 'var(--' + COLOR[k] + '-rgb)'); h.style.animationDelay = (i * 90) + 'ms';
        var hi = el('div', 'hi'); hi.appendChild(icon(ICON[k])); h.appendChild(hi);
        h.appendChild(el('b', '', k === 'you' ? t('hop_you') : k === 'web' ? t('hop_web') : k === 'aether' ? 'Aether' : k === 'psiphon' ? 'Psiphon' : 'Windscribe'));
        if (SUB[k]) h.appendChild(el('small', '', t(SUB[k]))); hops.appendChild(h);
        if (i < arr.length - 1) { var l = el('div', 'hlink'); l.style.setProperty('--c', 'var(--' + COLOR[arr[i + 1]] + '-rgb)'); l.appendChild(el('i')); hops.appendChild(l); }
      });
      hops.classList.add('live');
      info.textContent = ''; info.appendChild(el('p', '', t('md_' + cur)));
      D['mb_' + cur].forEach(function (b) { var m = el('div', 'mi'); m.appendChild(icon('check')); m.appendChild(el('span', '', b[lang === 'en' ? 1 : 0])); info.appendChild(m); });
    }
    langHooks.push(render); render();

    // proxy vs tun
    var seg = $('#scopeSeg'), svg = $('#scopeSvg'), table = $('#scopeTable'), diagram = svg.parentNode;
    var paths = {}; $$('.sp', svg).forEach(function (p) { paths[p.getAttribute('class').split(' ').filter(function (c) { return c !== 'sp'; })[0]] = p; });
    var pk = makePackets($('#scopePackets'), paths);
    var scope = 'proxy';
    function renderScope(flash) {
      diagram.dataset.scope = scope;
      $$('button', seg).forEach(function (b) { b.classList.toggle('on', b.dataset.scope === scope); });
      $('#scopeBoxT').textContent = scope === 'proxy' ? 'System proxy' : 'TUN · sepehr0';
      $('#scopeBoxS').textContent = scope === 'proxy' ? '127.0.0.1' : 'layer 3';
      $('#scopeNote').textContent = t(scope === 'proxy' ? 'scope_proxy_note' : 'scope_tun_note');
      table.textContent = '';
      for (var i = 0; i < 5; i++) {
        var r = el('div', 'srow' + (flash ? ' flash' : '')); r.appendChild(el('dt', '', t('dr' + i))); r.appendChild(el('dd', '', t((scope === 'proxy' ? 'dp' : 'dt') + i))); table.appendChild(r);
      }
      if (flash) setTimeout(function () { $$('.srow', table).forEach(function (r) { r.classList.remove('flash'); }); }, 450);
    }
    $$('button', seg).forEach(function (b) { b.addEventListener('click', function () { scope = b.dataset.scope; renderScope(true); }); });
    langHooks.push(function () { renderScope(false); }); renderScope(false);
    var acc = 0;
    addTicker(function (dt) {
      pk.step(dt); acc += dt;
      if (acc > .55) {
        acc = 0;
        var which = randi(0, 2);
        if (which === 0) pk.spawn('sp-a', { color: 'aether', dur: .9, r: 4, end: function () { pk.spawn('sp-out', { color: 'aether', dur: .8, r: 4 }); } });
        else if (which === 1) pk.spawn('sp-b', { color: 'aether', dur: .8, r: 4, end: function () { pk.spawn('sp-out', { color: 'aether', dur: .8, r: 4 }); } });
        else if (scope === 'tun') pk.spawn('sp-c', { color: 'direct', dur: .9, r: 4, end: function () { pk.spawn('sp-out', { color: 'direct', dur: .8, r: 4 }); } });
        else pk.spawn('sp-leak', { color: 'block', dur: 1.5, r: 4 });
      }
    }, svg);
  }

  /* ================= bento widgets ================= */
  function initBento() {
    // accounts
    var accsEl = $('#bAcc');
    if (accsEl) {
      var A = [{ n: 'hash …a3f1', u: 62 }, { n: 'hash …9b20', u: 18 }, { n: 'anon · 1a2b', u: 5 }], act = 0, hold = 0;
      var renderA = function () {
        accsEl.textContent = '';
        A.forEach(function (a, i) {
          var out = a.u >= 100, r = el('div', 'acc' + (i === act && !out ? ' act' : '') + (a.u > 85 && !out ? ' hot' : '') + (out ? ' out' : ''));
          r.style.setProperty('--u', Math.min(100, a.u) + '%');
          r.appendChild(el('b', '', a.n)); var u = el('span', 'u'); u.appendChild(el('i')); r.appendChild(u);
          r.appendChild(el('em', '', out ? t('acc_out') : (i === act ? t('acc_act') + ' · ' : '') + Math.round(a.u) + '%'));
          accsEl.appendChild(r);
        });
      };
      every(260, function () {
        if (hold > 0) { hold--; if (hold === 0) { A = [{ n: 'hash …a3f1', u: randi(40, 70) }, { n: 'hash …9b20', u: randi(5, 30) }, { n: 'anon · 1a2b', u: randi(0, 10) }]; act = 0; renderA(); } return; }
        A[act].u += rand(2.5, 5);
        if (A[act].u >= 100) { A[act].u = 100; var nx = A.findIndex(function (a) { return a.u < 100; }); if (nx < 0) hold = 7; else act = nx; }
        renderA();
      }, accsEl);
      langHooks.push(renderA); renderA();
    }
    // updater
    var ul = $('#bUpd');
    if (ul) {
      var idx = 0, bar = $('#bUpdBar');
      var renderU = function () {
        ul.textContent = '';
        for (var i = 1; i <= 5; i++) { var li = el('li', i - 1 < idx ? 'done' : i - 1 === idx ? 'now' : ''); li.appendChild(el('em', '', i)); li.appendChild(el('span', '', t('up' + i))); ul.appendChild(li); }
        bar.style.width = Math.min(100, idx / 5 * 100) + '%';
      };
      every(1100, function () { idx = (idx + 1) % 7; renderU(); }, ul);
      langHooks.push(renderU); renderU();
    }
    // QR
    var qr = $('#qr');
    var c = qr && qr.getContext ? qr.getContext('2d') : null;
    if (c) {
      var N = 25, m = 132 / N, seed = 20260;
      var rn = function () { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; };
      var fin = function (x, y) { return (x < 8 && y < 8) || (x > N - 9 && y < 8) || (x < 8 && y > N - 9); };
      c.fillStyle = '#fff'; c.fillRect(0, 0, 132, 132); c.fillStyle = '#0b1020';
      for (var y = 0; y < N; y++) for (var x = 0; x < N; x++) { if (!fin(x, y) && rn() > .52) c.fillRect(x * m, y * m, m + .4, m + .4); }
      [[0, 0], [N - 7, 0], [0, N - 7]].forEach(function (p) {
        c.fillStyle = '#0b1020'; c.fillRect(p[0] * m, p[1] * m, 7 * m, 7 * m);
        c.fillStyle = '#fff'; c.fillRect((p[0] + 1) * m, (p[1] + 1) * m, 5 * m, 5 * m);
        c.fillStyle = '#0b1020'; c.fillRect((p[0] + 2) * m, (p[1] + 2) * m, 3 * m, 3 * m);
      });
    }
    // charts
    var P = [], Sp = [];
    var cp = $('#chartPing'), cs = $('#chartSpeed');
    if (cp && cs) {
      for (var i = 0; i < 40; i++) { walk(P, 48, 8, 20, 120); walk(Sp, 40, 7, 8, 90); }
      var upd = function () {
        var a = walk(P, 48, 8, 20, 120), b = walk(Sp, 40, 7, 8, 90);
        drawSpark(cp, P, 0, 140); drawSpark(cs, Sp, 0, 100);
        $('#chartPingV').textContent = Math.round(a) + ' ms'; $('#chartSpeedV').textContent = b.toFixed(1);
      };
      every(650, upd, cp); upd();
    }
    // route tester
    var rf = $('#rtForm'), out = $('#rtOut'), last = null;
    var showRt = function () {
      out.textContent = '';
      if (!last) { out.textContent = t('rt_empty'); return; }
      var r = classify(last, true); out.style.setProperty('--c', 'var(--' + LCOL[r.lane] + '-rgb)');
      var l = el('div', 'rl'); l.appendChild(el('i')); l.appendChild(el('span', '', t('ln_' + r.lane))); out.appendChild(l);
      out.appendChild(el('div', '', last + ' → ' + t('rule_lbl') + ': ' + t('r' + r.rule) + ' · ' + t('le_' + r.lane)));
    };
    if (rf) {
      rf.addEventListener('submit', function (e) { e.preventDefault(); var h = normHost($('#rtInput').value); if (!h) { toast(t('sim_bad')); return; } last = h; showRt(); });
      langHooks.push(showRt); last = 'claude.ai'; showRt();
    }
  }

  /* ================= download hub ================= */
  function initDownload() {
    var grid = $('#dlGrid'); if (!grid) return;
    var state = { ver: FALLBACK_VER, tag: 'v' + FALLBACK_VER, date: null, assets: {}, live: false, tab: 'apk' };
    var KINDS = [
      { id: 'win_setup', os: 'os_win_setup', ext: 'setup.exe', re: /-windows-x64-setup\.exe$/i, icon: 'monitor', cmd: function (v, n) { return '.\\' + (n || 'Sepehr-' + v + '-windows-x64-setup.exe'); } },
      { id: 'win_port', os: 'os_win_port', ext: 'portable.zip', re: /-windows-x64-portable\.zip$/i, icon: 'package', cmd: function (v, n) { n = n || 'sepehr-' + v + '-windows-x64-portable.zip'; return 'Expand-Archive ' + n + ' -DestinationPath .\\Sepehr && .\\Sepehr\\sepehr-desktop.exe'; } },
      { id: 'apk_arm64', os: 'os_apk_arm64', ext: 'arm64-v8a.apk', re: /arm64-v8a\.apk$/i, cmd: function (v, n) { return 'adb install -r ' + (n || 'sepehr-android-arm64-v8a.apk'); } },
      { id: 'apk_armv7', os: 'os_apk_armv7', ext: 'armeabi-v7a.apk', re: /armeabi-v7a\.apk$/i, cmd: function (v, n) { return 'adb install -r ' + (n || 'sepehr-android-armeabi-v7a.apk'); } },
      { id: 'apk_x86_64', os: 'os_apk_x86_64', ext: 'x86_64.apk', re: /x86_64\.apk$/i, cmd: function (v, n) { return 'adb install -r ' + (n || 'sepehr-android-x86_64.apk'); } },
      { id: 'apk_univ', os: 'os_apk_univ', ext: 'universal.apk', re: /universal\.apk$/i, cmd: function (v, n) { return 'adb install -r ' + (n || 'sepehr-android-universal.apk'); } },
      { id: 'deb', os: 'os_deb', ext: '.deb', re: /\.deb$/i, icon: 'package', cmd: function (v, n) { return 'sudo apt install ./' + (n || 'sepehr_' + v + '_amd64.deb'); } },
      { id: 'rpm', os: 'os_rpm', ext: '.rpm', re: /\.rpm$/i, icon: 'package', cmd: function (v, n) { return 'sudo dnf install ./' + (n || 'sepehr-' + v + '-1.x86_64.rpm'); } },
      { id: 'app', os: 'os_app', ext: '.AppImage', re: /\.appimage$/i, icon: 'cpu', cmd: function (v, n) { n = n || 'Sepehr-' + v + '-x86_64.AppImage'; return 'chmod +x ' + n + ' && ./' + n; } },
      { id: 'tar', os: 'os_tar', ext: '.tar.gz', re: /\.tar\.gz$/i, icon: 'terminal', cmd: function (v, n) { n = n || 'sepehr-' + v + '-linux-x86_64.tar.gz'; var d = n.replace(/\.tar\.gz$/, ''); return 'tar xzf ' + n + ' && cd ' + d + ' && sudo ./install.sh'; } }
    ];
    function icon(name) { var s = svgEl('svg', { 'class': 'ic' }), u = svgEl('use'); u.setAttribute('href', '#i-' + name); s.appendChild(u); return s; }
    var mb = function (b) { return b ? (b / 1048576).toFixed(1) + ' MB' : ''; };
    function renderGrid() {
      grid.textContent = '';
      KINDS.forEach(function (k) {
        var a = state.assets[k.id], c = el('a', 'dlc'); c.href = a ? a.url : RELEASES; c.target = '_blank'; c.rel = 'noopener';
        c.appendChild(el('span', 'os', t(k.os))); c.appendChild(el('span', 'ext', k.ext));
        c.appendChild(el('span', 'fn', a ? a.name : '—'));
        var go = el('span', 'go'); go.appendChild(icon('download')); go.appendChild(el('span', '', a ? t('dl_btn') : t('dl_page'))); if (a) go.appendChild(el('span', 'sz', mb(a.size)));
        c.appendChild(go);
        c.addEventListener('pointermove', function (e) { var r = c.getBoundingClientRect(); c.style.setProperty('--mx', (e.clientX - r.left) + 'px'); c.style.setProperty('--my', (e.clientY - r.top) + 'px'); });
        grid.appendChild(c);
      });
    }
    function renderHead() {
      $('#dlVer').textContent = state.tag;
      $('#heroVer').textContent = state.tag;
      var hv = $('#heroDlVer'); hv.textContent = state.live ? state.tag : '';
      var d = $('#dlDate'); d.textContent = state.date ? new Date(state.date).toLocaleDateString(lang === 'en' ? 'en-US' : 'fa-IR', { year: 'numeric', month: 'long', day: 'numeric' }) : '';
      var all = $('#dlAll'); all.href = state.url || RELEASES;
      $('#heroDl').href = state.url || RELEASES;
    }
    var tabsEl = $('#installTabs'), cmdEl = $('#installCmd');
    var INSTALL_TABS = [
      { id: 'win_setup', label: 'Windows .exe' },
      { id: 'win_port', label: 'Windows .zip' },
      { id: 'apk', label: '.apk' },
      { id: 'deb', label: '.deb' },
      { id: 'rpm', label: '.rpm' },
      { id: 'app', label: '.AppImage' },
      { id: 'tar', label: '.tar.gz' },
      { id: 'sums', label: 'SHA-256' }
    ];
    function renderInstall() {
      tabsEl.textContent = '';
      INSTALL_TABS.forEach(function (k) {
        var b = el('button', 'itab' + (state.tab === k.id ? ' on' : ''), k.id === 'sums' ? t('it_sums') : k.label); b.type = 'button';
        b.addEventListener('click', function () { state.tab = k.id; renderInstall(); }); tabsEl.appendChild(b);
      });
      var lines = [];
      if (state.tab === 'sums') {
        lines = ['curl -fLO ' + REPO_URL + '/releases/latest/download/SHA256SUMS.txt', 'sha256sum -c SHA256SUMS.txt --ignore-missing'];
      } else {
        var lookupId = state.tab === 'apk' ? 'apk_arm64' : state.tab;
        var k = KINDS.filter(function (x) { return x.id === lookupId; })[0], a = k && state.assets[k.id];
        if (a) lines.push('curl -fLO ' + a.url);
        if (k) lines.push(k.cmd(state.ver, a && a.name));
      }
      cmdEl.textContent = lines.join('\n');
    }
    $('#copyCmd').addEventListener('click', function () {
      var btn = $('#copyCmd'), txt = cmdEl.textContent;
      var done = function () { btn.classList.add('ok'); toast(t('copied')); setTimeout(function () { btn.classList.remove('ok'); }, 1600); };
      var fallback = function () {
        try { var ta = doc.createElement('textarea'); ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0'; doc.body.appendChild(ta); ta.select(); var ok = doc.execCommand('copy'); doc.body.removeChild(ta); ok ? done() : toast(t('copy_fail')); } catch (e) { toast(t('copy_fail')); }
      };
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(txt).then(done, fallback); else fallback();
    });
    function apply(data) {
      state.live = true; state.tag = data.tag; state.ver = String(data.tag).replace(/^v/, ''); state.date = data.date; state.url = data.url; state.assets = {};
      (data.assets || []).forEach(function (a) { KINDS.forEach(function (k) { if (!state.assets[k.id] && k.re.test(a.name)) state.assets[k.id] = a; }); });
      renderHead(); renderGrid(); renderInstall();
    }
    function render() { renderHead(); renderGrid(); renderInstall(); }
    langHooks.push(render); render();

    var CK = 'sepehr-rel-v1', cached = null;
    try { cached = JSON.parse(sessionStorage.getItem(CK) || 'null'); } catch (e) {}
    if (cached && Date.now() - cached.t < 600000) { apply(cached.data); return; }
    if (!window.fetch) return;
    var ctl = window.AbortController ? new AbortController() : null, to = setTimeout(function () { if (ctl) ctl.abort(); }, 7000);
    fetch('https://api.github.com/repos/' + REPO + '/releases/latest', { headers: { Accept: 'application/vnd.github+json' }, signal: ctl ? ctl.signal : undefined })
      .then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); })
      .then(function (j) {
        clearTimeout(to);
        var data = { tag: j.tag_name, date: j.published_at, url: j.html_url, assets: (j.assets || []).map(function (a) { return { name: a.name, url: a.browser_download_url, size: a.size }; }) };
        try { sessionStorage.setItem(CK, JSON.stringify({ t: Date.now(), data: data })); } catch (e) {}
        apply(data);
      })
      .catch(function () { clearTimeout(to); /* graceful fallback: links already point to releases/latest */ });
  }

  /* ================= CLI ================= */
  function initCli() {
    var tabs = $('#cliTabs'), line = $('#cliLine'), note = $('#cliNote'); if (!tabs) return;
    var CMDS = [['connect', 'sepehr connect --mode chain --region DE --tun', 'cli1'], ['aether', 'sepehr connect --mode aether', 'cli2'], ['mode', 'sepehr mode aether-windscribe', 'cli3'], ['rotate', 'sepehr rotate', 'cli4'], ['update', 'sepehr update --install', 'cli5'], ['diagnose', 'sepehr diagnose', 'cli6']];
    var cur = 0, run = 0;
    function render() {
      tabs.textContent = '';
      CMDS.forEach(function (c, i) { var b = el('button', 'itab' + (i === cur ? ' on' : ''), c[0]); b.type = 'button'; b.addEventListener('click', function () { cur = i; render(); type(); }); tabs.appendChild(b); });
      note.textContent = t(CMDS[cur][2]);
    }
    function type() {
      var id = ++run, s = CMDS[cur][1], i = 0; line.textContent = '';
      if (reduce) { line.textContent = s; return; }
      (function step() { if (id !== run) return; line.textContent = s.slice(0, ++i); if (i < s.length) setTimeout(step, 28 + Math.random() * 30); })();
    }
    langHooks.push(function () { note.textContent = t(CMDS[cur][2]); });
    render();
    var started = false;
    if (io) { var o = new IntersectionObserver(function (es) { if (es[0].isIntersecting && !started) { started = true; type(); o.disconnect(); } }, { threshold: .4 }); o.observe(tabs); } else type();
  }

  /* ================= boot ================= */
  function boot() {
    if (lang === 'en') applyLang('en', true); else applyLang('fa', true);
    [initChrome, initHero, initMock, initSim, initModes, initBento, initDownload, initCli].forEach(function (f) {
      try { f(); } catch (e) { if (window.console) console.error('[sepehr] ' + f.name, e); }
    });
    langHooks.forEach(function (f) { try { f(); } catch (e) { if (window.console) console.error(e); } });
    requestAnimationFrame(loop);
  }
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', boot); else boot();
})();

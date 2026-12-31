// Sepehr 0.9 desktop UI — plain JS over Tauri's global API (CSP: no inline scripts, no remote code).
// Pure DOM builder & textContent updates, zero native <select> dependencies, WebKitGTK-safe rendering.
(function () {
  "use strict";
  const TAURI = window.__TAURI__;
  const invoke = (cmd, args) => TAURI.core.invoke(cmd, args);
  const $ = (id) => document.getElementById(id);
  const NS = "http://www.w3.org/2000/svg";

  let S = null; // settings (as saved by the backend)
  let regions = [];
  let lang = "fa";
  let last = null; // last status
  let applied = null; // settings snapshot of the running session
  let lastReport = null;
  let busy = false;
  let tab = "home";
  let logLevel = "ALL";
  let envText = "";
  let flagCode = null; // exit country currently drawn in #s-flag
  let lastNoticeSeq = 0;
  let lanSig = "";
  let ws = { logged_in: false }; // Windscribe account view (no secrets)
  let wsInv = null; // { premium, ports, locations }
  let wsNeed2fa = false;
  let wsCaptcha = null; // pending CAPTCHA ({kind, ...}), null when none
  let wsStatusAt = 0;
  let wsAccts = []; // saved accounts (no hashes, no passwords)
  let wsAdding = false; // add-account form open while an account is active
  let wsFlow = "login"; // "login" | "signup"
  let wsCreated = null; // {username, password, hash} shown once
  let wsInfo = { strongswan: true, install_hint: "", ike: null, ike_busy: false };
  let ikeState = "idle"; // idle | installing | ready | error
  let ikeVia = "";
  let ikeErr = "";
  let updStage = null;
  let updRunning = false;
  let lastUpd = null;
  let chainDirect = null;
  let favOnly = false;
  let manualPing = null; // { meta, ping, jitter, expiresAt }
  let lastPhase = "idle";
  let saveSeq = 0;
  let pollInFlight = false;
  let logsInFlight = false;
  let ruleDest = "direct";
  let ruleFilter = "all";
  let dnsCurVal = "";
  const hist = { down: [], up: [], ping: [] };
  const SPARK_N = 60;

  function wsSet(v) {
    ws = v || { logged_in: false };
    if (ws.accounts) wsAccts = ws.accounts;
  }

  const t = (k) => (window.I18N[lang] && window.I18N[lang][k]) || k;
  const norm = (s) => String(s).toLowerCase().replace(/ي/g, "ی").replace(/ك/g, "ک").replace(/[\u200c\u200f]/g, "");
  const faName = (code) => window.FA_COUNTRIES[code] || code;
  const isWs = (m) => m === "windscribe" || m === "aether_windscribe";
  const WS_PORTS = [443, 80, 53, 123, 1194, 65142];
  // IL is shown as «فلسطین اشغالی» in the Windscribe list too (FA_COUNTRIES)
  const wsCountry = (loc) => (lang === "fa" ? faName((loc.cc || "").toUpperCase()) : loc.name);

  function setT(id, v) {
    const e = $(id);
    if (e && e.textContent !== v) e.textContent = v;
  }

  // ---- Persian & English status / error message translation ----
  function wsProtoFa(name) {
    const n = String(name || "").toLowerCase();
    return n === "ikev2" ? "IKEv2" : n === "wireguard" ? "WireGuard" : "حالت خودکار";
  }

  const MSG_FA = [
    // Updater & one-click IKEv2 install
    [/SHA-256 mismatch/i, "راستی‌آزمایی SHA-256 ناموفق بود: فایل با SHA256SUMS.txt رسمی نمی‌خواند؛ فایل حذف شد و چیزی نصب نشد."],
    [/is not listed in SHA256SUMS/i, "این فایل در SHA256SUMS.txt رسمی نیست؛ نصب نشد."],
    [/update rejected:\s*(.+)/i, (m) => "هلپر این بسته را به دلایل امنیتی نپذیرفت (" + m[1].trim() + ")؛ چیزی نصب نشد."],
    [/update rejected/i, "هلپر این بسته را به دلایل امنیتی نپذیرفت (مسیر، نام، نسخه یا هش نامعتبر)؛ چیزی نصب نشد."],
    [/download stalled/i, "دانلود متوقف شد (۳۰ ثانیه هیچ داده‌ای نرسید)؛ اینترنت را بررسی کنید و دوباره تلاش کنید."],
    [/cannot reach GitHub/i, "اتصال به GitHub برقرار نشد؛ اینترنت را بررسی کنید (اگر GitHub فیلتر است، اول سپهر را وصل کنید) و دوباره تلاش کنید."],
    [/GitHub answered (\d+)/i, (m) => "GitHub خطا برگرداند (کد " + m[1] + ")؛ کمی بعد دوباره امتحان کنید."],
    [/GitHub refused the download/i, "GitHub دانلود را نپذیرفت؛ کمی بعد دوباره امتحان کنید."],
    [/download is larger than/i, "حجم دانلود بیش از حد مجاز است؛ متوقف شد."],
    [/authorization was cancelled or refused|installation was cancelled or failed \(pkexec/i, "نصب لغو شد یا مجوز مدیر سیستم داده نشد."],
    [/pkexec is not available/i, "pkexec روی این سیستم نیست؛ بسته را با دستور نصب خود توزیع نصب کنید."],
    [/helper stopped answering/i, "هلپر پیش از پایان نصب پاسخ نداد؛ نسخهٔ نصب‌شده را بررسی کنید."],
    [/another installation is already running|installation is already running/i, "یک نصب دیگر هم‌اکنون در حال اجراست."],
    [/an update is already in progress/i, "یک به‌روزرسانی هم‌اکنون در حال انجام است."],
    [/already up to date/i, "نسخهٔ شما به‌روز است."],
    [/no supported package manager/i, "مدیر بستهٔ پشتیبانی‌شده (apt، dnf، pacman) پیدا نشد؛ strongSwan را دستی نصب کنید."],
    [/swanctl is still missing/i, "بسته‌ها نصب شدند اما swanctl هنوز پیدا نمی‌شود؛ خروجی ترمینال را بررسی کنید."],
    [/installation failed \(([^)]*)\):?\s*([\s\S]*)/i, (m) => "نصب ناموفق بود (" + m[1] + ")" + (m[2] ? ": " + m[2].trim().slice(-200) : "")],
    [/too many attempts from this network/i, "ویندسکرایب: از این شبکه تلاش‌های زیادی شده؛ کمی صبر کنید و دوباره امتحان کنید."],
    [/only creates accounts from its official apps/i, "ویندسکرایب روی این شبکه حساب جدید را فقط از برنامه‌های رسمی خودش می‌سازد؛ حساب را در سایت ویندسکرایب بسازید و با هَش یا رمز وارد شوید."],
    [/refused the sign-up/i, "ویندسکرایب ساخت حساب را نپذیرفت (محدودیت سرور یا نام تکراری)؛ بعداً دوباره امتحان کنید."],
    [/the account hash is not valid/i, "ویندسکرایب: هَش حساب معتبر نیست (۱۶ تا ۱۲۸ کاراکتر مجاز)."],
    [/official hash login wants a CAPTCHA|HashCaptcha|hash login.*CAPTCHA/i, "ویندسکرایب برای ورود با این هَش رسمی کپچا می‌خواهد؛ کپچای داخل برنامه را حل کنید."],
    [/strongSwan.*userspace IKEv2|pure-Rust IKEv2/i, "strongSwan نصب نیست؛ از موتور داخلی IKEv2 (فضای کاربری) استفاده شد."],
    [/ServerCredentials unreachable/i, "دریافت اطلاعات IKEv2 از سرور Windscribe ناموفق بود (ServerCredentials در دسترس نیست)."],
    [/using cached IKEv2 credentials/i, "اطلاعات IKEv2 از حافظهٔ ذخیره‌شدهٔ قبلی استفاده شد."],
    [/^stage 1: trying (.+)$/i, (m) => "مرحله ۱: آزمایش " + m[1].trim() + "…"],
    [/^stage 1: racing (.+)$/i, (m) => "مرحله ۱: مسابقه موازی " + m[1].trim() + "…"],
    [/IKEv2 cannot run through Aether/i, "IKEv2 از داخل اتر کار نمی‌کند؛ برای «اتر + ویندسکرایب» از WireGuard استفاده شد."],
    [/IKEv2 needs the full-system tunnel/i, "IKEv2 فقط در حالت تونل کامل (TUN) کار می‌کند؛ در حالت پروکسی از WireGuard استفاده شد."],
    [/IKEv2 needs strongSwan/i, "IKEv2 به strongSwan نیاز دارد که نصب نیست؛ این بسته‌ها را نصب کنید (Debian/Ubuntu: sudo apt install strongswan-swanctl charon-systemd libcharon-extauth-plugins libcharon-extra-plugins · Fedora: sudo dnf install strongswan · Arch: sudo pacman -S strongswan). فعلاً از WireGuard استفاده شد."],
    [/strongSwan is unavailable: charon lacks/i, "strongSwan نصب است ولی افزونه‌های لازم برای IKEv2 (eap-mschapv2، eap-identity و md4/openssl/gcrypt) را ندارد؛ نصب کنید: Debian/Ubuntu: sudo apt install libcharon-extauth-plugins libcharon-extra-plugins · Fedora/Arch: بستهٔ strongswan. فعلاً از WireGuard استفاده شد."],
    [/swanctl could not register the IKEv2 connection/i, "strongSwan پیکربندی IKEv2 را در charon ثبت نکرد (معمولاً AppArmor یا افزونهٔ ناقص)؛ فعلاً از WireGuard استفاده شد. جزئیات در لاگ."],
    [/IKEv2 did not connect/i, "اتصال IKEv2 برقرار نشد؛ از WireGuard استفاده شد."],
    [/IKEv2 could not be prepared/i, "آماده‌سازی IKEv2 برای این سرور ممکن نشد؛ از WireGuard استفاده شد."],
    [/^(wireguard|ikev2) failed \(.*\): connected with (wireguard|ikev2)/i, (m) => (m[1].toLowerCase() === "ikev2" ? "IKEv2" : "WireGuard") + " وصل نشد؛ با " + (m[2].toLowerCase() === "ikev2" ? "IKEv2" : "WireGuard") + " متصل شدیم."],
    [/Windscribe account switched automatically to (.+)/i, (m) => "حساب ویندسکرایب به‌صورت خودکار به «" + m[1] + "» تغییر کرد."],
    [/the Windscribe account is out of data or disabled: switching account/i, "حساب ویندسکرایب بی‌حجم یا غیرفعال شد؛ در حال سوییچ به حساب بعدی…"],
    [/this account's session expired; log in again/i, "نشست این حساب منقضی شده؛ دوباره وارد شوید."],
    [/the Windscribe account ran out of data/i, "حجم حساب ویندسکرایب تمام شد؛ در حال رفتن به حساب بعدی…"],
    [/no other Windscribe account has data left/i, "هیچ حساب دیگری با حجم باقی‌مانده وجود ندارد."],
    [/^starting$/, "در حال شروع…"],
    [/^connecting…$/, "در حال اتصال…"],
    [/^reconnecting…$/, "در حال اتصال مجدد…"],
    [/^disconnecting…$/, "در حال قطع اتصال…"],
    [/administrator elevation \(UAC\) was cancelled/i, "اجازهٔ دسترسی مدیر (UAC) داده نشد؛ برای تونل کامل باید آن را تأیید کنید."],
    [/could not start sepehr-helper\.exe: ([\s\S]*)/i, (m) => "اجرای sepehr-helper.exe ممکن نشد (آنتی‌ویروس یا سیاست ویندوز را بررسی کنید): " + m[1]],
    [/sepehr-helper\.exe exited before it was ready \(code (0x[0-9A-F]+)\)/i, (m) => "sepehr-helper.exe پیش از آماده شدن بسته شد (کد " + m[1] + ")؛ آنتی‌ویروس را بررسی یا برنامه را دوباره نصب کنید."],
    [/timed out waiting for sepehr-helper\.exe/i, "sepehr-helper.exe در زمان مقرر پاسخ نداد."],
    [/sepehr-helper\.exe was not found/i, "فایل sepehr-helper.exe کنار برنامه پیدا نشد (ممکن است آنتی‌ویروس آن را حذف کرده باشد)."],
    [/^requesting the privileged helper…$/, "درخواست دسترسی helper (ممکن است تأیید رمز لازم شود)…"],
    [/^stage 1: Aether/, "مرحله ۱: اتر (ضد DPI)…"],
    [/^stage 2: Psiphon \(exit (.*)\)…$/, (m) => "مرحله ۲: سایفون (خروج: " + (window.FA_COUNTRIES[m[1]] || m[1]) + ")…"],
    [/^checking the connection with a real request/, "آزمایش اتصال با یک درخواست واقعی…"],
    [/^bringing up the TUN interface/, "راه‌اندازی رابط TUN…"],
    [/^network changed$/, "شبکه تغییر کرد؛ اتصال مجدد…"],
    [/^woke from sleep$/, "سیستم از خواب بیدار شد؛ اتصال مجدد…"],
    [/^stage 2: Windscribe \(direct,\s*(WireGuard|IKEv2|Auto)\)/i, (m) => "مرحله ۲: ویندسکرایب (مستقیم، " + wsProtoFa(m[1]) + ")…"],
    [/^stage 2: Windscribe \(direct\)/i, "مرحله ۲: ویندسکرایب (مستقیم)…"],
    [/^stage 2: Windscribe/, "مرحله ۲: ویندسکرایب (WireGuard از مسیر اتر)…"],
    [/Direct Windscribe was unreachable; connected through Aether instead/i, "اتصال مستقیم ویندسکرایب به دلیل محدودیت شبکه ممکن نشد؛ از داخل اتر متصل شدیم (قابل تغییر در تنظیمات)."],
    [/^connecting to Windscribe \((WireGuard|IKEv2|Auto)\)/i, (m) => "در حال اتصال به ویندسکرایب (" + wsProtoFa(m[1]) + ")…"],
    [/^connecting to Windscribe/, "در حال اتصال به ویندسکرایب…"],
    [/Windscribe did not answer on any WireGuard port/, "ویندسکرایب روی هیچ‌کدام از پورت‌های WireGuard (443، 80، 53، 123، 1194، 65142) پاسخ نداد؛ فیلترینگ یا قطعی شبکه."],
    [/Windscribe did not pass the connection gate/, "ویندسکرایب آزمایش اتصال را پاس نکرد."],
    [/the IKEv2 engine stopped unexpectedly/i, "موتور IKEv2 ناگهان متوقف شد؛ اتصال مجدد…"],
    [/IKEv2 handshake timed out/i, "زمان هندشیک IKEv2 به پایان رسید؛ اتصال مجدد…"],
    [/IKEv2 authentication failed/i, "احراز هویت IKEv2 ناموفق بود؛ حساب ویندسکرایب را بررسی کنید."],
    [/IKEv2 SA is stale|the IKEv2 SA is gone|stopped answering.*IKEv2/i, "ویندسکرایب پاسخ نمی‌دهد (نشست IKEv2 قطع یا کهنه شد؛ در حال اتصال مجدد)…"],
    [/Windscribe stopped answering/, "ویندسکرایب پاسخ نمی‌دهد (هندشیک WireGuard کهنه شد)؛ اتصال مجدد…"],
    [/WireGuard engine stopped unexpectedly/, "موتور WireGuard ناگهان متوقف شد؛ اتصال مجدد…"],
    [/live switch failed, reconnecting/, "سوییچ زنده ناموفق بود؛ اتصال مجدد…"],
    [/kernel WireGuard is unavailable/i, "WireGuard هسته در این سیستم در دسترس نیست."],
    [/Aether stopped unexpectedly/, "اتر ناگهان متوقف شد؛ اتصال مجدد…"],
    [/Psiphon stopped unexpectedly/, "سایفون ناگهان متوقف شد؛ اتصال مجدد…"],
    [/Psiphon rotation failed/, "تعویض سرور سایفون ناموفق بود؛ اتصال مجدد…"],
    [/TUN relay .*stopped/, "رله TUN (hev-socks5-tunnel / رابط تونل) متوقف شد؛ اتصال مجدد…"],
    [/TUN interface was torn down/, "رابط TUN از بین رفت؛ اتصال مجدد…"],
    [/lost sepehr-helper|sepehr-helper did not answer|sent no status/, "ارتباط با sepehr-helper قطع شد؛ اتصال مجدد…"],
    [/cannot open the local bridge on port (\d+)/, (m) => "پورت پل " + m[1] + " در دسترس نیست؛ در تنظیمات پیشرفته پورت دیگری بدهید."],
    [/binary '([^']+)' was not found/, (m) => "فایل «" + m[1] + "» پیدا نشد؛ بسته را دوباره نصب کنید."],
    [/the tunnel is up but no real HTTP\(S\) response/, "تونل برقرار شد اما پاسخ واقعی از اینترنت نرسید (فیلترینگ یا قطعی شبکه)."],
    [/authorization was refused/, "دسترسی مدیر رد شد؛ برای حالت TUN تأیید لازم است."],
    [/timed out waiting for sepehr-helper/, "زمان انتظار برای sepehr-helper تمام شد."],
    [/TUN setup failed/, "راه‌اندازی TUN ناموفق بود."],
    [/another sepehr session/, "یک نشست دیگر سپهر (CLI) در حال اجراست؛ ابتدا قطعش کنید."],
    [/disconnect first/, "ابتدا اتصال را قطع کنید."],
    [/live switch failed, staying in the previous mode/, "سوییچ زنده ناموفق بود؛ در حالت قبلی ماندید (اتر قطع نشد)."],
    [/no Psiphon stage is running/, "مرحلهٔ سایفون در حال اجرا نیست."],
    [/Aether could not establish a tunnel: abandoned early: UDP carrier silent/i, "اتر نتوانست تونل بسازد: مسیر UDP پاسخی نداد و تلاش زودهنگام رها شد. احتمالاً UDP روی این اینترنت بسته است؛ دوباره امتحان کنید تا سپهر خودکار به حامل‌های TCP برود."],
    [/Aether could not establish a tunnel/i, "اتر نتوانست تونل بسازد؛ چند لحظه بعد دوباره تلاش کنید."],
    [/Windscribe: wrong username or password/i, "ویندسکرایب: نام کاربری یا رمز عبور اشتباه است."],
    [/Windscribe: a 2FA code is required/i, "ویندسکرایب: کد تأیید دو مرحله‌ای (2FA) لازم است؛ کد را وارد کنید."],
    [/Windscribe: the 2FA code is wrong/i, "ویندسکرایب: کد دو مرحله‌ای اشتباه یا منقضی است."],
    [/Windscribe: rate limited/i, "ویندسکرایب: تعداد تلاش‌ها زیاد بود؛ کمی بعد دوباره امتحان کنید."],
    [/Windscribe: account disabled/i, "ویندسکرایب: این حساب غیرفعال یا مسدود شده است."],
    [/Windscribe: session expired/i, "ویندسکرایب: نشست منقضی شده؛ دوباره وارد شوید."],
    [/Windscribe: login needs a CAPTCHA/i, "ویندسکرایب کپچایی خواسته که سپهر نمی‌تواند نشان بدهد؛ چند دقیقه بعد یا از طریق اتر دوباره امتحان کنید."],
    [/Windscribe: the CAPTCHA answer was wrong/i, "پاسخ کپچا اشتباه بود؛ کپچای تازه را وارد کنید."],
    [/Windscribe: enter the CAPTCHA answer/i, "پاسخ کپچا را وارد کنید."],
    [/Windscribe: no login is waiting for a CAPTCHA/i, "ورودی در انتظار کپچا نیست؛ دوباره وارد شوید."],
    [/Windscribe: WireGuard key limit/i, "ویندسکرایب: سقف کلیدهای WireGuard حساب پر است."],
    [/Windscribe: free data quota used up/i, "ویندسکرایب: حجم رایگان این ماه تمام شده؛ تا تاریخ ریست صبر کنید یا به Pro ارتقا دهید."],
    [/Windscribe: network error(?:[:—-]\s*(.+))?/i, (m) => "ویندسکرایب: خطای شبکه؛ اتصال اینترنت یا فیلترینگ را بررسی کنید (گزینه «ورود از طریق اتر» کمک می‌کند)." + (m[1] ? " [" + m[1].trim() + "]" : "")],
    [/Windscribe: not logged in/i, "ابتدا وارد حساب ویندسکرایب شوید."],
    [/Windscribe: API error 500: Missing client authentication/i, "ویندسکرایب: سرور هویت کلاینت را نپذیرفت (خطای ۵۰۰: مقادیر احراز هویت کلاینت وجود ندارد). برنامه را به آخرین نسخه به‌روز کنید."],
    [/Windscribe: API error 1337/i, "ویندسکرایب: نسخهٔ کلاینت پذیرفته نشد (خطای ۱۳۳۷)؛ سپهر را به آخرین نسخه به‌روز کنید."],
    [/Windscribe: API error 708/i, "ویندسکرایب: توکن امنیتی ورود نامعتبر یا منقضی است؛ دوباره وارد شوید."],
    [/Windscribe: API error 502/i, "ویندسکرایب: اطلاعات ارسالی معتبر نبود (خطای ۵۰۲)؛ نام کاربری، رمز و کد دو مرحله‌ای را بررسی کنید."],
    [/Windscribe: API error 500/i, "ویندسکرایب: خطای داخلی سرور (۵۰۰)؛ کمی بعد دوباره امتحان کنید."],
    [/Windscribe: API error (\d+)/i, (m) => "ویندسکرایب: خطای سرور (کد " + m[1] + ")؛ کمی بعد دوباره امتحان کنید."],
  ];

  const MSG_EN = [
    [/^stage 2: Windscribe \(direct,\s*(WireGuard|IKEv2|Auto)\)/i, "stage 2: Windscribe (direct, $1)…"],
    [/^connecting to Windscribe \(Auto\)/i, "connecting to Windscribe (protocol: auto)…"],
    [/SHA-256 mismatch/i, "SHA-256 check failed: the file does not match the official SHA256SUMS.txt. It was deleted and nothing was installed."],
    [/update rejected/i, "The helper refused this package for security reasons (path, name, version or hash). Nothing was installed."],
    [/download stalled/i, "The download stalled (no data for 30 s). Check your internet connection and try again."],
    [/cannot reach GitHub/i, "Cannot reach GitHub. Check your internet connection (if GitHub is filtered, connect Sepehr first) and try again."],
    [/authorization was cancelled or refused|installation was cancelled or failed \(pkexec/i, "Installation was cancelled or the administrator password was not accepted."],
    [/helper stopped answering/i, "The helper stopped answering before the installation finished. Check the installed version."],
  ];

  function msgFa(m) {
    if (!m) return m;
    if (lang !== "fa") {
      for (const [re, to] of MSG_EN) if (re.test(m)) return m.replace(re, to);
      return m;
    }
    for (const [re, to] of MSG_FA) {
      const x = re.exec(m);
      if (x) return typeof to === "function" ? to(x) : to;
    }
    return m;
  }

  function isInfoNotice(m) {
    return /switched automatically|Direct Windscribe was unreachable|using cached IKEv2|using WireGuard|userspace IKEv2|connected with (wireguard|ikev2)/i.test(String(m || ""));
  }

  // ---- DOM & formatting helpers ----
  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v);
    });
    kids.flat().forEach((c) => c != null && e.append(c));
    return e;
  }

  function icon(id, cls) {
    const s = document.createElementNS(NS, "svg");
    if (cls) s.setAttribute("class", cls);
    const u = document.createElementNS(NS, "use");
    u.setAttribute("href", "#i-" + id);
    s.append(u);
    return s;
  }

  function flagEl(code) {
    const normCode = String(code || "").trim().toUpperCase();
    if (!normCode || normCode === "AUTO") {
      const d = el("span", { class: "flag auto" });
      d.append(icon("globe"));
      return d;
    }
    const img = el("img", { class: "flag", alt: normCode, src: "flags/" + normCode.toLowerCase() + ".svg", loading: "lazy" });
    img.addEventListener("error", () => (img.style.visibility = "hidden"));
    return img;
  }

  let toastTimer = 0;
  function toast(msg, kind) {
    const e = $("toast");
    e.textContent = msgFa(String(msg));
    const cls = kind === "info" ? " info" : kind ? " bad" : "";
    e.className = "toast" + cls;
    e.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (e.hidden = true), 3400);
  }

  async function copyText(text) {
    let ok = false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch (_) {}
    }
    if (!ok) {
      const prev = document.activeElement;
      const ta = el("textarea", { style: "position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none" });
      ta.value = text;
      document.body.append(ta);
      try {
        ta.focus({ preventScroll: true });
        ta.select();
        ta.setSelectionRange(0, text.length);
        ok = !!document.execCommand("copy");
      } catch (_) {
        ok = false;
      }
      ta.remove();
      if (prev && typeof prev.focus === "function") {
        try { prev.focus({ preventScroll: true }); } catch (_) {}
      }
    }
    toast(ok ? t("copied") : t("err_generic"), !ok);
  }

  const fmtRate = (b) => {
    const u = ["B/s", "KB/s", "MB/s", "GB/s"];
    let i = 0;
    while (b >= 1024 && i < 3) { b /= 1024; i++; }
    return b.toFixed(i ? 1 : 0) + " " + u[i];
  };
  const fmtBytes = (b) => fmtRate(b).replace("/s", "");
  const fmtTime = (s) => {
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    return [h, m, x].map((n) => String(n).padStart(2, "0")).join(":");
  };
  const fmtGB = (b) => (b / 1073741824).toFixed(1) + " GB";

  // Shared helper so Topology & 3-Lane Matrix always identify IKEv2 & kernel WG accurately
  function wsEngineLabel(st) {
    if (!st) return t("ws_engine_user");
    const isKernel = st.ws_engine === "kernel" || st.ws_engine === "ikev2" || st.ws_proto === "ikev2";
    return isKernel ? t("ws_engine_kernel") : t("ws_engine_user");
  }

  function setSeg(id, v) {
    document.querySelectorAll("#" + id + " button").forEach((b) => {
      const on = b.dataset.v === String(v);
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
  }

  // ---- Settings switches ----
  const MAIN = [
    { k: "kill_switch", i: "o_ks" },
    { k: "anti_webrtc", i: "o_webrtc" },
    { k: "set_system_proxy", i: "o_sysproxy" },
    { k: "lan_share", i: "o_lan" },
    { k: "auto_reconnect", i: "o_auto" },
    { k: "_bg", i: "o_bg", locked: true },
  ];
  const ADV = [
    { k: "race", i: "o_race" },
    { k: "fragment", i: "o_frag" },
    { k: "_ech", i: "o_ech" },
  ];

  function getVal(k) {
    if (k === "_bg") return true;
    if (k === "_ech") return S.ech !== null && S.ech !== undefined;
    return !!S[k];
  }

  function toggleRow(d) {
    const input = el("input", { type: "checkbox", "data-k": d.k });
    input.checked = getVal(d.k);
    if (d.locked) input.disabled = true;
    input.addEventListener("change", () => {
      if (d.k === "_ech") S.ech = input.checked ? (S.ech == null ? "auto" : S.ech) : null;
      else S[d.k] = input.checked;
      syncVisibility();
      persist();
    });
    return el("div", { class: "row" },
      el("div", { class: "row-t" }, el("b", { text: t(d.i) }), el("small", { text: t(d.i + "_d") })),
      el("label", { class: "switch" }, input, el("span", { class: "track" }), el("span", { class: "knob" })));
  }

  function renderToggles() {
    $("toggles").replaceChildren(...MAIN.map(toggleRow));
    $("toggles-adv").replaceChildren(...ADV.map(toggleRow));
  }

  function syncVisibility() {
    $("row-ech").hidden = !(S.ech !== null && S.ech !== undefined);
    $("row-lanpw").hidden = !S.lan_share;
    $("lan-card").hidden = !S.lan_share;
    if (S.lan_share) refreshLan();
  }

  // ---- Region quick chip ----
  function renderChip() {
    const c = $("chip-region");
    c.hidden = !(S && (S.mode === "chain" || isWs(S.mode)));
    if (!c.hidden) {
      if (isWs(S.mode)) {
        const dc = wsFind(S.windscribe_location);
        if (dc) {
          const city = wsCity(dc.dc);
          const country = wsCountry(dc.loc);
          const key = "ws|" + dc.dc.id + "|" + lang;
          if (c.dataset.k !== key) {
            c.dataset.k = key;
            const label = lang === "fa"
              ? el("span", {}, t("chip_loc") + ": " + country + " · ", el("bdi", { dir: "ltr", text: city }))
              : el("span", { text: t("chip_loc") + ": " + city + ", " + country });
            c.replaceChildren(flagEl((dc.loc.cc || "").toUpperCase()), label);
          }
        } else {
          const key = "ws|0|" + lang;
          if (c.dataset.k !== key) {
            c.dataset.k = key;
            c.replaceChildren(flagEl(""), el("span", { text: t("chip_loc") + ": " + t("ws_auto") }));
          }
        }
      } else {
        const code = S.region || "";
        const name = code ? (lang === "fa" ? faName(code) : (regions.find((r) => r.code === code) || {}).name || code) : t("auto");
        const key = code + "|" + lang;
        if (c.dataset.k !== key) {
          c.dataset.k = key;
          c.replaceChildren(flagEl(code), el("span", { text: t("chip_region") + ": " + name }));
        }
      }
    }
    $("sw-row").hidden = $("chip-region").hidden && $("btn-rotate").hidden;
  }

  // ---- LAN + QR ----
  function copyBtn(text) {
    return el("button", { type: "button", class: "btn small ghost", onclick: () => copyText(text) }, icon("copy", "mini"));
  }

  async function refreshLan() {
    if (!S || !S.lan_share) return;
    let info;
    try { info = await invoke("lan_info"); } catch (_) { return; }
    const sig = JSON.stringify(info) + lang;
    if (sig === lanSig) return;
    lanSig = sig;
    const box = $("lan-box");
    if (!info.ip) { box.replaceChildren(el("div", { class: "sub", text: t("lan_noip") })); return; }
    const addr = info.ip + ":" + info.port;
    const row = (k, v) => el("div", {}, el("span", { class: "sub", text: k }), el("code", { text: v }), copyBtn(v));
    const kids = [el("div", { class: "kv" }, row(t("lan_addr"), addr), row(t("lan_user_l"), info.user), row(t("lan_pass_l"), info.password), row("URL", info.url))];
    if (info.qr_svg) {
      const qr = el("div", { class: "qr" });
      const doc = new DOMParser().parseFromString(info.qr_svg, "image/svg+xml").documentElement;
      if (doc && doc.nodeName === "svg") qr.append(document.importNode(doc, true));
      kids.unshift(qr);
    }
    box.replaceChildren(...kids);
  }

  // ---- Custom DNS dropdown (zero native <select>) ----
  const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}(\/(\d|[12]\d|3[0-2]))?$/;
  const DOMAIN = /^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i;
  function validIp(v) {
    return IPV4.test(v) && v.split("/")[0].split(".").every((n) => (n === "0" || !n.startsWith("0")) && +n <= 255);
  }

  function closeDnsMenu() {
    const dd = $("dns-dd"), menu = $("dns-dd-menu"), btn = $("dns-dd-btn");
    if (!dd || !menu || !btn) return;
    dd.classList.remove("open", "up");
    menu.hidden = true;
    btn.setAttribute("aria-expanded", "false");
  }

  function setDnsChoice(val) {
    dnsCurVal = val;
    const opts = [...document.querySelectorAll("#dns-dd-menu .dd-opt")];
    let picked = opts.find((o) => o.dataset.v === val) || opts[0];
    opts.forEach((o) => {
      const on = o === picked;
      o.classList.toggle("on", on);
      o.setAttribute("aria-selected", on ? "true" : "false");
    });
    if (picked) setT("dns-dd-label", picked.textContent);
    $("dns-custom").hidden = val !== "custom";
  }

  function renderDns() {
    const cur = (S.dns_servers || []).join(",");
    const opts = [...document.querySelectorAll("#dns-dd-menu .dd-opt")];
    const known = opts.some((o) => o.dataset.v === cur && o.dataset.v !== "custom");
    const val = cur === "" ? "" : known ? cur : "custom";
    setDnsChoice(val);
    if (val === "custom") $("dns-custom").value = cur;
  }

  function dnsSelectOpt(val) {
    closeDnsMenu();
    setDnsChoice(val);
    if (val === "custom") {
      $("dns-custom").focus();
      return;
    }
    S.dns_servers = val ? val.split(",") : [];
    persist();
  }

  function dnsCustom() {
    const input = $("dns-custom");
    const list = input.value.split(/[\s,;]+/).filter(Boolean);
    if ((list.length && !list.every(validIp)) || list.some((x) => x.includes("/"))) {
      input.classList.add("bad");
      return toast(t("dns_bad"), true);
    }
    input.classList.remove("bad");
    S.dns_servers = list.slice(0, 4);
    persist();
  }

  // ---- Unified Routing & Split Tunneling ----
  const RULE_DESTS = {
    direct: { key: "split_direct_domains", label: "rule_dest_direct" },
    aether: { key: "route_aether_domains", label: "rule_dest_aether" },
    clean: { key: "route_clean_domains", label: "rule_dest_clean" },
    block: { key: "split_block_domains", label: "rule_dest_block" },
  };
  const RULE_DOMAIN_KEYS = ["split_direct_domains", "route_aether_domains", "route_clean_domains", "split_block_domains"];
  const MAX_LANE = 1000;
  const twoEngines = (m) => m === "chain" || m === "aether_windscribe";
  const laneList = (cfg, key) => (Array.isArray(cfg[key]) ? cfg[key] : (cfg[key] = []));
  const laneBadge = (id) => el("span", { class: "lane-badge " + id, text: id === "block" ? t("rt_block") : t("lane_" + id) });

  function normDomain(v) {
    return String(v || "").trim().toLowerCase()
      .replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
      .split(/[\/?#]/)[0]
      .replace(/^[^@]*@/, "")
      .replace(/:\d+$/, "")
      .replace(/^\*\./, "")
      .replace(/^\.+|\.+$/g, "");
  }

  function validLaneDomain(d) {
    const tld = d.split(".").pop() || "";
    return d.length > 0 && d.length <= 253 && d.includes(".") && DOMAIN.test(d) && !validIp(d) && !/^\d+$/.test(tld);
  }

  function applyUnifiedRule(cfg, raw, dest) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return { ok: false, empty: true };
    const ipCandidate = trimmed.toLowerCase();
    if (validIp(ipCandidate)) {
      if (dest !== "direct") return { ok: false, err: "rule_ip_direct_only" };
      const cidr = ipCandidate.includes("/") ? ipCandidate : ipCandidate + "/32";
      const list = laneList(cfg, "split_bypass_cidrs");
      if (!list.includes(cidr)) {
        if (list.length >= MAX_LANE) return { ok: false, err: "lane_full" };
        list.push(cidr);
      }
      return { ok: true, kind: "cidr", value: cidr, key: "split_bypass_cidrs" };
    }
    const d = normDomain(trimmed);
    if (!validLaneDomain(d)) return { ok: false, err: "rule_bad" };
    const target = RULE_DESTS[dest];
    if (!target) return { ok: false, err: "rule_bad" };
    RULE_DOMAIN_KEYS.forEach((k) => {
      if (k !== target.key) cfg[k] = laneList(cfg, k).filter((x) => x !== d);
    });
    const list = laneList(cfg, target.key);
    if (!list.includes(d)) {
      if (list.length >= MAX_LANE) return { ok: false, err: "lane_full" };
      list.push(d);
    }
    return { ok: true, kind: "domain", value: d, key: target.key };
  }

  function smartSingle() {
    if (!S) return false;
    if (last && last.attached && last.smart) return last.smart === "single";
    return !!(S.ai_mode || laneList(S, "route_clean_domains").length) && !twoEngines(S.mode);
  }

  function setAi(on) {
    S.ai_mode = !!on;
    persist();
  }

  function smartRow(d) {
    const input = el("input", { type: "checkbox", "data-k": d.k });
    if (d.ai) input.setAttribute("data-ai", "1");
    input.checked = !!S[d.k];
    input.addEventListener("change", () => {
      if (d.ai) setAi(input.checked);
      else { S[d.k] = input.checked; persist(); }
    });
    return el("div", { class: "row" },
      el("div", { class: "row-t" }, el("b", {}, t(d.i), laneBadge(d.lane)), el("small", { text: t(d.i + "_d") })),
      el("label", { class: "switch" }, input, el("span", { class: "track" }), el("span", { class: "knob" })));
  }

  function buildSmart() {
    $("smart-toggles").replaceChildren(
      smartRow({ k: "ai_mode", i: "cat_ai", lane: "clean", ai: true }),
      smartRow({ k: "bypass_iran", i: "cat_iran", lane: "direct" }),
      smartRow({ k: "route_aether_defaults", i: "cat_daily", lane: "aether" }),
      smartRow({ k: "block_ads", i: "cat_ads", lane: "block" })
    );
  }

  function setRuleDest(dest) {
    if (!RULE_DESTS[dest]) return;
    ruleDest = dest;
    document.querySelectorAll("#rule-dest button").forEach((b) => {
      const on = b.dataset.dest === dest;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
  }

  function setRuleFilter(f) {
    ruleFilter = f;
    document.querySelectorAll("#rule-filter button").forEach((b) => b.classList.toggle("on", b.dataset.f === f));
    renderUnifiedRules();
  }

  function addUnifiedRule() {
    if (!S) return;
    const input = $("rule-in");
    const res = applyUnifiedRule(S, input.value, ruleDest);
    if (!res.ok) {
      if (res.empty) return;
      input.classList.add("bad");
      return toast(t(res.err), true);
    }
    input.value = "";
    input.classList.remove("bad");
    persist();
    if (ruleFilter !== "all" && ruleFilter !== ruleDest) setRuleFilter(ruleDest);
    else renderUnifiedRules();
  }

  function renderUnifiedRules() {
    if (!S) return;
    const cidrs = laneList(S, "split_bypass_cidrs");
    const directs = laneList(S, "split_direct_domains");
    const aethers = laneList(S, "route_aether_domains");
    const cleans = laneList(S, "route_clean_domains");
    const blocks = laneList(S, "split_block_domains");
    const counts = {
      direct: cidrs.length + directs.length,
      aether: aethers.length,
      clean: cleans.length,
      block: blocks.length,
    };
    counts.all = counts.direct + counts.aether + counts.clean + counts.block;
    const filterKeys = { all: "rule_filter_all", direct: "lane_direct", aether: "lane_aether", clean: "lane_clean", block: "rt_block" };
    document.querySelectorAll("#rule-filter button").forEach((b) => {
      const f = b.dataset.f;
      b.textContent = t(filterKeys[f]) + " (" + (counts[f] || 0) + ")";
    });

    const mkTag = (dest, key, val, isCidr) => el("span", { class: "tag lane-" + dest },
      el("span", { class: "tag-kind", text: isCidr ? t("rule_cidr_tag") : t("rule_dest_" + dest) }),
      el("span", { class: "tag-val", text: val }),
      el("button", {
        type: "button",
        title: "×",
        onclick: () => {
          S[key] = laneList(S, key).filter((x) => x !== val);
          persist();
          renderUnifiedRules();
        },
      }, "×"));

    const items = [];
    if (ruleFilter === "all" || ruleFilter === "direct") {
      cidrs.forEach((v) => items.push(mkTag("direct", "split_bypass_cidrs", v, true)));
      directs.forEach((v) => items.push(mkTag("direct", "split_direct_domains", v, false)));
    }
    if (ruleFilter === "all" || ruleFilter === "aether") {
      aethers.forEach((v) => items.push(mkTag("aether", "route_aether_domains", v, false)));
    }
    if (ruleFilter === "all" || ruleFilter === "clean") {
      cleans.forEach((v) => items.push(mkTag("clean", "route_clean_domains", v, false)));
    }
    if (ruleFilter === "all" || ruleFilter === "block") {
      blocks.forEach((v) => items.push(mkTag("block", "split_block_domains", v, false)));
    }
    $("rules-list").replaceChildren(...(items.length ? items : [el("div", { class: "empty", text: t("rules_empty") })]));
  }

  function renderSmart() {
    if (!S) return;
    document.querySelectorAll("input[data-ai]").forEach((i) => { i.checked = !!S.ai_mode; });
    const single = smartSingle();
    $("ai-note").hidden = !single;
    $("smart-note").hidden = !single;
    if (single) { $("ai-note-t").textContent = t("smart_single"); $("smart-note").textContent = t("smart_single"); }
    const state = $("ai-state");
    state.hidden = !(S.ai_mode && !single);
    if (!state.hidden) state.textContent = t("ai_state_on");
    const ls = $("lane-stats");
    const show = !!(last && last.phase === "connected" && last.smart === "three");
    ls.hidden = !show;
    if (show) ls.textContent = t("lane_stats").replace("{d}", last.lane_direct || 0).replace("{a}", last.lane_aether || 0).replace("{c}", last.lane_clean || 0);
    setSeg("ws-clean-path", S.windscribe_direct_clean === false ? "aether" : "direct");
  }

  function exportRulesText() {
    return JSON.stringify({
      split_direct_domains: laneList(S, "split_direct_domains"),
      split_bypass_cidrs: laneList(S, "split_bypass_cidrs"),
      route_aether_domains: laneList(S, "route_aether_domains"),
      route_clean_domains: laneList(S, "route_clean_domains"),
      split_block_domains: laneList(S, "split_block_domains"),
    }, null, 2);
  }

  function applyImportedRules(raw) {
    const text = String(raw || "").trim();
    if (!text) return 0;
    const next = {
      split_direct_domains: [...laneList(S, "split_direct_domains")],
      split_bypass_cidrs: [...laneList(S, "split_bypass_cidrs")],
      route_aether_domains: [...laneList(S, "route_aether_domains")],
      route_clean_domains: [...laneList(S, "route_clean_domains")],
      split_block_domains: [...laneList(S, "split_block_domains")],
    };
    let count = 0;
    if (text.startsWith("{")) {
      const obj = JSON.parse(text);
      const map = [
        ["split_direct_domains", "direct"],
        ["split_bypass_cidrs", "direct"],
        ["route_aether_domains", "aether"],
        ["route_clean_domains", "clean"],
        ["split_block_domains", "block"],
      ];
      for (const [k, dest] of map) {
        if (Array.isArray(obj[k])) {
          for (const v of obj[k]) {
            const res = applyUnifiedRule(next, String(v), dest);
            if (res.ok) count++;
          }
        }
      }
    } else {
      for (const line of text.split(/\r?\n/)) {
        const clean = line.trim();
        if (!clean || clean.startsWith("#")) continue;
        const m = /^(direct|aether|clean|block|cidr)\s*:\s*(.+)$/i.exec(clean);
        if (!m) continue;
        const dest = m[1].toLowerCase() === "cidr" ? "direct" : m[1].toLowerCase();
        const res = applyUnifiedRule(next, m[2].trim(), dest);
        if (res.ok) count++;
      }
    }
    if (!count) throw new Error(t("rules_import_bad"));
    Object.assign(S, next);
    persist();
    renderUnifiedRules();
    return count;
  }

  // ---- Live Updater ----
  const UPD_STAGES = ["checking", "downloading", "verifying", "installing", "ready"];
  const mb = (n) => (n / 1048576).toFixed(1);

  function updLock(on) {
    updRunning = on;
    $("btn-upd-check").disabled = on;
    const b = $("btn-upd-install");
    if (b) b.disabled = on;
  }

  function showUpdProgress(ev) {
    lastUpd = ev;
    const st = ev.stage;
    if (st !== "error") updStage = st;
    $("upd-progress").hidden = false;
    const idx = Math.max(0, UPD_STAGES.indexOf(updStage));
    $("upd-steps").querySelectorAll("li").forEach((li, i) => {
      li.className = i < idx ? "done" : i > idx ? "" : st === "error" ? "fail" : st === "ready" ? "done" : "active";
    });
    const known = st === "downloading" && ev.total > 0;
    $("upd-bar").classList.toggle("indet", st !== "downloading" || !known);
    const pct = st === "downloading" ? (known ? ev.percent : 0) : st === "checking" ? 0 : 100;
    $("upd-bar-i").style.width = Math.max(0, Math.min(100, pct)) + "%";
    const nums = el("div", { class: "nums", dir: "ltr" });
    const txt = el("div", {});
    if (st === "downloading") {
      nums.textContent = known
        ? ev.percent.toFixed(1) + "% · " + mb(ev.downloaded) + " / " + mb(ev.total) + " MB · " + mb(ev.speed_bps) + " MB/s"
        : mb(ev.downloaded) + " MB · " + mb(ev.speed_bps) + " MB/s";
    } else if (st === "verifying") txt.textContent = t("upd_msg_verifying");
    else if (st === "installing") txt.textContent = t(ev.via === "pkexec" ? "upd_via_pkexec" : ev.via === "appimage" ? "upd_via_appimage" : "upd_via_helper");
    else if (st === "ready") txt.textContent = t(ev.via === "nsis" ? "upd_via_nsis" : ev.via === "portable" ? "upd_via_portable" : "upd_msg_ready");
    else if (st === "checking") txt.textContent = t("upd_msg_checking");
    $("upd-stats").replaceChildren(nums, txt);
    const err = $("upd-err");
    err.hidden = st !== "error";
    if (st === "error") err.textContent = t("upd_failed") + ": " + msgFa(String(ev.error || ""));
    if (st === "error" || st === "ready") updLock(false);
    $("btn-upd-restart").hidden = st !== "ready";
    const ib = $("btn-upd-install");
    if (ib && st === "ready") ib.hidden = true;
  }

  async function checkUpdate() {
    if (updRunning) return;
    const btn = $("btn-upd-check"), box = $("upd-box");
    btn.disabled = true;
    box.hidden = false;
    $("upd-progress").hidden = true;
    box.replaceChildren(el("span", { class: "sub", text: t("upd_checking") }));
    try {
      const i = await invoke("check_update");
      if (!i.newer) {
        box.replaceChildren(el("b", { text: t("upd_uptodate") + " (v" + i.current + ")" }));
      } else {
        const kids = [el("b", { text: t("upd_new").replace("{v}", i.latest) }), el("div", { class: "sub", text: t("upd_kind") + ": " + (i.kind || "?") })];
        if (i.notes) kids.push(el("pre", { dir: "ltr", text: i.notes }));
        if (i.kind !== "manual" && i.asset_url) {
          kids.push(el("button", { type: "button", class: "btn small", id: "btn-upd-install", onclick: installUpdate, text: t("upd_install") }));
        } else {
          kids.push(el("div", { class: "sub", text: t("upd_manual") }));
        }
        if (i.manual_url) kids.push(" ", el("button", { type: "button", class: "btn small ghost", onclick: () => copyText(i.manual_url), text: t("upd_copy_link") }));
        box.replaceChildren(...kids);
      }
    } catch (e) {
      box.replaceChildren(el("div", { class: "sub", text: msgFa(String(e)) }));
    }
    btn.disabled = false;
  }

  async function installUpdate() {
    if (updRunning) return;
    updLock(true);
    updStage = "checking";
    showUpdProgress({ stage: "checking", percent: 0, downloaded: 0, total: 0, speed_bps: 0 });
    try {
      await invoke("install_update");
    } catch (e) {
      showUpdProgress({ stage: "error", error: String(e) });
      toast(String(e), true);
    }
    if (updRunning) updLock(false);
  }

  // ---- One-click IKEv2 prerequisites ----
  function renderIkeBox() {
    const box = $("ike-box"), ike = wsInfo.ike;
    if (!ike) { box.hidden = true; return; }
    const needs = !ike.ready;
    box.hidden = !(needs || ikeState === "installing" || ikeState === "ready" || ikeState === "error");
    if (box.hidden) return;
    box.dataset.state = ikeState === "idle" ? "missing" : ikeState;
    const btn = $("btn-ike-install");
    let msg;
    if (ikeState === "installing") msg = t("ike_msg_installing").replace("{pm}", ike.manager || "apt/dnf/pacman");
    else if (ikeState === "ready") msg = t(ikeVia === "helper" ? "ike_msg_ready_helper" : ikeVia === "pkexec" ? "ike_msg_ready_pkexec" : "ike_msg_ready");
    else if (ikeState === "error") msg = t("ike_failed") + ": " + msgFa(ikeErr);
    else if (!ike.can_install) msg = wsInfo.install_hint ? t("ike_msg_manual") + " " + wsInfo.install_hint : t("ike_msg_manual_nohint");
    else msg = t("ike_msg_missing").replace("{m}", (ike.missing || []).join(", "));
    setT("ike-msg", msg);
    btn.hidden = ikeState === "ready" || (!ike.can_install && ikeState !== "installing");
    btn.disabled = ikeState === "installing";
    setT("btn-ike-install", t(ikeState === "installing" ? "ike_installing" : ikeState === "error" ? "ike_retry" : "ike_install"));
  }

  async function installIke() {
    if (ikeState === "installing") return;
    ikeState = "installing";
    ikeErr = "";
    renderIkeBox();
    try {
      const r = await invoke("install_ike_prereqs");
      ikeState = "ready";
      ikeVia = (r && r.via) || "";
      if (r && r.readiness) wsInfo.ike = r.readiness;
      toast(t("ike_msg_ready"));
    } catch (e) {
      ikeState = "error";
      ikeErr = String(e);
      toast(t("ike_failed") + ": " + msgFa(ikeErr), true);
    }
    renderIkeBox();
    await wsLoadAccounts();
  }

  // ---- Smart memory reset ----
  function armed(btn, run) {
    let timer = 0, on = false;
    btn.addEventListener("click", async () => {
      if (!on) {
        on = true;
        btn.textContent = t("mem_confirm");
        timer = setTimeout(() => { on = false; btn.textContent = t(btn.dataset.i18n); }, 4000);
        return;
      }
      clearTimeout(timer);
      on = false;
      btn.textContent = t(btn.dataset.i18n);
      await run();
    });
  }

  async function resetMemory(warp) {
    try {
      const gone = await invoke("reset_memory", { warp });
      toast(gone.length ? t("mem_done") + ": " + gone.join(", ") : t("mem_nothing"));
    } catch (e) { toast(String(e), true); }
  }

  function syncWsDnsHint() {
    const inp = $("in-wsdns");
    const note = $("ws-dns-warn");
    if (!inp || !note) return;
    const v = inp.value.trim();
    const isVirt = v === "198.18.0.2";
    note.textContent = t(isVirt ? "ws_dns_warn_virt" : "ws_dns_hint");
    note.classList.toggle("warn-note", isVirt);
    inp.classList.toggle("bad", !!(v && !(validIp(v) && !v.includes("/"))));
  }

  function syncSanitizedInputs(skipFocused) {
    const setIfIdle = (id, val) => {
      const e = $(id);
      if (!e) return;
      if (skipFocused && document.activeElement === e) return;
      if (e.value !== val) e.value = val;
    };
    setIfIdle("in-port", String(S.bridge_port || 18180));
    setIfIdle("in-lanpw", S.lan_password || "");
    setIfIdle("in-ech", S.ech && S.ech !== "auto" ? S.ech : "");
    setIfIdle("in-wsdns", S.windscribe_dns || "");
    setIfIdle("in-ws-api-domains", (S.windscribe_api_domains || []).join(", "));
    const curDns = (S.dns_servers || []).join(",");
    const opts = [...document.querySelectorAll("#dns-dd-menu .dd-opt")];
    const known = opts.some((o) => o.dataset.v === curDns && o.dataset.v !== "custom");
    if (curDns !== "" && !known) setIfIdle("dns-custom", curDns);
    syncWsDnsHint();
    refreshEnv();
  }

  // ---- Settings Persistence & Banners ----
  function writeAll(skipFocused) {
    document.documentElement.dataset.theme = S.theme || "dark";
    setSeg("seg-mode", S.mode);
    setSeg("seg-routing", S.routing);
    syncHeaderControls();
    setSeg("seg-theme", S.theme || "dark");
    setSeg("seg-lang", lang);
    renderToggles();
    window.SepehrExtras.render();
    buildSmart();
    syncSanitizedInputs(!!skipFocused);
    syncVisibility();
    renderUnifiedRules();
    renderSmart();
    renderDns();
    renderChip();
    $("routing-hint").textContent = S.routing === "tun" ? t("hint_tun") : t("hint_proxy");
    syncRegionTexts();
    renderRegions();
    renderWsAccount();
    renderWsLocations();
    updateBanner();
  }

  function syncRegionTexts() {
    const w = isWs(S.mode);
    $("psi-regions").hidden = w;
    $("ws-regions").hidden = !w;
    const title = $("region-title");
    title.dataset.i18n = w ? "ws_locations" : "region";
    title.textContent = t(title.dataset.i18n);
    $("region-hint").textContent = w ? t("ws_loc_hint") : S.mode === "chain" ? t("region_hint_chain") : t("region_hint_aether");
  }

  const SNAP_KEYS = ["mode", "routing", "region", "bypass_iran", "block_ads", "kill_switch", "anti_webrtc", "set_system_proxy", "lan_share", "race", "fragment", "ech", "bridge_port", "split_bypass_cidrs", "split_direct_domains", "split_block_domains", "windscribe_location", "windscribe_port", "windscribe_dns", "windscribe_protocol", "windscribe_api_domains", "dns_servers", "emergency", "bridge_enabled", "bridges", "ai_mode", "route_aether_defaults", "route_aether_domains", "route_clean_domains", "windscribe_direct_clean"];
  function snapshot() {
    return JSON.stringify(SNAP_KEYS.map((k) => S[k]));
  }
  function applyLiveMode(mode) {
    if (applied) {
      const a = JSON.parse(applied);
      a[0] = mode;
      applied = JSON.stringify(a);
    }
  }

  let saveTimer = 0;
  async function flushSave(skipRouteRefresh) {
    clearTimeout(saveTimer);
    saveTimer = 0;
    const seq = ++saveSeq;
    try {
      const saved = await invoke("save_settings", { settings: S });
      if (seq !== saveSeq) return;
      S = saved;
      syncSanitizedInputs(true);
      refreshLan();
      renderUnifiedRules();
      renderSmart();
      renderChip();
      syncRegionTexts();
      updateBanner();
      if (!skipRouteRefresh && !$("rt-out").hidden && $("rt-host").textContent) runRouteTest($("rt-host").textContent);
    } catch (e) { toast(String(e), true); }
  }

  function persist() {
    S.lang = lang;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => flushSave(false), 250);
    updateBanner();
    $("routing-hint").textContent = S.routing === "tun" ? t("hint_tun") : t("hint_proxy");
    renderSmart();
  }

  function updateBanner() {
    const b = $("banner");
    if (!S || !last) { b.hidden = true; return; }
    const live = ["connected", "connecting", "reconnecting"].includes(last.phase);
    if (last.attached) {
      $("banner-text").textContent = t("attached").replace("{pid}", last.pid);
      $("banner-btn").hidden = true;
      b.hidden = false;
    } else if (live && applied && applied !== snapshot()) {
      $("banner-text").textContent = t("reconnect_to_apply");
      $("banner-btn").textContent = t("reconnect");
      $("banner-btn").hidden = false;
      $("banner-btn").disabled = busy;
      b.hidden = false;
    } else {
      b.hidden = true;
    }
  }

  // ---- Windscribe Account & Locations ----
  function placeWsCard() {
    if (!S) return;
    const slot = $(isWs(S.mode) && !ws.logged_in ? "ws-quick-slot" : "ws-settings-slot");
    const card = $("ws-card");
    if (card.parentElement !== slot) slot.append(card);
  }

  function renderWsAccount() {
    placeWsCard();
    $("ws-login").hidden = (!!ws.logged_in && !wsAdding) || !!wsCaptcha || !!wsCreated;
    $("btn-wsa-cancel").hidden = !(wsAdding && ws.logged_in);
    $("ws-created").hidden = !wsCreated;
    $("ws-captcha").hidden = !wsCaptcha || (!!ws.logged_in && !wsAdding);
    $("ws-accounts-box").hidden = wsAccts.length === 0;
    $("ws-autoswitch").checked = !!(S && S.windscribe_auto_switch);
    renderWsAccounts();
    $("ws-account").hidden = !ws.logged_in;
    $("ws-2fa").hidden = !wsNeed2fa;
    if (!ws.logged_in) return;
    setT("ws-name", ws.username || "");
    setT("ws-email", ws.email || "");
    const pro = ws.plan === "pro";
    const badge = $("ws-plan");
    setT("ws-plan", pro ? t("ws_plan_pro") : t("ws_plan_free"));
    badge.className = "badge " + (pro ? "pro" : "free");
    const isDisabled = !!ws.disabled || ws.status === 2 || ws.status === 3;
    const unl = !!ws.unlimited, used = ws.traffic_used || 0, max = ws.traffic_max || 0;
    $("ws-bar").style.width = isDisabled ? "100%" : unl ? "100%" : max > 0 ? Math.min(100, (used / max) * 100).toFixed(1) + "%" : "0%";
    $("ws-barwrap").classList.toggle("unl", unl && !isDisabled);
    $("ws-barwrap").classList.toggle("full", isDisabled || (!unl && max > 0 && used >= max));
    setT("ws-usage", unl ? fmtGB(used) + " / " + t("ws_unlimited") : fmtGB(used) + " / " + fmtGB(max));
    setT("ws-reset", isDisabled ? t("ws_disabled") : ws.last_reset ? t("ws_reset") + ": " + ws.last_reset : ws.exhausted ? t("ws_exhausted") : "");
    const ikeBadge = $("ws-ike-cache");
    if (ikeBadge) {
      ikeBadge.hidden = typeof ws.ike_cached !== "boolean";
      if (!ikeBadge.hidden) ikeBadge.textContent = t(ws.ike_cached ? "ws_ike_cached" : "ws_ike_uncached");
    }
  }

  function wsLoginResult(r) {
    if (r.captcha) {
      wsShowCaptcha(r.captcha);
      if (r.wrong) toast(t("ws_captcha_wrong"), true);
      return;
    }
    wsHideCaptcha();
    if (r.need_2fa) {
      wsNeed2fa = true;
      renderWsAccount();
      $("ws-2fa").focus();
      toast(t("ws_2fa_needed"));
    } else {
      wsSet(r.account);
      wsNeed2fa = false;
      wsAdding = false;
      $("ws-pass").value = "";
      $("ws-2fa").value = "";
      $("ws-hash").value = "";
      if (r.created) {
        wsCreated = r.created;
        setT("ws-created-user", r.created.username);
        setT("ws-created-pass", r.created.password);
        setT("ws-created-hash", r.created.hash);
      }
      toast(t(r.created ? "wsh_created_toast" : "ws_logged_in"));
      renderWsAccount();
      wsLoadAccounts();
      loadWsLocations(true);
    }
  }

  async function wsLoadAccounts() {
    try {
      const v = await invoke("ws_accounts");
      wsAccts = v.accounts || [];
      wsInfo = { strongswan: !!v.strongswan, install_hint: v.install_hint || "", ike: v.ike || null, ike_busy: !!v.ike_busy };
      if (wsInfo.ike_busy) ikeState = "installing";
    } catch (_) {}
    renderWsAccount();
    renderWsLocations();
  }

  function renderWsAccounts() {
    const box = $("ws-accounts");
    box.replaceChildren(...wsAccts.map((a) => {
      const isDisabled = !!a.disabled || a.status === 2 || a.status === 3;
      const unl = !!a.unlimited, used = a.traffic_used || 0, max = a.traffic_max || 0;
      const usage = isDisabled ? t("wsa_disabled") : a.invalid ? t("wsa_expired")
        : (unl ? fmtGB(used) + " / " + t("ws_unlimited") : fmtGB(used) + " / " + fmtGB(max)) + (a.exhausted ? " · " + t("ws_exhausted") : "");
      const ikeTag = typeof a.ike_cached === "boolean" ? " · " + t(a.ike_cached ? "ws_ike_cached" : "ws_ike_uncached") : "";
      const meta = el("small", {},
        el("span", { text: [a.plan === "pro" ? t("ws_plan_pro") : t("ws_plan_free"), a.kind === "hashed" ? t("wsa_hashed") : t("wsa_password")].join(" · ") + " · " }),
        el("bdi", { dir: "ltr", text: usage }),
        ikeTag ? el("span", { text: ikeTag }) : null);
      const btns = el("div", { class: "acct-btns" },
        a.active ? el("span", { class: "badge pro", text: t("wsa_active") })
          : el("button", { type: "button", class: "btn small", text: t("wsa_use"), onclick: () => wsAccountUse(a.id) }),
        a.kind === "hashed" ? el("button", { type: "button", class: "btn small ghost", text: t("wsa_copy_hash"), onclick: () => wsAccountCopyHash(a.id) }) : null,
        el("button", { type: "button", class: "btn small ghost", text: t("wsa_remove"), onclick: () => wsAccountRemove(a.id) }));
      return el("div", { class: "region acct" + (a.active ? " sel" : "") },
        el("div", { class: "nm" }, el("span", { text: a.username || "—", dir: "ltr" }), meta), btns);
    }));
  }

  async function wsAccountUse(id) {
    try {
      const r = await invoke("ws_account_use", { id });
      wsSet(r.account); wsAccts = r.accounts || wsAccts; wsInv = null;
      toast(t("wsa_switched"));
      renderWsAccount(); renderChip(); loadWsLocations(true);
    } catch (e) { toast(String(e), true); }
  }

  async function wsAccountRemove(id) {
    try {
      const r = await invoke("ws_account_remove", { id });
      wsSet(r.account); wsAccts = r.accounts || [];
      if (!ws.logged_in) wsInv = null;
      toast(t("wsa_removed"));
      renderWsAccount(); renderWsLocations(); renderChip();
    } catch (e) { toast(String(e), true); }
  }

  async function wsAccountCopyHash(id) {
    try { await copyText(await invoke("ws_account_reveal", { id })); }
    catch (e) { toast(String(e), true); }
  }

  async function wsAccountsRefresh() {
    const b = $("btn-wsa-refresh");
    b.disabled = true;
    try {
      const v = await invoke("ws_accounts_refresh");
      wsAccts = v.accounts || [];
      if (v.account) wsSet(v.account);
      renderWsAccount();
      if (v.failed) toast(t("wsa_refresh_failed"), true);
    }
    catch (e) { toast(String(e), true); }
    b.disabled = false;
  }

  async function wsHashLogin() {
    const hash = $("ws-hash").value.trim();
    if (!hash) return toast(t("wsh_fill"), true);
    const via = $("ws-via").checked;
    if (via && !(last && last.stage1 && last.phase === "connected")) return toast(t("ws_via_need"), true);
    wsFlow = "login";
    wsNeed2fa = false;
    const btn = $("btn-ws-hash-login");
    btn.disabled = true;
    try { wsLoginResult(await invoke("ws_login_hash", { hash, viaAether: via })); }
    catch (e) { toast(String(e), true); }
    btn.disabled = false;
  }

  async function wsSignup() {
    const via = $("ws-via").checked;
    if (via && !(last && last.stage1 && last.phase === "connected")) return toast(t("ws_via_need"), true);
    const btn = $("btn-ws-signup");
    btn.disabled = true;
    wsFlow = "signup";
    try { wsLoginResult(await invoke("ws_signup", { viaAether: via })); }
    catch (e) { toast(String(e), true); }
    btn.disabled = false;
  }

  async function wsCreatedCopy() {
    if (!wsCreated) return;
    await copyText("user: " + wsCreated.username + "\npassword: " + wsCreated.password + "\nhash: " + wsCreated.hash);
  }

  function wsCreatedClose() {
    wsCreated = null;
    ["ws-created-user", "ws-created-pass", "ws-created-hash"].forEach((id) => setT(id, ""));
    renderWsAccount();
  }

  async function wsLogin() {
    wsFlow = "login";
    const user = $("ws-user").value.trim(), pass = $("ws-pass").value;
    if (!user || !pass) return toast(t("ws_fill"), true);
    const via = $("ws-via").checked;
    if (via && !(last && last.stage1 && last.phase === "connected")) return toast(t("ws_via_need"), true);
    const btn = $("btn-ws-login");
    btn.disabled = true;
    try {
      wsLoginResult(await invoke("ws_login", { username: user, password: pass, code: $("ws-2fa").value.trim() || null, viaAether: via }));
    } catch (e) { toast(String(e), true); }
    btn.disabled = false;
  }

  // ---- Windscribe CAPTCHA (ASCII digits & slider puzzle) ----
  let csW = 274;
  const CS_KNOB = 32;
  let csDrag = null;

  function wsShowCaptcha(c) {
    wsCaptcha = c;
    const ascii = c.kind === "ascii";
    $("ws-captcha-art").hidden = !ascii;
    $("ws-cs").hidden = ascii;
    $("ws-captcha-hint").dataset.i18n = ascii ? "ws_captcha_hint" : "ws_captcha_slide";
    setT("ws-captcha-hint", t(ascii ? "ws_captcha_hint" : "ws_captcha_slide"));
    $("ws-captcha-answer").hidden = !ascii;
    $("ws-captcha-answer").value = "";
    $("ws-captcha-2fa").hidden = wsFlow === "signup" || !wsNeed2fa;
    $("ws-captcha-2fa").value = $("ws-2fa").value;
    $("btn-ws-captcha-ok").hidden = !ascii;
    if (ascii) {
      $("ws-captcha-art").textContent = c.art || "";
      $("ws-captcha-answer").focus();
    } else wsSliderSetup(c);
    renderWsAccount();
  }

  function wsHideCaptcha() {
    if (!wsCaptcha) return;
    wsCaptcha = null;
    csDrag = null;
    $("ws-captcha-art").textContent = "";
    $("ws-cs-bg").removeAttribute("src");
    $("ws-cs-piece").removeAttribute("src");
    renderWsAccount();
  }

  async function wsCaptchaSend(answer, trail) {
    const btns = ["btn-ws-captcha-ok", "btn-ws-captcha-new", "btn-ws-captcha-cancel"].map($);
    btns.forEach((b) => (b.disabled = true));
    try {
      const args = { answer, trailX: trail ? trail.x : null, trailY: trail ? trail.y : null };
      if (wsFlow === "signup") wsLoginResult(await invoke("ws_signup_captcha", args));
      else wsLoginResult(await invoke("ws_login_captcha", { ...args, code: $("ws-captcha-2fa").value.trim() || null }));
    } catch (e) {
      toast(String(e), true);
      if (!/network error/i.test(String(e))) wsHideCaptcha();
      else if (wsCaptcha && wsCaptcha.kind === "slider") wsSliderReset();
    }
    btns.forEach((b) => (b.disabled = false));
  }

  function wsCaptchaOk() {
    const a = $("ws-captcha-answer").value.replace(/\s+/g, "");
    if (!a) return toast(t("ws_captcha_fill"), true);
    wsCaptchaSend(a, null);
  }

  async function wsCaptchaNew() {
    const b = $("btn-ws-captcha-new");
    b.disabled = true;
    try { wsLoginResult(await invoke(wsFlow === "signup" ? "ws_signup_captcha_new" : "ws_login_captcha_new")); }
    catch (e) { toast(String(e), true); if (!/network error/i.test(String(e))) wsHideCaptcha(); }
    b.disabled = false;
  }

  async function wsCaptchaCancel() {
    wsHideCaptcha();
    try { await invoke(wsFlow === "signup" ? "ws_signup_cancel" : "ws_login_cancel"); } catch (_) {}
  }

  function wsSliderSetup(c) {
    csDrag = null;
    const wrap = $("ws-captcha");
    csW = Math.min(274, Math.max(200, ((wrap && wrap.clientWidth) || 300) - 26));
    $("ws-cs").style.width = csW + "px";
    const bg = $("ws-cs-bg"), pc = $("ws-cs-piece");
    const ready = () => {
      const k = csW / (bg.naturalWidth || csW);
      bg.style.width = csW + "px";
      $("ws-cs-pic").style.height = Math.round(bg.naturalHeight * k) + "px";
      pc.style.width = Math.round(pc.naturalWidth * k) + "px";
      pc.style.top = Math.round((c.top || 0) * k) + "px";
      csDrag = { k, left: 0, x0: 0, trail: { x: [], y: [] }, down: false };
      wsSliderReset();
    };
    const onErr = () => {
      csDrag = null;
      toast(t("err_generic"), true);
    };
    let n = 0;
    const one = () => { if (++n === 2) ready(); };
    bg.onload = one; pc.onload = one;
    bg.onerror = onErr; pc.onerror = onErr;
    bg.src = "data:image/png;base64," + c.background;
    pc.src = "data:image/png;base64," + c.slider;
  }

  function wsSliderMove(left) {
    csDrag.left = left;
    $("ws-cs-piece").style.transform = "translateX(" + left + "px)";
    $("ws-cs-knob").style.transform = "translateX(" + left + "px)";
  }

  function wsSliderReset() {
    if (!csDrag) return;
    csDrag.trail = { x: [], y: [] };
    wsSliderMove(0);
  }

  function wsSliderBind() {
    const box = $("ws-cs");
    const pos = (e) => { const r = box.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    const down = (e) => {
      if (!csDrag || csDrag.down) return;
      csDrag.down = true;
      csDrag.x0 = pos(e)[0] - csDrag.left;
      csDrag.trail = { x: [], y: [] };
      e.currentTarget.setPointerCapture(e.pointerId);
      e.preventDefault();
    };
    const move = (e) => {
      if (!csDrag || !csDrag.down) return;
      const [x, y] = pos(e), tr = csDrag.trail, n = tr.x.length;
      wsSliderMove(Math.max(0, Math.min(csW - CS_KNOB, x - csDrag.x0)));
      if (!n || Math.abs(tr.x[n - 1] - x) > 0.49 || Math.abs(tr.y[n - 1] - y) > 0.49) {
        tr.x.push(x); tr.y.push(y);
        if (tr.x.length > 50) { tr.x.shift(); tr.y.shift(); }
      }
    };
    const up = () => {
      if (!csDrag || !csDrag.down) return;
      csDrag.down = false;
      if (csDrag.left < 1) return;
      wsCaptchaSend(String(Math.round(csDrag.left / csDrag.k)), csDrag.trail);
    };
    for (const id of ["ws-cs-knob", "ws-cs-piece"]) {
      const e = $(id);
      e.addEventListener("pointerdown", down);
      e.addEventListener("pointermove", move);
      e.addEventListener("pointerup", up);
      e.addEventListener("pointercancel", up);
    }
  }

  async function wsRefresh() {
    const b = $("btn-ws-refresh");
    b.disabled = true;
    try {
      const v = await invoke("ws_status", { refresh: true });
      wsSet(v);
      wsStatusAt = Date.now();
      renderWsAccount();
      if (v.error) toast(v.error, true);
    } catch (e) { toast(String(e), true); }
    b.disabled = false;
  }

  async function wsLogout() {
    try { wsSet(await invoke("ws_logout")); } catch (e) { return toast(String(e), true); }
    wsInv = null;
    wsLoadAccounts();
    toast(t("ws_logged_out"));
    renderWsAccount();
    renderWsLocations();
    renderChip();
  }

  async function loadWsLocations(refresh) {
    if (!ws.logged_in) { wsInv = null; renderWsLocations(); return; }
    try { wsInv = await invoke("ws_locations", { refresh: !!refresh }); }
    catch (e) { wsInv = null; toast(String(e), true); }
    renderWsLocations();
    renderChip();
  }

  const wsCity = (dc) => dc.city + (dc.nick ? " · " + dc.nick : "");
  function wsFind(id) {
    if (!wsInv || !id) return null;
    for (const loc of wsInv.locations) for (const dc of loc.dcs) if (dc.id === id) return { loc, dc };
    return null;
  }

  function wsRow(loc, dc) {
    const fav = S.windscribe_favorites.includes(dc.id);
    const star = el("button", { type: "button", class: "star" + (fav ? " on" : ""), title: t("favorites"), "aria-label": "favorite" }, icon("star"));
    star.addEventListener("click", (ev) => {
      ev.stopPropagation();
      S.windscribe_favorites = fav ? S.windscribe_favorites.filter((x) => x !== dc.id) : [...S.windscribe_favorites, dc.id];
      persist();
      renderWsLocations();
    });
    const cc = (loc.cc || "").toUpperCase();
    const sel = S.windscribe_location === dc.id;
    const loadVal = typeof dc.net_load === "number" && dc.net_load >= 0 ? dc.net_load : null;
    const loadCls = loadVal == null ? "" : loadVal < 40 ? "low" : loadVal < 75 ? "mid" : "high";
    const row = el("div", { class: "region" + (sel ? " sel" : "") + (dc.locked ? " locked" : ""), role: "option", tabindex: "0", "aria-selected": sel ? "true" : "false" },
      flagEl(cc),
      el("div", { class: "nm" }, el("span", { text: wsCity(dc) }), el("small", { text: wsCountry(loc) })),
      loadVal != null ? el("span", { class: "net-load " + loadCls, text: t("ws_load_lbl").replace("{n}", String(loadVal)) }) : null,
      dc.pro ? el("span", { class: "pro", text: dc.locked ? "🔒 " + t("ws_pro") : t("ws_pro") }) : null,
      star,
      icon("check", "tick"));
    const pick = () => {
      if (dc.locked) return toast(t("ws_locked"), true);
      S.windscribe_location = dc.id;
      persist();
      renderWsLocations();
      renderChip();
    };
    row.addEventListener("click", pick);
    row.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pick(); }
    });
    return row;
  }

  function renderWsPorts(ports) {
    const box = $("ws-port");
    const sig = ports.join(",");
    if (box.dataset.sig !== sig) {
      box.dataset.sig = sig;
      box.replaceChildren(...ports.map((p) =>
        el("button", { type: "button", role: "radio", "data-v": String(p), text: String(p) })));
    }
    setSeg("ws-port", String(S.windscribe_port || 443));
  }

  function renderWsLocations() {
    if (!S) return;
    const ports = (wsInv && wsInv.ports) || WS_PORTS;
    renderWsPorts(ports);
    const proto = S.windscribe_protocol || "auto";
    setSeg("ws-proto", proto);
    const ikeReady = !!(wsInfo.ike && wsInfo.ike.ready);
    setT("ws-proto-hint", (proto === "ikev2" || proto === "auto") && !ikeReady
      ? t("wsp_ike_fallback_note") : t("wsp_hint"));
    $("ws-port").classList.toggle("dimmed", proto === "ikev2");
    setT("ws-port-note", t(proto === "ikev2" ? "ws_port_ikev2_note" : "ws_port_hint"));
    const modeNote = $("ws-proto-mode-note");
    if (modeNote) {
      const mNote = proto !== "ikev2" ? "" : S.mode === "aether_windscribe" ? "wsp_ike_aether_note" : S.routing === "proxy" ? "wsp_ike_proxy_note" : "";
      modeNote.hidden = !mNote;
      if (mNote) modeNote.textContent = t(mNote);
    }
    renderIkeBox();
    const list = $("ws-list"), favBox = $("ws-fav-list");
    if (!isWs(S.mode)) return;
    if (!ws.logged_in || !wsInv) {
      $("ws-fav-card").hidden = true;
      list.replaceChildren(el("div", { class: "empty", text: ws.logged_in ? t("ws_loc_loading") : t("ws_loc_login") }));
      return;
    }
    const q = norm($("region-search").value.trim());
    const rows = [], favs = [];
    for (const loc of wsInv.locations) {
      const cc = (loc.cc || "").toUpperCase();
      for (const dc of loc.dcs) {
        const isFav = S.windscribe_favorites.includes(dc.id);
        if (favOnly && !isFav) continue;
        const hay = [loc.name, wsCountry(loc), faName(cc), cc, dc.city, dc.nick].map(norm).join(" ");
        if (q && !hay.includes(q)) continue;
        if (isFav) favs.push(wsRow(loc, dc));
        rows.push(wsRow(loc, dc));
      }
    }
    const autoSel = !S.windscribe_location;
    const auto = el("div", { class: "region" + (autoSel ? " sel" : ""), role: "option", tabindex: "0", "aria-selected": autoSel ? "true" : "false" },
      flagEl(""), el("div", { class: "nm" }, el("span", { text: t("ws_auto") })), icon("check", "tick"));
    const pickAuto = () => { S.windscribe_location = 0; persist(); renderWsLocations(); renderChip(); };
    auto.addEventListener("click", pickAuto);
    auto.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pickAuto(); } });
    $("ws-fav-card").hidden = favs.length === 0;
    favBox.replaceChildren(...favs);
    list.replaceChildren(auto, ...(rows.length ? rows : [el("div", { class: "empty", text: "—" })]));
  }

  // ---- Psiphon Regions ----
  function regionRow(r) {
    const fav = S.favorites.includes(r.code);
    const fa = lang === "fa";
    const primary = fa ? faName(r.code) : r.name;
    const secondary = fa ? (r.code ? r.name : "") : r.code ? faName(r.code) : "";
    const star = el("button", { type: "button", class: "star" + (fav ? " on" : ""), title: t("favorites"), "aria-label": "favorite" }, icon("star"));
    star.addEventListener("click", (ev) => {
      ev.stopPropagation();
      S.favorites = fav ? S.favorites.filter((c) => c !== r.code) : [...S.favorites, r.code];
      persist();
      renderRegions();
    });
    const sel = S.region === r.code;
    const row = el("div", { class: "region" + (sel ? " sel" : ""), role: "option", tabindex: "0", "aria-selected": sel ? "true" : "false" },
      flagEl(r.code),
      el("div", { class: "nm" }, el("span", { text: r.code ? primary : t("auto") }), secondary ? el("small", { text: secondary }) : null),
      r.code ? el("span", { class: "code", text: r.code }) : null,
      r.code ? star : null,
      icon("check", "tick"));
    const pick = () => {
      S.region = r.code;
      persist();
      renderRegions();
      renderChip();
    };
    row.addEventListener("click", pick);
    row.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pick(); } });
    return row;
  }

  function renderRegions() {
    if (!S) return;
    const q = norm($("region-search").value.trim());
    const match = (r) => {
      if (favOnly && !(r.code && S.favorites.includes(r.code))) return false;
      return !q || norm(r.name).includes(q) || norm(faName(r.code)).includes(q) || r.code.toLowerCase().includes(q) || (!r.code && norm(t("auto")).includes(q));
    };
    const list = regions.filter(match);
    const favs = list.filter((r) => r.code && S.favorites.includes(r.code));
    $("fav-card").hidden = favs.length === 0;
    $("fav-list").replaceChildren(...favs.map(regionRow));
    $("region-list").replaceChildren(...(list.length ? list.map(regionRow) : [el("div", { class: "empty", text: "—" })]));
  }

  // ---- Telemetry, Topology Capsule & Status Rendering ----
  function drawSpark(id, arr, floor = 1024) {
    const pad = Array(Math.max(0, SPARK_N - arr.length)).fill(0).concat(arr.slice(-SPARK_N));
    const max = Math.max(floor, ...pad);
    const pts = pad.map((v, i) => [(i / (SPARK_N - 1)) * 120, 31 - (v / max) * 29]);
    const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    const svg = $(id);
    if (!svg || svg.dataset.d === d) return;
    svg.dataset.d = d;
    svg.querySelector(".line").setAttribute("d", d);
    svg.querySelector(".area").setAttribute("d", d + " L120 34 L0 34 Z");
  }

  function renderLiveLanes(st) {
    const phase = st ? st.phase : "idle";
    const isLive = phase !== "idle" && phase !== "error";
    const connected = phase === "connected";
    const activeMode = isLive && st && st.mode ? st.mode : (S && S.mode ? S.mode : "aether");
    const hasAether = activeMode !== "windscribe";
    const hasClean = activeMode === "chain" || isWs(activeMode);
    const threeLane = connected
      ? st.smart === "three"
      : !!(hasAether && hasClean && S && (S.ai_mode || S.route_aether_defaults || (S.route_aether_domains || []).length || (S.route_clean_domains || []).length));

    let pill = t("lanes_mode_single");
    if (threeLane) pill = t("lanes_mode_three");
    else if (activeMode === "aether_windscribe") pill = connected ? (st.ws_via_aether ? t("lanes_mode_ws_aether") : t("lanes_mode_ws_direct")) : t("mode_aether_windscribe");
    else if (activeMode === "chain") pill = t("mode_chain");
    setT("lanes-mode-pill", pill);

    const directOn = !!(S && (S.bypass_iran || (S.split_direct_domains || []).length > 0 || (S.split_bypass_cidrs || []).length > 0));
    $("tl-direct").className = "lane-tile direct " + (connected && directOn ? "active" : "off");
    setT("tl-direct-st", directOn ? (S && S.bypass_iran ? t("lane_bypass_on") : t("lane_bypass_off")) : t("lane_idle"));
    setT("tl-direct-cnt", connected ? String(st.lane_direct || 0) : "0");

    const aetherOn = hasAether && (!connected || !!st.stage1);
    $("tl-aether").className = "lane-tile aether " + (aetherOn && connected ? "active" : "off");
    setT("tl-aether-st", !hasAether ? t("lane_idle") : (connected && st.tactic ? st.tactic + " · " + t("lane_unlimited") : t("lane_unlimited")));
    setT("tl-aether-cnt", connected && hasAether ? String(st.lane_aether || 0) : "0");

    const cleanActive = connected && (hasClean ? (st.stage2 || !!st.ws_engine || activeMode === "windscribe") : true);
    $("tl-clean").className = "lane-tile clean " + (cleanActive ? "active" : "off");
    let cleanText = t("lane_single_shared");
    if (isWs(activeMode)) {
      if (connected) {
        const proto = st.ws_proto === "ikev2" ? "IKEv2" : "WG";
        const port = st.ws_port ? " :" + st.ws_port : "";
        const via = activeMode === "aether_windscribe"
          ? " · " + (st.ws_via_aether ? t("ws_path_aether") : t("ws_path_direct"))
          : " · " + wsEngineLabel(st);
        cleanText = proto + port + via;
      } else {
        const pName = S && S.windscribe_protocol ? (lang === "fa" ? wsProtoFa(S.windscribe_protocol) : S.windscribe_protocol) : "WireGuard";
        cleanText = activeMode === "aether_windscribe"
          ? pName + " · " + (S && S.windscribe_direct_clean === false ? t("ws_path_aether") : t("ws_path_direct"))
          : pName;
      }
    } else if (activeMode === "chain") {
      cleanText = connected && st.region_connected ? (lang === "fa" ? faName(st.region_connected) : st.region_connected) : t("mode_chain");
    }
    setT("tl-clean-st", cleanText);
    setT("tl-clean-cnt", connected ? String(st.lane_clean || 0) : "0");
  }

  let s2kind = "psi";
  function setNode(id, cls) {
    const n = $(id);
    if (!n) return;
    n.className = "topo-node" + (id === "n-s2" ? " " + s2kind : "") + (cls ? " " + cls : "");
  }

  function layoutChain(direct) {
    if (chainDirect === direct) return;
    chainDirect = direct;
    $("n-s1").hidden = direct;
    $("f-2").hidden = direct;
  }

  function setFlow(id, state) {
    const e = $(id);
    if (e) e.className = "topo-link" + (state === "ok" ? " live" : state === "warn" ? " live warn" : "");
  }

  function renderStatus(st) {
    renderSmart();
    const phase = st ? st.phase : "idle";
    const isLive = phase !== "idle" && phase !== "error";
    if (phase !== lastPhase) {
      lastPhase = phase;
      manualPing = null;
    }
    $("hero-cockpit").dataset.phase = phase;
    $("pill").dataset.phase = phase;
    const label = t("st_" + phase);
    setT("state", label);
    setT("pill-text", label);
    const rs = $("rail-status");
    if (rs) {
      rs.dataset.phase = phase;
      setT("rail-st-txt", label);
      const rMode = isLive && st && st.mode ? st.mode : (S && S.mode) || "aether";
      const rTun = (isLive ? st.tun : S && S.routing === "tun") ? "TUN" : "Proxy";
      setT("rail-sub", t("mode_" + rMode) + " · " + rTun);
    }
    const sw = isLive && st && st.switching ? t("sw_" + st.switching) : "";
    setT("msg", sw || (st && st.message && !["disconnected", "connected"].includes(st.message) ? msgFa(st.message) : ""));
    if (st && st.notice_seq && st.notice_seq > lastNoticeSeq) {
      if (st.notice) toast(st.notice, isInfoNotice(st.notice) ? "info" : true);
      lastNoticeSeq = st.notice_seq;
      invoke("ack_notice", { seq: st.notice_seq }).catch(() => {});
    }
    const rb = $("btn-rotate");
    rb.hidden = !(st && st.phase === "connected" && st.stage2 && st.mode === "chain");
    rb.disabled = !!(st && st.switching);
    $("sw-row").hidden = $("chip-region").hidden && rb.hidden;

    const on = isLive;
    setT("btn-connect-label", on ? t("btn_disconnect") : t("btn_connect"));
    $("btn-connect").setAttribute("aria-label", on ? t("btn_disconnect") : t("btn_connect"));
    $("btn-connect").title = on ? t("btn_disconnect") : t("btn_connect");
    $("seg-routing").classList.toggle("disabled", !!(isLive && st && st.attached));
    const memLocked = on || !!(isLive && st && st.attached);
    $("btn-mem").disabled = memLocked;
    $("btn-mem-warp").disabled = memLocked;

    // Topology capsule bar
    const mode = isLive && st && st.mode ? st.mode : (S && S.mode) || "aether";
    const chain = mode === "chain" || isWs(mode);
    const direct = mode === "windscribe";
    layoutChain(direct);
    s2kind = isWs(mode) ? "ws" : "psi";
    setT("t-s2", isWs(mode) ? "Windscribe" : "Psiphon");
    const connected = phase === "connected";
    const working = ["connecting", "reconnecting"].includes(phase);
    setNode("n-you", on ? "on" : "");
    setNode("n-s1", direct ? "off" : connected || (isLive && st && st.stage1) ? "on" : working ? "busy" : "");
    setNode("n-s2", !chain ? "off" : connected || (isLive && st && st.stage2) ? "on" : working && st && st.stage1 ? "busy" : "");
    setNode("n-net", connected ? "on" : "");
    setFlow("f-1", connected ? "ok" : working ? "warn" : "");
    setFlow("f-2", connected ? "ok" : working && st && st.stage1 ? "warn" : "");
    setFlow("f-3", connected ? "ok" : "");
    setT("t-you", t("you"));
    setT("t-net", lang === "fa" ? "وب" : "Web");
    setT("c-you", isLive ? (st.tun ? "TUN" : "Proxy") : (S && S.routing === "tun" ? "TUN" : "Proxy"));
    setT("c-s1", isLive && st && st.tactic ? st.tactic : direct ? "—" : "Aether");
    setT("c-s2", isWs(mode)
      ? (isLive && st && st.ws_proto === "ikev2" ? "IKEv2 · " + wsEngineLabel(st) : isLive && st && st.ws_port ? "WG " + st.ws_port + " · " + wsEngineLabel(st) : "Windscribe")
      : chain ? (isLive && st && st.region_connected ? (lang === "fa" ? faName(st.region_connected) : st.region_connected) : "Psiphon") : "—");
    setT("c-net", connected && st.exit_country ? st.exit_country : "—");

    const modeTitle = t("mode_" + mode);
    const tunLabel = (isLive ? st.tun : S && S.routing === "tun") ? "TUN" : "Proxy";
    setT("topo-summary", modeTitle + " · " + tunLabel);
    setT("s-proto-badge", connected && st.ws_proto === "ikev2" ? "IKEv2" : connected && st.ws_port ? "WG :" + st.ws_port : tunLabel);

    renderLiveLanes(st);

    const dash = "—";
    const ipStr = connected && st.exit_ip ? st.exit_ip : dash;
    setT("s-ip", ipStr);
    $("btn-copy-ip").hidden = !(connected && st.exit_ip);
    const cc = $("s-cc");
    const code = connected ? (st.exit_country || "").toUpperCase() : "";
    if (code !== flagCode) {
      flagCode = code;
      $("s-flag").replaceChildren(...(code.length === 2 ? [flagEl(code)] : []));
      if ($("rail-flag")) $("rail-flag").replaceChildren(...(code.length === 2 ? [flagEl(code)] : []));
    }
    setT("s-cc-t", code ? (lang === "fa" ? faName(code) : code) : dash);
    cc.title = code;
    const mpActive = manualPing && Date.now() < manualPing.expiresAt ? manualPing : null;
    if (!mpActive) manualPing = null;
    setT("s-ping", mpActive && mpActive.ping != null
      ? mpActive.ping.toFixed(0) + " ms / " + (mpActive.jitter || 0).toFixed(0) + " ms"
      : connected && st.ping_ms ? st.ping_ms.toFixed(0) + " ms / " + st.jitter_ms.toFixed(0) + " ms" : dash);
    setT("s-up-t", connected ? fmtTime(st.uptime_s) : dash);
    setT("s-tactic", connected && st.tactic ? st.tactic : connected && st.ws_engine ? (st.ws_proto === "ikev2" ? "IKEv2" : st.ws_proto === "wireguard" ? "WireGuard" : dash) : dash);
    setT("s-down", connected ? fmtRate(st.down_bps) : dash);
    setT("s-upl", connected ? fmtRate(st.up_bps) : dash);
    setT("s-rx", connected ? "Σ " + fmtBytes(st.rx_total) : "");
    setT("s-tx", connected ? "Σ " + fmtBytes(st.tx_total) : "");
    const shim = $("shim");
    shim.hidden = !(connected && st.tun);
    if (!shim.hidden) {
      setT("sh-dns", st.dns_answered);
      setT("sh-ads", st.ads_blocked);
      setT("sh-quic", st.quic_rejected);
    }
    if (connected) {
      hist.down.push(st.down_bps); hist.up.push(st.up_bps);
      if (st.ping_ms > 0) hist.ping.push(st.ping_ms);
    } else {
      hist.down.length = 0; hist.up.length = 0; hist.ping.length = 0;
    }
    hist.down = hist.down.slice(-SPARK_N); hist.up = hist.up.slice(-SPARK_N); hist.ping = hist.ping.slice(-SPARK_N);
    drawSpark("sp-down", hist.down);
    drawSpark("sp-up", hist.up);
    drawSpark("sp-ping", hist.ping, 80);
    if (mpActive) setT("s-ping-meta", mpActive.meta);
    else if (hist.ping.length) {
      const avg = hist.ping.reduce((a, b) => a + b, 0) / hist.ping.length;
      const best = Math.min(...hist.ping);
      setT("s-ping-meta", t("ping_meta").replace("{a}", avg.toFixed(0)).replace("{b}", best.toFixed(0)).replace("{l}", "0"));
    } else {
      setT("s-ping-meta", dash);
    }
    updateBanner();
  }

  async function poll() {
    if (pollInFlight) return;
    pollInFlight = true;
    try {
      last = await invoke("status");
      if (last.phase === "connected" && applied === null) applied = snapshot();
      if (last.phase === "idle") applied = null;
      renderStatus(last);
      if (busy && ["connecting", "connected", "error"].includes(last.phase)) busy = false;
      $("btn-connect").disabled = busy && last.phase === "idle";
      $("banner-btn").disabled = busy;
    } catch (_) {}
    finally { pollInFlight = false; }
  }

  async function doConnect() {
    if (busy) return;
    if (isWs(S.mode) && !ws.logged_in) {
      showTab("home");
      renderWsAccount();
      return toast(t("ws_need_login"), true);
    }
    busy = true;
    $("btn-connect").disabled = true;
    $("banner-btn").disabled = true;
    applied = snapshot();
    clearTimeout(saveTimer);
    saveTimer = 0;
    try {
      const sanitized = await invoke("connect", { settings: S });
      if (sanitized && typeof sanitized === "object") S = sanitized;
    } catch (e) {
      busy = false;
      applied = null;
      toast(String(e), true);
    }
    $("btn-connect").disabled = false;
    $("banner-btn").disabled = false;
    await poll();
  }

  async function doDisconnect() {
    try { await invoke("disconnect"); } catch (e) { toast(String(e), true); }
    applied = null;
    await poll();
  }

  // ---- Diagnostics & Logs ----
  const CHECK_NAMES = {
    fa: {
      "system DNS resolves": "حل‌کردن DNS سیستم", "traffic is tunnelled": "عبور ترافیک از تونل", "latency / jitter / loss": "تأخیر / جیتر / افت بسته",
      "WebRTC / STUN exposure": "افشای WebRTC / STUN", "helper access (group sepehr)": "دسترسی helper (گروه sepehr)", "sepehr-helper.socket": "سوکت sepehr-helper",
      "setcap (aether --mark)": "setcap (aether --mark)", "virtual resolver (198.18.0.2)": "ریزالور مجازی (198.18.0.2)", "DNS leak (TUN)": "نشت DNS (TUN)",
      "DNS leak (proxy)": "نشت DNS (پروکسی)", "helper socket": "سوکت helper", "WARP identity": "هویت WARP", "system proxy backup": "پشتیبان پروکسی سیستم", session: "نشست",
    },
  };
  function checkName(n) {
    return lang === "fa" && CHECK_NAMES.fa[n] ? CHECK_NAMES.fa[n] : n;
  }

  async function runDiag() {
    const btn = $("btn-diag");
    btn.disabled = true;
    $("diag-out").replaceChildren(el("div", { class: "empty", text: t("running") }));
    try {
      const rep = await invoke("run_diagnostics");
      lastReport = rep;
      const bad = rep.checks.filter((c) => !c.ok).length;
      const items = [el("div", { class: "sum " + (bad ? "bad" : "ok"), text: bad ? t("some_fail") + " (" + bad + ")" : t("all_ok") })];
      rep.checks.forEach((c) =>
        items.push(el("div", { class: "chk " + (c.ok ? "ok" : "bad") },
          el("span", { class: "ic" }, icon(c.ok ? "check" : "x")),
          el("div", { class: "tx" }, el("b", { text: checkName(c.name) }), el("small", { dir: "ltr", text: c.detail })))));
      $("diag-out").replaceChildren(...items);
    } catch (e) {
      $("diag-out").replaceChildren(el("div", { class: "chk bad" }, el("div", { class: "tx" }, el("small", { text: String(e) }))));
    }
    btn.disabled = false;
  }

  const LV = { I: "INFO", W: "WARN", E: "ERROR", D: "DEBUG" };
  let logLines = [];
  async function refreshLogs() {
    if (logsInFlight) return;
    logsInFlight = true;
    try { logLines = await invoke("logs"); renderLogs(); } catch (_) {}
    finally { logsInFlight = false; }
  }

  function renderLogs() {
    const q = $("log-search").value.trim().toLowerCase();
    const box = $("log");
    const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 24;
    const rows = [];
    for (const line of logLines) {
      const m = /^(\d\d:\d\d:\d\d) ([IWED]) (.*)$/.exec(line);
      const lv = m ? m[2] : "I";
      if (logLevel !== "ALL" && lv !== logLevel) continue;
      if (q && !line.toLowerCase().includes(q)) continue;
      rows.push(el("div", { class: "ln " + lv },
        el("span", { class: "lv", text: LV[lv] }), " ", m ? m[1] + " " + m[3] : line));
    }
    box.replaceChildren(...rows);
    if (atEnd) box.scrollTop = box.scrollHeight;
  }

  function buildReport() {
    const L = ["Sepehr " + ($("ver").textContent || "") + " — sanitised report"];
    if (last) L.push(`state=${last.phase} mode=${last.mode} routing=${last.routing} tactic=${last.tactic || "-"} country=${last.exit_country || "-"}`);
    if (lastReport) lastReport.checks.forEach((c) => L.push(`[${c.ok ? "OK " : "BAD"}] ${c.name}: ${c.detail}`));
    L.push("--- log ---", ...logLines);
    return L.join("\n");
  }

  // ---- i18n, Quick Ping & Route Tester ----
  function syncHeaderControls() {
    const theme = (S && S.theme) || document.documentElement.dataset.theme || "dark";
    const u = $("ic-quick-theme") && $("ic-quick-theme").querySelector("use");
    if (u) u.setAttribute("href", theme === "light" ? "#i-moon" : "#i-sun");
    setT("btn-quick-lang", lang === "fa" ? "EN" : "فا");
  }

  async function runQuickPing() {
    const btn = $("btn-quick-ping");
    btn.disabled = true;
    setT("btn-quick-ping-t", t("ping_testing"));
    try {
      const r = await invoke("quick_ping_test");
      if (Array.isArray(r.samples) && r.samples.length) {
        r.samples.forEach((v) => hist.ping.push(v));
        hist.ping = hist.ping.slice(-SPARK_N);
        drawSpark("sp-ping", hist.ping, 80);
      }
      if (r.avg_ms != null) {
        const j = (r.jitter_ms || 0).toFixed(0);
        const a = r.avg_ms.toFixed(0);
        const b = (r.best_ms != null ? r.best_ms : r.avg_ms).toFixed(0);
        const l = Math.round(r.loss_pct || 0);
        const viaKey = r.via === "tunnel" ? "ping_via_tunnel" : r.via === "kernel" ? "ping_via_kernel" : "ping_via_direct";
        const meta = t("ping_meta_via").replace("{v}", t(viaKey)).replace("{a}", a).replace("{b}", b).replace("{l}", l);
        manualPing = { meta, ping: r.avg_ms, jitter: r.jitter_ms || 0, expiresAt: Date.now() + 20000 };
        setT("s-ping", a + " ms / " + j + " ms");
        setT("s-ping-meta", meta);
      } else {
        const meta = t("ping_none");
        manualPing = { meta, ping: null, jitter: 0, expiresAt: Date.now() + 15000 };
        setT("s-ping-meta", meta);
      }
    } catch (e) { toast(String(e), true); }
    setT("btn-quick-ping-t", t("ping_quick"));
    btn.disabled = false;
  }

  async function runRouteTest(override) {
    const input = $("rt-in");
    const raw = override != null ? override : input.value;
    const d = normDomain(raw);
    if (!validLaneDomain(d)) {
      input.classList.add("bad");
      return toast(t("rt_bad"), true);
    }
    input.value = d;
    input.classList.remove("bad");
    if (saveTimer) await flushSave(true);
    try {
      const res = await invoke("test_domain_route", { domain: d });
      $("rt-out").hidden = false;
      setT("rt-host", res.domain);
      const badge = $("rt-lane");
      badge.className = "lane-badge " + res.lane;
      badge.textContent = res.lane === "block" ? t("rt_block") : t("lane_" + res.lane);
      setT("rt-why", t("rt_rule_" + res.rule));
    } catch (e) { toast(String(e), true); }
  }

  function applyLang() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((e) => (e.textContent = t(e.dataset.i18n)));
    document.querySelectorAll("[data-i18n-title]").forEach((e) => (e.title = t(e.dataset.i18nTitle)));
    if (lastUpd && !$("upd-progress").hidden) showUpdProgress(lastUpd);
    renderIkeBox();
    document.querySelectorAll("[data-i18n-ph]").forEach((e) => (e.placeholder = t(e.dataset.i18nPh)));
    syncHeaderControls();
    setT("topbar-view-title", t("tab_" + tab));
    if (S) writeAll();
    renderStatus(last);
    if (!$("rt-out").hidden && $("rt-host").textContent) runRouteTest($("rt-host").textContent);
  }

  // ---- Navigation & Event Wiring ----
  function showTab(name) {
    tab = name;
    closeDnsMenu();
    document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("on", x.dataset.tab === name));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
    setT("topbar-view-title", t("tab_" + name));
    if (name === "diag") refreshLogs();
    if (name === "regions" && S) {
      syncRegionTexts();
      if (isWs(S.mode)) {
        if (ws.logged_in && !wsInv) loadWsLocations(false);
        else renderWsLocations();
      } else {
        renderRegions();
      }
    }
    if (name === "settings" && ws.logged_in && Date.now() - wsStatusAt > 60000) {
      wsStatusAt = Date.now();
      invoke("ws_status", { refresh: true }).then((v) => { wsSet(v); renderWsAccount(); }).catch(() => {});
    }
  }

  async function refreshEnv() {
    const port = parseInt($("in-port").value, 10);
    if (!(port >= 1024 && port <= 65535)) return;
    try {
      envText = await invoke("env_for", { port });
      setT("env-box", envText);
    } catch (_) {}
  }

  function wire() {
    $("btn-connect").addEventListener("click", () => {
      const on = last && last.phase !== "idle" && last.phase !== "error";
      on ? doDisconnect() : doConnect();
    });
    $("banner-btn").addEventListener("click", doConnect);
    $("ai-home").addEventListener("change", () => setAi($("ai-home").checked));
    $("ws-clean-path").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b || !S) return;
      S.windscribe_direct_clean = b.dataset.v !== "aether";
      setSeg("ws-clean-path", b.dataset.v);
      persist();
      renderStatus(last);
    });
    $("ai-go-ws").addEventListener("click", () => document.querySelector('#seg-mode button[data-v="aether_windscribe"]').click());
    $("ai-go-psi").addEventListener("click", () => document.querySelector('#seg-mode button[data-v="chain"]').click());
    document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    $("chip-region").addEventListener("click", () => showTab("regions"));
    $("btn-rotate").addEventListener("click", async () => {
      $("btn-rotate").disabled = true;
      try { await invoke("rotate_server"); } catch (e) { toast(String(e), true); }
      await poll();
    });
    $("btn-upd-check").addEventListener("click", checkUpdate);
    $("btn-ike-install").addEventListener("click", installIke);
    $("btn-upd-restart").addEventListener("click", async () => {
      try { await invoke("restart_app"); } catch (e) { toast(String(e), true); }
    });
    $("rule-dest").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-dest]");
      if (b) setRuleDest(b.dataset.dest);
    });
    $("rule-filter").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-f]");
      if (b) setRuleFilter(b.dataset.f);
    });
    $("rule-add").addEventListener("click", addUnifiedRule);
    $("rule-in").addEventListener("keydown", (e) => { if (e.key === "Enter") addUnifiedRule(); });
    $("rule-in").addEventListener("input", () => $("rule-in").classList.remove("bad"));
    $("btn-rules-export").addEventListener("click", () => {
      $("rules-io-box").hidden = false;
      $("rules-io-text").value = exportRulesText();
      $("rules-io-text").focus();
    });
    $("btn-rules-import").addEventListener("click", () => {
      $("rules-io-box").hidden = false;
      $("rules-io-text").value = "";
      $("rules-io-text").focus();
    });
    $("btn-rules-copy").addEventListener("click", () => copyText($("rules-io-text").value));
    $("btn-rules-close").addEventListener("click", () => { $("rules-io-box").hidden = true; });
    $("btn-rules-apply").addEventListener("click", () => {
      try {
        const n = applyImportedRules($("rules-io-text").value);
        $("rules-io-box").hidden = true;
        toast(t("rules_imported").replace("{n}", String(n)));
      } catch (e) { toast(String(e.message || e), true); }
    });

    // Custom accessible DNS dropdown (zero native <select>)
    const toggleDnsMenu = () => {
      const dd = $("dns-dd"), menu = $("dns-dd-menu");
      const open = menu.hidden;
      menu.hidden = !open;
      dd.classList.toggle("open", open);
      if (open) {
        const rect = dd.getBoundingClientRect();
        const menuH = menu.offsetHeight || 220;
        const dockH = window.innerWidth < 780 ? 64 : 0;
        const flipUp = rect.bottom + menuH + 12 > window.innerHeight - dockH && rect.top > menuH + 12;
        dd.classList.toggle("up", flipUp);
      } else {
        dd.classList.remove("up");
      }
      $("dns-dd-btn").setAttribute("aria-expanded", open ? "true" : "false");
    };
    const moveDnsFocus = (dir) => {
      const opts = [...document.querySelectorAll("#dns-dd-menu .dd-opt")];
      if (!opts.length) return;
      const idx = opts.indexOf(document.activeElement);
      const next = idx < 0 ? (dir > 0 ? 0 : opts.length - 1) : (idx + dir + opts.length) % opts.length;
      opts[next].focus();
    };
    $("dns-dd-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      toggleDnsMenu();
    });
    $("dns-dd-btn").addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if ($("dns-dd-menu").hidden) toggleDnsMenu();
        moveDnsFocus(e.key === "ArrowDown" ? 1 : -1);
      }
    });
    $("dns-dd-menu").addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); moveDnsFocus(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); moveDnsFocus(-1); }
      else if (e.key === "Escape") { e.preventDefault(); closeDnsMenu(); $("dns-dd-btn").focus(); }
      else if (e.key === "Enter" || e.key === " ") {
        const opt = e.target.closest(".dd-opt[data-v]");
        if (opt) { e.preventDefault(); dnsSelectOpt(opt.dataset.v); $("dns-dd-btn").focus(); }
      }
    });
    $("dns-dd-menu").addEventListener("click", (e) => {
      const opt = e.target.closest(".dd-opt[data-v]");
      if (opt) dnsSelectOpt(opt.dataset.v);
    });
    document.addEventListener("click", (e) => {
      const dd = $("dns-dd");
      if (dd && !dd.contains(e.target)) closeDnsMenu();
    });
    $("dns-custom").addEventListener("change", dnsCustom);

    armed($("btn-mem"), () => resetMemory(false));
    armed($("btn-mem-warp"), () => resetMemory(true));
    $("seg-mode").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b || b.dataset.v === S.mode) return;
      const connected = last && last.phase === "connected";
      if (isWs(b.dataset.v) && !ws.logged_in && connected) return toast(t("ws_need_login"), true);
      S.mode = b.dataset.v;
      setSeg("seg-mode", S.mode);
      renderChip();
      syncRegionTexts();
      renderWsAccount();
      if (isWs(S.mode)) {
        if (ws.logged_in && !wsInv) loadWsLocations(false);
        else renderWsLocations();
      }
      if (connected) {
        applyLiveMode(S.mode);
        invoke("set_mode_live", { mode: S.mode }).catch((err) => toast(String(err), true)).finally(poll);
      } else {
        persist();
      }
      renderStatus(last);
    });
    $("seg-routing").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b) return;
      S.routing = b.dataset.v;
      setSeg("seg-routing", S.routing);
      persist();
      renderStatus(last);
    });
    $("seg-theme").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b) return;
      S.theme = b.dataset.v;
      document.documentElement.dataset.theme = S.theme;
      setSeg("seg-theme", S.theme);
      syncHeaderControls();
      persist();
    });
    $("seg-lang").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b) return;
      lang = b.dataset.v;
      S.lang = lang;
      persist();
      applyLang();
    });
    $("btn-quick-theme").addEventListener("click", () => {
      if (!S) return;
      S.theme = (S.theme || "dark") === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = S.theme;
      setSeg("seg-theme", S.theme);
      syncHeaderControls();
      persist();
    });
    $("btn-quick-lang").addEventListener("click", () => {
      if (!S) return;
      lang = lang === "fa" ? "en" : "fa";
      S.lang = lang;
      setSeg("seg-lang", lang);
      persist();
      applyLang();
    });
    $("btn-copy-ip").addEventListener("click", async () => {
      if (last && last.exit_ip) await copyText(last.exit_ip);
    });
    $("btn-quick-ping").addEventListener("click", runQuickPing);
    $("btn-fav-only").addEventListener("click", () => {
      favOnly = !favOnly;
      $("btn-fav-only").classList.toggle("on", favOnly);
      renderRegions();
      renderWsLocations();
    });
    $("btn-rt-test").addEventListener("click", () => runRouteTest());
    $("rt-in").addEventListener("keydown", (e) => { if (e.key === "Enter") runRouteTest(); });
    $("rt-in").addEventListener("input", () => $("rt-in").classList.remove("bad"));
    $("rt-chips").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-domain]");
      if (b) runRouteTest(b.dataset.domain);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if ($("dns-dd") && $("dns-dd").classList.contains("open")) {
        closeDnsMenu();
      } else if (wsCaptcha) wsCaptchaCancel();
      else if (document.activeElement === $("region-search") && $("region-search").value) {
        $("region-search").value = ""; renderRegions(); renderWsLocations();
      } else if (document.activeElement === $("rule-in") && $("rule-in").value) {
        $("rule-in").value = ""; $("rule-in").classList.remove("bad");
      } else if (document.activeElement === $("rt-in") && $("rt-in").value) {
        $("rt-in").value = ""; $("rt-in").classList.remove("bad");
      } else if (document.activeElement === $("log-search") && $("log-search").value) {
        $("log-search").value = ""; renderLogs();
      }
    });
    $("region-search").addEventListener("input", () => { renderRegions(); renderWsLocations(); });
    $("btn-ws-login").addEventListener("click", wsLogin);
    $("btn-ws-hash-login").addEventListener("click", wsHashLogin);
    $("ws-hash").addEventListener("keydown", (e) => { if (e.key === "Enter") wsHashLogin(); });
    $("btn-ws-signup").addEventListener("click", wsSignup);
    $("btn-ws-created-copy").addEventListener("click", wsCreatedCopy);
    $("btn-ws-created-close").addEventListener("click", wsCreatedClose);
    $("btn-wsa-add").addEventListener("click", () => { wsAdding = true; wsFlow = "login"; renderWsAccount(); });
    $("btn-wsa-cancel").addEventListener("click", () => { wsAdding = false; renderWsAccount(); });
    $("btn-wsa-refresh").addEventListener("click", wsAccountsRefresh);
    $("ws-autoswitch").addEventListener("change", () => { S.windscribe_auto_switch = $("ws-autoswitch").checked; persist(); });
    $("ws-proto").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b || !S) return;
      S.windscribe_protocol = b.dataset.v;
      setSeg("ws-proto", S.windscribe_protocol);
      persist();
      renderWsLocations();
    });
    $("ws-port").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b || !S) return;
      S.windscribe_port = parseInt(b.dataset.v, 10) || 443;
      setSeg("ws-port", String(S.windscribe_port));
      persist();
    });
    $("ws-user").addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      if (!$("ws-pass").value) $("ws-pass").focus();
      else wsLogin();
    });
    $("ws-pass").addEventListener("keydown", (e) => { if (e.key === "Enter") wsLogin(); });
    $("ws-2fa").addEventListener("keydown", (e) => { if (e.key === "Enter") wsLogin(); });
    $("btn-ws-captcha-ok").addEventListener("click", wsCaptchaOk);
    $("btn-ws-captcha-new").addEventListener("click", wsCaptchaNew);
    $("btn-ws-captcha-cancel").addEventListener("click", wsCaptchaCancel);
    $("ws-captcha-answer").addEventListener("keydown", (e) => { if (e.key === "Enter") wsCaptchaOk(); });
    $("ws-captcha-2fa").addEventListener("keydown", (e) => { if (e.key === "Enter") wsCaptchaOk(); });
    wsSliderBind();
    $("btn-ws-refresh").addEventListener("click", wsRefresh);
    $("btn-ws-logout").addEventListener("click", wsLogout);
    $("btn-ws-locs").addEventListener("click", () => loadWsLocations(true));
    $("in-wsdns").addEventListener("input", syncWsDnsHint);
    $("in-wsdns").addEventListener("change", () => {
      const v = $("in-wsdns").value.trim();
      syncWsDnsHint();
      if (v && !(validIp(v) && !v.includes("/"))) return toast(t("dns_bad"), true);
      S.windscribe_dns = v;
      persist();
    });
    $("in-ws-api-domains").addEventListener("change", () => {
      const inp = $("in-ws-api-domains");
      const raw = inp.value.split(/[\s,;]+/).filter(Boolean);
      const clean = raw.map(normDomain);
      if (clean.some((d) => !validLaneDomain(d))) {
        inp.classList.add("bad");
        return toast(t("ws_api_domains_bad"), true);
      }
      inp.classList.remove("bad");
      S.windscribe_api_domains = [...new Set(clean)];
      inp.value = S.windscribe_api_domains.join(", ");
      persist();
    });
    $("in-port").addEventListener("input", refreshEnv);
    $("in-port").addEventListener("change", () => {
      const inp = $("in-port");
      const p = parseInt(inp.value, 10);
      if (!Number.isInteger(p) || p < 1024 || p > 65535 || String(p) !== inp.value.trim()) {
        inp.classList.add("bad");
        return toast(t("port_bad"), true);
      }
      inp.classList.remove("bad");
      S.bridge_port = p;
      persist();
      refreshEnv();
    });
    $("in-lanpw").addEventListener("change", () => { S.lan_password = $("in-lanpw").value; persist(); });
    $("in-ech").addEventListener("change", () => { const v = $("in-ech").value.trim(); S.ech = v === "" ? "auto" : v; persist(); });
    $("btn-copy-env").addEventListener("click", () => copyText(envText));
    $("btn-diag").addEventListener("click", runDiag);
    $("btn-copy-log").addEventListener("click", () => copyText(buildReport()));
    $("log-search").addEventListener("input", renderLogs);
    $("seg-level").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b) return;
      logLevel = b.dataset.v;
      document.querySelectorAll("#seg-level button").forEach((x) => x.classList.toggle("on", x === b));
      renderLogs();
    });
  }

  let pollT = 0, logT = 0;
  function startTimers() {
    stopTimers();
    pollT = setInterval(poll, 1000);
    logT = setInterval(() => { if (tab === "diag") refreshLogs(); }, 2000);
  }
  function stopTimers() {
    clearInterval(pollT);
    clearInterval(logT);
  }

  async function init() {
    window.SepehrExtras.init({ get: () => S, persist });
    wire();
    const boot = await invoke("bootstrap");
    if (boot && boot.platform === "windows") {
      document.documentElement.dataset.os = "windows";
    }
    S = boot.settings;
    ["favorites", "windscribe_favorites", "split_bypass_cidrs", "split_direct_domains", "split_block_domains", "dns_servers", "route_aether_domains", "route_clean_domains", "windscribe_api_domains"].forEach((k) => { if (!Array.isArray(S[k])) S[k] = []; });
    regions = boot.regions;
    wsSet(boot.windscribe);
    if (typeof boot.last_notice_seq === "number") lastNoticeSeq = boot.last_notice_seq;
    wsStatusAt = Date.now();
    wsLoadAccounts();
    lang = S.lang === "en" ? "en" : "fa";
    envText = boot.env;
    $("ver").textContent = "v" + boot.version;
    $("ver2").textContent = "v" + boot.version;
    if ($("rail-ver")) $("rail-ver").textContent = "v" + boot.version;
    $("env-box").textContent = envText;
    applyLang();
    $("upd-ver").textContent = "v" + boot.version;
    if (boot.update_ready) showUpdProgress({ stage: "ready", percent: 100, downloaded: 0, total: 0, speed_bps: 0 });
    else if (boot.update_busy) { updLock(true); showUpdProgress({ stage: "downloading", percent: 0, downloaded: 0, total: 0, speed_bps: 0 }); }
    await poll();
    startTimers();
    document.addEventListener("visibilitychange", () => {
      document.documentElement.classList.toggle("hidden-window", document.hidden);
      if (document.hidden) stopTimers();
      else { poll(); startTimers(); }
    });
    if (TAURI.event && TAURI.event.listen) {
      TAURI.event.listen("update-progress", (e) => {
        if (!updRunning && e.payload && e.payload.stage !== "error" && e.payload.stage !== "ready") updLock(true);
        showUpdProgress(e.payload);
      });
      TAURI.event.listen("ike-install", (e) => {
        const p = e.payload || {};
        if (p.state === "installing") ikeState = "installing";
        else if (p.state === "ready") { ikeState = "ready"; ikeVia = p.via || ""; }
        else if (p.state === "error") { ikeState = "error"; ikeErr = String(p.error || ""); }
        renderIkeBox();
      });
      TAURI.event.listen("settings-changed", async () => {
        if (saveTimer) return;
        const b = await invoke("bootstrap");
        S = b.settings;
        if (!Array.isArray(S.favorites)) S.favorites = [];
        if (!Array.isArray(S.windscribe_favorites)) S.windscribe_favorites = [];
        ["split_bypass_cidrs", "split_direct_domains", "split_block_domains", "route_aether_domains", "route_clean_domains", "dns_servers", "windscribe_api_domains"].forEach((k) => { if (!Array.isArray(S[k])) S[k] = []; });
        if (b.windscribe) wsSet(b.windscribe);
        writeAll(true);
        await poll();
      });
    }
  }

  // Test hook for `node apps/desktop/ui/check.js` (never set inside the app)
  if (window.__SEPEHR_TEST__) {
    window.__SEPEHR_TEST__.api = {
      msgFa,
      isInfoNotice,
      normDomain,
      validLaneDomain,
      applyUnifiedRule,
      wsEngineLabel,
      renderStatus,
      setState: (s) => { S = s; },
      setLang: (l) => { lang = l; },
    };
  }
  document.addEventListener("DOMContentLoaded", () => init().catch((e) => toast(String(e), true)));
})();

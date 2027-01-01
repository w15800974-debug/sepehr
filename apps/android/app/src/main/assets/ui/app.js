(function () {
  "use strict";

  const NATIVE = window.__SEPEHR_ANDROID_NATIVE__;
  const pendingCalls = new Map();
  let callSeq = 1;

  const CMD_TIMEOUT_MS = {
    request_notif_perm: 0,
    request_vpn_perm: 0,
    ws_login: 60000,
    ws_login_captcha: 60000,
    ws_login_hash: 60000,
    ws_signup: 60000,
    ws_signup_captcha: 60000,
    ws_accounts_refresh: 60000,
    ws_status: 45000,
    ws_locations: 45000,
    run_diagnostics: 60000,
    check_update: 30000,
    quick_ping_test: 30000,
    get_installed_apps: 30000,
    connect: 30000,
    restart_vpn: 30000,
  };

  window.__onNativeReply = (id, res) => {
    const p = pendingCalls.get(id);
    if (!p) return;
    pendingCalls.delete(id);
    if (p.timer) clearTimeout(p.timer);
    if (res && res.ok) p.resolve(res.data);
    else p.reject((res && res.error) || "Native error");
  };

  function invoke(cmd, args) {
    if (!NATIVE || typeof NATIVE.postMessage !== "function") {
      return Promise.reject("Android native bridge is unavailable");
    }
    const id = "c" + (callSeq++);
    const timeoutMs = Object.prototype.hasOwnProperty.call(CMD_TIMEOUT_MS, cmd) ? CMD_TIMEOUT_MS[cmd] : 20000;
    return new Promise((resolve, reject) => {
      let timer = 0;
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!pendingCalls.has(id)) return;
          pendingCalls.delete(id);
          reject("timed out waiting for Android (" + cmd + ")");
        }, timeoutMs);
      }
      pendingCalls.set(id, { resolve, reject, timer });
      try {
        NATIVE.postMessage(id, cmd, JSON.stringify(args || {}));
      } catch (e) {
        pendingCalls.delete(id);
        if (timer) clearTimeout(timer);
        reject(e);
      }
    });
  }

  let lang = "fa";
  const t = (k) => (window.I18N[lang] && window.I18N[lang][k]) || (window.I18N.en && window.I18N.en[k]) || k;
  const faName = (code) => {
    const c = (code || "").toUpperCase();
    return window.FA_COUNTRIES[c] || c;
  };
  const $ = (id) => document.getElementById(id);
  const setT = (id, tx) => { const e = $(id); if (e) e.textContent = tx; };

  function el(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "text") node.textContent = v;
        else if (k === "class") node.className = v;
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v != null && v !== false) node.setAttribute(k, v === true ? "" : String(v));
      }
    }
    kids.forEach((c) => { if (c != null) node.append(c); });
    return node;
  }

  function icon(id, cls) {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", cls ? "ic " + cls : "ic");
    const u = document.createElementNS("http://www.w3.org/2000/svg", "use");
    u.setAttribute("href", "#i-" + id);
    s.append(u);
    return s;
  }

  function flagEl(code) {
    const c = (code || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(c)) return icon("globe");
    const img = el("img", { class: "flag-svg", alt: c, src: "flags/" + c.toLowerCase() + ".svg", loading: "lazy" });
    img.addEventListener("error", () => img.replaceWith(icon("globe")), { once: true });
    return img;
  }

  const MSG_FA = [
    [/too many attempts from this network/i, "ویندسکرایب: از این شبکه تلاش‌های زیادی شده؛ کمی صبر کنید."],
    [/only creates accounts from its official apps/i, "ویندسکرایب روی این شبکه ساخت حساب را محدود کرده؛ از سایت رسمی بسازید و با هَش یا رمز وارد شوید."],
    [/refused the sign-up/i, "ویندسکرایب ساخت حساب را نپذیرفت؛ بعداً دوباره تلاش کنید."],
    [/the account hash is not valid/i, "هَش حساب معتبر نیست (حداقل ۱۶ تا ۱۲۸ کاراکتر مجاز)."],
    [/official hash login wants a CAPTCHA|HashCaptcha|hash login.*CAPTCHA|this hash needs a CAPTCHA/i, "ویندسکرایب برای ورود با این هَش رسمی کپچا می‌خواهد؛ کپچای داخل برنامه را حل کنید."],
    [/strongSwan.*userspace IKEv2|pure-Rust IKEv2/i, "از موتور داخلی IKEv2 (فضای کاربری) استفاده شد."],
    [/ServerCredentials unreachable/i, "دریافت اطلاعات IKEv2 از سرور ویندسکرایب ناموفق بود (ServerCredentials در دسترس نیست)."],
    [/using cached IKEv2 credentials/i, "اطلاعات IKEv2 از حافظهٔ ذخیره‌شدهٔ قبلی استفاده شد."],
    [/Windscribe account switched automatically to (.+)/i, (m) => "حساب ویندسکرایب به «" + m[1] + "» تغییر کرد."],
    [/the Windscribe account ran out of data/i, "حجم حساب ویندسکرایب تمام شد؛ رفتن به حساب بعدی…"],
    [/the Windscribe account is out of data or disabled/i, "حساب ویندسکرایب مسدود، منقضی یا کم‌حجم شد؛ رفتن به حساب بعدی…"],
    [/no other Windscribe account has data left/i, "حساب سالم دیگری با حجم باقی‌مانده وجود ندارد."],
    [/^starting$/, "در حال شروع…"],
    [/^connecting…$/, "در حال اتصال…"],
    [/^reconnecting…$/, "در حال اتصال مجدد…"],
    [/^disconnecting…$/, "در حال قطع اتصال…"],
    [/^stage 1: trying (.+)$/i, (m) => "مرحله ۱: آزمایش " + m[1].trim() + "…"],
    [/^stage 1: racing (.+)$/i, (m) => "مرحله ۱: مسابقه موازی " + m[1].trim() + "…"],
    [/^stage 1: Aether/, "مرحله ۱: اتر (ضد DPI)…"],
    [/^stage 2: Psiphon \(exit (.*)\)…$/, (m) => "مرحله ۲: سایفون (خروج: " + faName(m[1]) + ")…"],
    [/^checking the connection with a real request/, "آزمایش اتصال واقعی…"],
    [/^bringing up the TUN interface/, "راه‌اندازی رابط تونل اندروید…"],
    [/^network changed/, "شبکه گوشی تغییر کرد؛ اتصال مجدد…"],
    [/^woke from sleep/, "دستگاه بیدار شد؛ اتصال مجدد…"],
    [/^stage 2: Windscribe \(direct,\s*(WireGuard|IKEv2|Auto)\)/i, (m) => "مرحله ۲: ویندسکرایب (مستقیم، " + m[1] + ")…"],
    [/^stage 2: Windscribe \(direct/i, "مرحله ۲: ویندسکرایب (مستقیم)…"],
    [/^stage 2: Windscribe/, "مرحله ۲: ویندسکرایب (از داخل اتر)…"],
    [/Direct Windscribe was unreachable; connected through Aether instead/i, "اتصال مستقیم ویندسکرایب مسدود بود؛ از داخل اتر وصل شدیم."],
    [/^connecting to Windscribe \((WireGuard|IKEv2|Auto)\)/i, (m) => "در حال اتصال به ویندسکرایب (" + m[1] + ")…"],
    [/^connecting to Windscribe/i, "در حال اتصال به ویندسکرایب…"],
    [/^(wireguard|ikev2) failed \(.*\): connected with (wireguard|ikev2)/i, (m) => (m[1].toLowerCase() === "ikev2" ? "IKEv2" : "WireGuard") + " وصل نشد؛ با " + (m[2].toLowerCase() === "ikev2" ? "IKEv2" : "WireGuard") + " متصل شدیم."],
    [/Windscribe did not answer on any WireGuard port/, "ویندسکرایب روی پورت‌های WireGuard پاسخ نداد؛ محدودیت شبکه."],
    [/Windscribe did not pass the connection gate/, "ویندسکرایب آزمایش اتصال را پاس نکرد."],
    [/the IKEv2 engine stopped unexpectedly/i, "موتور IKEv2 متوقف شد؛ اتصال مجدد…"],
    [/IKEv2 SA is stale|the IKEv2 SA is gone|stopped answering.*IKEv2/i, "ویندسکرایب پاسخ نمی‌دهد (نشست IKEv2 قطع یا کهنه شد)؛ اتصال مجدد…"],
    [/IKEv2 handshake timed out/i, "پاسخی از سرور IKEv2 دریافت نشد (تایم‌اوت)."],
    [/IKEv2 authentication failed/i, "احراز هویت IKEv2 ناموفق بود؛ حساب ویندسکرایب را بررسی کنید."],
    [/Windscribe stopped answering/i, "ویندسکرایب پاسخ نمی‌دهد؛ اتصال مجدد…"],
    [/WireGuard engine stopped unexpectedly/, "موتور WireGuard متوقف شد؛ اتصال مجدد…"],
    [/Aether stopped unexpectedly/, "موتور اتر متوقف شد؛ اتصال مجدد…"],
    [/Psiphon stopped unexpectedly/, "سایفون متوقف شد؛ اتصال مجدد…"],
    [/Psiphon rotation failed/, "تعویض سرور سایفون ناموفق بود؛ اتصال مجدد…"],
    [/TUN relay .*stopped/, "رله TUN متوقف شد؛ اتصال مجدد…"],
    [/TUN interface was torn down/, "تونل اندروید بسته شد."],
    [/the tunnel is up but no real HTTP\(S\) response/i, "تونل برقرار شد اما پاسخ واقعی از اینترنت نرسید (فیلترینگ یا قطعی شبکه)."],
    [/VPN permission|VPN consent cancelled/i, "مجوز VPN اندروید داده نشد یا لغو شد."],
    [/timed out waiting for Android(?:\s*\(([^)]+)\))?/i, (m) => "زمان انتظار برای پاسخ اندروید به پایان رسید" + (m[1] ? " (" + m[1].trim() + ")" : "") + "."],
    [/Aether could not establish a tunnel: abandoned early/i, "اتر نتوانست تونل بسازد (UDP مسدود است)؛ دوباره تلاش کنید."],
    [/Aether could not establish a tunnel/i, "اتر نتوانست تونل بسازد؛ کمی بعد دوباره تلاش کنید."],
    [/Windscribe: wrong username or password/i, "ویندسکرایب: نام کاربری یا رمز عبور اشتباه است."],
    [/Windscribe: a 2FA code is required/i, "ویندسکرایب: کد تأیید دو مرحله‌ای لازم است."],
    [/Windscribe: the 2FA code is wrong/i, "ویندسکرایب: کد دو مرحله‌ای اشتباه یا منقضی است."],
    [/Windscribe: rate limited/i, "ویندسکرایب: تعداد تلاش‌ها زیاد بود؛ کمی بعد امتحان کنید."],
    [/Windscribe: account disabled/i, "ویندسکرایب: این حساب غیرفعال یا مسدود شده است."],
    [/Windscribe: session expired/i, "ویندسکرایب: نشست منقضی شد؛ دوباره وارد شوید."],
    [/Windscribe: the CAPTCHA answer was wrong/i, "پاسخ کپچا اشتباه بود."],
    [/Windscribe: enter the CAPTCHA answer/i, "پاسخ کپچا را وارد کنید."],
    [/KeyLimit|WireGuard key limit/i, "ویندسکرایب: سقف کلیدهای WireGuard حساب پر است."],
    [/Windscribe: free data quota used up/i, "حجم رایگان این ماه تمام شده است."],
    [/Windscribe: network error(?:[:—-]\s*(.+))?/i, (m) => "خطای شبکه؛ گزینه «ورود از طریق اتر» را امتحان کنید." + (m[1] ? " [" + m[1].trim() + "]" : "")],
    [/Windscribe: not logged in/i, "ابتدا وارد حساب ویندسکرایب شوید."],
    [/Windscribe: API error 500: Missing client authentication/i, "ویندسکرایب: خطای ۵۰۰ احراز هویت کلاینت؛ سپهر را به‌روز کنید."],
    [/Windscribe: API error 1337/i, "ویندسکرایب: نسخهٔ کلاینت پذیرفته نشد (کد ۱۳۳۷)؛ سپهر را به‌روز کنید."],
    [/Windscribe: API error 708/i, "ویندسکرایب: توکن امنیتی ورود نامعتبر یا منقضی است؛ دوباره وارد شوید."],
    [/Windscribe: API error 502/i, "ویندسکرایب: اطلاعات ارسالی معتبر نبود (کد ۵۰۲)."],
    [/Windscribe: API error 500/i, "ویندسکرایب: خطای داخلی سرور (کد ۵۰۰)؛ کمی بعد دوباره تلاش کنید."],
    [/Windscribe: API error (\d+)(?::\s*(.+))?/i, (m) => "خطای سرور ویندسکرایب (کد " + m[1] + ")" + (m[2] ? ": " + m[2].trim() : ".")],
    [/disconnect first/i, "ابتدا اتصال را قطع کنید."],
  ];

  const MSG_EN = [
    [/^stage 2: Windscribe \(direct,\s*(WireGuard|IKEv2|Auto)\)/i, (m) => "stage 2: Windscribe (direct, " + m[1] + ")…"],
    [/^connecting to Windscribe \(Auto\)/i, "connecting to Windscribe (protocol: auto)…"],
    [/HashCaptcha/i, "Windscribe requires a CAPTCHA for this official hash login; solve it in the app."],
    [/IKEv2 SA is stale|the IKEv2 SA is gone/i, "Windscribe stopped answering (IKEv2 SA dropped or went stale); reconnecting…"],
    [/the IKEv2 engine stopped unexpectedly/i, "IKEv2 engine stopped unexpectedly; reconnecting…"],
    [/KeyLimit|WireGuard key limit/i, "Windscribe WireGuard key limit reached for this account."],
    [/ServerCredentials unreachable/i, "Could not reach Windscribe ServerCredentials endpoint for IKEv2."],
    [/using cached IKEv2 credentials/i, "Using cached IKEv2 credentials."],
    [/the tunnel is up but no real HTTP\(S\) response/i, "Tunnel is up, but no real HTTP(S) response arrived."],
    [/timed out waiting for Android(?:\s*\(([^)]+)\))?/i, (m) => "Timed out waiting for Android" + (m[1] ? " (" + m[1].trim() + ")" : "") + "."],
    [/Windscribe: network error(?:[:—-]\s*(.+))?/i, (m) => "Windscribe network error" + (m[1] ? ": " + m[1].trim() : ".")],
    [/Windscribe: API error (\d+)(?::\s*(.+))?/i, (m) => "Windscribe API error " + m[1] + (m[2] ? ": " + m[2].trim() : ".")],
  ];

  function msgFa(m) {
    if (!m) return m;
    const str = String(m);
    if (lang !== "fa") {
      for (const [re, to] of MSG_EN) {
        const x = re.exec(str);
        if (x) return typeof to === "function" ? to(x) : to;
      }
      return str;
    }
    for (const [re, to] of MSG_FA) {
      const x = re.exec(str);
      if (x) return typeof to === "function" ? to(x) : to;
    }
    return str;
  }

  function isInfoNotice(m) {
    return /switched automatically|Direct Windscribe was unreachable|using cached IKEv2|using WireGuard|userspace IKEv2|connected with (wireguard|ikev2)/i.test(String(m || ""));
  }

  const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/;
  const IP_V4 = /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(\/([0-9]|[12]\d|3[0-2]))?$/;
  const validIp = (s) => IP_V4.test(String(s || "").trim());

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
    return d.length > 0 && d.length <= 253 && d.includes(".") && DOMAIN_RE.test(d) && !validIp(d) && !/^\d+$/.test(tld);
  }

  const RULE_DESTS = {
    direct: { key: "split_direct_domains", label: "rule_dest_direct" },
    aether: { key: "route_aether_domains", label: "rule_dest_aether" },
    clean: { key: "route_clean_domains", label: "rule_dest_clean" },
    block: { key: "split_block_domains", label: "rule_dest_block" },
  };
  const RULE_DOMAIN_KEYS = ["split_direct_domains", "route_aether_domains", "route_clean_domains", "split_block_domains"];
  const MAX_LANE = 1000;
  const laneList = (cfg, key) => (Array.isArray(cfg[key]) ? cfg[key] : (cfg[key] = []));

  function applyUnifiedRule(cfg, raw, dest) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return { ok: false, empty: true };
    const ipCand = trimmed.toLowerCase();
    if (validIp(ipCand)) {
      if (dest !== "direct") return { ok: false, err: "rule_ip_direct_only" };
      const cidr = ipCand.includes("/") ? ipCand : ipCand + "/32";
      const list = laneList(cfg, "split_bypass_cidrs");
      if (!list.includes(cidr)) {
        if (list.length >= MAX_LANE) return { ok: false, err: "lane_full" };
        list.push(cidr);
      }
      return { ok: true, kind: "cidr", value: cidr };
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
    return { ok: true, kind: "domain", value: d };
  }

  const fmtRate = (bps) => {
    if (!bps || bps < 1024) return Math.round(bps || 0) + " B/s";
    if (bps < 1048576) return (bps / 1024).toFixed(1) + " KB/s";
    return (bps / 1048576).toFixed(2) + " MB/s";
  };
  const fmtBytes = (b) => {
    if (!b || b < 1024) return (b || 0) + " B";
    if (b < 1048576) return (b / 1024).toFixed(0) + " KB";
    if (b < 1073741824) return (b / 1048576).toFixed(1) + " MB";
    return (b / 1073741824).toFixed(2) + " GB";
  };
  const fmtGB = (b) => ((b || 0) / 1073741824).toFixed(2) + " GB";
  const fmtTime = (s) => {
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    return [h ? String(h).padStart(2, "0") : null, String(m).padStart(2, "0"), String(sec).padStart(2, "0")].filter(Boolean).join(":");
  };
  const norm = (s) => String(s || "").toLowerCase().replace(/ي/g, "ی").replace(/ك/g, "ک").replace(/[\u200c\u200f]/g, "");
  const setIfIdle = (id, val) => { const e = $(id); if (e && document.activeElement !== e) e.value = val; };
  const isWs = (m) => m === "windscribe" || m === "aether_windscribe";
  const wsCountry = (loc) => (lang === "fa" && window.FA_COUNTRIES[(loc.cc || "").toUpperCase()]) || loc.name;
  const wsCity = (dc) => (dc.city === dc.nick || !dc.nick ? dc.city : dc.city + " — " + dc.nick);
  const wsEngineLabel = (st) => (st && (st.ws_engine === "ikev2" || st.ws_proto === "ikev2") ? t("ws_engine_ikev2") : t("ws_engine_user"));

  const SPARK_N = 32;
  const WS_PORTS = [443, 80, 53, 123, 1194, 65142];
  let S = null;
  let last = null;
  let applied = null;
  let regions = [];
  let ws = { logged_in: false };
  let wsAccts = [];
  let wsInv = null;
  let wsAdding = false;
  let wsNeed2fa = false;
  let wsCaptcha = null;
  let wsCreated = null;
  let wsFlow = "login";
  let installedApps = null;
  let favOnly = false;
  let ruleDest = "direct";
  let ruleFilter = "all";
  let logLevel = "ALL";
  let logLines = [];
  let lastReport = null;
  let lastNoticeSeq = 0;
  let pingMetaManual = "";
  let busy = false;
  let busySince = 0;
  let notifBusy = false;
  let tab = "home";
  let routingSub = "smart";
  let flagCode = "";
  let resetConfirm = "";
  let resetConfirmTimer = 0;
  let rotateCooldownUntil = 0;
  let lastUpdateInfo = null;
  let sysStatus = null;
  const hist = { down: [], up: [], ping: [] };

  let toastTimer = 0;
  function toast(msg, kind) {
    const box = $("toast");
    box.textContent = msgFa(String(msg || ""));
    box.className = kind === "info" ? "toast info" : kind ? "toast bad" : "toast";
    box.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.hidden = true; }, 3400);
  }

  async function copyText(tx, sensitive) {
    try {
      await invoke("copy_text", { text: String(tx), sensitive: !!sensitive });
      toast(t("copied"));
    } catch (e) { toast(String(e), true); }
  }

  function setSeg(id, val) {
    const box = $(id);
    if (!box) return;
    box.querySelectorAll("button").forEach((b) => {
      const on = b.dataset.v === String(val);
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
  }

  const SNAP_KEYS = [
    "mode", "region", "bypass_iran", "block_ads", "lan_share", "lan_password", "race", "fragment",
    "bridge_port", "split_bypass_cidrs", "split_direct_domains", "split_block_domains",
    "windscribe_location", "windscribe_protocol", "windscribe_port", "windscribe_dns",
    "windscribe_auto_switch", "windscribe_api_domains", "dns_servers",
    "emergency", "bridge_enabled", "bridges", "ai_mode", "route_aether_defaults", "route_aether_domains", "route_clean_domains",
    "windscribe_direct_clean", "split_bypass_packages", "split_bypass_mode",
  ];
  const snapshot = () => JSON.stringify(SNAP_KEYS.map((k) => S[k]));

  let saveTimer = 0;
  async function flushSave(skipRouteTest) {
    clearTimeout(saveTimer);
    saveTimer = 0;
    try {
      const saved = await invoke("save_settings", { settings: S });
      S = saved;
      renderAll();
      if (!skipRouteTest && !$("rt-out").hidden && $("rt-host").textContent) runRouteTest($("rt-host").textContent);
    } catch (e) { toast(String(e), true); }
  }

  function persist() {
    S.lang = lang;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => flushSave(false), 220);
    updateBanner();
  }

  function applyTheme(theme) {
    const th = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = th;
    invoke("apply_theme", { theme: th }).catch(() => {});
    const u = $("ic-quick-theme") && $("ic-quick-theme").querySelector("use");
    if (u) u.setAttribute("href", th === "light" ? "#i-moon" : "#i-sun");
    setSeg("seg-theme", th);
  }

  function applyLang() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((e) => { e.textContent = t(e.dataset.i18n); });
    document.querySelectorAll("[data-i18n-title]").forEach((e) => { e.title = t(e.dataset.i18nTitle); });
    document.querySelectorAll("[data-i18n-ph]").forEach((e) => { e.placeholder = t(e.dataset.i18nPh); });
    setT("btn-quick-lang", lang === "fa" ? "EN" : "فا");
    setSeg("seg-lang", lang);
    if (S) renderAll();
    if (last) renderStatus(last);
    if (!$("rt-out").hidden && $("rt-host").textContent) runRouteTest($("rt-host").textContent);
  }

  function updateBanner() {
    const b = $("banner");
    if (!S || !last) { b.hidden = true; return; }
    const live = ["connected", "connecting", "reconnecting"].includes(last.phase);
    if (live && applied && applied !== snapshot()) {
      $("banner-text").textContent = t("reconnect_to_apply");
      $("banner-btn").textContent = t("reconnect");
      $("banner-btn").hidden = false;
      b.hidden = false;
    } else {
      b.hidden = true;
    }
  }

  async function syncPerms() {
    try {
      const [p, sys] = await Promise.all([
        invoke("notif_status"),
        invoke("get_system_status").catch(() => null),
      ]);
      if (sys) sysStatus = sys;
      const hasNotif = !!p.notifications;
      const hasVpn = !!p.vpn_ready;
      $("notif-banner").hidden = hasNotif;
      $("btn-req-notif-2").hidden = hasNotif;
      $("btn-req-vpn-2").hidden = hasVpn;
      const vpnEl = $("st-vpn-perm"), notifEl = $("st-notif-perm");
      vpnEl.textContent = hasVpn ? t("perm_ok") : t("perm_need");
      vpnEl.className = "pill-mini " + (hasVpn ? "ok" : "warn");
      notifEl.textContent = hasNotif ? t("perm_ok") : t("perm_need");
      notifEl.className = "pill-mini " + (hasNotif ? "ok" : "warn");
      const batEl = $("st-battery-perm"), batBtn = $("btn-open-battery");
      if (sys && typeof sys.battery_opt_ignored === "boolean") {
        batEl.textContent = sys.battery_opt_ignored ? t("battery_ok") : t("battery_need");
        batEl.className = "pill-mini " + (sys.battery_opt_ignored ? "ok" : "warn");
        batBtn.hidden = sys.battery_opt_ignored;
      }
      const warns = [];
      if (sys && sys.lockdown_vpn) warns.push(t("lockdown_warn"));
      else if (sys && sys.always_on_vpn) warns.push(t("always_on_warn"));
      if (sys && sys.private_dns_mode === "hostname") warns.push(t("private_dns_warn"));
      const warnBanner = $("sys-warn-banner");
      warnBanner.hidden = warns.length === 0;
      if (warns.length) setT("sys-warn-text", warns.join(" · "));
    } catch (_) {}
  }

  function renderSmartNote() {
    if (!S) return;
    const single = !!(S.ai_mode || (S.route_clean_domains || []).length) && (S.mode === "aether" || S.mode === "windscribe");
    $("ai-note").hidden = !single;
    if (single) setT("ai-note-t", t("smart_single"));
  }

  function syncWsViaState() {
    const chk = $("ws-via-aether");
    const wrap = $("ws-via-wrap");
    const hint = $("ws-via-hint");
    if (!chk) return;
    const aetherUp = !!(last && last.phase === "connected" && last.stage1 && last.mode !== "windscribe");
    if (!aetherUp) chk.checked = false;
    chk.disabled = !aetherUp;
    if (wrap) wrap.classList.toggle("disabled", !aetherUp);
    if (hint) hint.hidden = aetherUp;
  }

  function renderChip() {
    if (!S) return;
    const w = isWs(S.mode), chain = S.mode === "chain";
    const chip = $("chip-region");
    if (chain) {
      const code = S.region || "";
      $("chip-flag").replaceChildren(flagEl(code));
      setT("chip-region-text", code ? (lang === "fa" ? faName(code) : code) : t("auto"));
      chip.hidden = false;
    } else if (w) {
      let label = t("ws_auto"), cc = "";
      if (S.windscribe_location && wsInv) {
        for (const loc of wsInv.locations || []) {
          const dc = (loc.dcs || []).find((d) => d.id === S.windscribe_location);
          if (dc) { label = wsCity(dc); cc = (loc.cc || "").toUpperCase(); break; }
        }
      }
      $("chip-flag").replaceChildren(flagEl(cc));
      setT("chip-region-text", t("chip_loc") + ": " + label);
      chip.hidden = false;
    } else {
      chip.hidden = true;
    }
  }

  function renderRegions() {
    if (!S) return;
    const w = isWs(S.mode);
    $("psi-regions").hidden = w;
    $("ws-regions").hidden = !w;
    $("btn-ws-reload").hidden = !w;
    setT("region-title", t(w ? "ws_locations" : "region"));
    setT("region-hint", t(w ? "ws_loc_hint" : S.mode === "chain" ? "region_hint_chain" : "region_hint_aether"));
    const q = norm($("region-search").value.trim());

    if (!w) {
      const list = regions.filter((r) => {
        if (favOnly && !(r.code && (S.favorites || []).includes(r.code))) return false;
        return !q || norm(r.name).includes(q) || norm(faName(r.code)).includes(q) || r.code.toLowerCase().includes(q) || (!r.code && norm(t("auto")).includes(q));
      });
      const mkRow = (r) => {
        const fav = (S.favorites || []).includes(r.code);
        const primary = lang === "fa" ? faName(r.code) : r.name;
        const secondary = lang === "fa" ? (r.code ? r.name : "") : r.code ? faName(r.code) : "";
        const star = el("button", { type: "button", class: "star" + (fav ? " on" : ""), "aria-label": "favorite" }, icon("star"));
        star.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const cur = S.favorites || [];
          S.favorites = fav ? cur.filter((c) => c !== r.code) : [...cur, r.code];
          persist(); renderRegions();
        });
        const row = el("div", { class: "region" + (S.region === r.code ? " sel" : ""), role: "option" },
          flagEl(r.code),
          el("div", { class: "nm" }, el("span", { text: r.code ? primary : t("auto") }), secondary ? el("small", { text: secondary }) : null),
          r.code ? el("span", { class: "code", text: r.code }) : null,
          r.code ? star : null,
          icon("check", "tick"));
        row.addEventListener("click", () => { S.region = r.code; persist(); renderRegions(); renderChip(); });
        return row;
      };
      const favs = list.filter((r) => r.code && (S.favorites || []).includes(r.code));
      $("fav-card").hidden = favs.length === 0;
      $("fav-list").replaceChildren(...favs.map(mkRow));
      $("region-list").replaceChildren(...(list.length ? list.map(mkRow) : [el("div", { class: "empty", text: "—" })]));
      return;
    }

    if (!ws.logged_in || !wsInv) {
      $("ws-fav-card").hidden = true;
      $("ws-list").replaceChildren(el("div", { class: "empty", text: t(ws.logged_in ? "ws_loc_loading" : "ws_loc_login") }));
      return;
    }
    const rows = [], favs = [];
    const mkWsRow = (loc, dc) => {
      const cc = (loc.cc || "").toUpperCase();
      const isFav = (S.windscribe_favorites || []).includes(dc.id);
      const star = el("button", { type: "button", class: "star" + (isFav ? " on" : ""), "aria-label": "favorite" }, icon("star"));
      star.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const cur = S.windscribe_favorites || [];
        S.windscribe_favorites = isFav ? cur.filter((x) => x !== dc.id) : [...cur, dc.id];
        persist(); renderRegions();
      });
      const row = el("div", { class: "region" + (S.windscribe_location === dc.id ? " sel" : "") + (dc.locked ? " locked" : ""), role: "option" },
        flagEl(cc),
        el("div", { class: "nm" }, el("span", { text: wsCity(dc) }), el("small", { text: wsCountry(loc) })),
        dc.pro ? el("span", { class: "badge pro", text: dc.locked ? "🔒 " + t("ws_pro") : t("ws_pro") }) : null,
        star,
        icon("check", "tick"));
      row.addEventListener("click", () => {
        if (dc.locked) return toast(t("ws_locked"), true);
        S.windscribe_location = dc.id; persist(); renderRegions(); renderChip();
      });
      return row;
    };
    for (const loc of wsInv.locations || []) {
      const cc = (loc.cc || "").toUpperCase();
      for (const dc of loc.dcs || []) {
        const isFav = (S.windscribe_favorites || []).includes(dc.id);
        if (favOnly && !isFav) continue;
        const hay = [loc.name, wsCountry(loc), faName(cc), cc, dc.city, dc.nick].map(norm).join(" ");
        if (q && !hay.includes(q)) continue;
        if (isFav) favs.push(mkWsRow(loc, dc));
        rows.push(mkWsRow(loc, dc));
      }
    }
    const autoRow = el("div", { class: "region" + (!S.windscribe_location ? " sel" : ""), role: "option" },
      flagEl(""), el("div", { class: "nm" }, el("span", { text: t("ws_auto") })), icon("check", "tick"));
    autoRow.addEventListener("click", () => { S.windscribe_location = 0; persist(); renderRegions(); renderChip(); });
    $("ws-fav-card").hidden = favs.length === 0;
    $("ws-fav-list").replaceChildren(...favs);
    $("ws-list").replaceChildren(autoRow, ...(rows.length ? rows : [el("div", { class: "empty", text: "—" })]));
  }

  function renderUnifiedRules() {
    if (!S) return;
    const rows = [];
    for (const [dest, meta] of Object.entries(RULE_DESTS)) {
      if (ruleFilter !== "all" && ruleFilter !== dest) continue;
      for (const d of S[meta.key] || []) {
        rows.push(el("div", { class: "rule-row" },
          el("div", { class: "rule-l" },
            el("span", { class: "lane-badge " + dest, text: t(meta.label) }),
            el("code", { dir: "ltr", text: d })),
          el("button", {
            type: "button", class: "btn small ghost", text: "×",
            onclick: () => { S[meta.key] = (S[meta.key] || []).filter((x) => x !== d); persist(); renderUnifiedRules(); },
          })));
      }
    }
    if (ruleFilter === "all" || ruleFilter === "direct") {
      for (const c of S.split_bypass_cidrs || []) {
        rows.push(el("div", { class: "rule-row" },
          el("div", { class: "rule-l" },
            el("span", { class: "lane-badge direct", text: t("rule_dest_direct") }),
            el("span", { class: "pill-mini", text: t("rule_cidr_tag") }),
            el("code", { dir: "ltr", text: c })),
          el("button", {
            type: "button", class: "btn small ghost", text: "×",
            onclick: () => { S.split_bypass_cidrs = (S.split_bypass_cidrs || []).filter((x) => x !== c); persist(); renderUnifiedRules(); },
          })));
      }
    }
    $("rules-list").replaceChildren(...(rows.length ? rows : [el("div", { class: "empty", text: t("rules_empty") })]));
  }

  const APP_PRESET_TERMS = {
    bank: ["bank", "بانک", "blubank", "بلوبانک", "blu", "ap", "آپ", "asanpardakht", "آسان پرداخت", "pat", "sekeh", "سکه", "780", "irankish", "shaparak", "resalat", "mellat", "melli", "saderat", "tejarat", "pasargad", "saman", "parsian", "sepah", "keshavarzi", "maskan", "refah", "shahr", "ayandeh", "sina", "karafarin", "webank", "ویپاد", "wepod", "bmi", "pmb", "tosan"],
    ride: ["snapp", "اسنپ", "tapsi", "تپسی", "maxim", "ماکسیم", "snappfood", "اسنپ‌فود", "اسنپ فود", "alopeyk", "الوپیک", "miare", "میاره", "delino", "دلینو"],
    shop: ["digikala", "دیجی", "divar", "دیوار", "torob", "ترب", "basalam", "باسلام", "sheypoor", "شیپور", "technolife", "okala", "اکالا", "snappmarket", "digipay", "دیجی‌پی", "emalls", "ایمالز"],
    msg: ["eitaa", "ایتا", "bale", "بله", "rubika", "روبیکا", "soroush", "سروش", "igap", "آی‌گپ", "gap", "گپ", "shad", "شاد", "aparat", "آپارات", "filimo", "فیلیمو", "namava", "نماوا", "telewebion", "تلوبیون", "neshan", "نشان", "balad", "بلد"],
  };

  function applyAppPreset(presetKey) {
    if (!S || !Array.isArray(installedApps)) return toast(t("apps_loading"));
    const terms = APP_PRESET_TERMS[presetKey] || [];
    if (!terms.length) return;
    const cur = new Set(S.split_bypass_packages || []);
    let added = 0;
    for (const a of installedApps) {
      if (a.system) continue;
      const hay = norm((a.label || "") + " " + (a.pkg || ""));
      if (terms.some((term) => hay.includes(norm(term))) && !cur.has(a.pkg)) {
        cur.add(a.pkg);
        added++;
      }
    }
    if (!added) return toast(t("apps_preset_none"));
    S.split_bypass_packages = [...cur].sort();
    persist();
    renderApps();
    toast(t("apps_preset_added").replace("{n}", String(added)));
  }

  function renderApps() {
    if (!S) return;
    const selected = new Set(S.split_bypass_packages || []);
    setT("apps-count", String(selected.size));
    const mode = S.split_bypass_mode === "include" ? "include" : "exclude";
    setSeg("split-bypass-mode", mode);
    setT("apps-hint", t(mode === "include" ? "apps_hint_include" : "apps_hint"));
    if (installedApps === null) {
      $("apps-list").replaceChildren(el("div", { class: "empty", text: t("apps_loading") }));
      return;
    }
    const q = norm($("app-search").value.trim());
    const showSys = $("chk-apps-sys").checked;
    const onlySel = $("chk-apps-sel").checked;
    const list = installedApps.filter((a) => {
      const isSel = selected.has(a.pkg);
      if (onlySel && !isSel) return false;
      if (!showSys && a.system && !isSel) return false;
      return !q || norm(a.label).includes(q) || norm(a.pkg).includes(q);
    });
    if (!list.length) {
      $("apps-list").replaceChildren(el("div", { class: "empty", text: t("apps_empty") }));
      return;
    }
    $("apps-list").replaceChildren(...list.map((a) => {
      const checked = selected.has(a.pkg);
      const cb = el("input", { type: "checkbox" });
      cb.checked = checked;
      cb.addEventListener("change", () => {
        const cur = new Set(S.split_bypass_packages || []);
        if (cb.checked) cur.add(a.pkg); else cur.delete(a.pkg);
        S.split_bypass_packages = [...cur].sort();
        persist();
        renderApps();
      });
      return el("label", { class: "app-row" + (checked ? " sel" : "") },
        cb,
        el("div", { class: "nm" }, el("b", { text: a.label }), el("small", { dir: "ltr", text: a.pkg })),
        a.system ? el("span", { class: "pill-mini", text: t("apps_sys_tag") }) : null);
    }));
  }

  async function loadInstalledApps(forceRefresh) {
    if (!forceRefresh && installedApps !== null) return;
    if (forceRefresh) {
      installedApps = null;
      renderApps();
    }
    try {
      const res = await invoke("get_installed_apps", { force_refresh: !!forceRefresh });
      installedApps = Array.isArray(res) ? res : [];
    } catch (e) {
      installedApps = [];
      if (forceRefresh) toast(String(e), true);
    }
    renderApps();
  }

  async function refreshLan() {
    const box = $("lan-info");
    const passRow = $("lan-pass-row");
    if (passRow) passRow.hidden = !(S && S.lan_share);
    if (!S || !S.lan_share || !last || last.phase !== "connected") { box.hidden = true; return; }
    try {
      const info = await invoke("lan_info");
      if (!info || !info.ip) {
        box.replaceChildren(el("div", { class: "empty", text: t("lan_noip") }));
        box.hidden = false;
        return;
      }
      const topKids = [];
      if (info.qr_svg) {
        const qr = el("div", { class: "qr" });
        const doc = new DOMParser().parseFromString(info.qr_svg, "image/svg+xml").documentElement;
        if (doc && doc.nodeName === "svg") qr.append(document.importNode(doc, true));
        topKids.push(qr);
      }
      const hostPort = info.ip + ":" + info.port;
      topKids.push(el("div", { class: "grow" },
        el("small", { class: "muted", text: t("lan_share_d") }),
        el("div", { class: "mt4" }, el("b", { dir: "ltr", class: "sel-text", text: hostPort }))));
      const mkField = (labelKey, val, secret) => el("div", { class: "lan-field" },
        el("small", { text: t(labelKey) }),
        el("code", { dir: "ltr", class: "sel-text", text: val }),
        el("button", { type: "button", class: "btn small ghost", text: t("copy"), onclick: () => copyText(val, secret) }));
      const fields = el("div", { class: "lan-fields" },
        info.url ? mkField("lan_url_l", info.url, true) : null,
        mkField("lan_addr_l", hostPort),
        mkField("lan_user_l", info.user || "sepehr"),
        info.password ? mkField("lan_pass_l", info.password, true) : null);
      box.replaceChildren(el("div", { class: "lan-top" }, ...topKids), fields);
      box.hidden = false;
    } catch (_) { box.hidden = true; }
  }

  // ---- Windscribe Multi-Account & Interactive CAPTCHA ----
  function renderWsPorts(ports) {
    const box = $("ws-port");
    const sig = ports.join(",");
    if (box.dataset.sig !== sig) {
      box.dataset.sig = sig;
      box.replaceChildren(...ports.map((p) => el("button", { type: "button", role: "radio", "data-v": String(p), text: String(p) })));
    }
    setSeg("ws-port", String(S.windscribe_port || 443));
  }

  function renderWsAccount() {
    if (!S) return;
    const slot = $(isWs(S.mode) && !ws.logged_in ? "ws-quick-slot" : "ws-settings-slot");
    const card = $("ws-card");
    if (card.parentElement !== slot) slot.append(card);

    $("ws-login").hidden = (!!ws.logged_in && !wsAdding) || !!wsCaptcha || !!wsCreated;
    $("btn-wsa-cancel").hidden = !(wsAdding && ws.logged_in);
    $("ws-created").hidden = !wsCreated;
    $("ws-captcha").hidden = !wsCaptcha || (!!ws.logged_in && !wsAdding);
    $("ws-accounts-box").hidden = wsAccts.length === 0;
    $("ws-autoswitch").checked = !!S.windscribe_auto_switch;
    $("ws-account").hidden = !ws.logged_in;
    $("ws-2fa").hidden = !wsNeed2fa;

    $("ws-accounts").replaceChildren(...wsAccts.map((a) => {
      const isDisabled = !!a.disabled || a.status === 2 || a.status === 3;
      const unl = !!a.unlimited, used = a.traffic_used || 0, max = a.traffic_max || 0;
      const ikeTag = typeof a.ike_cached === "boolean" ? " · " + t(a.ike_cached ? "ws_ike_cached" : "ws_ike_uncached") : "";
      const usage = isDisabled ? t("wsa_disabled") : a.invalid ? t("wsa_expired") : (unl ? fmtGB(used) + " / " + t("ws_unlimited") : fmtGB(used) + " / " + fmtGB(max)) + (a.exhausted ? " · " + t("ws_exhausted") : "");
      return el("div", { class: "acct-row" + (a.active ? " sel" : "") },
        el("div", { class: "nm" }, el("b", { dir: "ltr", text: a.username || "—" }), el("small", { dir: "ltr", text: usage + ikeTag })),
        el("div", { class: "acct-btns" },
          a.active ? el("span", { class: "badge pro", text: t("wsa_active") })
            : el("button", { type: "button", class: "btn small", text: t("wsa_use"), onclick: () => wsAccountUse(a.id) }),
          a.kind === "hashed" ? el("button", { type: "button", class: "btn small ghost", text: t("wsa_copy_hash"), onclick: () => wsAccountCopyHash(a.id) }) : null,
          el("button", { type: "button", class: "btn small ghost", text: t("wsa_remove"), onclick: () => wsAccountRemove(a.id) })));
    }));

    if (ws.logged_in) {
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
      ikeBadge.hidden = typeof ws.ike_cached !== "boolean";
      if (!ikeBadge.hidden) {
        ikeBadge.textContent = t(ws.ike_cached ? "ws_ike_cached" : "ws_ike_uncached");
        ikeBadge.className = "pill-mini " + (ws.ike_cached ? "ok" : "warn");
      }
    }
    const wsProto = S.windscribe_protocol || "auto";
    setSeg("ws-proto", wsProto);
    setT("ws-proto-hint", t(wsProto === "ikev2" ? "ws_proto_ikev2_port_note" : "ws_proto_hint"));
    $("ws-port").style.opacity = wsProto === "ikev2" ? "0.5" : "";
    setSeg("ws-clean-path", S.windscribe_direct_clean !== false ? "direct" : "aether");
    renderWsPorts((wsInv && wsInv.ports) || WS_PORTS);
    setIfIdle("ws-dns", S.windscribe_dns || "");
    setIfIdle("in-ws-api-domains", (S.windscribe_api_domains || []).join(", "));
    syncWsViaState();
  }

  const CS_W = 274, CS_KNOB = 32;
  let csDrag = null;

  function wsSliderMove(left) {
    if (!csDrag) return;
    csDrag.left = left;
    $("ws-cs-piece").style.transform = "translateX(" + left + "px)";
    $("ws-cs-knob").style.transform = "translateX(" + left + "px)";
  }

  function wsSliderReset() {
    if (!csDrag) return;
    csDrag.trail = { x: [], y: [] };
    wsSliderMove(0);
  }

  function wsSliderSetup(c) {
    csDrag = null;
    const bg = $("ws-cs-bg"), pc = $("ws-cs-piece");
    let loaded = 0;
    const onLoad = () => {
      if (++loaded < 2) return;
      const k = CS_W / (bg.naturalWidth || CS_W);
      bg.style.width = CS_W + "px";
      $("ws-cs-pic").style.height = Math.round(bg.naturalHeight * k) + "px";
      pc.style.width = Math.round(pc.naturalWidth * k) + "px";
      pc.style.top = Math.round((c.top || 0) * k) + "px";
      csDrag = { k, left: 0, x0: 0, trail: { x: [], y: [] }, down: false };
      wsSliderReset();
    };
    bg.onload = onLoad; pc.onload = onLoad;
    bg.src = "data:image/png;base64," + c.background;
    pc.src = "data:image/png;base64," + c.slider;
  }

  function wsShowCaptcha(c) {
    wsCaptcha = c;
    const ascii = c.kind === "ascii";
    $("ws-captcha-art").hidden = !ascii;
    $("ws-cs").hidden = ascii;
    setT("ws-captcha-hint", t(ascii ? "ws_captcha_hint" : "ws_captcha_slide"));
    $("ws-captcha-answer").hidden = !ascii;
    $("ws-captcha-answer").value = "";
    $("ws-captcha-2fa").hidden = !wsNeed2fa;
    $("ws-captcha-2fa").value = $("ws-2fa").value;
    $("btn-ws-captcha-ok").hidden = !ascii;
    if (ascii) { $("ws-captcha-art").textContent = c.art || ""; }
    else wsSliderSetup(c);
    renderWsAccount();
  }

  function wsHideCaptcha() {
    if (!wsCaptcha) return;
    wsCaptcha = null; csDrag = null;
    $("ws-captcha-art").textContent = "";
    $("ws-cs-bg").removeAttribute("src");
    $("ws-cs-piece").removeAttribute("src");
    renderWsAccount();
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
      toast(t("ws_2fa_needed"));
      return;
    }
    ws = r.account || { logged_in: false };
    wsNeed2fa = false; wsAdding = false;
    $("ws-pass").value = ""; $("ws-2fa").value = ""; $("ws-hash").value = "";
    if (r.created) {
      wsCreated = r.created;
      setT("ws-created-user", r.created.username || "");
      setT("ws-created-pass", r.created.password || "");
      setT("ws-created-hash", r.created.hash || "");
    }
    toast(t(r.created ? "wsh_created_toast" : "ws_logged_in"));
    renderWsAccount();
    wsLoadAccounts();
    loadWsLocations(true);
  }

  async function wsCaptchaSend(answer, trail) {
    try {
      const args = { answer, trail_x: trail ? trail.x : [], trail_y: trail ? trail.y : [] };
      if (wsFlow === "signup") wsLoginResult(await invoke("ws_signup_captcha", args));
      else wsLoginResult(await invoke("ws_login_captcha", { ...args, code: $("ws-captcha-2fa").value.trim() }));
    } catch (e) {
      toast(String(e), true);
      if (!/network error/i.test(String(e))) wsHideCaptcha();
      else if (wsCaptcha && wsCaptcha.kind === "slider") wsSliderReset();
    }
  }

  async function wsLoadAccounts() {
    try {
      const v = await invoke("ws_accounts");
      wsAccts = v.accounts || [];
    } catch (_) {}
    renderWsAccount();
    renderRegions();
  }

  async function loadWsLocations(refresh) {
    if (!ws.logged_in) return;
    try {
      wsInv = await invoke("ws_locations", { refresh: !!refresh });
      renderRegions(); renderChip(); renderWsAccount();
    } catch (e) { if (refresh) toast(String(e), true); }
  }

  async function wsAccountUse(id) {
    try {
      const r = await invoke("ws_account_use", { id });
      ws = r.account || ws; wsAccts = r.accounts || wsAccts; wsInv = null;
      toast(t("wsa_switched"));
      renderWsAccount(); renderChip(); loadWsLocations(true);
    } catch (e) { toast(String(e), true); }
  }

  async function wsAccountRemove(id) {
    try {
      const r = await invoke("ws_account_remove", { id });
      ws = r.account || { logged_in: false }; wsAccts = r.accounts || [];
      if (!ws.logged_in) wsInv = null;
      toast(t("wsa_removed"));
      renderWsAccount(); renderRegions(); renderChip();
    } catch (e) { toast(String(e), true); }
  }

  async function wsAccountCopyHash(id) {
    try { await copyText(await invoke("ws_account_reveal", { id }), true); }
    catch (e) { toast(String(e), true); }
  }

  // ---- Sparklines & Telemetry ----
  function drawSpark(id, arr, floor = 1024) {
    const pad = Array(Math.max(0, SPARK_N - arr.length)).fill(0).concat(arr.slice(-SPARK_N));
    const max = Math.max(floor, ...pad);
    const d = pad.map((v, i) => (i ? "L" : "M") + ((i / (SPARK_N - 1)) * 120).toFixed(1) + " " + (31 - (v / max) * 29).toFixed(1)).join(" ");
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
    const hasAether = activeMode !== "windscribe", hasClean = activeMode === "chain" || isWs(activeMode);
    const threeLane = connected ? st.smart === "three" : !!(hasAether && hasClean && S && (S.ai_mode || S.route_aether_defaults || (S.route_aether_domains || []).length || (S.route_clean_domains || []).length));
    let pill = t("lanes_mode_single");
    if (threeLane) pill = t("lanes_mode_three");
    else if (activeMode === "aether_windscribe") pill = connected ? (st.ws_via_aether ? t("lanes_mode_ws_aether") : t("lanes_mode_ws_direct")) : t("mode_aether_windscribe");
    else if (activeMode === "chain") pill = t("mode_chain");
    setT("lanes-mode-pill", pill);

    const directOn = !!(S && (S.bypass_iran || (S.split_direct_domains || []).length || (S.split_bypass_cidrs || []).length));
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
      const isIke = connected ? (st.ws_engine === "ikev2" || st.ws_proto === "ikev2") : (S && S.windscribe_protocol === "ikev2");
      const pre = isIke ? "IKEv2" : "WG";
      cleanText = connected
        ? (pre + " :" + (st.ws_port || (isIke ? 4500 : 443)) + " · " + wsEngineLabel(st))
        : ((S && S.windscribe_protocol === "ikev2" ? "IKEv2" : S && S.windscribe_protocol === "wireguard" ? "WireGuard" : "Auto") + " · " + wsEngineLabel(isLive ? st : null));
    } else if (activeMode === "chain") cleanText = connected && st.region_connected ? (lang === "fa" ? faName(st.region_connected) : st.region_connected) : t("mode_chain");
    setT("tl-clean-st", cleanText);
    setT("tl-clean-cnt", connected ? String(st.lane_clean || 0) : "0");
  }

  function renderStatus(st) {
    const phase = st ? st.phase : "idle";
    const isLive = phase !== "idle" && phase !== "error";
    const on = isLive;
    const connected = phase === "connected";
    const working = ["connecting", "reconnecting"].includes(phase);
    $("hero-cockpit").dataset.phase = phase;
    $("pill").dataset.phase = phase;
    const label = t("st_" + phase);
    setT("state", label); setT("pill-text", label);
    const sw = isLive && st && st.switching ? t("sw_" + st.switching) : "";
    setT("msg", sw || (st && st.message && !["disconnected", "connected"].includes(st.message) ? msgFa(st.message) : ""));
    if (st && st.notice_seq && st.notice_seq !== lastNoticeSeq) {
      if (st.notice) toast(st.notice, isInfoNotice(st.notice) ? "info" : true);
      lastNoticeSeq = st.notice_seq;
    }
    const rb = $("btn-rotate");
    rb.hidden = !(connected && st.stage2 && st.mode === "chain");
    rb.disabled = !!(st && st.switching) || Date.now() < rotateCooldownUntil;
    $("sw-row").hidden = $("chip-region").hidden && rb.hidden;
    setT("btn-connect-label", t(on ? "btn_disconnect" : "btn_connect"));
    $("btn-connect").setAttribute("aria-label", t(on ? "btn_disconnect" : "btn_connect"));
    $("btn-reset-mem").disabled = on;
    $("btn-reset-warp").disabled = on;
    syncWsViaState();

    const mode = isLive && st && st.mode ? st.mode : (S && S.mode) || "aether";
    const direct = mode === "windscribe", chain = mode === "chain" || isWs(mode);
    $("n-s1").hidden = direct; $("f-2").hidden = direct;
    setT("t-s2", isWs(mode) ? "Windscribe" : "Psiphon");
    $("n-you").className = "topo-node" + (on ? " on" : "");
    $("n-s1").className = "topo-node" + (direct ? " off" : connected || (isLive && st && st.stage1) ? " on" : working ? " busy" : "");
    $("n-s2").className = "topo-node" + (!chain ? " off" : connected || (isLive && st && st.stage2) ? " on" : working && st && st.stage1 ? " busy" : "");
    $("n-net").className = "topo-node" + (connected ? " on" : "");
    $("f-1").className = "topo-link" + (connected ? " live" : working ? " live warn" : "");
    $("f-2").className = "topo-link" + (connected ? " live" : working && st && st.stage1 ? " live warn" : "");
    $("f-3").className = "topo-link" + (connected ? " live" : "");
    setT("t-you", t("you"));
    setT("t-net", lang === "fa" ? "وب" : "Web");
    setT("c-you", "TUN");
    setT("c-s1", isLive && st && st.tactic ? st.tactic : direct ? "—" : "Aether");
    const isIke = connected ? (st.ws_engine === "ikev2" || st.ws_proto === "ikev2") : (S && S.windscribe_protocol === "ikev2");
    setT("c-s2", isWs(mode) ? ((isIke ? "IKEv2 " : "WG ") + ((isLive && st && st.ws_port) || (isIke ? 4500 : (S && S.windscribe_port) || 443))) : chain ? ((isLive && st && st.region_connected ? (lang === "fa" ? faName(st.region_connected) : st.region_connected) : "Psiphon")) : "—");
    setT("c-net", connected && st.exit_country ? st.exit_country : "—");
    setT("topo-summary", t("mode_" + mode) + " · TUN");

    renderLiveLanes(st);

    const dash = "—";
    setT("s-ip", connected && st.exit_ip ? st.exit_ip : dash);
    $("btn-copy-ip").hidden = !(connected && st.exit_ip);
    const code = connected ? (st.exit_country || "").toUpperCase() : "";
    if (code !== flagCode) { flagCode = code; $("s-flag").replaceChildren(...(code.length === 2 ? [flagEl(code)] : [])); }
    setT("s-cc-t", code ? (lang === "fa" ? faName(code) : code) : dash);
    setT("s-up-t", connected ? fmtTime(st.uptime_s) : dash);
    setT("s-tactic", connected && st.tactic ? st.tactic : connected && st.ws_engine ? (isIke ? "IKEv2" : "WireGuard") : dash);
    setT("s-down", connected ? fmtRate(st.down_bps) : dash);
    setT("s-upl", connected ? fmtRate(st.up_bps) : dash);
    setT("s-rx", connected ? "Σ " + fmtBytes(st.rx_total) : "");
    setT("s-tx", connected ? "Σ " + fmtBytes(st.tx_total) : "");
    setT("s-ping", connected && st.ping_ms ? st.ping_ms.toFixed(0) + " ms / " + st.jitter_ms.toFixed(0) + " ms" : dash);
    const shim = $("shim");
    shim.hidden = !(connected && st.tun);
    if (!shim.hidden) { setT("sh-dns", st.dns_answered); setT("sh-ads", st.ads_blocked); setT("sh-quic", st.quic_rejected); }

    if (connected) {
      hist.down.push(st.down_bps); hist.up.push(st.up_bps);
      if (st.ping_ms > 0) hist.ping.push(st.ping_ms);
    } else {
      hist.down.length = 0; hist.up.length = 0; hist.ping.length = 0; pingMetaManual = "";
    }
    hist.down = hist.down.slice(-SPARK_N); hist.up = hist.up.slice(-SPARK_N); hist.ping = hist.ping.slice(-SPARK_N);
    drawSpark("sp-down", hist.down); drawSpark("sp-up", hist.up); drawSpark("sp-ping", hist.ping, 80);
    if (pingMetaManual) setT("s-ping-meta", pingMetaManual);
    else if (hist.ping.length) {
      const avg = hist.ping.reduce((a, b) => a + b, 0) / hist.ping.length, best = Math.min(...hist.ping);
      setT("s-ping-meta", t("ping_meta").replace("{a}", avg.toFixed(0)).replace("{b}", best.toFixed(0)).replace("{l}", "0"));
    } else setT("s-ping-meta", dash);
  }

  function renderDns() {
    const cur = (S.dns_servers || []).join(",");
    const known = ["", "1.1.1.1,1.0.0.1", "8.8.8.8,8.8.4.4", "9.9.9.9,149.112.112.112", "94.140.14.14,94.140.15.15"].includes(cur);
    const val = known ? cur : "custom";
    setSeg("dns-seg", val);
    $("dns-custom").hidden = val !== "custom";
    if (val === "custom") setIfIdle("dns-custom", cur);
  }

  function renderAll() {
    if (!S) return;
    setSeg("seg-mode", S.mode);
    $("sw-ai").checked = !!S.ai_mode;
    $("sw-ai-2").checked = !!S.ai_mode;
    setT("ai-desc", t(S.ai_mode ? "ai_state_on" : "ai_desc"));
    renderSmartNote();
    $("sw-iran").checked = !!S.bypass_iran;
    window.SepehrExtras.render();
    $("sw-daily").checked = !!S.route_aether_defaults;
    $("sw-ads").checked = !!S.block_ads;
    $("sw-lan").checked = !!S.lan_share;
    setIfIdle("in-lan-password", S.lan_password || "");
    $("sw-reconn").checked = !!S.auto_reconnect;
    $("sw-race").checked = S.race !== false;
    $("sw-frag").checked = !!S.fragment;
    setIfIdle("in-bridge-port", S.bridge_port || 10808);
    renderDns();
    renderChip();
    renderRegions();
    renderUnifiedRules();
    renderApps();
    renderWsAccount();
    refreshLan();
    updateBanner();
  }

  async function runQuickPing() {
    const b = $("btn-quick-ping"); b.disabled = true; setT("btn-quick-ping-t", t("ping_testing"));
    try {
      const r = await invoke("quick_ping_test");
      if (Array.isArray(r.samples) && r.samples.length) { r.samples.forEach((v) => hist.ping.push(v)); hist.ping = hist.ping.slice(-SPARK_N); drawSpark("sp-ping", hist.ping, 80); }
      if (r.avg_ms != null) {
        const j = (r.jitter_ms || 0).toFixed(0), a = r.avg_ms.toFixed(0), b0 = (r.best_ms != null ? r.best_ms : r.avg_ms).toFixed(0), l = Math.round(r.loss_pct || 0);
        pingMetaManual = t("ping_meta").replace("{a}", a).replace("{b}", b0).replace("{l}", l);
        setT("s-ping", a + " ms / " + j + " ms"); setT("s-ping-meta", pingMetaManual);
      } else { pingMetaManual = t("ping_none"); setT("s-ping-meta", pingMetaManual); }
    } catch (e) { toast(String(e), true); }
    setT("btn-quick-ping-t", t("ping_quick")); b.disabled = false;
  }

  async function runRouteTest(override) {
    const inp = $("rt-in"), d = normDomain(override != null ? override : inp.value);
    if (!validLaneDomain(d)) { inp.classList.add("bad"); return toast(t("rt_bad"), true); }
    inp.value = d; inp.classList.remove("bad");
    if (saveTimer) await flushSave(true);
    try {
      const res = await invoke("test_domain_route", { domain: d });
      $("rt-out").hidden = false;
      setT("rt-host", res.domain);
      const b = $("rt-lane"); b.className = "lane-badge " + res.lane;
      b.textContent = res.lane === "block" ? t("rt_block") : t("lane_" + res.lane);
      setT("rt-why", t("rt_rule_" + res.rule));
    } catch (e) { toast(String(e), true); }
  }

  async function runDiag() {
    const btn = $("btn-diag"); btn.disabled = true;
    $("diag-out").replaceChildren(el("div", { class: "empty", text: t("running") }));
    try {
      const rep = await invoke("run_diagnostics"); lastReport = rep;
      const bad = (rep.checks || []).filter((c) => !c.ok).length;
      const items = [el("div", { class: "sum " + (bad ? "bad" : "ok"), text: bad ? t("some_fail") + " (" + bad + ")" : t("all_ok") })];
      (rep.checks || []).forEach((c) => items.push(el("div", { class: "chk " + (c.ok ? "ok" : "bad") },
        icon(c.ok ? "check" : "x"), el("div", { class: "tx" }, el("b", { text: c.name }), el("small", { dir: "ltr", text: c.detail })))));
      $("diag-out").replaceChildren(...items);
    } catch (e) { $("diag-out").replaceChildren(el("div", { class: "empty", text: String(e) })); }
    btn.disabled = false;
  }

  const LV = { I: "INFO", W: "WARN", E: "ERROR", D: "DEBUG" };
  function renderLogs() {
    const q = $("log-search").value.trim().toLowerCase(), box = $("log");
    const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 24;
    const rows = [];
    for (const line of logLines) {
      const m = /^(\d\d:\d\d:\d\d) ([IWED]) (.*)$/.exec(line), lv = m ? m[2] : "I";
      if (logLevel !== "ALL" && lv !== logLevel) continue;
      if (q && !line.toLowerCase().includes(q)) continue;
      rows.push(el("div", { class: "ln " + lv }, el("span", { class: "lv", text: LV[lv] }), " ", m ? m[1] + " " + m[3] : line));
    }
    box.replaceChildren(...rows);
    if (atEnd) box.scrollTop = box.scrollHeight;
  }

  async function refreshLogs() {
    try { logLines = await invoke("logs", { limit: 300 }); renderLogs(); } catch (_) {}
  }

  function showRoutingSub(sub) {
    routingSub = sub === "rules" || sub === "apps" ? sub : "smart";
    document.querySelectorAll("#routing-subtabs button").forEach((b) => {
      b.classList.toggle("on", b.dataset.rsub === routingSub);
    });
    ["smart", "rules", "apps"].forEach((k) => {
      const p = $("rpanel-" + k);
      if (p) p.classList.toggle("active", k === routingSub);
    });
    $("scroller").scrollTop = 0;
    if (routingSub === "apps") loadInstalledApps();
  }

  function showTab(name) {
    tab = name;
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
    $("scroller").scrollTop = 0;
    if (name === "regions" && S && isWs(S.mode) && ws.logged_in && !wsInv) loadWsLocations(false);
    if (name === "routing" && routingSub === "apps") loadInstalledApps();
    if (name === "settings") syncPerms();
    if (name === "diag") refreshLogs();
  }

  async function poll() {
    try {
      last = await invoke("status");
      if (last.phase === "connected" && applied === null) applied = snapshot();
      if (last.phase === "idle") applied = null;
      renderStatus(last);
      if (busy && (last.phase !== "idle" || (busySince && Date.now() - busySince > 4000))) busy = false;
      $("btn-connect").disabled = busy && last.phase === "idle";
    } catch (_) {}
  }

  async function doConnect() {
    if (busy) return;
    if (isWs(S.mode) && !ws.logged_in) { showTab("settings"); return toast(t("ws_need_login"), true); }
    busy = true; busySince = Date.now(); $("btn-connect").disabled = true; applied = snapshot();
    clearTimeout(saveTimer); saveTimer = 0;
    try { await invoke("connect", { settings: S }); }
    catch (e) { busy = false; busySince = 0; applied = null; toast(String(e), true); }
    $("btn-connect").disabled = false;
    await poll();
  }

  async function doDisconnect() {
    if (busy) return;
    busy = true; busySince = Date.now(); $("btn-connect").disabled = true;
    try { await invoke("disconnect"); } catch (e) { toast(String(e), true); }
    finally { busy = false; busySince = 0; $("btn-connect").disabled = false; }
    applied = null; await poll();
  }

  async function requestNotifPerm() {
    if (notifBusy) return;
    notifBusy = true;
    $("btn-grant-notif").disabled = true;
    $("btn-req-notif-2").disabled = true;
    try { await invoke("request_notif_perm"); }
    catch (_) {}
    finally {
      notifBusy = false;
      $("btn-grant-notif").disabled = false;
      $("btn-req-notif-2").disabled = false;
      await syncPerms();
    }
  }

  window.__onAndroidResume = () => {
    syncPerms();
    poll();
  };

  window.__onAndroidBack = () => {
    if (wsCaptcha) { wsHideCaptcha(); invoke(wsFlow === "signup" ? "ws_signup_cancel" : "ws_login_cancel").catch(() => {}); return true; }
    if (tab === "routing" && routingSub !== "smart") { showRoutingSub("smart"); return true; }
    if (tab !== "home") { showTab("home"); return true; }
    return false;
  };

  function buildReport() {
    const lines = ["Sepehr " + ($("ver").textContent || "") + " report"];
    if (last) lines.push(`phase=${last.phase} mode=${last.mode} exit=${last.exit_country || "-"}`);
    if (lastReport && Array.isArray(lastReport.checks)) lastReport.checks.forEach((c) => lines.push(`[${c.ok ? "OK" : "BAD"}] ${c.name}: ${c.detail}`));
    lines.push("--- log ---", ...logLines);
    return lines.join("\n");
  }

  async function doRestartVpn() {
    if (busy) return;
    busy = true; busySince = Date.now();
    $("banner-btn").disabled = true;
    $("btn-connect").disabled = true;
    try {
      if (saveTimer) await flushSave(true);
      await invoke("restart_vpn");
      applied = snapshot();
      updateBanner();
    } catch (e) {
      toast(String(e), true);
    } finally {
      busy = false; busySince = 0;
      $("banner-btn").disabled = false;
      $("btn-connect").disabled = false;
      await poll();
    }
  }

  async function checkForUpdates() {
    const btn = $("btn-check-update");
    btn.disabled = true;
    setT("btn-check-update", t("upd_checking"));
    try {
      const info = await invoke("check_update");
      lastUpdateInfo = info;
      $("upd-box").hidden = false;
      if (info.newer) {
        setT("upd-msg", t("upd_new").replace("{v}", info.latest || ""));
        $("btn-upd-open").hidden = !(info.download_url || info.release_url || info.html_url);
        $("btn-upd-release").hidden = !(info.release_url || info.html_url) || (info.download_url === (info.release_url || info.html_url));
        const notes = (info.notes || "").trim();
        $("upd-notes").hidden = !notes;
        setT("upd-notes", notes);
      } else {
        setT("upd-msg", t("upd_uptodate").replace("{v}", info.current || ""));
        $("btn-upd-open").hidden = true;
        $("btn-upd-release").hidden = !(info.release_url || info.html_url);
        $("upd-notes").hidden = true;
      }
    } catch (e) {
      toast(String(e), true);
    } finally {
      setT("btn-check-update", t("upd_check"));
      btn.disabled = false;
    }
  }

  async function switchMode(m) {
    if (!S) return;
    const live = last && ["connecting", "connected", "reconnecting"].includes(last.phase);
    if (live) {
      if (isWs(m) && !ws.logged_in) {
        setSeg("seg-mode", S.mode);
        showTab("settings");
        return toast(t("ws_need_login"), true);
      }
      try {
        await invoke("set_mode_live", { mode: m });
        S.mode = m;
        if (applied) { const a = JSON.parse(applied); a[0] = m; applied = JSON.stringify(a); }
        setSeg("seg-mode", m); renderChip(); renderRegions(); renderWsAccount(); renderLiveLanes(last); renderSmartNote();
        persist();
      } catch (e) {
        setSeg("seg-mode", S.mode);
        toast(String(e), true);
      }
      return;
    }
    S.mode = m;
    setSeg("seg-mode", m); renderChip(); renderRegions(); renderWsAccount(); renderLiveLanes(last); renderSmartNote();
    persist();
  }

  function wireEvents() {
    document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    $("routing-subtabs").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-rsub]"); if (!b) return;
      showRoutingSub(b.dataset.rsub);
    });
    $("seg-theme").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b || !S) return;
      S.theme = b.dataset.v === "light" ? "light" : "dark";
      applyTheme(S.theme); persist();
    });
    $("seg-lang").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b || !S) return;
      lang = b.dataset.v === "en" ? "en" : "fa";
      applyLang(); persist();
    });
    $("btn-connect").addEventListener("click", () => {
      const on = last && last.phase !== "idle" && last.phase !== "error";
      on ? doDisconnect() : doConnect();
    });
    $("banner-btn").addEventListener("click", doRestartVpn);
    $("btn-quick-theme").addEventListener("click", () => {
      S.theme = S.theme === "light" ? "dark" : "light";
      applyTheme(S.theme); persist();
    });
    $("btn-quick-lang").addEventListener("click", () => { lang = lang === "fa" ? "en" : "fa"; applyLang(); persist(); });
    $("btn-grant-notif").addEventListener("click", requestNotifPerm);
    $("btn-req-notif-2").addEventListener("click", requestNotifPerm);
    $("btn-req-vpn-2").addEventListener("click", async () => {
      const b = $("btn-req-vpn-2"); b.disabled = true;
      try { await invoke("request_vpn_perm"); } catch (_) {}
      finally { b.disabled = false; await syncPerms(); }
    });
    $("btn-open-vpn-settings").addEventListener("click", () => invoke("open_vpn_settings").catch((e) => toast(String(e), true)));
    $("btn-sys-warn").addEventListener("click", () => invoke("open_vpn_settings").catch((e) => toast(String(e), true)));
    $("btn-open-battery").addEventListener("click", () => invoke("open_battery_settings").catch((e) => toast(String(e), true)));
    $("btn-copy-ip").addEventListener("click", () => copyText($("s-ip").textContent));
    $("btn-quick-ping").addEventListener("click", runQuickPing);
    $("chip-region").addEventListener("click", () => showTab("regions"));
    $("btn-rotate").addEventListener("click", async () => {
      const b = $("btn-rotate");
      if (b.disabled || Date.now() < rotateCooldownUntil) return;
      b.disabled = true;
      rotateCooldownUntil = Date.now() + 2500;
      try { await invoke("rotate_server"); }
      catch (e) { rotateCooldownUntil = 0; toast(String(e), true); }
      finally { await poll(); }
    });

    $("seg-mode").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b || !S) return;
      switchMode(b.dataset.v);
    });
    $("ai-go-ws").addEventListener("click", () => switchMode("aether_windscribe"));
    $("ai-go-psi").addEventListener("click", () => switchMode("chain"));

    const toggleAi = (v) => { S.ai_mode = !!v; $("sw-ai").checked = S.ai_mode; $("sw-ai-2").checked = S.ai_mode; setT("ai-desc", t(S.ai_mode ? "ai_state_on" : "ai_desc")); renderSmartNote(); persist(); };
    $("sw-ai").addEventListener("change", (e) => toggleAi(e.target.checked));
    $("sw-ai-2").addEventListener("change", (e) => toggleAi(e.target.checked));
    window.SepehrExtras.init({ get: () => S, persist });
    $("sw-iran").addEventListener("change", (e) => { S.bypass_iran = e.target.checked; persist(); });
    $("sw-daily").addEventListener("change", (e) => { S.route_aether_defaults = e.target.checked; persist(); });
    $("sw-ads").addEventListener("change", (e) => { S.block_ads = e.target.checked; persist(); });
    $("sw-lan").addEventListener("change", (e) => { S.lan_share = e.target.checked; renderAll(); persist(); });
    $("in-lan-password").addEventListener("change", (e) => {
      const pw = e.target.value.trim();
      if (pw && pw.length < 6) return toast(t("lan_password_short"), true);
      S.lan_password = pw; persist();
    });
    $("sw-reconn").addEventListener("change", (e) => { S.auto_reconnect = e.target.checked; persist(); });
    $("sw-race").addEventListener("change", (e) => { S.race = e.target.checked; persist(); });
    $("sw-frag").addEventListener("change", (e) => { S.fragment = e.target.checked; persist(); });
    $("in-bridge-port").addEventListener("change", (e) => {
      const p = Number(e.target.value);
      if (!Number.isInteger(p) || p < 1024 || p > 65535) return toast(t("port_bad"), true);
      S.bridge_port = p; persist();
    });

    $("dns-seg").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b) return;
      const v = b.dataset.v; setSeg("dns-seg", v); $("dns-custom").hidden = v !== "custom";
      if (v !== "custom") { S.dns_servers = v ? v.split(",") : []; persist(); }
    });
    $("dns-custom").addEventListener("change", () => {
      const list = $("dns-custom").value.split(/[\s,;]+/).filter(Boolean);
      if (list.length && (!list.every(validIp) || list.some((x) => x.includes("/")))) return toast(t("dns_bad"), true);
      S.dns_servers = list.slice(0, 4); persist();
    });

    $("region-search").addEventListener("input", renderRegions);
    $("btn-fav-only").addEventListener("click", () => { favOnly = !favOnly; $("btn-fav-only").classList.toggle("on", favOnly); renderRegions(); });
    $("btn-ws-reload").addEventListener("click", () => loadWsLocations(true));

    $("rt-btn").addEventListener("click", () => runRouteTest());
    $("rt-in").addEventListener("keydown", (e) => { if (e.key === "Enter") runRouteTest(); });
    $("rt-chips").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-domain]"); if (!b) return;
      $("rt-in").value = b.dataset.domain;
      runRouteTest(b.dataset.domain);
    });

    $("rule-dest").addEventListener("click", (ev) => { const b = ev.target.closest("button[data-v]"); if (b) { ruleDest = b.dataset.v; setSeg("rule-dest", ruleDest); } });
    $("rule-filter").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-f]"); if (!b) return;
      ruleFilter = b.dataset.f;
      $("rule-filter").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
      renderUnifiedRules();
    });
    const addRule = () => {
      const r = applyUnifiedRule(S, $("rule-in").value, ruleDest);
      if (!r.ok) { if (!r.empty) toast(t(r.err), true); return; }
      $("rule-in").value = ""; persist(); renderUnifiedRules();
    };
    $("btn-add-rule").addEventListener("click", addRule);
    $("rule-in").addEventListener("keydown", (e) => { if (e.key === "Enter") addRule(); });

    $("split-bypass-mode").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b || !S) return;
      S.split_bypass_mode = b.dataset.v === "include" ? "include" : "exclude";
      renderApps(); persist();
    });
    $("apps-presets").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-preset]"); if (!b) return;
      applyAppPreset(b.dataset.preset);
    });
    $("app-search").addEventListener("input", renderApps);
    $("chk-apps-sys").addEventListener("change", renderApps);
    $("chk-apps-sel").addEventListener("change", renderApps);
    $("btn-apps-refresh").addEventListener("click", () => loadInstalledApps(true));
    $("btn-apps-clear").addEventListener("click", () => { S.split_bypass_packages = []; persist(); renderApps(); });

    // Windscribe actions
    $("btn-ws-login").addEventListener("click", async () => {
      const u = $("ws-user").value.trim(), p = $("ws-pass").value;
      if (!u || !p) return toast(t("ws_fill"), true);
      const via = $("ws-via-aether").checked;
      if (via && !(last && last.phase === "connected" && last.stage1 && last.mode !== "windscribe")) return toast(t("ws_via_need"), true);
      wsFlow = "login"; $("btn-ws-login").disabled = true;
      try { wsLoginResult(await invoke("ws_login", { username: u, password: p, code: $("ws-2fa").value.trim(), via_aether: via })); }
      catch (e) { toast(String(e), true); }
      $("btn-ws-login").disabled = false;
    });
    $("btn-ws-hash").addEventListener("click", async () => {
      const h = $("ws-hash").value.trim(); if (!h) return toast(t("wsh_fill"), true);
      const via = $("ws-via-aether").checked;
      if (via && !(last && last.phase === "connected" && last.stage1 && last.mode !== "windscribe")) return toast(t("ws_via_need"), true);
      wsFlow = "login"; $("btn-ws-hash").disabled = true;
      try { wsLoginResult(await invoke("ws_login_hash", { hash: h, via_aether: via })); }
      catch (e) { toast(String(e), true); }
      $("btn-ws-hash").disabled = false;
    });
    $("btn-ws-signup").addEventListener("click", async () => {
      const via = $("ws-via-aether").checked;
      if (via && !(last && last.phase === "connected" && last.stage1 && last.mode !== "windscribe")) return toast(t("ws_via_need"), true);
      wsFlow = "signup"; $("btn-ws-signup").disabled = true;
      try { wsLoginResult(await invoke("ws_signup", { via_aether: via })); }
      catch (e) { toast(String(e), true); }
      $("btn-ws-signup").disabled = false;
    });
    $("btn-ws-refresh").addEventListener("click", async () => {
      try { ws = await invoke("ws_status", { refresh: true }); renderWsAccount(); renderChip(); } catch (e) { toast(String(e), true); }
    });
    $("btn-ws-logout").addEventListener("click", async () => {
      try { ws = await invoke("ws_logout"); wsInv = null; toast(t("ws_logged_out")); renderChip(); wsLoadAccounts(); } catch (e) { toast(String(e), true); }
    });
    $("btn-wsa-add").addEventListener("click", () => { wsAdding = true; renderWsAccount(); });
    $("btn-wsa-cancel").addEventListener("click", () => { wsAdding = false; renderWsAccount(); });
    $("btn-wsa-refresh").addEventListener("click", async () => {
      const b = $("btn-wsa-refresh");
      b.disabled = true;
      try {
        const r = await invoke("ws_accounts_refresh");
        wsAccts = r.accounts || [];
        if (r.account) ws = r.account;
        renderWsAccount();
        renderChip();
        if (r.failed) toast(t("wsa_refresh_failed").replace("{n}", String(r.failed)), true);
      } catch (e) { toast(String(e), true); }
      b.disabled = false;
    });
    $("ws-autoswitch").addEventListener("change", (e) => { S.windscribe_auto_switch = e.target.checked; persist(); });
    $("ws-clean-path").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b) return;
      S.windscribe_direct_clean = b.dataset.v === "direct"; renderWsAccount(); persist();
    });
    $("ws-proto").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b) return;
      S.windscribe_protocol = b.dataset.v; renderWsAccount(); persist();
    });
    $("ws-port").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-v]"); if (!b) return;
      S.windscribe_port = Number(b.dataset.v); renderWsAccount(); persist();
    });
    $("ws-dns").addEventListener("change", (e) => {
      const v = e.target.value.trim();
      if (v && (!validIp(v) || v.includes("/"))) { e.target.classList.add("bad"); return toast(t("dns_bad"), true); }
      e.target.classList.remove("bad");
      if (v === "198.18.0.2") toast(t("ws_dns_warn_virt"), "info");
      S.windscribe_dns = v; persist();
    });
    $("in-ws-api-domains").addEventListener("change", (e) => {
      const raw = e.target.value.split(/[\s,;]+/).filter(Boolean);
      const clean = raw.map(normDomain);
      if (clean.some((d) => !validLaneDomain(d))) { e.target.classList.add("bad"); return toast(t("ws_api_domains_bad"), true); }
      e.target.classList.remove("bad");
      S.windscribe_api_domains = [...new Set(clean)].slice(0, 16);
      e.target.value = S.windscribe_api_domains.join(", ");
      persist();
    });

    $("btn-ws-captcha-ok").addEventListener("click", () => {
      const a = $("ws-captcha-answer").value.replace(/\s+/g, "");
      if (!a) return toast(t("ws_captcha_fill"), true);
      wsCaptchaSend(a, null);
    });
    $("btn-ws-captcha-new").addEventListener("click", async () => {
      try { wsLoginResult(await invoke(wsFlow === "signup" ? "ws_signup_captcha_new" : "ws_login_captcha_new")); }
      catch (e) { toast(String(e), true); wsHideCaptcha(); }
    });
    $("btn-ws-captcha-cancel").addEventListener("click", () => {
      wsHideCaptcha(); invoke(wsFlow === "signup" ? "ws_signup_cancel" : "ws_login_cancel").catch(() => {});
    });
    $("btn-ws-created-copy").addEventListener("click", () => {
      if (wsCreated) copyText(`Username: ${wsCreated.username}\nPassword: ${wsCreated.password}\nHash: ${wsCreated.hash}`);
    });
    $("btn-ws-created-close").addEventListener("click", () => { wsCreated = null; renderWsAccount(); });

    // Slider CAPTCHA touch/pointer wiring (require real drag >= 12px so taps never auto-submit)
    const box = $("ws-cs");
    const pos = (e) => { const r = box.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    const down = (e) => {
      if (!csDrag || csDrag.down) return;
      csDrag.down = true; csDrag.moved = false; csDrag.startX = pos(e)[0];
      csDrag.x0 = csDrag.startX - csDrag.left; csDrag.trail = { x: [], y: [] };
      e.currentTarget.setPointerCapture(e.pointerId); e.preventDefault();
    };
    const move = (e) => {
      if (!csDrag || !csDrag.down) return;
      const [x, y] = pos(e), tr = csDrag.trail, n = tr.x.length;
      if (Math.abs(x - csDrag.startX) > 4) csDrag.moved = true;
      wsSliderMove(Math.max(0, Math.min(CS_W - CS_KNOB, x - csDrag.x0)));
      if (!n || Math.abs(tr.x[n - 1] - x) > 0.49 || Math.abs(tr.y[n - 1] - y) > 0.49) {
        tr.x.push(x); tr.y.push(y); if (tr.x.length > 50) { tr.x.shift(); tr.y.shift(); }
      }
    };
    const up = () => {
      if (!csDrag || !csDrag.down) return;
      csDrag.down = false;
      if (csDrag.moved && csDrag.left >= 12) wsCaptchaSend(String(Math.round(csDrag.left / csDrag.k)), csDrag.trail);
      else wsSliderReset();
    };
    ["ws-cs-knob", "ws-cs-piece"].forEach((id) => {
      const e = $(id);
      e.addEventListener("pointerdown", down); e.addEventListener("pointermove", move);
      e.addEventListener("pointerup", up); e.addEventListener("pointercancel", up);
    });

    const resetAction = async (kind, warp) => {
      const btn = $(kind === "warp" ? "btn-reset-warp" : "btn-reset-mem");
      if (resetConfirm !== kind) {
        resetConfirm = kind;
        setT(btn.id, t("mem_confirm"));
        btn.classList.add("danger");
        clearTimeout(resetConfirmTimer);
        resetConfirmTimer = setTimeout(() => {
          resetConfirm = "";
          setT("btn-reset-mem", t("reset_mem"));
          setT("btn-reset-warp", t("reset_warp"));
          $("btn-reset-mem").classList.remove("danger");
          $("btn-reset-warp").classList.remove("danger");
        }, 4000);
        return;
      }
      clearTimeout(resetConfirmTimer); resetConfirm = "";
      setT("btn-reset-mem", t("reset_mem")); setT("btn-reset-warp", t("reset_warp"));
      $("btn-reset-mem").classList.remove("danger"); $("btn-reset-warp").classList.remove("danger");
      try { await invoke("reset_memory", { warp }); toast(t(warp ? "mem_warp_reset_ok" : "mem_reset_ok")); }
      catch (e) { toast(String(e), true); }
    };
    $("btn-reset-mem").addEventListener("click", () => resetAction("mem", false));
    $("btn-reset-warp").addEventListener("click", () => resetAction("warp", true));

    $("btn-check-update").addEventListener("click", checkForUpdates);
    $("btn-upd-open").addEventListener("click", () => {
      const url = lastUpdateInfo && (lastUpdateInfo.download_url || lastUpdateInfo.release_url || lastUpdateInfo.html_url);
      if (url) invoke("open_url", { url }).catch((e) => toast(String(e), true));
    });
    $("btn-upd-release").addEventListener("click", () => {
      const url = lastUpdateInfo && (lastUpdateInfo.release_url || lastUpdateInfo.html_url);
      if (url) invoke("open_url", { url }).catch((e) => toast(String(e), true));
    });

    $("btn-diag").addEventListener("click", runDiag);
    $("btn-log-refresh").addEventListener("click", refreshLogs);
    $("log-search").addEventListener("input", renderLogs);
    $("log-levels").addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-lv]"); if (!b) return;
      logLevel = b.dataset.lv;
      $("log-levels").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
      renderLogs();
    });
    $("btn-copy-rep").addEventListener("click", () => copyText(buildReport()));
    $("btn-share-rep").addEventListener("click", () => {
      invoke("share_text", { title: "Sepehr Report", text: buildReport() }).catch((e) => toast(String(e), true));
    });
  }

  async function init() {
    wireEvents();
    try {
      const boot = await invoke("bootstrap");
    if (boot.settings && !Array.isArray(boot.settings.windscribe_api_domains)) boot.settings.windscribe_api_domains = [];
    if (boot.settings && boot.settings.split_bypass_mode !== "include") boot.settings.split_bypass_mode = "exclude";
      S = boot.settings;
      regions = boot.regions || [];
      ws = boot.windscribe || { logged_in: false };
      if (boot.version) setT("ver", boot.version + " · Android");
      lang = S.lang === "en" ? "en" : "fa";
      applyTheme(S.theme || "dark");
      applyLang();
      wsLoadAccounts();
      if (ws.logged_in) loadWsLocations(false);
    } catch (e) { toast(String(e), true); }
    syncPerms();
    poll();
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        syncPerms();
        poll();
        if (tab === "diag") refreshLogs();
      }
    });
    setInterval(() => { if (!document.hidden) poll(); }, 1000);
    setInterval(() => { if (!document.hidden && tab === "diag") refreshLogs(); }, 2500);
  }

  if (window.__SEPEHR_TEST__) {
    window.__SEPEHR_TEST__.api = {
      setLang: (l) => { lang = l; },
      msgFa,
      isInfoNotice,
      norm,
      normDomain,
      validLaneDomain,
      validIp,
      applyUnifiedRule,
      wsEngineLabel,
    };
    return;
  }

  init();
})();

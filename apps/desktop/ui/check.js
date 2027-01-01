// UI checks run in CI (`node apps/desktop/ui/check.js`): no browser needed.
const fs = require("fs");
const path = require("path");
const dir = __dirname;
global.window = {};
require(path.join(dir, "i18n.js"));
const html = fs.readFileSync(path.join(dir, "index.html"), "utf8");
const js = fs.readFileSync(path.join(dir, "app.js"), "utf8");
const css = fs.readFileSync(path.join(dir, "style.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
let bad = 0;
const fail = (m) => { console.error("FAIL: " + m); bad++; };

const fa = Object.keys(window.I18N.fa), en = Object.keys(window.I18N.en);
fa.filter((k) => !en.includes(k)).forEach((k) => fail("i18n key missing in en: " + k));
en.filter((k) => !fa.includes(k)).forEach((k) => fail("i18n key missing in fa: " + k));
for (const m of html.matchAll(/data-i18n(?:-ph|-title)?="([^"]+)"/g)) if (!fa.includes(m[1])) fail("index.html uses unknown i18n key " + m[1]);
const ids = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
const dynamicIds = ["btn-upd-install"]; // created at run time
for (const m of js.matchAll(/\$\("([^"]+)"\)/g)) if (!ids.has(m[1]) && !dynamicIds.includes(m[1])) fail("app.js uses missing element #" + m[1]);
for (const m of js.matchAll(/\bt\("([a-z0-9_]+)"\)/g)) if (!fa.includes(m[1])) fail("app.js uses unknown i18n key " + m[1]);

// product rules
if (window.FA_COUNTRIES.IL !== "فلسطین اشغالی") fail("IL must be shown as «فلسطین اشغالی»");
if (!/FA_COUNTRIES/.test(js)) fail("app.js must use FA_COUNTRIES");
if (Object.keys(window.FA_COUNTRIES).length < 55) fail("FA_COUNTRIES incomplete");

// v0.4.0: exactly four connection modes, the Windscribe account card and location list
const segModeBlock = html.slice(html.indexOf('id="seg-mode"'), html.indexOf("</div>", html.indexOf('id="seg-mode"')));
const modeBtns = [...segModeBlock.matchAll(/data-v="([a-z_]+)"/g)].map((m) => m[1]);
if (JSON.stringify(modeBtns) !== JSON.stringify(["aether", "chain", "windscribe", "aether_windscribe"])) fail("seg-mode must offer exactly the four modes, got " + modeBtns);
for (const id of ["ws-card", "ws-user", "ws-pass", "ws-2fa", "ws-via", "btn-ws-login", "btn-ws-logout", "btn-ws-refresh", "ws-bar", "ws-plan", "ws-usage", "ws-port", "ws-list", "ws-fav-list", "ws-quick-slot"]) if (!ids.has(id)) fail("index.html lacks #" + id);
if (!/wsCountry/.test(js) || !/faName\(\(loc\.cc/.test(js)) fail("Windscribe locations must use FA_COUNTRIES (IL = «فلسطین اشغالی»)");
if (!/invoke\("ws_login"/.test(js) || !/need_2fa/.test(js)) fail("the login form must support the 2FA step");
if (!/layoutChain/.test(js)) fail("the chain topology must adapt to the direct Windscribe mode");
for (const k of ["mode_windscribe", "mode_aether_windscribe", "ws_via_aether", "ws_unlimited"]) if (!fa.includes(k)) fail("missing i18n key " + k);
// Desktop targets Linux & Windows with the shared Lapis & Turquoise UI
if (/darwin|macos/i.test(js)) fail("no macOS code in the desktop UI");

// v0.4.0+: `hidden` must always win over class display rules
if (!/\[hidden\]\s*\{\s*display\s*:\s*none\s*!important/.test(css)) fail("style.css needs [hidden] { display: none !important; }");
for (const k of ["UDP carrier silent", "2FA", "CAPTCHA", "API error 500: Missing client authentication", "API error 1337"]) if (!js.includes(k)) fail("msgFa lacks a translation for: " + k);

// v0.4.2: the Windscribe CAPTCHA is solved inside the app (text digits and slider fallback)
for (const id of ["ws-captcha", "ws-captcha-art", "ws-captcha-answer", "ws-captcha-2fa", "btn-ws-captcha-ok", "btn-ws-captcha-new", "btn-ws-captcha-cancel", "ws-cs", "ws-cs-bg", "ws-cs-piece", "ws-cs-knob"]) if (!ids.has(id)) fail("index.html lacks #" + id);
for (const c of ["ws_login_captcha", "ws_login_captcha_new", "ws_login_cancel"]) if (!js.includes('"' + c + '"')) fail("app.js must call " + c);
for (const k of ["ws_captcha_hint", "ws_captcha_slide", "ws_captcha_ph", "ws_captcha_ok", "ws_captcha_new", "ws_captcha_cancel", "ws_captcha_wrong"]) if (!fa.includes(k)) fail("missing i18n key " + k);
if (!/r\.captcha/.test(js)) fail("the login result handler must show a CAPTCHA");

// GPU / CPU & WebKitGTK UX guards
if (/backdrop-filter/.test(css)) fail("style.css must not use backdrop-filter");
if (/drop-shadow\(/.test(css)) fail("style.css must not use drop-shadow()");
if (/background-attachment\s*:\s*fixed/.test(css)) fail("style.css must not use background-attachment: fixed");
if (/stroke-dashoffset/.test(css)) fail("style.css must not animate stroke-dashoffset");
if (/breathe/.test(css)) fail("no infinite breathe animation");
if (!/visibilitychange/.test(js)) fail("app.js must stop its timers when hidden");
if (!/flagCode/.test(js)) fail("the flag must only be rebuilt when the country changes");

// v0.9.0: WebKitGTK native <select> ban + user-select lock + Bento Cockpit controls
if (/<select\b/i.test(html)) fail("native <select> is forbidden on Linux WebKitGTK (use segmented pills or custom dropdown)");
if (!/-webkit-user-select\s*:\s*none/.test(css) || !/user-select\s*:\s*none/.test(css)) fail("style.css must disable accidental text selection with user-select: none and -webkit-user-select: none");
if (!/-webkit-user-select\s*:\s*text/.test(css) || !/user-select\s*:\s*text/.test(css)) fail("style.css must re-enable user-select: text on inputs, logs, env, and copyable IPs");
for (const id of ["hero-cockpit", "btn-connect", "btn-connect-label", "chain-topo", "dns-dd", "dns-dd-btn", "dns-dd-menu"]) if (!ids.has(id)) fail("index.html lacks v0.9.0 element #" + id);

// forbidden features
for (const w of [/\btor\b/i, /xray|v2ray/i, /preset/i, /autostart|auto-start/i]) {
  if (w.test(js) || w.test(html)) fail("forbidden feature mentioned in the UI: " + w);
}

// v0.5.0: several accounts, hashed login / sign-up, segmented protocol picker
for (const id of ["ws-accounts-box", "ws-accounts", "btn-wsa-add", "btn-wsa-refresh", "btn-wsa-cancel", "ws-autoswitch", "ws-hash", "btn-ws-hash-login", "btn-ws-signup", "ws-created", "ws-created-user", "ws-created-pass", "ws-created-hash", "btn-ws-created-copy", "btn-ws-created-close", "ws-proto", "ws-proto-hint"]) if (!ids.has(id)) fail("index.html lacks #" + id);
for (const c of ["ws_accounts", "ws_accounts_refresh", "ws_account_use", "ws_account_remove", "ws_account_reveal", "ws_login_hash", "ws_signup", "ws_signup_captcha", "ws_signup_captcha_new", "ws_signup_cancel"]) if (!js.includes('"' + c + '"')) fail("app.js must call " + c);
if (!/windscribe_protocol/.test(js) || !/windscribe_auto_switch/.test(js)) fail("the protocol and auto-switch settings must be wired");
const wsProtoBlock = html.slice(html.indexOf('id="ws-proto"'), html.indexOf("</div>", html.indexOf('id="ws-proto"')));
for (const v of ["auto", "wireguard", "ikev2"]) if (!new RegExp('data-v="' + v + '"').test(wsProtoBlock)) fail("protocol picker lacks segmented option " + v);
for (const k of ["wsa_title", "wsa_auto", "wsh_login", "wsh_signup", "wsh_created_note", "wsp_title", "wsp_ike_missing"]) if (!fa.includes(k)) fail("missing i18n key " + k);
for (const s of ["IKEv2 needs strongSwan", "Windscribe account switched automatically", "IKEv2 cannot run through Aether", "swanctl could not register the IKEv2 connection", "strongSwan is unavailable: charon lacks", "IKEv2 did not connect", "only creates accounts from its official apps"]) if (!js.includes(s)) fail("msgFa lacks a translation for: " + s);
if (/\.innerHTML\s*=/.test(js)) fail("account data must reach the page through textContent only");

// v0.5.6: live updater (steps, bar, MB, MB/s, errors that never lock the UI) and one-click IKEv2 install
for (const id of ["upd-progress", "upd-steps", "upd-bar", "upd-bar-i", "upd-stats", "upd-err", "btn-upd-restart", "ike-box", "ike-msg", "btn-ike-install"]) if (!ids.has(id)) fail("index.html lacks #" + id);
const stages = [...html.matchAll(/<li data-st="([a-z]+)"/g)].map((m) => m[1]);
if (JSON.stringify(stages) !== JSON.stringify(["checking", "downloading", "verifying", "installing", "ready"])) fail("the update steps must be check, download, verify, install, ready; got " + stages);
for (const c of ["install_update", "restart_app", "install_ike_prereqs"]) if (!js.includes('"' + c + '"')) fail("app.js must call " + c);
for (const e of ["update-progress", "ike-install"]) if (!js.includes('"' + e + '"')) fail("app.js must listen to " + e);
if (!/speed_bps/.test(js) || !/MB\/s/.test(js) || !/ev\.downloaded/.test(js)) fail("the progress line needs percent, downloaded/total MB and MB/s");
if (!/updLock\(false\)/.test(js) || !/stage: "error"/.test(js)) fail("an update error must unlock the UI");
for (const k of ["upd_st_checking", "upd_st_downloading", "upd_st_verifying", "upd_st_installing", "upd_st_ready", "upd_restart", "ike_title", "ike_install", "ike_installing", "ike_msg_ready", "ike_failed", "wsp_ike_missing_btn"]) if (!fa.includes(k)) fail("missing i18n key " + k);
for (const s of ["SHA-256 mismatch", "cannot reach GitHub", "download stalled", "update rejected", "installation failed", "no supported package manager"]) if (!js.includes(s)) fail("msgFa lacks a translation for: " + s);
if (!/ike\.can_install/.test(js) || !/ike\.manager/.test(js)) fail("the IKEv2 box must use the readiness the backend reports");

// v0.6.0–v0.9.0: AI Mode, unified 5-tab navigation, unified Routing tab (Smart Routing + Split Tunneling)
const tabNames = [...html.matchAll(/<button[^>]*data-tab="([a-z]+)"/g)].map((m) => m[1]);
if (JSON.stringify(tabNames) !== JSON.stringify(["home", "regions", "routing", "settings", "diag"])) fail("nav tabs must be home, regions, routing, settings, diag; got " + tabNames);
for (const tabName of tabNames) if (!ids.has("view-" + tabName)) fail("index.html lacks #view-" + tabName);

for (const id of [
  "ai-card", "ai-home", "ai-state", "ai-note", "ai-note-t", "ai-go-ws", "ai-go-psi", "lane-stats",
  "smart-card", "smart-toggles", "smart-note", "row-ws-clean-path", "ws-clean-path",
  "rules-card", "rule-dest", "rule-in", "rule-add", "rule-hint", "rule-filter", "rules-list",
]) if (!ids.has(id)) fail("index.html lacks #" + id);

const ruleDestBlock = html.slice(html.indexOf('id="rule-dest"'), html.indexOf("</div>", html.indexOf('id="rule-dest"')));
const destBtns = [...ruleDestBlock.matchAll(/<button[^>]*data-dest="([a-z]+)"/g)].map((m) => m[1]);
if (JSON.stringify(destBtns) !== JSON.stringify(["direct", "aether", "clean", "block"])) fail("rule-dest must offer direct, aether, clean, block; got " + destBtns);

for (const k of ["tab_routing", "ai_title", "ai_desc", "ai_state_on", "smart_single", "smart_hint", "cat_ai", "cat_iran", "cat_daily", "cat_ads", "lane_direct", "lane_aether", "lane_clean", "lane_stats", "ws_clean_path", "ws_clean_path_d", "ws_clean_direct", "ws_clean_aether", "routing_title", "rules_title", "rules_hint", "rule_dest_direct", "rule_dest_aether", "rule_dest_clean", "rule_dest_block", "rule_cidr_hint", "rule_ip_direct_only", "rule_bad", "rules_empty"]) {
  if (!fa.includes(k)) fail("missing i18n key " + k);
}
for (const k of ["ai_mode", "bypass_iran", "route_aether_defaults", "block_ads", "route_aether_domains", "route_clean_domains", "split_direct_domains", "split_bypass_cidrs", "split_block_domains", "windscribe_direct_clean"]) {
  if (!js.includes('"' + k + '"')) fail("app.js must wire setting " + k);
}
const snapLine = (js.match(/SNAP_KEYS = \[[^\]]+\]/) || [""])[0];
for (const k of ["mode", "routing", "bypass_iran", "block_ads", "split_bypass_cidrs", "split_direct_domains", "split_block_domains", "ai_mode", "route_aether_defaults", "route_aether_domains", "route_clean_domains", "windscribe_direct_clean"]) {
  if (!snapLine.includes('"' + k + '"')) fail("SNAP_KEYS lacks " + k);
}
if (!js.includes("Direct Windscribe was unreachable")) fail("msgFa lacks a translation for direct Windscribe fallback");

// Layout integrity: #ai-home on Home, unified Routing in #view-routing, and obsolete #row-split removed from Settings
if (html.indexOf('id="ai-home"') < 0 || html.indexOf('id="ai-home"') > html.indexOf('id="view-regions"')) fail("the AI Mode switch belongs on the home page");
const routingHtml = html.slice(html.indexOf('id="view-routing"'), html.indexOf('id="view-settings"'));
for (const id of ["smart-card", "smart-toggles", "ws-clean-path", "rules-card", "rule-dest", "rule-in", "rules-list", "route-tester"]) {
  if (!routingHtml.includes('id="' + id + '"')) fail("#" + id + " belongs inside #view-routing");
}
if (ids.has("row-split") || ids.has("split-kind")) fail("obsolete separate Split Tunneling elements must stay merged into #view-routing");

// bilingual: every placeholder-carrying string stays intact across both languages
for (const l of ["fa", "en"]) for (const ph of ["{d}", "{a}", "{c}"]) if (!window.I18N[l].lane_stats.includes(ph)) fail("lane_stats lacks " + ph + " in " + l);

{
  const vm = require("vm");
  const win = { I18N: window.I18N, FA_COUNTRIES: window.FA_COUNTRIES, __SEPEHR_TEST__: {} };
  const ctx = vm.createContext({ window: win, document: { addEventListener() {} }, console });
  vm.runInContext(js, ctx);
  const api = win.__SEPEHR_TEST__.api;
  if (!api) fail("the test hook did not run");
  else {
    api.setLang("fa");
    const fa_ = (m) => api.msgFa(m);
    const wg = fa_("connecting to Windscribe (WireGuard)…");
    const ike = fa_("connecting to Windscribe (IKEv2)…");
    const auto = fa_("connecting to Windscribe (Auto)…");
    if (!wg.includes("WireGuard")) fail("WireGuard line lost its protocol: " + wg);
    if (!ike.includes("IKEv2") || ike.includes("WireGuard")) fail("IKEv2 must never read WireGuard: " + ike);
    if (auto.includes("WireGuard") || auto.includes("IKEv2") || !auto.includes("ویندسکرایب")) fail("Auto must not name a protocol: " + auto);
    if (fa_("connecting to Windscribe…").includes("WireGuard")) fail("a line without a protocol must not claim WireGuard");
    if (!fa_("stage 2: Windscribe (WireGuard through Aether)…").includes("WireGuard")) fail("through Aether the protocol is WireGuard");

    // v0.9.0: wsEngineLabel must report Linux kernel for both kernel WG and IKEv2
    if (api.wsEngineLabel({ ws_engine: "ikev2", ws_proto: "ikev2" }) !== window.I18N.fa.ws_engine_kernel) fail("IKEv2 engine label must be kernel in fa");
    if (api.wsEngineLabel({ ws_engine: "kernel", ws_proto: "wireguard" }) !== window.I18N.fa.ws_engine_kernel) fail("kernel WG engine label must be kernel in fa");
    if (api.wsEngineLabel({ ws_engine: "userspace", ws_proto: "wireguard" }) !== window.I18N.fa.ws_engine_user) fail("userspace WG engine label must be userspace in fa");

    api.setLang("en");
    if (/WireGuard/.test(api.msgFa("connecting to Windscribe (IKEv2)…"))) fail("English IKEv2 line mentions WireGuard");
    if (api.msgFa("connecting to Windscribe (Auto)…") === "connecting to Windscribe (Auto)…") fail("English Auto line should be readable");
    if (api.wsEngineLabel({ ws_engine: "ikev2", ws_proto: "ikev2" }) !== window.I18N.en.ws_engine_kernel) fail("IKEv2 engine label must be kernel in en");

    // lane domain input: normalised and validated
    const n = api.normDomain;
    for (const [i, o] of [["Example.COM", "example.com"], ["https://Chat.OpenAI.com:443/path?x=1", "chat.openai.com"], ["*.claude.ai", "claude.ai"], [" .foo.net. ", "foo.net"], ["user@host.example.org", "host.example.org"]]) if (n(i) !== o) fail("normDomain(" + i + ") = " + n(i) + ", want " + o);
    for (const g of ["example.com", "a-b.c.example.net", "xn--mgbaam7a8h.ir"]) if (!api.validLaneDomain(n(g))) fail("should be a valid lane domain: " + g);
    for (const b of ["", "localhost", "1.2.3.4", "10.0.0.0/8", "bad domain.com", "-x.com", "a..b.com", "exa$mple.com", "a".repeat(260) + ".com"]) if (api.validLaneDomain(n(b))) fail("should be rejected as a lane domain: " + b);

    // unified custom rules routing (Direct domain + CIDR, Aether, Clean-IP, Block + deduplication)
    const cfg = { split_bypass_cidrs: [], split_direct_domains: [], route_aether_domains: [], route_clean_domains: [], split_block_domains: [] };
    const ipOk = api.applyUnifiedRule(cfg, "1.2.3.4", "direct");
    if (!ipOk.ok || ipOk.value !== "1.2.3.4/32" || !cfg.split_bypass_cidrs.includes("1.2.3.4/32")) fail("bare IPv4 in direct must normalize to /32 in split_bypass_cidrs");
    const cidrOk = api.applyUnifiedRule(cfg, "10.20.0.0/16", "direct");
    if (!cidrOk.ok || !cfg.split_bypass_cidrs.includes("10.20.0.0/16")) fail("CIDR in direct failed");
    for (const d of ["aether", "clean", "block"]) {
      const badIp = api.applyUnifiedRule(cfg, "10.0.0.0/8", d);
      if (badIp.ok || badIp.err !== "rule_ip_direct_only") fail("IP/CIDR must be rejected for destination " + d);
    }
    const rClean = api.applyUnifiedRule(cfg, "https://Chat.OpenAI.com/c/123", "clean");
    if (!rClean.ok || rClean.value !== "chat.openai.com" || !cfg.route_clean_domains.includes("chat.openai.com")) fail("URL rule should normalize into route_clean_domains");
    api.applyUnifiedRule(cfg, "chat.openai.com", "block");
    if (cfg.route_clean_domains.includes("chat.openai.com") || !cfg.split_block_domains.includes("chat.openai.com")) fail("moving a domain to block must remove it from clean");
    api.applyUnifiedRule(cfg, "chat.openai.com", "aether");
    if (cfg.split_block_domains.includes("chat.openai.com") || !cfg.route_aether_domains.includes("chat.openai.com")) fail("moving a domain to aether must remove it from block");
    if (api.applyUnifiedRule(cfg, "01.2.3.4", "direct").ok) fail("leading-zero IPv4 should be rejected");
    if (api.applyUnifiedRule(cfg, "localhost", "direct").ok) fail("localhost should be rejected");

    // v0.6.2: update rejection keeps the exact helper reason visible
    api.setLang("fa");
    const rej = api.msgFa("update rejected: the package is writable by other users");
    if (!rej.includes("writable by other users")) fail("update rejection lost its reason: " + rej);

    // v0.7.0: IKEv2 SA drop must not claim WireGuard, TUN relay wording says tunnel, stage 2 direct is clear
    const ikeDrop = fa_("Windscribe stopped answering (the IKEv2 SA is gone)");
    if (!ikeDrop.includes("IKEv2") || ikeDrop.includes("WireGuard")) fail("IKEv2 SA drop must not claim WireGuard: " + ikeDrop);
    const tunRelay = fa_("the TUN relay (hev-socks5-tunnel / tunnel interface) stopped unexpectedly");
    if (tunRelay.includes("WireGuard")) fail("TUN relay stop must say tunnel not WireGuard: " + tunRelay);
    const st2dir = fa_("stage 2: Windscribe (direct, WireGuard)…");
    if (!st2dir.includes("مستقیم") || st2dir.includes("از مسیر اتر")) fail("Stage 2 direct line must say direct: " + st2dir);

    // v0.11.0: HashCaptcha, IKEv2 stopped/stale, and MSG_EN replacement check (no literal $1)
    const faHash = fa_("HashCaptcha");
    if (faHash === "HashCaptcha" || !faHash.includes("کپچا")) fail("msgFa lacks HashCaptcha translation: " + faHash);
    const faIkeStop = fa_("the IKEv2 engine stopped unexpectedly");
    if (faIkeStop === "the IKEv2 engine stopped unexpectedly" || !faIkeStop.includes("IKEv2")) fail("msgFa lacks IKEv2 stopped translation: " + faIkeStop);
    const faIkeStale = fa_("IKEv2 SA is stale");
    if (faIkeStale === "IKEv2 SA is stale" || !faIkeStale.includes("IKEv2")) fail("msgFa lacks IKEv2 stale translation: " + faIkeStale);

    api.setLang("en");
    const enDirectWg = api.msgFa("stage 2: Windscribe (direct, WireGuard)…");
    if (enDirectWg.includes("$1") || !enDirectWg.includes("WireGuard")) fail("MSG_EN left literal $1 or dropped protocol: " + enDirectWg);
    const enDirectIke = api.msgFa("stage 2: Windscribe (direct, IKEv2)…");
    if (enDirectIke.includes("$1") || !enDirectIke.includes("IKEv2")) fail("MSG_EN left literal $1 or dropped IKEv2: " + enDirectIke);
  }
}

// v0.11.0: idle guards, dark color-scheme, focus-visible, and phase-gated wave-sweep
if (!/function renderStatus[\s\S]{0,400}const isLive\s*=/.test(js)) fail("renderStatus must guard stale fields with isLive");
if (!/function renderLiveLanes[\s\S]{0,400}const isLive\s*=/.test(js)) fail("renderLiveLanes must guard stale fields with isLive");
if (!/\[data-theme="dark"\][^}]*color-scheme\s*:\s*dark/.test(css)) fail("style.css dark theme must set color-scheme: dark");
if (!/:focus-visible\s*\{/.test(css)) fail("style.css must define :focus-visible outline");
const waveBlocks = [...css.matchAll(/([^{}]+)\{[^}]*animation\s*:\s*wave-sweep[^}]*\}/g)];
if (!waveBlocks.length) fail("style.css missing wave-sweep animation rule");
for (const wb of waveBlocks) {
  const sel = wb[1];
  if (!/data-phase="(?:connecting|reconnecting|disconnecting)"/.test(sel) || /data-phase="(?:idle|connected|error)"/.test(sel)) {
    fail("wave-sweep must only run during active transition phases, got selector: " + sel.trim());
  }
}

// v0.14.0: Lapis & Turquoise UI guards (rail live mini-card, balanced header, brand palette)
for (const id of ["rail-status", "rail-dot", "rail-st-txt", "rail-flag", "rail-sub", "topbar-view-title"]) {
  if (!ids.has(id)) fail("index.html lacks v0.12.0 element #" + id);
}
if (!/#8f9bff/i.test(css) || !/#2ee6c5/i.test(css) || !/#070a1c/i.test(css)) {
  fail("style.css missing Lapis & Turquoise dark theme tokens");
}
if (!/#eef1fc/i.test(css) || !/#3a45d4/i.test(css)) {
  fail("style.css missing Lapis & Turquoise light theme tokens");
}

// telemetry, quick ping, domain route tester, quick theme/lang & copy IP
for (const id of ["lanes-live-card", "lanes-mode-pill", "tl-direct", "tl-aether", "tl-clean", "tl-direct-st", "tl-aether-st", "tl-clean-st", "tl-direct-cnt", "tl-aether-cnt", "tl-clean-cnt", "sp-ping", "s-ping-meta", "btn-quick-ping", "btn-quick-ping-t", "btn-copy-ip", "btn-fav-only", "btn-quick-theme", "ic-quick-theme", "btn-quick-lang", "route-tester", "rt-in", "btn-rt-test", "rt-chips", "rt-out", "rt-host", "rt-lane", "rt-why"]) {
  if (!ids.has(id)) fail("index.html lacks element #" + id);
}
for (const c of ["test_domain_route", "quick_ping_test"]) {
  if (!js.includes('"' + c + '"')) fail("app.js must call " + c);
}
const seenFaRe = new Set();
const msgFaBlock = (js.split("const MSG_FA = [")[1] || "").split("];")[0] || "";
for (const m of msgFaBlock.matchAll(/^\s*\[(\/[^\n]+?\/i?),/gm)) {
  if (seenFaRe.has(m[1])) fail("duplicate MSG_FA pattern: " + m[1]);
  seenFaRe.add(m[1]);
}
if (/pkexec is not available/.test(js.split("WireGuard هسته")[1] || "")) fail("duplicate trailing MSG_FA rules must stay removed");

if (bad) process.exit(1);
console.log("UI checks passed (" + fa.length + " strings, " + ids.size + " elements)");

#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const fail = (m) => {
  console.error("FAIL:", m);
  process.exit(1);
};

const dir = __dirname;
const html = fs.readFileSync(path.join(dir, "index.html"), "utf8");
const css = fs.readFileSync(path.join(dir, "style.css"), "utf8");
const js = fs.readFileSync(path.join(dir, "app.js"), "utf8");
const i18nSrc = fs.readFileSync(path.join(dir, "i18n.js"), "utf8");

// 1. Evaluate i18n.js safely and check every data-i18n key exists in both FA and EN
const sandbox = { window: {} };
vm.runInNewContext(i18nSrc, sandbox);
const { I18N, FA_COUNTRIES } = sandbox.window;
if (!I18N || !I18N.fa || !I18N.en) fail("I18N.fa or I18N.en missing");
if (!FA_COUNTRIES || FA_COUNTRIES.IL !== "فلسطین اشغالی") {
  fail("FA_COUNTRIES.IL must be 'فلسطین اشغالی'");
}

const faKeys = new Set(Object.keys(I18N.fa));
const enKeys = new Set(Object.keys(I18N.en));
for (const k of faKeys) if (!enKeys.has(k)) fail("Missing EN key: " + k);
for (const k of enKeys) if (!faKeys.has(k)) fail("Missing FA key: " + k);

for (const attr of ["data-i18n", "data-i18n-title", "data-i18n-ph"]) {
  const re = new RegExp(attr + '="([^"]+)"', "g");
  let m;
  while ((m = re.exec(html)) !== null) {
    if (!faKeys.has(m[1])) fail("HTML " + attr + " key missing in i18n.js: " + m[1]);
  }
}

// 2. Check all element IDs referenced via $("...") exist in index.html
const htmlIds = new Set();
const idRe = /\bid="([^"]+)"/g;
let im;
while ((im = idRe.exec(html)) !== null) htmlIds.add(im[1]);

const callIdRe = /\$\("([^"]+)"\)/g;
while ((im = callIdRe.exec(js)) !== null) {
  if (!htmlIds.has(im[1])) fail("app.js references missing HTML id #" + im[1]);
}

// 3. Check SVG sprite symbols used in HTML exist
const defs = new Set();
const symRe = /<symbol\s+id="([^"]+)"/g;
while ((im = symRe.exec(html)) !== null) defs.add("#" + im[1]);
const useRe = /<use\s+href="(#[^"]+)"/g;
while ((im = useRe.exec(html)) !== null) {
  if (!defs.has(im[1])) fail("Missing SVG symbol " + im[1]);
}

// 4. Security & WebView GPU craft checks (strip CSS comments first)
const cssClean = css.replace(/\/\*[\s\S]*?\*\//g, "");
if (/\.innerHTML\s*=/.test(js)) fail("XSS hygiene: .innerHTML = is forbidden in Android UI");
if (/backdrop-filter/i.test(cssClean)) fail("No backdrop-filter in WebView CSS");
if (/drop-shadow\(/i.test(cssClean)) fail("No drop-shadow() in WebView CSS");
if (/background-attachment\s*:\s*fixed/i.test(cssClean)) fail("No background-attachment: fixed");
if (/stroke-dashoffset/i.test(cssClean)) fail("No stroke-dashoffset animation");
if (/<select[\s>]/i.test(html)) fail("No native <select> in mobile UI");
if (!/\[hidden\]\s*\{[^}]*display:\s*none\s*!important/.test(cssClean)) {
  fail("style.css must define [hidden] { display: none !important; } so flex banners hide properly");
}
if (!htmlIds.has("ws-proto")) fail("index.html missing #ws-proto selector");
if (/id="ws-via-aether"[^>]*\bchecked\b/i.test(html)) {
  fail("#ws-via-aether must be unchecked by default in index.html (C5)");
}
if (!/id="ws-hash"[^>]*type="password"/i.test(html)) {
  fail("#ws-hash must use type=\"password\"");
}
if (!/id="ver"[^>]*>0\.14\.0\b/.test(html)) {
  fail("#ver fallback must be 0.14.0");
}
// v0.14.0: Lapis & Turquoise tokens, routing pill sub-tabs, and synced theme/lang controls
for (const id of ["routing-subtabs", "rpanel-smart", "rpanel-rules", "rpanel-apps", "seg-theme", "seg-lang"]) {
  if (!htmlIds.has(id)) fail("index.html lacks v0.12.0 element #" + id);
}
if (!/#8f9bff/i.test(cssClean) || !/#2ee6c5/i.test(cssClean) || !/#070a1c/i.test(cssClean)) {
  fail("style.css missing Lapis & Turquoise dark theme tokens");
}
if (!/#eef1fc/i.test(cssClean) || !/#3a45d4/i.test(cssClean)) {
  fail("style.css missing Lapis & Turquoise light theme tokens");
}
if (/\.apps-list\s*\{[^}]*max-height\s*:/i.test(cssClean)) {
  fail(".apps-list must not trap touch scrolling with max-height");
}
for (const k of ["st_disconnecting", "sw_rotating", "ws_via_need", "ws_ike_cached", "ws_api_domains", "apps_mode_exclude", "apps_mode_include", "reset_warp", "battery_perm_label", "upd_check", "share_report", "smart_single", "o_race", "lan_password", "rsub_smart", "rsub_rules", "rsub_apps"]) {
  if (!faKeys.has(k)) fail("Missing required v0.11.0 i18n key: " + k);
}
if (!/HTTP\s*\/\s*SOCKS5/i.test(I18N.en.lan_share_d) || !/HTTP\s*\/\s*SOCKS5/i.test(I18N.fa.lan_share_d)) {
  fail("lan_share_d must mention HTTP / SOCKS5");
}
if (/\.slice\(\s*0\s*,\s*250\s*\)/.test(js)) fail("renderApps must not silently cap apps at 250");
if (!/restart_vpn/.test(js)) fail("banner reconnect should use restart_vpn");
if (!/color-scheme\s*:\s*dark/.test(cssClean)) fail("style.css should declare color-scheme: dark");
if (!/:focus-visible/.test(cssClean)) fail("style.css should define :focus-visible");
if (/box\.scrollTop\s*=\s*box\.scrollHeight/.test(js) && !/atEnd/.test(js)) {
  fail("renderLogs must guard auto-scroll with atEnd");
}
for (const k of ["windscribe_auto_switch", "split_bypass_mode", "windscribe_api_domains", "lan_password", "race"]) {
  if (!js.includes('"' + k + '"')) fail("app.js must wire setting " + k);
}
const snapLine = (js.match(/SNAP_KEYS = \[[\s\S]*?\];/) || [""])[0];
for (const k of ["windscribe_auto_switch", "split_bypass_mode", "windscribe_api_domains", "lan_password", "race"]) {
  if (!snapLine.includes('"' + k + '"')) fail("SNAP_KEYS missing " + k);
}

// 5. Required bundled offline assets (fonts & flags)
for (const f of ["OFL.txt", "Vazirmatn-Regular.woff2", "Vazirmatn-Medium.woff2", "Vazirmatn-Bold.woff2"]) {
  if (!fs.existsSync(path.join(dir, "fonts", f))) fail("Missing bundled font asset: fonts/" + f);
}
const flagCount = fs.readdirSync(path.join(dir, "flags")).filter((f) => f.endsWith(".svg")).length;
if (flagCount < 60) fail("Expected bundled SVG flags in flags/, found " + flagCount);

// 6. Verify static t("...") calls in app.js exist in i18n.js and Android bridge hooks are defined
const tCallRe = /\bt\("([a-z0-9_]+)"\)/g;
while ((im = tCallRe.exec(js)) !== null) {
  if (!faKeys.has(im[1])) fail('app.js references missing i18n key t("' + im[1] + '")');
}
for (const req of ["__SEPEHR_ANDROID_NATIVE__", "__onNativeReply", "__onAndroidBack", "__onAndroidResume"]) {
  if (!js.includes(req)) fail("app.js missing Android WebView contract hook: " + req);
}

// 7. Execute app.js in VM test harness to verify MSG_FA, MSG_EN, norm(), and guards
{
  const win = { I18N, FA_COUNTRIES, __SEPEHR_TEST__: {} };
  const ctx = vm.createContext({ window: win, document: { addEventListener() {} }, console, setTimeout, clearTimeout, setInterval, clearInterval });
  vm.runInContext(js, ctx);
  const api = win.__SEPEHR_TEST__.api;
  if (!api) fail("app.js test hook did not initialize");

  // MSG_EN must never emit literal $1
  api.setLang("en");
  const enStage2 = api.msgFa("stage 2: Windscribe (direct, WireGuard)…");
  if (enStage2.includes("$1") || !enStage2.includes("WireGuard")) fail("MSG_EN bad substitution: " + enStage2);
  for (const s of [
    "HashCaptcha",
    "the IKEv2 engine stopped unexpectedly",
    "IKEv2 SA is stale",
    "KeyLimit",
    "ServerCredentials unreachable",
    "using cached IKEv2 credentials",
    "the tunnel is up but no real HTTP(S) response",
    "timed out waiting for Android (status)",
    "Windscribe: network error: connection reset",
    "Windscribe: API error 503: unavailable",
  ]) {
    const out = api.msgFa(s);
    if (!out || out.includes("$1")) fail("MSG_EN invalid output for '" + s + "': " + out);
  }
  if (!api.msgFa("Windscribe: network error: connection reset").includes("connection reset")) {
    fail("MSG_EN dropped network error detail");
  }
  if (!api.msgFa("Windscribe: API error 503: unavailable").includes("503")) {
    fail("MSG_EN dropped API error code");
  }

  // MSG_FA checks
  api.setLang("fa");
  const faChecks = [
    ["HashCaptcha", "کپچا"],
    ["stage 1: trying wg-443", "wg-443"],
    ["stage 1: racing wg-443, masque", "مسابقه"],
    ["KeyLimit", "WireGuard"],
    ["ServerCredentials unreachable", "ServerCredentials"],
    ["using cached IKEv2 credentials", "IKEv2"],
    ["the IKEv2 engine stopped unexpectedly", "IKEv2"],
    ["IKEv2 SA is stale", "IKEv2"],
    ["VPN permission was refused", "VPN"],
    ["timed out waiting for Android (connect)", "connect"],
    ["the tunnel is up but no real HTTP(S) response", "تونل"],
    ["Windscribe: network error: tls handshake timeout", "tls handshake timeout"],
    ["Windscribe: API error 503: busy", "503"],
  ];
  for (const [input, needle] of faChecks) {
    const out = api.msgFa(input);
    if (out === input || !out.includes(needle)) {
      fail(`MSG_FA failed for '${input}': got '${out}' (expected substring '${needle}')`);
    }
  }
  if (!api.isInfoNotice("using cached IKEv2 credentials")) fail("cached IKEv2 notice should be info");
  if (!api.isInfoNotice("Direct Windscribe was unreachable; connected through Aether instead")) fail("direct fallback notice should be info");
  if (api.norm("كيان\u200cشهر") !== "کیانشهر") fail("norm() must normalize Arabic ي/ك and ZWNJ");
  if (!api.validIp("10.255.255.1") || api.validIp("999.1.1.1")) fail("validIp() sanity check failed");
}

console.log(`OK: Android mobile UI verified (${faKeys.size} i18n keys, ${htmlIds.size} DOM IDs, ${flagCount} SVG flags).`);

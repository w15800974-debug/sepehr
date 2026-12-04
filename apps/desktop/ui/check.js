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
for (const m of html.matchAll(/data-i18n(?:-ph)?="([^"]+)"/g)) if (!fa.includes(m[1])) fail("index.html uses unknown i18n key " + m[1]);
const ids = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
const dynamicIds = ["btn-upd-install"]; // created at run time
for (const m of js.matchAll(/\$\("([^"]+)"\)/g)) if (!ids.has(m[1]) && !dynamicIds.includes(m[1])) fail("app.js uses missing element #" + m[1]);
for (const m of js.matchAll(/\bt\("([a-z0-9_]+)"\)/g)) if (!fa.includes(m[1])) fail("app.js uses unknown i18n key " + m[1]);

// product rules
if (window.FA_COUNTRIES.IL !== "فلسطین اشغالی") fail("IL must be shown as «فلسطین اشغالی»");
if (!/FA_COUNTRIES/.test(js)) fail("app.js must use FA_COUNTRIES");
if (Object.keys(window.FA_COUNTRIES).length < 55) fail("FA_COUNTRIES incomplete");

// v0.4.0: `hidden` must always win over class display rules
if (!/\[hidden\]\s*\{\s*display\s*:\s*none\s*!important/.test(css)) fail("style.css needs [hidden] { display: none !important; }");
for (const k of ["UDP carrier silent", "2FA", "CAPTCHA"]) if (!js.includes(k)) fail("msgFa lacks a translation for: " + k);

// GPU / CPU rules (v0.3.0)
if (/backdrop-filter/.test(css)) fail("style.css must not use backdrop-filter");
if (/drop-shadow\(/.test(css)) fail("style.css must not use drop-shadow()");
if (/background-attachment\s*:\s*fixed/.test(css)) fail("style.css must not use background-attachment: fixed");
if (/stroke-dashoffset/.test(css)) fail("style.css must not animate stroke-dashoffset");
if (/breathe/.test(css)) fail("no infinite breathe animation");
if (!/visibilitychange/.test(js)) fail("app.js must stop its timers when hidden");
if (!/flagCode/.test(js)) fail("the flag must only be rebuilt when the country changes");

// forbidden features
for (const w of [/\btor\b/i, /xray|v2ray/i, /preset/i, /autostart|auto-start/i]) {
  if (w.test(js) || w.test(html)) fail("forbidden feature mentioned in the UI: " + w);
}
if (bad) process.exit(1);
console.log("UI checks passed (" + fa.length + " strings, " + ids.size + " elements)");

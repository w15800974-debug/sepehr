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

console.log(`OK: Android mobile UI verified (${faKeys.size} i18n keys, ${htmlIds.size} DOM IDs, ${flagCount} SVG flags).`);

// Sepehr desktop UI — plain JS over Tauri's global API (CSP: no inline scripts, no remote code).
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
  const hist = { down: [], up: [] };
  const SPARK_N = 60;

  const t = (k) => (window.I18N[lang] && window.I18N[lang][k]) || k;
  const norm = (s) => String(s).toLowerCase().replace(/ي/g, "ی").replace(/ك/g, "ک").replace(/[\u200c\u200f]/g, "");
  const faName = (code) => window.FA_COUNTRIES[code] || code;

  // ---------------------------------------------------------------- helpers --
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
    if (!code) {
      const d = el("span", { class: "flag auto" });
      d.append(icon("globe"));
      return d;
    }
    const img = el("img", { class: "flag", alt: code, src: "flags/" + code.toLowerCase() + ".svg", loading: "lazy" });
    img.addEventListener("error", () => (img.style.visibility = "hidden"));
    return img;
  }
  let toastTimer = 0;
  function toast(msg, bad) {
    const e = $("toast");
    e.textContent = msg;
    e.className = "toast" + (bad ? " bad" : "");
    e.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (e.hidden = true), 3200);
  }
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = el("textarea", { style: "position:fixed;opacity:0" });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast(t("copied"));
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

  // ---------------------------------------------------------------- settings --
  const MAIN = [
    { k: "bypass_iran", i: "o_iran" },
    { k: "block_ads", i: "o_ads" },
    { k: "kill_switch", i: "o_ks" },
    { k: "anti_webrtc", i: "o_webrtc" },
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
  }
  function setSeg(id, v) {
    document.querySelectorAll("#" + id + " button").forEach((b) => b.classList.toggle("on", b.dataset.v === v));
  }
  function writeAll() {
    document.documentElement.dataset.theme = S.theme || "dark";
    setSeg("seg-mode", S.mode);
    setSeg("seg-routing", S.routing);
    setSeg("seg-theme", S.theme || "dark");
    setSeg("seg-lang", lang);
    renderToggles();
    $("in-port").value = S.bridge_port;
    $("in-lanpw").value = S.lan_password || "";
    $("in-ech").value = S.ech && S.ech !== "auto" ? S.ech : "";
    syncVisibility();
    $("routing-hint").textContent = S.routing === "tun" ? t("hint_tun") : t("hint_proxy");
    $("region-hint").textContent = S.mode === "chain" ? t("region_hint_chain") : t("region_hint_aether");
    renderRegions();
    updateBanner();
  }
  function snapshot() {
    const keys = ["mode", "routing", "region", "bypass_iran", "block_ads", "kill_switch", "anti_webrtc", "lan_share", "race", "fragment", "ech", "bridge_port"];
    return JSON.stringify(keys.map((k) => S[k]));
  }
  let saveTimer = 0;
  function persist() {
    S.lang = lang;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(async () => {
      try {
        const saved = await invoke("save_settings", { settings: S });
        S = saved;
        $("region-hint").textContent = S.mode === "chain" ? t("region_hint_chain") : t("region_hint_aether");
        updateBanner();
      } catch (e) { toast(String(e), true); }
    }, 250);
    updateBanner();
    $("routing-hint").textContent = S.routing === "tun" ? t("hint_tun") : t("hint_proxy");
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
      b.hidden = false;
    } else {
      b.hidden = true;
    }
  }

  // ----------------------------------------------------------------- regions --
  function regionRow(r) {
    const fav = S.favorites.includes(r.code);
    const fa = lang === "fa";
    const primary = fa ? faName(r.code) : r.name;
    const secondary = fa ? (r.code ? r.name : "") : r.code ? faName(r.code) : "";
    const star = el("button", { class: "star" + (fav ? " on" : ""), title: t("favorites"), "aria-label": "favorite" }, icon("star"));
    star.addEventListener("click", (ev) => {
      ev.stopPropagation();
      S.favorites = fav ? S.favorites.filter((c) => c !== r.code) : [...S.favorites, r.code];
      persist();
      renderRegions();
    });
    const row = el("div", { class: "region" + (S.region === r.code ? " sel" : ""), role: "option" },
      flagEl(r.code),
      el("div", { class: "nm" }, el("span", { text: r.code ? primary : t("auto") }), secondary ? el("small", { text: secondary }) : null),
      r.code ? el("span", { class: "code", text: r.code }) : null,
      r.code ? star : null,
      icon("check", "tick"));
    row.addEventListener("click", () => {
      S.region = r.code;
      persist();
      renderRegions();
    });
    return row;
  }
  function renderRegions() {
    if (!S) return;
    const q = norm($("region-search").value.trim());
    const match = (r) => !q || norm(r.name).includes(q) || norm(faName(r.code)).includes(q) || r.code.toLowerCase().includes(q) || (!r.code && norm(t("auto")).includes(q));
    const list = regions.filter(match);
    const favs = list.filter((r) => r.code && S.favorites.includes(r.code));
    $("fav-card").hidden = favs.length === 0;
    $("fav-list").replaceChildren(...favs.map(regionRow));
    $("region-list").replaceChildren(...(list.length ? list.map(regionRow) : [el("div", { class: "empty", text: "—" })]));
  }

  // ------------------------------------------------------------------ status --
  function drawSpark(id, arr) {
    const pad = Array(Math.max(0, SPARK_N - arr.length)).fill(0).concat(arr.slice(-SPARK_N));
    const max = Math.max(1024, ...pad);
    const pts = pad.map((v, i) => [(i / (SPARK_N - 1)) * 120, 31 - (v / max) * 29]);
    const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    const svg = $(id);
    svg.querySelector(".line").setAttribute("d", d);
    svg.querySelector(".area").setAttribute("d", d + " L120 34 L0 34 Z");
  }
  function setNode(id, cls) {
    const n = $(id);
    n.setAttribute("class", "node" + (id === "n-s2" ? " psi" : "") + (cls ? " " + cls : ""));
  }
  function setFlow(id, state) {
    $(id).setAttribute("class", "flow" + (state === "ok" ? " live" : state === "warn" ? " live warn" : ""));
  }

  function renderStatus(st) {
    const phase = st ? st.phase : "idle";
    $("ring").dataset.phase = phase;
    $("pill").dataset.phase = phase;
    const label = t("st_" + phase);
    $("state").textContent = label;
    $("pill-text").textContent = label;
    $("msg").textContent = st && st.message && !["disconnected", "connected"].includes(st.message) ? st.message : "";
    const on = phase !== "idle" && phase !== "error";
    $("btn-connect").setAttribute("aria-label", on ? t("btn_disconnect") : t("btn_connect"));
    $("btn-connect").title = on ? t("btn_disconnect") : t("btn_connect");
    document.querySelectorAll("#seg-mode, #seg-routing").forEach((s) => s.classList.toggle("disabled", !!(st && st.attached)));

    // chain diagram
    const chain = (st && st.mode ? st.mode : S && S.mode) === "chain";
    const connected = phase === "connected";
    const working = ["connecting", "reconnecting"].includes(phase);
    setNode("n-you", on ? "on" : "");
    setNode("n-s1", connected || (st && st.stage1) ? "on" : working ? "busy" : "");
    setNode("n-s2", !chain ? "off" : connected || (st && st.stage2) ? "on" : working && st && st.stage1 ? "busy" : "");
    setNode("n-net", connected ? "on" : "");
    setFlow("f-1", connected ? "ok" : working ? "warn" : "");
    setFlow("f-2", connected ? "ok" : working && st && st.stage1 ? "warn" : "");
    setFlow("f-3", connected ? "ok" : "");
    $("t-you").textContent = t("you");
    $("t-net").textContent = lang === "fa" ? "وب" : "Web";
    $("c-you").textContent = st && st.tun ? "TUN" : on ? "Proxy" : "";
    $("c-s1").textContent = st && st.tactic ? st.tactic : "";
    $("c-s2").textContent = chain ? (st && st.region_connected ? (lang === "fa" ? faName(st.region_connected) : st.region_connected) : "") : "—";
    $("c-net").textContent = connected && st.exit_country ? st.exit_country : "";

    // stats
    const dash = "—";
    $("s-ip").textContent = connected && st.exit_ip ? st.exit_ip : dash;
    const cc = $("s-cc");
    const code = connected ? (st.exit_country || "").toUpperCase() : "";
    $("s-flag").replaceChildren(...(code.length === 2 ? [flagEl(code)] : []));
    $("s-cc-t").textContent = code ? (lang === "fa" ? faName(code) : code) : dash;
    cc.title = code;
    $("s-ping").textContent = connected && st.ping_ms ? st.ping_ms.toFixed(0) + " ms / " + st.jitter_ms.toFixed(0) + " ms" : dash;
    $("s-up-t").textContent = connected ? fmtTime(st.uptime_s) : dash;
    $("s-tactic").textContent = connected && st.tactic ? st.tactic : dash;
    $("s-down").textContent = connected ? fmtRate(st.down_bps) : dash;
    $("s-upl").textContent = connected ? fmtRate(st.up_bps) : dash;
    $("s-rx").textContent = connected ? "Σ " + fmtBytes(st.rx_total) : "";
    $("s-tx").textContent = connected ? "Σ " + fmtBytes(st.tx_total) : "";
    const shim = $("shim");
    shim.hidden = !(connected && st.tun);
    if (!shim.hidden) {
      $("sh-dns").textContent = st.dns_answered;
      $("sh-ads").textContent = st.ads_blocked;
      $("sh-quic").textContent = st.quic_rejected;
    }
    if (connected) {
      hist.down.push(st.down_bps); hist.up.push(st.up_bps);
    } else {
      hist.down.length = 0; hist.up.length = 0;
    }
    hist.down = hist.down.slice(-SPARK_N); hist.up = hist.up.slice(-SPARK_N);
    drawSpark("sp-down", hist.down);
    drawSpark("sp-up", hist.up);
    updateBanner();
  }

  async function poll() {
    try {
      last = await invoke("status");
      if (last.phase === "connected" && applied === null) applied = snapshot();
      if (last.phase === "idle") applied = null;
      renderStatus(last);
      if (busy && ["connecting", "connected", "error"].includes(last.phase)) busy = false;
      $("btn-connect").disabled = busy && last.phase === "idle";
    } catch (e) { /* backend not ready yet */ }
  }

  async function doConnect() {
    busy = true;
    $("btn-connect").disabled = true;
    applied = snapshot();
    clearTimeout(saveTimer);
    try {
      await invoke("connect", { settings: S });
    } catch (e) {
      busy = false;
      applied = null;
      toast(String(e), true);
    }
    $("btn-connect").disabled = false;
    await poll();
  }
  async function doDisconnect() {
    try { await invoke("disconnect"); } catch (e) { toast(String(e), true); }
    applied = null;
    await poll();
  }

  // ------------------------------------------------------------- diagnostics --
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
    try { logLines = await invoke("logs"); } catch (_) { return; }
    renderLogs();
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

  // -------------------------------------------------------------------- i18n --
  function applyLang() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((e) => (e.textContent = t(e.dataset.i18n)));
    document.querySelectorAll("[data-i18n-ph]").forEach((e) => (e.placeholder = t(e.dataset.i18nPh)));
    if (S) writeAll();
    renderStatus(last);
  }

  // -------------------------------------------------------------------- wiring --
  function wire() {
    $("btn-connect").addEventListener("click", () => {
      const on = last && last.phase !== "idle" && last.phase !== "error";
      on ? doDisconnect() : doConnect();
    });
    $("banner-btn").addEventListener("click", doConnect);
    document.querySelectorAll("#tabs button").forEach((b) =>
      b.addEventListener("click", () => {
        tab = b.dataset.tab;
        document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("on", x === b));
        document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + tab));
        if (tab === "diag") refreshLogs();
      }));
    $("seg-mode").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      S.mode = b.dataset.v; setSeg("seg-mode", S.mode); persist(); renderStatus(last);
      $("region-hint").textContent = S.mode === "chain" ? t("region_hint_chain") : t("region_hint_aether");
    });
    $("seg-routing").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      S.routing = b.dataset.v; setSeg("seg-routing", S.routing); persist();
    });
    $("seg-theme").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      S.theme = b.dataset.v; document.documentElement.dataset.theme = S.theme; setSeg("seg-theme", S.theme); persist();
    });
    $("seg-lang").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      lang = b.dataset.v; S.lang = lang; persist(); applyLang();
    });
    $("region-search").addEventListener("input", renderRegions);
    $("in-port").addEventListener("change", () => { S.bridge_port = parseInt($("in-port").value, 10) || 18180; persist(); });
    $("in-lanpw").addEventListener("change", () => { S.lan_password = $("in-lanpw").value; persist(); });
    $("in-ech").addEventListener("change", () => { const v = $("in-ech").value.trim(); S.ech = v === "" ? "auto" : v; persist(); });
    $("btn-copy-env").addEventListener("click", () => copyText(envText));
    $("btn-diag").addEventListener("click", runDiag);
    $("btn-copy-log").addEventListener("click", () => copyText(buildReport()));
    $("log-search").addEventListener("input", renderLogs);
    $("seg-level").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      logLevel = b.dataset.v;
      document.querySelectorAll("#seg-level button").forEach((x) => x.classList.toggle("on", x === b));
      renderLogs();
    });
  }

  async function init() {
    wire();
    const boot = await invoke("bootstrap");
    S = boot.settings;
    if (!Array.isArray(S.favorites)) S.favorites = [];
    regions = boot.regions;
    lang = S.lang === "en" ? "en" : "fa";
    envText = boot.env;
    $("ver").textContent = "v" + boot.version;
    $("ver2").textContent = "v" + boot.version;
    $("env-box").textContent = envText;
    applyLang();
    await poll();
    setInterval(poll, 1000);
    setInterval(() => { if (tab === "diag") refreshLogs(); }, 2000);
    if (TAURI.event && TAURI.event.listen) {
      TAURI.event.listen("settings-changed", async () => {
        const b = await invoke("bootstrap");
        S = b.settings;
        writeAll();
      });
    }
  }
  document.addEventListener("DOMContentLoaded", () => init().catch((e) => toast(String(e), true)));
})();

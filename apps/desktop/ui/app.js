// Sepehr desktop UI — plain JS talking to the Rust backend through Tauri's global API.
(function () {
  const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args);
  const $ = (id) => document.getElementById(id);
  let S = null; // settings
  let regions = [];
  let lang = "fa";
  let busy = false;
  let last = null;

  const t = (k) => (window.I18N[lang] && window.I18N[lang][k]) || k;

  function applyLang() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((e) => (e.textContent = t(e.dataset.i18n)));
    document.querySelectorAll("[data-i18n-ph]").forEach((e) => (e.placeholder = t(e.dataset.i18nPh)));
    document.querySelectorAll("[data-i18n-title]").forEach((e) => (e.title = t(e.dataset.i18nTitle)));
    $("btn-lang").textContent = lang === "fa" ? "EN" : "فا";
    renderRegions();
    renderStatus(last);
    $("routing-hint").textContent = S && S.routing === "tun" ? t("hint_tun") : t("hint_proxy");
  }

  const fmtRate = (b) => {
    const u = ["B/s", "KB/s", "MB/s", "GB/s"];
    let i = 0;
    while (b >= 1024 && i < 3) { b /= 1024; i++; }
    return b.toFixed(i ? 1 : 0) + " " + u[i];
  };

  function readSettings() {
    S.mode = document.querySelector("#seg-mode .on").dataset.v;
    S.routing = document.querySelector("#seg-routing .on").dataset.v;
    S.bypass_iran = $("o-iran").checked;
    S.block_ads = $("o-ads").checked;
    S.race = $("o-race").checked;
    S.fragment = $("o-frag").checked;
    S.ech = $("o-ech").checked ? (S.ech === null || S.ech === undefined ? "auto" : S.ech) : null;
    S.kill_switch = $("o-ks").checked;
    S.anti_webrtc = $("o-webrtc").checked;
    S.lan_share = $("o-lan").checked;
    S.auto_reconnect = $("o-auto").checked;
    S.lang = lang;
    return S;
  }

  function writeSettings() {
    const setSeg = (id, v) => document.querySelectorAll("#" + id + " button").forEach((b) => b.classList.toggle("on", b.dataset.v === v));
    setSeg("seg-mode", S.mode);
    setSeg("seg-routing", S.routing);
    $("o-iran").checked = S.bypass_iran;
    $("o-ads").checked = S.block_ads;
    $("o-race").checked = S.race;
    $("o-frag").checked = S.fragment;
    $("o-ech").checked = S.ech !== null && S.ech !== undefined;
    $("o-ks").checked = S.kill_switch;
    $("o-webrtc").checked = S.anti_webrtc;
    $("o-lan").checked = S.lan_share;
    $("o-auto").checked = S.auto_reconnect;
    $("region-box").classList.toggle("hidden", S.mode !== "chain");
    document.querySelector("#chain").classList.toggle("aether-only", S.mode !== "chain");
    $("routing-hint").textContent = S.routing === "tun" ? t("hint_tun") : t("hint_proxy");
  }

  function renderRegions() {
    const q = $("region-search").value.trim().toLowerCase();
    const box = $("region-list");
    box.innerHTML = "";
    regions
      .filter((r) => !q || r.code.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || (r.code === "" && (t("auto").toLowerCase().includes(q) || "auto".includes(q))))
      .forEach((r) => {
        const d = document.createElement("div");
        d.setAttribute("role", "option");
        if ((S ? S.region : "") === r.code) d.className = "on";
        d.innerHTML = `<span class="fl">${r.flag}</span><span>${r.code === "" ? t("auto") : r.name}</span><span class="cc">${r.code || "AUTO"}</span>`;
        d.onclick = () => { S.region = r.code; save(); renderRegions(); };
        box.appendChild(d);
      });
  }

  function renderStatus(st) {
    if (!st) return;
    last = st;
    const p = st.phase;
    $("dot").className = "dot " + p;
    $("state").textContent = t(p === "idle" ? "idle" : p);
    $("msg").textContent = st.message || "";
    const on = p === "connected";
    const active = p !== "idle" && p !== "error";
    $("n-s1").classList.toggle("up", on && st.stage1);
    $("n-s2").classList.toggle("up", on && st.stage2);
    $("n-you").classList.toggle("up", on);
    $("n-net").classList.toggle("up", on);
    $("s-ip").textContent = on ? st.exit_ip || "—" : "—";
    const flag = (regions.find((r) => r.code === st.exit_country) || {}).flag || "";
    $("s-cc").textContent = on ? `${flag} ${st.exit_country || ""}${st.region_connected && st.mode === "chain" ? " · " + st.region_connected : ""}` : "—";
    $("s-ping").textContent = on ? `${Math.round(st.ping_ms)} / ${Math.round(st.jitter_ms)} ms` : "—";
    $("s-tactic").textContent = on || active ? st.tactic || "—" : "—";
    $("s-down").textContent = on ? fmtRate(st.down_bps) : "—";
    $("s-up").textContent = on ? fmtRate(st.up_bps) : "—";
    const btn = $("btn-connect");
    btn.classList.toggle("on", active);
    btn.textContent = active ? t("disconnect") : t("connect");
    btn.disabled = busy;
    if (S && S.lan_share && st.lan_share) {
      const port = (st.lan_share.match(/:(\d+)/) || [])[1] || "";
      $("lan-info").textContent = t("lan_info").replace("{port}", port).replace("{pw}", S.lan_password || "");
    } else {
      $("lan-info").textContent = "";
    }
  }

  async function save() {
    try { S = await invoke("save_settings", { settings: readSettings() }); } catch (e) { console.error(e); }
  }

  async function poll() {
    try { renderStatus(await invoke("status")); } catch (e) { /* backend restarting */ }
  }

  function dialog(title, html) {
    $("dlg-title").textContent = title;
    $("dlg-body").innerHTML = html;
    $("dlg").showModal();
  }

  const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

  async function init() {
    const b = await invoke("bootstrap");
    S = b.settings;
    regions = b.regions;
    lang = S.lang || "fa";
    $("ver").textContent = "v" + b.version;
    $("env").textContent = b.env;
    writeSettings();
    applyLang();

    document.querySelectorAll(".seg button").forEach((btn) =>
      btn.addEventListener("click", async () => {
        btn.parentElement.querySelectorAll("button").forEach((x) => x.classList.remove("on"));
        btn.classList.add("on");
        await save();
        writeSettings();
        applyLang();
      })
    );
    document.querySelectorAll(".sw input").forEach((i) => i.addEventListener("change", async () => { await save(); writeSettings(); applyLang(); }));
    $("region-search").addEventListener("input", renderRegions);
    $("btn-lang").onclick = async () => { lang = lang === "fa" ? "en" : "fa"; await save(); applyLang(); };
    $("btn-copy").onclick = () => navigator.clipboard && navigator.clipboard.writeText($("env").textContent);
    $("dlg-close").onclick = () => $("dlg").close();

    $("btn-connect").onclick = async () => {
      if (busy) return;
      busy = true;
      $("btn-connect").disabled = true;
      try {
        const active = last && last.phase !== "idle" && last.phase !== "error";
        if (active) await invoke("disconnect");
        else { await save(); await invoke("connect", { settings: readSettings() }); }
      } catch (e) {
        dialog("Error", `<div class="logline">${esc(e)}</div>`);
      }
      busy = false;
      poll();
    };

    $("btn-diag").onclick = async () => {
      dialog(t("diagnose"), "…");
      try {
        const r = await invoke("run_diagnostics");
        dialog(t("diagnose"),
          r.checks.map((c) => `<div class="chk"><span class="b ${c.ok ? "ok" : "bad"}">${c.ok ? t("ok") : t("fail")}</span><div>${esc(c.name)}<small>${esc(c.detail)}</small></div></div>`).join("") +
          `<h4>${t("logs")}</h4>` + r.log.map((l) => `<div class="logline">${esc(l)}</div>`).join(""));
      } catch (e) { dialog(t("diagnose"), esc(e)); }
    };
    $("btn-log").onclick = async () => {
      const l = await invoke("logs");
      dialog(t("logs"), l.map((x) => `<div class="logline">${esc(x)}</div>`).join("") || "—");
      $("dlg-body").scrollTop = 1e9;
    };

    poll();
    setInterval(poll, 1000);
  }

  window.addEventListener("DOMContentLoaded", () => init().catch((e) => { document.body.insertAdjacentHTML("beforeend", `<pre>${esc(e)}</pre>`); }));
})();

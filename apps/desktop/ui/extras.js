/* Emergency mode switch and upstream bridge editor (shared by desktop and Android). */
(function () {
  "use strict";
  var ports = { ssh: 22, socks5: 1080, http: 8080, https: 443 };
  var api = null, draft = null, drawnLang = "";
  var byId = function (id) { return document.getElementById(id); };
  var tr = function (k) {
    var l = (api.get() || {}).lang === "en" ? "en" : "fa";
    return (window.I18N[l] || {})[k] || k;
  };
  var blank = function () { return { kind: "ssh", host: "", port: 22, user: "", password: "" }; };
  var usable = function (s) { return s.host.trim() !== "" && (s.kind !== "ssh" || s.user.trim() !== ""); };

  function save() {
    var S = api.get();
    S.bridges = draft.filter(usable);
    api.persist();
  }

  function field(s, key, labelKey, type) {
    var input = document.createElement("input");
    input.className = "bx-in";
    input.type = type || "text";
    input.dir = "ltr";
    input.value = s[key] || "";
    input.placeholder = tr(labelKey);
    input.setAttribute("aria-label", tr(labelKey));
    input.autocomplete = type === "password" ? "new-password" : "off";
    input.spellcheck = false;
    input.setAttribute("autocapitalize", "off");
    if (key === "port") input.inputMode = "numeric";
    input.addEventListener("change", function () {
      s[key] = key === "port" ? (parseInt(input.value, 10) || ports[s.kind]) & 0xffff : input.value;
      if (key === "port") input.value = s.port;
      save();
    });
    return input;
  }

  function row(s, i) {
    var box = document.createElement("div");
    box.className = "bx-server";
    var head = document.createElement("div");
    head.className = "bx-head";
    var num = document.createElement("b");
    num.textContent = String(i + 1);
    var kind = document.createElement("select");
    kind.className = "bx-in";
    kind.setAttribute("aria-label", tr("br_kind"));
    Object.keys(ports).forEach(function (k) {
      var o = document.createElement("option");
      o.value = k;
      o.textContent = tr("br_" + k);
      kind.appendChild(o);
    });
    kind.value = s.kind;
    kind.addEventListener("change", function () {
      if (!s.port || s.port === ports[s.kind]) s.port = ports[kind.value];
      s.kind = kind.value;
      draw();
      save();
    });
    var del = document.createElement("button");
    del.type = "button";
    del.className = "bx-btn";
    del.textContent = tr("br_remove");
    del.addEventListener("click", function () {
      draft.splice(i, 1);
      if (!draft.length) draft.push(blank());
      draw();
      save();
    });
    head.append(num, kind, del);
    var grid = document.createElement("div");
    grid.className = "bx-grid";
    grid.append(
      field(s, "host", "br_host"),
      field(s, "port", "br_port"),
      field(s, "user", s.kind === "ssh" ? "br_user" : "br_user_opt"),
      field(s, "password", s.kind === "ssh" ? "br_pass" : "br_pass_opt", "password")
    );
    box.append(head, grid);
    return box;
  }

  function draw() {
    byId("bridge-list").replaceChildren.apply(byId("bridge-list"), draft.map(row));
  }

  function render() {
    var S = api && api.get();
    if (!S) return;
    byId("sw-emergency").checked = !!S.emergency;
    byId("sw-bridge").checked = !!S.bridge_enabled;
    byId("bridge-body").hidden = !S.bridge_enabled;
    var lang = S.lang || "fa";
    if (draft === null || lang !== drawnLang) {
      if (draft === null) {
        draft = (S.bridges || []).map(function (b) { return Object.assign(blank(), b); });
        if (!draft.length) draft.push(blank());
      }
      drawnLang = lang;
      draw();
    }
  }

  window.SepehrExtras = {
    init: function (hooks) {
      api = hooks;
      byId("sw-emergency").addEventListener("change", function (e) {
        api.get().emergency = e.target.checked;
        api.persist();
      });
      byId("sw-bridge").addEventListener("change", function (e) {
        api.get().bridge_enabled = e.target.checked;
        byId("bridge-body").hidden = !e.target.checked;
        api.persist();
      });
      byId("bridge-add").addEventListener("click", function () {
        if (draft.length >= 8) return;
        draft.push(blank());
        draw();
      });
    },
    render: render
  };
})();

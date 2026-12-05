const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const STATE_TEXT = {
  disconnected: "Bağlı değil",
  connecting: "Bağlanıyor…",
  connected: "Bağlı",
  disconnecting: "Kesiliyor…",
  error: "Hata",
};

let profiles = [];
let selected = null; // profil kimliği, ya da "__new__"
let formFor = undefined; // formun en son hangi profil için doldurulduğu

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

async function call(cmd, args) {
  try {
    return await invoke(cmd, args);
  } catch (e) {
    toast(String(e));
    throw e;
  }
}

function current() {
  return profiles.find((p) => p.profile.id === selected);
}

// ---------- liste ----------

function renderList() {
  const ul = $("list");
  ul.replaceChildren();
  for (const v of profiles) {
    const li = el("li", v.profile.id === selected ? "sel" : "");
    li.append(el("span", "dot " + v.conn.state));
    li.append(el("span", "name", v.profile.name));
    const sub = v.conn.state === "connected" && v.conn.ip ? v.conn.ip : `${v.profile.host}:${v.profile.port}`;
    li.append(el("span", "sub", sub));
    li.onclick = () => select(v.profile.id);
    ul.append(li);
  }
  const n = profiles.filter((v) => v.conn.state === "connected").length;
  $("count").textContent = n ? `${n} bağlı` : "";
}

// ---------- ayrıntı ----------

function fillForm(v) {
  const f = $("form");
  const p = v ? v.profile : { name: "", host: "", port: 443, username: "", realm: "", ask_otp: false, trusted_certs: [] };
  f.name.value = p.name;
  f.host.value = p.host;
  f.port.value = p.port;
  f.username.value = p.username;
  f.password.value = "";
  f.password.placeholder = v && v.has_password ? "Anahtar Zinciri'nde kayıtlı (değiştirmek için yaz)" : "Parola";
  f.realm.value = p.realm || "";
  f.ask_otp.checked = !!p.ask_otp;
  f.trusted_certs.value = (p.trusted_certs || []).join("\n");
  $("btn-delete").hidden = !v;
  resetDelete();
}

function fmtDuration(since) {
  if (!since) return "—";
  let s = Math.max(0, Math.floor(Date.now() / 1000 - since));
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  const pad = (x) => String(x).padStart(2, "0");
  return h ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

function renderDetail() {
  const isNew = selected === "__new__";
  const v = current();
  $("empty").hidden = !!(v || isNew);
  $("detail").hidden = !(v || isNew);
  if (!v && !isNew) return;

  if (formFor !== selected) {
    fillForm(v);
    formFor = selected;
    $("settings").open = isNew || (v && !v.has_password);
    $("d-otp").value = "";
  }

  if (isNew) {
    $("d-name").textContent = "Yeni profil";
    $("d-host").textContent = "";
    for (const id of ["d-pill", "d-toggle", "d-otp", "d-error", "d-warn", "d-stats", "logbox"]) $(id).hidden = true;
    return;
  }
  $("logbox").hidden = false;

  const { profile: p, conn: c } = v;
  $("d-name").textContent = p.name;
  $("d-host").textContent = `${p.host}:${p.port} · ${p.username}`;

  const pill = $("d-pill");
  pill.hidden = false;
  pill.className = "pill " + c.state;
  pill.textContent = STATE_TEXT[c.state] + (c.external ? " (önceki oturum)" : "");

  const btn = $("d-toggle");
  btn.hidden = false;
  const active = c.state === "connected" || c.state === "connecting";
  btn.textContent = active ? "Bağlantıyı kes" : "Bağlan";
  btn.classList.toggle("stop", active);
  btn.disabled = c.state === "disconnecting";
  $("d-otp").hidden = active || c.state === "disconnecting" || !p.ask_otp;

  const err = $("d-error");
  err.hidden = !c.error;
  $("d-error-text").textContent = c.error || "";
  $("d-cert").hidden = !c.pending_cert;
  $("d-cert-hash").textContent = c.pending_cert || "";

  const warn = $("d-warn");
  warn.hidden = !c.warnings.length;
  $("d-warn-list").replaceChildren(...c.warnings.map((w) => el("li", null, w)));

  const stats = $("d-stats");
  stats.hidden = c.state !== "connected";
  $("s-ip").textContent = c.ip || "—";
  $("s-if").textContent = c.iface || "—";
  $("s-time").textContent = fmtDuration(c.since);
  $("s-routes").textContent = c.routes.length ? c.routes.join("   ") : c.external ? "— (önceki oturumdan)" : "—";
}

async function loadLog() {
  if (!selected || selected === "__new__") return;
  const lines = await invoke("get_log", { id: selected });
  const pre = $("log");
  const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 30;
  pre.replaceChildren(
    ...lines.map((l) => {
      const cls = /^ERROR|MULTIGATE-ERROR|sudo:/.test(l) ? "e" : /Tunnel is up/.test(l) ? "ok" : null;
      return el("div", cls, l);
    }),
  );
  if (!lines.length) pre.textContent = "Henüz kayıt yok.";
  if (atBottom) pre.scrollTop = pre.scrollHeight;
}

async function refresh() {
  profiles = await invoke("list_profiles");
  if (selected && selected !== "__new__" && !current()) selected = profiles[0]?.profile.id ?? null;
  if (!selected && profiles.length) selected = profiles[0].profile.id;
  renderList();
  renderDetail();
  loadLog();
}

function select(id) {
  selected = id;
  renderList();
  renderDetail();
  loadLog();
}

// ---------- eylemler ----------

async function toggle() {
  const v = current();
  if (!v) return;
  const s = v.conn.state;
  if (s === "connected" || s === "connecting") {
    await call("disconnect", { id: v.profile.id });
  } else {
    if (!v.has_password) {
      $("settings").open = true;
      $("form").password.focus();
      toast("Önce parolayı girip kaydet.");
      return;
    }
    let otp = null;
    if (v.profile.ask_otp) {
      otp = $("d-otp").value.trim();
      if (!/^\d{4,10}$/.test(otp)) {
        $("d-otp").focus();
        toast("Doğrulama kodunu gir.");
        return;
      }
    }
    $("d-otp").value = "";
    await call("connect", { id: v.profile.id, otp });
  }
  refresh();
}

async function trust() {
  const v = current();
  if (!v || !v.conn.pending_cert) return;
  await call("trust_cert", { id: v.profile.id, digest: v.conn.pending_cert });
  formFor = undefined; // formdaki sertifika listesi yenilensin
  await refresh();
  toggle();
}

async function save(e) {
  e.preventDefault();
  const f = $("form");
  const v = current();
  const profile = {
    id: v ? v.profile.id : "",
    name: f.name.value.trim(),
    host: f.host.value.trim(),
    port: Number(f.port.value),
    username: f.username.value.trim(),
    realm: f.realm.value.trim(),
    ask_otp: f.ask_otp.checked,
    trusted_certs: f.trusted_certs.value.split(/\s+/).map((x) => x.trim().toLowerCase()).filter(Boolean),
  };
  const password = f.password.value || null;
  if (!v && !password) {
    toast("Yeni profil için parola gerekli.");
    return;
  }
  const saved = await call("save_profile", { profile, password });
  selected = saved.id;
  formFor = undefined;
  await refresh();
  toast("Kaydedildi.");
}

function resetDelete() {
  const b = $("btn-delete");
  b.textContent = "Profili sil";
  b.dataset.armed = "";
}

async function del() {
  const b = $("btn-delete");
  if (!b.dataset.armed) {
    b.textContent = "Emin misin? Tekrar bas";
    b.dataset.armed = "1";
    setTimeout(resetDelete, 3000);
    return;
  }
  const v = current();
  if (!v) return;
  await call("delete_profile", { id: v.profile.id });
  selected = null;
  formFor = undefined;
  refresh();
}

async function importFC() {
  const n = await call("import_forticlient");
  toast(n ? `FortiClient'tan ${n} SSL profili alındı.` : "Yeni SSL profili bulunamadı (IPsec profilleri desteklenmiyor).");
  refresh();
}

async function checkSetup() {
  const s = await invoke("setup_status");
  const b = $("setup");
  b.replaceChildren();
  if (!s.openfortivpn) {
    b.append(el("span", null, "openfortivpn kurulu değil. Terminalde: brew install openfortivpn"));
  } else if (s.helper !== "ok") {
    b.append(
      el("span", null,
        s.helper === "outdated"
          ? "VPN yardımcısının yeni sürümü var. Güncellemek için bir kez yönetici parolası gerekecek."
          : "Bağlanabilmek için VPN yardımcısını bir kez kurmak gerekiyor (yönetici parolası sorulur)."),
    );
    const btn = el("button", "primary small", s.helper === "outdated" ? "Güncelle" : "Yardımcıyı kur");
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        await call("install_helper");
        toast("Yardımcı kuruldu.");
      } finally {
        btn.disabled = false;
        checkSetup();
      }
    };
    b.append(btn);
  }
  b.hidden = !b.childElementCount;
}

// ---------- başlangıç ----------

$("d-toggle").onclick = toggle;
$("d-trust").onclick = trust;
$("form").onsubmit = save;
$("btn-delete").onclick = del;
$("btn-import").onclick = importFC;
$("btn-new").onclick = () => select("__new__");
$("d-otp").addEventListener("keydown", (e) => e.key === "Enter" && toggle());

let pending = null;
listen("vpn-changed", () => {
  clearTimeout(pending);
  pending = setTimeout(refresh, 120);
});
listen("focus-profile", async (e) => {
  await refresh();
  select(e.payload);
  const v = current();
  if (v && !v.has_password) {
    $("settings").open = true;
    $("form").password.focus();
  } else if (v && v.profile.ask_otp) {
    $("d-otp").focus();
  }
  checkSetup();
});
window.addEventListener("focus", checkSetup);
setInterval(() => {
  const v = current();
  if (v && v.conn.state === "connected") $("s-time").textContent = fmtDuration(v.conn.since);
}, 1000);

refresh();
checkSetup();

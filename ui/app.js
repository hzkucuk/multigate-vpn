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

const KIND_TAG = { fortinet: "SSL", openconnect: "OC", wireguard: "WG", ipsec: "IPsec" };
const OC_LABEL = {
  anyconnect: "AnyConnect", gp: "GlobalProtect", pulse: "Pulse", nc: "Juniper NC",
  f5: "F5", fortinet: "Fortinet", array: "Array",
};
const ENGINE = {
  fortinet: ["openfortivpn", "brew install openfortivpn"],
  openconnect: ["openconnect", "brew install openconnect"],
  wireguard: ["wireguard", "brew install wireguard-tools"],
  ipsec: ["strongswan", "brew install strongswan"],
};

let profiles = [];
let setup = null;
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
    const name = el("span", "name", v.profile.name);
    name.append(el("span", "tag", KIND_TAG[v.profile.kind] || "SSL"));
    li.append(name);
    const sub = v.conn.state === "connected" && v.conn.ip ? v.conn.ip : hostText(v.profile);
    li.append(el("span", "sub", sub));
    li.onclick = () => select(v.profile.id);
    ul.append(li);
  }
  const n = profiles.filter((v) => v.conn.state === "connected").length;
  $("count").textContent = n ? `${n} bağlı` : "";
}

function hostText(p) {
  if (p.kind === "wireguard") return p.host || "WireGuard";
  if (p.kind === "openconnect" || p.kind === "ipsec") return p.host;
  return `${p.host}:${p.port}`;
}

/** Seçili türe göre alanları göster/gizle. */
function applyKind() {
  const f = $("form");
  const kind = f.kind.value;
  for (const n of f.querySelectorAll("[data-kinds]")) {
    n.hidden = !n.dataset.kinds.split(" ").includes(kind);
  }
  f.host.required = kind !== "wireguard";
  f.port.required = kind === "fortinet";
  // IKEv2 yalnız PSK: kullanıcı adı ve parola yok.
  const pskOnly = kind === "ipsec" && f.ike_version.value === "2psk";
  f.username.required = kind !== "wireguard" && !pskOnly;
  for (const n of f.querySelectorAll("[data-user]")) {
    if (pskOnly) n.hidden = true;
  }
  // Agresif/ana mod yalnızca IKEv1'de anlamlı.
  for (const n of f.querySelectorAll("[data-ike]")) {
    if (kind === "ipsec") n.hidden = n.dataset.ike !== f.ike_version.value;
  }
}

// ---------- ayrıntı ----------

function fillForm(v) {
  const f = $("form");
  const p = v
    ? v.profile
    : { name: "", kind: "fortinet", host: "", port: 443, username: "", realm: "", ask_otp: false,
        trusted_certs: [], oc_protocol: "anyconnect", authgroup: "",
        ike_version: 1, dh_group: 5, pfs: true, aggressive: true, local_id: "" };
  f.name.value = p.name;
  f.kind.value = p.kind || "fortinet";
  f.kind.disabled = !!v; // tür sonradan değiştirilmez; gizli bilgi biçimi farklı
  f.oc_protocol.value = p.oc_protocol || "anyconnect";
  f.authgroup.value = p.authgroup || "";
  f.wgconf.value = "";
  f.wgconf.placeholder = v && v.has_password
    ? "Anahtar Zinciri'nde kayıtlı. Değiştirmek için yapılandırmanın tamamını yapıştır."
    : f.wgconf.dataset.ph || f.wgconf.placeholder;
  f.host.value = p.host;
  f.port.value = p.port;
  f.username.value = p.username;
  f.password.value = "";
  f.password.placeholder = v && v.has_password ? "Anahtar Zinciri'nde kayıtlı (değiştirmek için yaz)" : "Parola";
  f.psk.value = "";
  f.psk.placeholder = v && v.has_password ? "Anahtar Zinciri'nde kayıtlı (değiştirmek için yaz)" : "FortiGate'teki ön paylaşımlı anahtar";
  f.ike_version.value = p.ike_version === 2 && p.psk_only ? "2psk" : String(p.ike_version || 1);
  f.dh_group.value = String(p.dh_group || 5);
  f.pfs.checked = p.pfs !== false;
  f.aggressive.checked = p.aggressive !== false;
  f.local_id.value = p.local_id || "";
  f.split_nets.value = (p.split_nets || []).join("\n");
  f.realm.value = p.realm || "";
  f.ask_otp.checked = !!p.ask_otp;
  f.trusted_certs.value = (p.trusted_certs || []).join("\n");
  $("btn-delete").hidden = !v;
  resetDelete();
  applyKind();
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
  const kindText = p.kind === "openconnect" ? `OpenConnect · ${OC_LABEL[p.oc_protocol] || p.oc_protocol}`
    : p.kind === "wireguard" ? "WireGuard"
    : p.kind === "ipsec" ? `Fortinet IPsec · IKEv${p.ike_version || 1}${p.psk_only ? " · yalnız PSK" : ""}` : "Fortinet SSL VPN";
  $("d-host").textContent = [kindText, hostText(p), p.username].filter(Boolean).join(" · ");

  const eng = ENGINE[p.kind] || ENGINE.fortinet;
  const engineMissing = setup && setup[eng[0]] === false;
  $("d-engine").hidden = !engineMissing;
  $("d-engine").textContent = engineMissing ? `Bu tür için gereken motor kurulu değil. Terminalde: ${eng[1]}` : "";

  const pill = $("d-pill");
  pill.hidden = false;
  pill.className = "pill " + c.state;
  pill.textContent = STATE_TEXT[c.state] + (c.external ? " (önceki oturum)" : "");

  const btn = $("d-toggle");
  btn.hidden = false;
  const active = c.state === "connected" || c.state === "connecting";
  btn.textContent = active ? "Bağlantıyı kes" : "Bağlan";
  btn.classList.toggle("stop", active);
  btn.disabled = c.state === "disconnecting" || (!active && engineMissing);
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
      const cls = /^ERROR|MULTIGATE-ERROR|sudo:/.test(l) ? "e" : /Tunnel is up|MULTIGATE-IPSEC-UP/.test(l) ? "ok" : null;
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
      const wg = v.profile.kind === "wireguard";
      (wg ? $("form").wgconf : $("form").password).focus();
      const ipsec = v.profile.kind === "ipsec";
      if (ipsec) $("form").psk.focus();
      toast(wg ? "Önce WireGuard yapılandırmasını yapıştırıp kaydet."
        : ipsec ? "Önce ön paylaşımlı anahtarı ve parolayı girip kaydet." : "Önce parolayı girip kaydet.");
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
  const kind = f.kind.value;
  const profile = {
    id: v ? v.profile.id : "",
    name: f.name.value.trim(),
    kind,
    host: kind === "wireguard" ? (v ? v.profile.host : "") : f.host.value.trim(),
    port: Number(f.port.value) || 443,
    username: f.username.value.trim(),
    realm: f.realm.value.trim(),
    ask_otp: f.ask_otp.checked,
    oc_protocol: f.oc_protocol.value,
    authgroup: f.authgroup.value.trim(),
    ike_version: f.ike_version.value === "1" ? 1 : 2,
    psk_only: kind === "ipsec" && f.ike_version.value === "2psk",
    dh_group: Number(f.dh_group.value),
    pfs: f.pfs.checked,
    aggressive: f.aggressive.checked,
    local_id: f.local_id.value.trim(),
    split_nets: kind === "ipsec" ? f.split_nets.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) : [],
    // Fortinet özetleri onaltılık; OpenConnect pinleri base64 (büyük/küçük harf önemli).
    trusted_certs: f.trusted_certs.value.split(/\s+/).map((x) => x.trim()).filter(Boolean),
  };
  const password = (kind === "wireguard" ? f.wgconf.value : f.password.value) || null;
  const psk = kind === "ipsec" ? f.psk.value || null : null;
  if (!v && !password && !profile.psk_only) {
    toast(kind === "wireguard" ? "WireGuard yapılandırması gerekli." : "Yeni profil için parola gerekli.");
    return;
  }
  if (kind === "ipsec" && (!v || !v.has_password) && (!psk || (!password && !profile.psk_only))) {
    toast(profile.psk_only ? "IPsec için ön paylaşımlı anahtar gerekli." : "IPsec için ön paylaşımlı anahtar ve parola birlikte gerekli.");
    return;
  }
  const saved = await call("save_profile", { profile, password, psk });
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
  toast(n ? `FortiClient'tan ${n} profil alındı. IPsec profillerinde ön paylaşımlı anahtarı girmen gerekecek.`
    : "FortiClient'ta yeni profil bulunamadı.");
  refresh();
}

async function checkSetup() {
  const s = await invoke("setup_status");
  const changed = JSON.stringify(s) !== JSON.stringify(setup);
  setup = s;
  if (changed) renderDetail();
  const b = $("setup");
  b.replaceChildren();
  if (s.helper !== "ok") {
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
$("form").kind.onchange = applyKind;
$("form").ike_version.onchange = applyKind;
$("form").wgconf.dataset.ph = $("form").wgconf.placeholder;
$("wg-file").onclick = (e) => {
  e.preventDefault();
  $("wg-file-input").click();
};
$("wg-file-input").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const f = $("form");
  f.wgconf.value = await file.text();
  if (!f.name.value) f.name.value = file.name.replace(/\.conf$/i, "");
  e.target.value = "";
};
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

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

// Windows'ta tüneli Windows'un kendi IKEv2 istemcisi kurar; şimdilik yalnız
// Fortinet IPsec IKEv2 (sertifika + EAP) profilleri bağlanır.
const onWindows = () => !!setup && setup.platform === "windows";
const windowsSupported = (p) => p.kind === "ipsec" && p.ike_version === 2 && !!p.gw_cert && !p.psk_only;

function applyPlatform() {
  const win = onWindows();
  const f = $("form");
  for (const o of f.kind.options) o.disabled = win && o.value !== "ipsec";
  for (const o of f.ike_version.options) o.disabled = win && o.value !== "2cert";
  $("btn-import").hidden = win; // FortiClient aktarımı macOS'a özgü
}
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
    const sub = v.conn.state === "connected" && v.conn.ip ? v.conn.ip
      : v.conn.reconnect ? "yeniden bağlanıyor…" : hostText(v.profile);
    li.append(el("span", "sub", sub));
    li.onclick = () => select(v.profile.id);
    ul.append(li);
  }
  const n = profiles.filter((v) => v.conn.state === "connected").length;
  $("count").textContent = n ? `${n} bağlı` : "";
}

/** Kullanıcı adı/parola ile doğrulanıyor mu (WireGuard ve yalnız PSK hayır). */
function hasUserAuth(p) {
  return p.kind !== "wireguard" && !(p.kind === "ipsec" && p.psk_only);
}

/** Bağlanırken parola (ve gerekirse kullanıcı adı) sorulur mu? */
function needsPrompt(p) {
  return hasUserAuth(p) && (!!p.ask_username || p.remember_password === false);
}

/** Bağlanmak için Anahtar Zinciri'nde olması gereken bilgi eksik mi?
 *  IPsec'te PSK her zaman saklanır; parola sorulsa da PSK gerekir. */
function missingSecret(v) {
  if (v.has_password) return false;
  return v.profile.kind === "ipsec" || !needsPrompt(v.profile);
}

function pillText(c) {
  const r = c.reconnect;
  if (c.state === "connecting" && r) {
    const left = r.next_at ? Math.max(0, Math.ceil(r.next_at - Date.now() / 1000)) : null;
    return `Yeniden bağlanıyor (${r.attempt}. deneme${left != null ? `, ${left} sn` : ""})`;
  }
  return STATE_TEXT[c.state] + (c.external ? " (önceki oturum)" : "");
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
  // IKEv2 sertifika + EAP: ağ geçidi Let's Encrypt sertifikasıyla doğrulanır, PSK yok.
  const gwCert = kind === "ipsec" && f.ike_version.value === "2cert";
  for (const n of f.querySelectorAll("[data-psk]")) if (gwCert) n.hidden = true;
  f.host.placeholder = gwCert ? "vpn.example.com (sertifikadaki ad, IP değil)" : "vpn.example.com ya da IP";
  // Agresif/ana mod yalnızca IKEv1'de anlamlı.
  for (const n of f.querySelectorAll("[data-ike]")) {
    if (kind === "ipsec") n.hidden = n.dataset.ike !== f.ike_version.value;
  }
  // Kullanıcı adı soruluyorsa parola da sorulur: "sakla" kapalı ve kilitli.
  const userAuth = kind !== "wireguard" && !pskOnly;
  const askUser = userAuth && f.ask_username.checked;
  if (askUser) f.remember_password.checked = false;
  f.remember_password.disabled = askUser;
  const prompt = userAuth && (askUser || !f.remember_password.checked);
  for (const n of f.querySelectorAll("[data-stored-user]")) if (askUser) n.hidden = true;
  for (const n of f.querySelectorAll("[data-stored-pass]")) if (prompt) n.hidden = true;
  f.username.required = userAuth && !askUser;
  const otp = (kind === "fortinet" || kind === "openconnect") && f.ask_otp.checked;
  const note = $("opt-note");
  note.textContent = otp
    ? "Doğrulama kodu istendiği için kendiliğinden yeniden bağlanma ve açılışta bağlanma yapılmaz."
    : prompt && f.connect_on_launch.checked
      ? "Parola her bağlantıda sorulduğu için açılışta bağlanma atlanır."
      : "";
  note.hidden = !note.textContent;
}

// ---------- ayrıntı ----------

function fillForm(v) {
  const f = $("form");
  const p = v
    ? v.profile
    : { name: "", kind: "fortinet", host: "", port: 443, username: "", realm: "", ask_otp: false,
        trusted_certs: [], oc_protocol: "anyconnect", authgroup: "",
        ike_version: 1, dh_group: 5, pfs: true, aggressive: true, local_id: "",
        auto_reconnect: true, connect_on_launch: false, remember_password: true, ask_username: false };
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
  f.ike_version.value = p.ike_version === 2 && p.psk_only ? "2psk" : p.ike_version === 2 && p.gw_cert ? "2cert" : String(p.ike_version || 1);
  if (!v && onWindows()) {
    f.kind.value = "ipsec";
    f.ike_version.value = "2cert";
  }
  f.dh_group.value = String(p.dh_group || 5);
  f.pfs.checked = p.pfs !== false;
  f.aggressive.checked = p.aggressive !== false;
  f.local_id.value = p.local_id || "";
  f.split_nets.value = (p.split_nets || []).join("\n");
  f.realm.value = p.realm || "";
  f.ask_otp.checked = !!p.ask_otp;
  f.trusted_certs.value = (p.trusted_certs || []).join("\n");
  f.auto_reconnect.checked = p.auto_reconnect !== false;
  f.connect_on_launch.checked = !!p.connect_on_launch;
  f.remember_password.checked = p.remember_password !== false;
  f.ask_username.checked = !!p.ask_username;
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
    $("settings").open = isNew || (v && missingSecret(v));
    $("d-otp").value = "";
    $("d-user").value = "";
    $("d-pass").value = "";
  }

  if (isNew) {
    $("d-name").textContent = "Yeni profil";
    $("d-host").textContent = "";
    for (const id of ["d-pill", "d-toggle", "d-otp", "d-cred", "d-error", "d-warn", "d-stats", "logbox"]) $(id).hidden = true;
    return;
  }
  $("logbox").hidden = false;

  const { profile: p, conn: c } = v;
  $("d-name").textContent = p.name;
  const kindText = p.kind === "openconnect" ? `OpenConnect · ${OC_LABEL[p.oc_protocol] || p.oc_protocol}`
    : p.kind === "wireguard" ? "WireGuard"
    : p.kind === "ipsec" ? `Fortinet IPsec · IKEv${p.ike_version || 1}${p.psk_only ? " · yalnız PSK" : p.gw_cert ? " · sertifika + EAP" : ""}` : "Fortinet SSL VPN";
  $("d-host").textContent = [kindText, hostText(p), p.username].filter(Boolean).join(" · ");

  const eng = ENGINE[p.kind] || ENGINE.fortinet;
  const engineMissing = setup && setup[eng[0]] === false;
  const winUnsupported = onWindows() && !windowsSupported(p);
  $("d-engine").hidden = !engineMissing && !winUnsupported;
  $("d-engine").textContent = winUnsupported
    ? "Bu profil türü Windows'ta henüz desteklenmiyor. Windows'ta yalnızca Fortinet IPsec IKEv2 (sertifika + EAP) profilleri bağlanır."
    : engineMissing ? `Bu tür için gereken motor kurulu değil. Terminalde: ${eng[1]}` : "";

  const pill = $("d-pill");
  pill.hidden = false;
  pill.className = "pill " + c.state;
  pill.textContent = pillText(c);

  const btn = $("d-toggle");
  btn.hidden = false;
  const active = c.state === "connected" || c.state === "connecting";
  btn.textContent = active ? "Bağlantıyı kes" : "Bağlan";
  btn.classList.toggle("stop", active);
  btn.disabled = c.state === "disconnecting" || (!active && engineMissing);
  $("d-otp").hidden = active || c.state === "disconnecting" || !p.ask_otp;
  $("d-cred").hidden = active || c.state === "disconnecting" || !needsPrompt(p);
  $("d-user").hidden = !p.ask_username;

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
    if (missingSecret(v)) {
      $("settings").open = true;
      const wg = v.profile.kind === "wireguard";
      (wg ? $("form").wgconf : $("form").password).focus();
      const ipsec = v.profile.kind === "ipsec";
      if (ipsec) $("form").psk.focus();
      toast(wg ? "Önce WireGuard yapılandırmasını yapıştırıp kaydet."
        : ipsec ? (needsPrompt(v.profile) ? "Önce ön paylaşımlı anahtarı girip kaydet." : "Önce ön paylaşımlı anahtarı ve parolayı girip kaydet.")
        : "Önce parolayı girip kaydet.");
      return;
    }
    // Parola (ve kullanıcı adı) her bağlantıda soruluyor: yalnız bellekte kalır.
    let username = null;
    let password = null;
    if (needsPrompt(v.profile)) {
      if (v.profile.ask_username) {
        username = $("d-user").value.trim();
        if (!username) {
          $("d-user").focus();
          toast("Kullanıcı adını gir.");
          return;
        }
      }
      password = $("d-pass").value;
      if (!password) {
        $("d-pass").focus();
        toast("Parolayı gir.");
        return;
      }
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
    $("d-pass").value = "";
    await call("connect", { id: v.profile.id, otp, username, password });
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
    gw_cert: kind === "ipsec" && f.ike_version.value === "2cert",
    dh_group: Number(f.dh_group.value),
    pfs: f.pfs.checked,
    aggressive: f.aggressive.checked,
    local_id: f.local_id.value.trim(),
    split_nets: kind === "ipsec" ? f.split_nets.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) : [],
    // Fortinet özetleri onaltılık; OpenConnect pinleri base64 (büyük/küçük harf önemli).
    trusted_certs: f.trusted_certs.value.split(/\s+/).map((x) => x.trim()).filter(Boolean),
    auto_reconnect: f.auto_reconnect.checked,
    connect_on_launch: f.connect_on_launch.checked,
    remember_password: f.remember_password.checked && !f.ask_username.checked,
    ask_username: f.ask_username.checked,
  };
  if (profile.ask_username) profile.username = "";
  // Parola her bağlantıda soruluyorsa formdaki parola gönderilmez.
  const prompt = needsPrompt(profile);
  const password = (kind === "wireguard" ? f.wgconf.value : prompt ? "" : f.password.value) || null;
  const psk = kind === "ipsec" && !profile.gw_cert ? f.psk.value || null : null;
  if (!v && !password && !profile.psk_only && !prompt) {
    toast(kind === "wireguard" ? "WireGuard yapılandırması gerekli." : "Yeni profil için parola gerekli.");
    return;
  }
  if (v && !prompt && needsPrompt(v.profile) && !password && !v.has_password && (kind === "fortinet" || kind === "openconnect")) {
    toast("Parolanın saklanması için parolayı gir.");
    return;
  }
  if (kind === "ipsec" && !profile.gw_cert && prompt && (!v || !v.has_password) && !psk) {
    toast("IPsec için ön paylaşımlı anahtar gerekli.");
    return;
  }
  if (kind === "ipsec" && profile.gw_cert && !prompt && (!v || !v.has_password) && !password) {
    toast("Parola gerekli.");
    return;
  }
  if (kind === "ipsec" && !profile.gw_cert && !prompt && (!v || !v.has_password) && (!psk || (!password && !profile.psk_only))) {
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
  applyPlatform();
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
for (const n of ["ask_otp", "ask_username", "remember_password", "connect_on_launch"]) $("form")[n].onchange = applyKind;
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
for (const id of ["d-otp", "d-user", "d-pass"]) $(id).addEventListener("keydown", (e) => e.key === "Enter" && toggle());

let pending = null;
listen("vpn-changed", () => {
  clearTimeout(pending);
  pending = setTimeout(refresh, 120);
});
listen("focus-profile", async (e) => {
  await refresh();
  select(e.payload);
  const v = current();
  if (v && missingSecret(v)) {
    $("settings").open = true;
    (v.profile.kind === "ipsec" ? $("form").psk : $("form").password).focus();
  } else if (v && needsPrompt(v.profile)) {
    (v.profile.ask_username ? $("d-user") : $("d-pass")).focus();
  } else if (v && v.profile.ask_otp) {
    $("d-otp").focus();
  }
  checkSetup();
});
window.addEventListener("focus", checkSetup);
setInterval(() => {
  const v = current();
  if (v && v.conn.state === "connected") $("s-time").textContent = fmtDuration(v.conn.since);
  // Yeniden bağlanma geri sayımı.
  if (v && v.conn.reconnect) $("d-pill").textContent = pillText(v.conn);
}, 1000);

refresh();
checkSetup();

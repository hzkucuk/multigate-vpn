const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

// Windows'ta pencerenin kendi başlık çubuğu var; üstteki sürükleme boşluğu kısalır.
if (/Windows/i.test(navigator.userAgent)) document.documentElement.dataset.platform = "windows";

const $ = (id) => document.getElementById(id);
const STATE_TEXT = {
  disconnected: "Bağlı değil",
  connecting: "Bağlanıyor…",
  connected: "Bağlı",
  disconnecting: "Kesiliyor…",
  error: "Hata",
};

const KIND_TAG = { fortinet: "SSL", openconnect: "OC", wireguard: "WG", ipsec: "IPsec", openvpn: "OVPN" };
const OC_LABEL = {
  anyconnect: "AnyConnect", gp: "GlobalProtect", pulse: "Pulse", nc: "Juniper NC",
  f5: "F5", fortinet: "Fortinet", array: "Array",
};
const ENGINE = {
  fortinet: ["openfortivpn", "brew install openfortivpn"],
  openconnect: ["openconnect", "brew install openconnect"],
  wireguard: ["wireguard", "brew install wireguard-tools"],
  ipsec: ["strongswan", "brew install strongswan"],
  openvpn: ["openvpn", "brew install openvpn"],
};

let profiles = [];
let setup = null;

// Windows'ta Fortinet IPsec IKEv2 (sertifika + EAP) tünelini Windows'un kendi
// istemcisi, OpenVPN tünelini kullanıcının kurduğu OpenVPN (Interactive
// Service) kurar.
const onWindows = () => !!setup && setup.platform === "windows";
const windowsSupported = (p) =>
  p.kind === "openvpn" || (p.kind === "ipsec" && p.ike_version === 2 && !!p.gw_cert && !p.psk_only);

const WIN_KINDS = ["ipsec", "openvpn"];
const WIN_IKE = ["2cert"];

/** Gizli bilginin saklandığı yer: macOS'ta Anahtar Zinciri, Windows'ta Kimlik Bilgisi Yöneticisi. */
const vault = () => (onWindows() ? "Kimlik Bilgisi Yöneticisi" : "Anahtar Zinciri");

// Seçim kutularının bütün seçenekleri (sayfa yüklenirken). Windows'ta
// desteklenmeyen türler listeden tümüyle çıkarılır.
const ALL_OPTIONS = {};
for (const name of ["kind", "ike_version"]) ALL_OPTIONS[name] = [...$("form")[name].options];

/** Seçim kutusunda yalnız `allowed` (null: hepsi) ve `keep` değerlerini bırakır.
 *  `keep`, desteklenmese de kayıtlı bir profilin değerini göstermek içindir. */
function syncOptions(sel, allowed, keep) {
  const cur = sel.value;
  const opts = ALL_OPTIONS[sel.name].filter((o) => !allowed || allowed.includes(o.value) || o.value === keep);
  sel.replaceChildren(...opts);
  sel.value = opts.some((o) => o.value === cur) ? cur : opts[0].value;
}

/** Gizli bilgi alanlarının yer tutucuları ve saklama yerinin adı. */
function applySecretHints(v) {
  const f = $("form");
  const stored = !!(v && v.has_password);
  const kept = `${vault()}'nde kayıtlı`;
  f.wgconf.placeholder = stored ? `${kept}. Değiştirmek için yapılandırmanın tamamını yapıştır.` : f.wgconf.dataset.ph;
  f.ovpnconf.placeholder = stored ? `${kept}. Değiştirmek için yapılandırmanın tamamını yapıştır.` : f.ovpnconf.dataset.ph;
  f.password.placeholder = stored ? `${kept} (değiştirmek için yaz)` : "Parola";
  f.psk.placeholder = stored ? `${kept} (değiştirmek için yaz)` : "FortiGate'teki ön paylaşımlı anahtar";
  for (const n of document.querySelectorAll("[data-vault]")) n.textContent = vault();
}

function applyPlatform() {
  const win = onWindows();
  const f = $("form");
  // Form kayıtlı bir profili gösteriyorsa onun türü listede kalır.
  const v = formFor === selected ? current() : null;
  syncOptions(f.kind, win ? WIN_KINDS : null, v ? f.kind.value : null);
  syncOptions(f.ike_version, win ? WIN_IKE : null, v ? f.ike_version.value : null);
  $("btn-import").hidden = win; // FortiClient aktarımı macOS'a özgü
  $("ovpn-dns-note").textContent = win
    ? "Sunucunun ittiği DNS sunucusu (dhcp-option DNS) yalnız bu tünelin bağdaştırıcısına yazılır; bütün adları tünele yönlendiren dns ve block-outside-dns ayarları uygulanmaz."
    : "Sunucunun ittiği DNS ayarları uygulanmaz.";
  applySecretHints(v);
  applyKind();
}
let selected = null; // profil kimliği, ya da "__new__"
let prevSelected = null; // "Yeni profil"den vazgeçince dönülecek seçim
let formFor = undefined; // formun en son hangi profil için doldurulduğu
let loaded = false; // profil listesi en az bir kez geldi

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
  // Uzun iletiler (çoğu zaman hata) okunabilecek kadar kalır.
  const ms = Math.min(12000, Math.max(3500, msg.length * 70));
  toast.timer = setTimeout(() => (t.hidden = true), ms);
}

/** Metni panoya kopyalar; izin yoksa `node`un içeriğini seçili bırakır. */
async function copyText(text, node) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const r = document.createRange();
    r.selectNodeContents(node);
    const s = getSelection();
    s.removeAllRanges();
    s.addRange(r);
    return false;
  }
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
  // Liste her durum değişiminde yeniden kurulur; klavye odağı korunur.
  const focused = ul.contains(document.activeElement) ? document.activeElement.dataset.id : null;
  ul.replaceChildren();
  for (const v of profiles) {
    const sel = v.profile.id === selected;
    const li = el("li");
    const item = el("button", sel ? "item sel" : "item");
    item.type = "button";
    item.dataset.id = v.profile.id;
    if (sel) item.setAttribute("aria-current", "true");
    const dot = el("span", "dot " + v.conn.state);
    dot.title = STATE_TEXT[v.conn.state] || "";
    item.append(dot);
    const name = el("span", "name", v.profile.name);
    name.append(el("span", "tag", KIND_TAG[v.profile.kind] || "SSL"));
    item.append(name);
    const sub = v.conn.state === "connected" && v.conn.ip ? v.conn.ip
      : v.conn.reconnect ? "yeniden bağlanıyor…" : hostText(v.profile);
    item.append(el("span", "sub", sub));
    item.setAttribute("aria-label", `${v.profile.name}, ${STATE_TEXT[v.conn.state] || ""}`);
    item.onclick = () => select(v.profile.id);
    li.append(item);
    ul.append(li);
    if (focused === v.profile.id) item.focus();
  }
  const n = profiles.filter((v) => v.conn.state === "connected").length;
  $("count").textContent = n ? `${n} bağlı` : "";
  $("btn-new").classList.toggle("on", selected === "__new__");
}

/** Kullanıcı adı/parola ile doğrulanıyor mu (WireGuard, yalnız PSK ve
 *  auth-user-pass içermeyen OpenVPN hayır). */
function hasUserAuth(p) {
  if (p.kind === "openvpn") return !!p.ovpn_user_auth;
  return p.kind !== "wireguard" && !(p.kind === "ipsec" && p.psk_only);
}

/** OpenVPN formunda kullanıcı adı/parola gerekiyor mu? Yeni yapıştırılan
 *  yapılandırmaya, yoksa kayıtlı profile bakılır. Asıl karar uygulamada
 *  (yapılandırma denetlenirken) verilir; bu yalnız alanları göstermek için. */
function ovpnAuth() {
  const text = $("form").ovpnconf.value;
  if (text.trim()) return /^[ \t]*(--)?auth-user-pass[ \t]*([#;].*)?\r?$/m.test(text);
  const v = current();
  return !!(v && v.profile.kind === "openvpn" && v.profile.ovpn_user_auth);
}

/** Bağlanırken parola (ve gerekirse kullanıcı adı) sorulur mu? */
function needsPrompt(p) {
  return hasUserAuth(p) && (!!p.ask_username || p.remember_password === false);
}

/** Bağlanmak için saklanmış olması gereken gizli bilgi eksik mi?
 *  IPsec'te PSK her zaman saklanır; parola sorulsa da PSK gerekir.
 *  Sertifika + EAP'ta PSK yoktur: parola soruluyorsa saklanacak bir şey kalmaz. */
function missingSecret(v) {
  if (v.has_password) return false;
  const p = v.profile;
  if (p.kind === "ipsec" && !p.gw_cert) return true;
  if (p.kind === "openvpn") return true; // yapılandırma her zaman saklanır
  return !needsPrompt(p);
}

/** Eksik gizli bilgi için odaklanılacak form alanı. */
function secretField(p) {
  const f = $("form");
  return p.kind === "wireguard" ? f.wgconf : p.kind === "openvpn" ? f.ovpnconf : p.kind === "ipsec" && !p.gw_cert ? f.psk : f.password;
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
  if (p.kind === "openvpn") return p.host || "OpenVPN";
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
  f.host.required = kind !== "wireguard" && kind !== "openvpn";
  f.port.required = kind === "fortinet";
  // IKEv2 yalnız PSK: kullanıcı adı ve parola yok.
  const pskOnly = kind === "ipsec" && f.ike_version.value.endsWith("psk");
  // OpenVPN: yapılandırmada auth-user-pass yoksa kullanıcı adı ve parola yok.
  const noUser = pskOnly || (kind === "openvpn" && !ovpnAuth());
  f.username.required = kind !== "wireguard" && !noUser;
  for (const n of f.querySelectorAll("[data-user]")) {
    if (noUser) n.hidden = true;
  }
  // IKEv2 sertifika + EAP: ağ geçidi Let's Encrypt sertifikasıyla doğrulanır, PSK yok.
  const gwCert = kind === "ipsec" && f.ike_version.value === "2cert";
  for (const n of f.querySelectorAll("[data-psk]")) if (gwCert) n.hidden = true;
  f.host.placeholder = gwCert ? "vpn.example.com (sertifikadaki ad, IP değil)" : "vpn.example.com ya da IP";
  // Agresif/ana mod yalnızca IKEv1'de anlamlı.
  for (const n of f.querySelectorAll("[data-ike]")) {
    if (kind === "ipsec") n.hidden = !n.dataset.ike.split(" ").includes(f.ike_version.value);
  }
  // Kullanıcı adı soruluyorsa parola da sorulur: "sakla" kapalı ve kilitli.
  const userAuth = kind !== "wireguard" && !noUser;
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
  // Windows'un yerleşik istemcisi DH grubu, PFS, yerel kimlik ve ağ listesini
  // profilden almaz: bu alanlar gösterilmez, yerine kısa bir açıklama çıkar.
  const win = onWindows();
  if (win) for (const n of f.querySelectorAll("[data-nowin]")) n.hidden = true;
  $("win-note").hidden = !win;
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
  const ikeValue = p.psk_only ? `${p.ike_version || 1}psk` : p.ike_version === 2 && p.gw_cert ? "2cert" : String(p.ike_version || 1);
  const win = onWindows();
  syncOptions(f.kind, win ? WIN_KINDS : null, v ? p.kind || "fortinet" : null);
  syncOptions(f.ike_version, win ? WIN_IKE : null, v ? ikeValue : null);
  f.name.value = p.name;
  f.kind.value = p.kind || "fortinet";
  f.kind.disabled = !!v; // tür sonradan değiştirilmez; gizli bilgi biçimi farklı
  f.oc_protocol.value = p.oc_protocol || "anyconnect";
  f.authgroup.value = p.authgroup || "";
  f.wgconf.value = "";
  f.ovpnconf.value = "";
  f.host.value = p.host;
  f.port.value = p.port;
  f.username.value = p.username;
  f.password.value = "";
  f.psk.value = "";
  applySecretHints(v);
  f.ike_version.value = ikeValue;
  if (!v && win) {
    f.kind.value = WIN_KINDS[0];
    f.ike_version.value = WIN_IKE[0];
  }
  f.dh_group.value = String(p.dh_group || 5);
  f.pfs.checked = p.pfs !== false;
  f.aggressive.checked = p.aggressive !== false;
  f.local_id.value = p.local_id || "";
  f.any_peer_id.checked = !!p.any_peer_id;
  f.lan_overlap.checked = !!p.lan_overlap;
  f.local_id_type.value = p.local_id_type || "fqdn";
  f.ciphers.value = p.ciphers || "standard";
  f.dh_group2.value = String(p.dh_group2 || 0);
  f.split_nets.value = (p.split_nets || []).join("\n");
  f.dns_domains.value = (p.dns_domains || []).join("\n");
  f.dns_servers.value = (p.dns_servers || []).join("\n");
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
  $("empty").hidden = !!(v || isNew) || !loaded;
  $("detail").hidden = !(v || isNew);
  if (!v && !isNew) {
    const none = !profiles.length;
    $("empty-title").textContent = none ? "Henüz profil yok" : "Profil seçilmedi";
    $("empty-text").textContent = none
      ? "Bağlanmak istediğin her VPN için bir profil ekle. Profiller aynı anda bağlı kalabilir."
      : "Soldan bir profil seç ya da yenisini ekle.";
    return;
  }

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
    for (const id of ["d-pill", "d-toggle", "d-otp", "d-cred", "d-engine", "d-error", "d-warn", "d-note", "d-stats", "logbox"]) $(id).hidden = true;
    $("btn-save").textContent = "Profili ekle";
    return;
  }
  $("logbox").hidden = false;
  $("btn-save").textContent = "Kaydet";

  const { profile: p, conn: c } = v;
  $("d-name").textContent = p.name;
  const kindText = p.kind === "openconnect" ? `OpenConnect · ${OC_LABEL[p.oc_protocol] || p.oc_protocol}`
    : p.kind === "wireguard" ? "WireGuard"
    : p.kind === "openvpn" ? "OpenVPN"
    : p.kind === "ipsec" ? `Fortinet IPsec · IKEv${p.ike_version || 1}${p.psk_only ? " · yalnız PSK" : p.gw_cert ? " · sertifika + EAP" : ""}` : "Fortinet SSL VPN";
  $("d-host").textContent = [kindText, hostText(p), p.username].filter(Boolean).join(" · ");

  const eng = ENGINE[p.kind] || ENGINE.fortinet;
  const engineMissing = setup && setup[eng[0]] === false;
  const winUnsupported = onWindows() && !windowsSupported(p);
  const engBox = $("d-engine");
  engBox.hidden = !engineMissing && !winUnsupported;
  if (winUnsupported) {
    engBox.textContent = (p.kind === "fortinet" || !p.kind
      ? "Fortinet SSL VPN Windows'ta desteklenmiyor."
      : "Bu profil türü Windows'ta desteklenmiyor.")
      + " Windows'ta yalnızca Fortinet IPsec IKEv2 (sertifika + EAP) ve OpenVPN profilleri bağlanır.";
  } else if (engineMissing && onWindows() && p.kind === "openvpn") {
    const dl = el("button", "small", "İndirme sayfasını aç");
    dl.type = "button";
    dl.onclick = () => call("ovpn_download").catch(() => {});
    engBox.replaceChildren(
      setup.ovpn === "outdated"
        ? "Kurulu OpenVPN eski: 2.7 ya da sonrası gerekli. Yeni sürümü resmî sayfadan indirip kur, sonra bu pencereye dön. "
        : "OpenVPN kurulu değil. OpenVPN 2.7 ya da sonrasını resmî sayfadan indirip kur (OpenVPN Interactive Service seçili kalsın), sonra bu pencereye dön. ",
      dl,
    );
  } else if (engineMissing) {
    engBox.replaceChildren(
      `Bu tür için gereken motor (${eng[0]}) kurulu değil. Kurmak için Terminal'de şunu çalıştır: `,
      el("code", "cmd", eng[1]),
    );
  } else {
    engBox.replaceChildren();
  }

  const pill = $("d-pill");
  pill.hidden = false;
  pill.className = "pill " + c.state;
  pill.textContent = pillText(c);

  const btn = $("d-toggle");
  btn.hidden = false;
  const active = c.state === "connected" || c.state === "connecting";
  btn.textContent = active ? "Bağlantıyı kes" : "Bağlan";
  btn.classList.toggle("stop", active);
  btn.disabled = c.state === "disconnecting" || (!active && (engineMissing || winUnsupported));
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
  $("d-note").hidden = !c.notes.length;
  $("d-note-list").replaceChildren(...c.notes.map((n) => el("li", null, n)));

  const stats = $("d-stats");
  stats.hidden = c.state !== "connected";
  $("s-ip").textContent = c.ip || "—";
  $("s-if").textContent = c.iface || "—";
  $("s-time").textContent = fmtDuration(c.since);
  $("s-routes").textContent = c.routes.length ? c.routes.join("   ") : c.external ? "— (önceki oturumdan)" : "—";
}

async function loadLog() {
  if (!selected || selected === "__new__") return;
  const id = selected;
  let lines;
  try {
    lines = await invoke("get_log", { id });
  } catch {
    return; // profil bu arada silinmiş olabilir
  }
  if (id !== selected) return; // yanıt beklenirken başka profile geçildi
  const pre = $("log");
  const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 30;
  pre.replaceChildren(
    ...lines.map((l) => {
      const cls = /^ERROR|MULTIGATE-ERROR|sudo:|^Options error|^Exiting due to fatal error|^AUTH: Received control message: AUTH_FAILED/.test(l) ? "e"
        : /Tunnel is up|MULTIGATE-IPSEC-UP|^Initialization Sequence Completed/.test(l) ? "ok" : null;
      return el("div", cls, l);
    }),
  );
  if (!lines.length) pre.replaceChildren(el("div", "none", "Henüz kayıt yok. Bağlanınca motorun çıktısı burada görünür."));
  $("btn-copy-log").disabled = !lines.length;
  if (atBottom) pre.scrollTop = pre.scrollHeight;
}

async function refresh() {
  profiles = await invoke("list_profiles");
  loaded = true;
  if (selected && selected !== "__new__" && !current()) selected = profiles[0]?.profile.id ?? null;
  if (!selected && profiles.length) selected = profiles[0].profile.id;
  renderList();
  renderDetail();
  loadLog();
  renderSetup();
}

function select(id) {
  if (id === "__new__" && selected !== "__new__") prevSelected = selected;
  selected = id;
  renderList();
  renderDetail();
  loadLog();
}

function newProfile() {
  select("__new__");
  $("form").name.focus();
}

/** Kaydedilmemiş değişiklikleri atar. Yeni profilde önceki seçime (yoksa boş
 *  duruma) döner; düzenlemede formu kayıtlı değerlerle doldurup kapatır. */
function cancelEdit() {
  if (selected === "__new__") {
    const back = profiles.some((v) => v.profile.id === prevSelected) ? prevSelected : profiles[0]?.profile.id ?? null;
    formFor = undefined;
    select(back);
    $("btn-new").focus();
  } else if (current()) {
    formFor = undefined;
    renderDetail();
    $("settings").open = false;
    $("settings").querySelector("summary").focus();
  }
}

// ---------- eylemler ----------

let toggling = false;
async function toggle() {
  if (toggling) return; // çift tıklama ikinci bir bağlantı başlatmasın
  toggling = true;
  try {
    await doToggle();
  } catch {
    refresh(); // hata bildirildi; durumu yeniden çiz
  } finally {
    toggling = false;
  }
}

async function doToggle() {
  const v = current();
  if (!v) return;
  const s = v.conn.state;
  if (s === "connected" || s === "connecting") {
    await call("disconnect", { id: v.profile.id });
  } else {
    if (missingSecret(v)) {
      $("settings").open = true;
      const wg = v.profile.kind === "wireguard";
      const psk = v.profile.kind === "ipsec" && !v.profile.gw_cert;
      secretField(v.profile).focus();
      toast(wg ? "Önce WireGuard yapılandırmasını yapıştırıp kaydet."
        : v.profile.kind === "openvpn" ? "Önce OpenVPN yapılandırmasını yapıştırıp kaydet."
        : psk ? (needsPrompt(v.profile) ? "Önce ön paylaşımlı anahtarı girip kaydet." : "Önce ön paylaşımlı anahtarı ve parolayı girip kaydet.")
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
        toast("Doğrulama kodunu gir (4-10 rakam).");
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

let saving = false;
async function save(e) {
  e.preventDefault();
  if (saving) return;
  saving = true;
  $("btn-save").disabled = true;
  try {
    await doSave();
  } catch {
    // hata bildirildi; form olduğu gibi kalır
  } finally {
    saving = false;
    $("btn-save").disabled = false;
  }
}

async function doSave() {
  const f = $("form");
  const v = current();
  const kind = f.kind.value;
  const profile = {
    id: v ? v.profile.id : "",
    name: f.name.value.trim(),
    kind,
    // WireGuard ve OpenVPN'de sunucu yapılandırmadan çıkarılır.
    host: kind === "wireguard" || kind === "openvpn" ? (v ? v.profile.host : "") : f.host.value.trim(),
    port: Number(f.port.value) || 443,
    username: f.username.value.trim(),
    realm: f.realm.value.trim(),
    ask_otp: f.ask_otp.checked,
    oc_protocol: f.oc_protocol.value,
    authgroup: f.authgroup.value.trim(),
    ike_version: f.ike_version.value.startsWith("1") ? 1 : 2,
    psk_only: kind === "ipsec" && f.ike_version.value.endsWith("psk"),
    gw_cert: kind === "ipsec" && f.ike_version.value === "2cert",
    dh_group: Number(f.dh_group.value),
    pfs: f.pfs.checked,
    aggressive: f.aggressive.checked,
    local_id: f.local_id.value.trim(),
    any_peer_id: kind === "ipsec" && f.ike_version.value !== "2cert" && f.any_peer_id.checked,
    lan_overlap: kind === "ipsec" && f.lan_overlap.checked,
    local_id_type: f.local_id_type.value,
    ciphers: f.ciphers.value,
    dh_group2: Number(f.dh_group2.value),
    split_nets: kind === "ipsec" ? f.split_nets.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) : [],
    dns_domains: kind === "ipsec" ? f.dns_domains.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) : [],
    dns_servers: kind === "ipsec" ? f.dns_servers.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) : [],
    // Fortinet özetleri onaltılık; OpenConnect pinleri base64 (büyük/küçük harf önemli).
    trusted_certs: f.trusted_certs.value.split(/\s+/).map((x) => x.trim()).filter(Boolean),
    auto_reconnect: f.auto_reconnect.checked,
    connect_on_launch: f.connect_on_launch.checked,
    remember_password: f.remember_password.checked && !f.ask_username.checked,
    ask_username: f.ask_username.checked,
    // Uygulama yapılandırmadan yeniden çıkarır; burada yalnız formdaki karar için.
    ovpn_user_auth: kind === "openvpn" && ovpnAuth(),
  };
  if (profile.ask_username) profile.username = "";
  // Parola her bağlantıda soruluyorsa formdaki parola gönderilmez.
  const prompt = needsPrompt(profile);
  const password = (kind === "wireguard" ? f.wgconf.value : prompt ? "" : f.password.value) || null;
  const psk = kind === "ipsec" && !profile.gw_cert ? f.psk.value || null : null;
  const config = kind === "openvpn" ? f.ovpnconf.value || null : null;
  if (kind === "openvpn") {
    if (!v && !config) {
      toast("OpenVPN yapılandırmasını yapıştır ya da .ovpn dosyasından al.");
      f.ovpnconf.focus();
      return;
    }
    if (profile.ovpn_user_auth && !prompt && !password && (!v || !v.has_password || !hasUserAuth(v.profile) || needsPrompt(v.profile))) {
      toast("Yapılandırma kullanıcı adı ve parola istiyor: parolayı gir.");
      f.password.focus();
      return;
    }
    const saved = await call("save_profile", { profile, password, psk: null, config });
    selected = saved.id;
    formFor = undefined;
    await refresh();
    toast(savedText(v));
    return;
  }
  if (!v && !password && !profile.psk_only && !prompt) {
    toast(kind === "wireguard" ? "WireGuard yapılandırmasını yapıştır ya da .conf dosyasından al." : "Yeni profil için parolayı gir.");
    (kind === "wireguard" ? f.wgconf : f.password).focus();
    return;
  }
  if (v && !prompt && needsPrompt(v.profile) && !password && !v.has_password && (kind === "fortinet" || kind === "openconnect")) {
    toast("Parolanın saklanması için parolayı gir.");
    f.password.focus();
    return;
  }
  if (kind === "ipsec" && !profile.gw_cert && prompt && (!v || !v.has_password) && !psk) {
    toast("IPsec için ön paylaşımlı anahtarı gir.");
    f.psk.focus();
    return;
  }
  if (kind === "ipsec" && profile.gw_cert && !prompt && (!v || !v.has_password) && !password) {
    toast("Parolayı gir.");
    f.password.focus();
    return;
  }
  if (kind === "ipsec" && !profile.gw_cert && !prompt && (!v || !v.has_password) && (!psk || (!password && !profile.psk_only))) {
    toast(profile.psk_only ? "IPsec için ön paylaşımlı anahtarı gir." : "IPsec için ön paylaşımlı anahtarı ve parolayı birlikte gir.");
    (!psk ? f.psk : f.password).focus();
    return;
  }
  const saved = await call("save_profile", { profile, password, psk });
  selected = saved.id;
  formFor = undefined;
  await refresh();
  toast(savedText(v));
}

/** Kayıt iletisi. Açık bir tünelin ayarları ancak yeniden bağlanınca
 *  (tünel yeniden kurulunca) geçerli olur: bunu söyle. */
function savedText(v) {
  if (!v) return "Profil eklendi.";
  const live = v.conn.state === "connected" || v.conn.state === "connecting";
  return live ? "Kaydedildi. Yeni ayarlar bağlantıyı kesip yeniden bağlanınca geçerli olur." : "Kaydedildi.";
}

let deleteTimer = null;
function resetDelete() {
  clearTimeout(deleteTimer);
  const b = $("btn-delete");
  b.textContent = "Profili sil";
  b.dataset.armed = "";
}

async function del() {
  const b = $("btn-delete");
  const v = current();
  if (!v) return;
  if (!b.dataset.armed) {
    const active = v.conn.state === "connected" || v.conn.state === "connecting";
    b.textContent = active ? "Bağlantı kesilip silinecek. Onaylamak için yeniden tıkla" : "Silmek için yeniden tıkla";
    b.dataset.armed = "1";
    clearTimeout(deleteTimer);
    deleteTimer = setTimeout(resetDelete, 4000);
    return;
  }
  resetDelete();
  const name = v.profile.name;
  await call("delete_profile", { id: v.profile.id });
  selected = null;
  formFor = undefined;
  await refresh();
  toast(`“${name}” silindi.`);
}

async function importFC() {
  const n = await call("import_forticlient");
  toast(n ? `FortiClient'tan ${n} profil aktarıldı. IPsec profillerinde ön paylaşımlı anahtarı ayarlardan girmen gerekir.`
    : "FortiClient'ta aktarılacak yeni profil bulunamadı.");
  refresh();
}

async function checkSetup() {
  const s = await invoke("setup_status");
  const changed = JSON.stringify(s) !== JSON.stringify(setup);
  setup = s;
  if (changed) {
    applyPlatform();
    renderDetail();
  }
  renderSetup();
}

/** Üstteki kurulum uyarısı: macOS'ta yardımcı, Windows'ta OpenVPN yetkisi
 *  (yalnız bir OpenVPN profili varsa). */
function renderSetup() {
  const s = setup;
  if (!s) return;
  const b = $("setup");
  const needGrant = s.ovpn === "unauthorized" && profiles.some((v) => v.profile.kind === "openvpn");
  const key = `${s.helper}|${needGrant}`;
  // Yalnız durum değişince yeniden kurulur: kurulum sürerken düğme kilitli kalsın.
  if (b.dataset.state === key) return;
  b.dataset.state = key;
  b.replaceChildren();
  if (needGrant) {
    // Grup üyeliği kalıcı ve geniş bir yetki: UAC'den önce ne olacağı açıkça
    // yazılır ve ikinci bir tıklamayla onay istenir.
    const intro =
      "OpenVPN tünellerini açabilmek için hesabının bir kez OpenVPN yöneticileri grubuna eklenmesi gerekiyor (yönetici onayı istenir).";
    const msg = el("span", null, intro);
    const btn = el("button", "primary small", "OpenVPN için yetki ver");
    const cancel = el("button", "small", "Vazgeç");
    cancel.type = "button";
    cancel.hidden = true;
    const reset = () => {
      delete btn.dataset.armed;
      btn.textContent = "OpenVPN için yetki ver";
      msg.textContent = intro;
      cancel.hidden = true;
    };
    cancel.onclick = reset;
    btn.onclick = async () => {
      if (!btn.dataset.armed) {
        btn.disabled = true;
        let info;
        try {
          info = await call("ovpn_grant_info");
        } catch {
          return; // hata bildirildi
        } finally {
          btn.disabled = false;
        }
        const [group, user] = info;
        const who = user || "<kullanıcı-adın>";
        msg.textContent =
          `Bu, Windows hesabını (${who}) “${group}” grubuna ekler. Bundan sonra hesabında çalışan her program, ` +
          "onay sorulmadan OpenVPN tüneli kurabilir ve trafiği yönlendirebilir. Uygulamayı kaldırsan da üyelik kalır; " +
          `geri almak için yönetici komut isteminde: net localgroup "${group}" "${who}" /delete`;
        btn.dataset.armed = "1";
        btn.textContent = "Anladım, gruba ekle";
        cancel.hidden = false;
        return;
      }
      btn.disabled = true;
      cancel.disabled = true;
      try {
        await call("ovpn_authorize");
        toast("OpenVPN için yetki verildi.");
      } catch {
        // hata bildirildi
      } finally {
        btn.disabled = false;
        cancel.disabled = false;
        reset();
        checkSetup();
      }
    };
    b.append(msg, btn, cancel);
  } else if (s.helper !== "ok") {
    // Yardımcı durumları: servis yolu (macOS 13+) ve sudo yolu (macOS 12).
    const texts = {
      "service-off": ["VPN yardımcısını bir kez etkinleştirmek gerekiyor. macOS, Sistem Ayarları'nda izin isteyebilir.", "Yardımcıyı etkinleştir"],
      "service-approval": ["VPN yardımcısına Sistem Ayarları › Genel › Giriş Öğeleri ve Uzantılar › “Arka Planda İzin Ver” bölümünde MultiGate VPN için izin ver.", "Sistem Ayarları'nı aç"],
      "service-broken": ["VPN yardımcısı yanıt vermiyor. İzin verilmişse Onar'a bas; uygulama yardımcıyı yeniden kaydeder.", "Onar"],
      "not-in-applications": ["VPN yardımcısı için uygulamayı Programlar (Applications) klasörüne taşı ve oradan aç.", null],
      outdated: ["VPN yardımcısının yeni sürümü var. Güncellemek için bir kez yönetici parolası gerekecek.", "Güncelle"],
      missing: ["Bağlanabilmek için VPN yardımcısını bir kez kurmak gerekiyor (yönetici parolası sorulur).", "Yardımcıyı kur"],
    };
    const [text, label] = texts[s.helper] || texts.missing;
    b.append(el("span", null, text));
    if (label) {
      const btn = el("button", "primary small", label);
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          if (s.helper === "service-approval") {
            await call("open_helper_settings");
          } else {
            await call("install_helper");
            const done = { outdated: "Yardımcı güncellendi.", missing: "Yardımcı kuruldu." }[s.helper];
            if (done) toast(done);
          }
        } catch {
          // hata bildirildi
        } finally {
          btn.disabled = false;
          checkSetup();
        }
      };
      b.append(btn);
    }
  }
  b.hidden = !b.childElementCount;
}

// ---------- başlangıç ----------

$("d-toggle").onclick = toggle;
$("d-trust").onclick = trust;
$("form").onsubmit = save;
$("btn-delete").onclick = del;
$("btn-import").onclick = importFC;
$("btn-new").onclick = newProfile;
$("empty-new").onclick = newProfile;
$("btn-cancel").onclick = cancelEdit;
$("toast").onclick = () => ($("toast").hidden = true);
$("btn-copy-log").onclick = async () => {
  const b = $("btn-copy-log");
  const ok = await copyText($("log").innerText, $("log"));
  b.textContent = ok ? "Kopyalandı" : onWindows() ? "Seçildi: Ctrl+C" : "Seçildi: ⌘C";
  setTimeout(() => (b.textContent = "Günlüğü kopyala"), 2000);
};
// Esc: yeni profilden ya da ayarlar formundaki düzenlemeden vazgeç.
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || e.defaultPrevented || e.isComposing) return;
  if (selected === "__new__" || (current() && $("form").contains(document.activeElement))) {
    e.preventDefault();
    cancelEdit();
  }
});
// Listede yukarı/aşağı oklarıyla gezinme.
$("list").addEventListener("keydown", (e) => {
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  const items = [...$("list").querySelectorAll(".item")];
  const i = items.indexOf(document.activeElement);
  const next = items[i + (e.key === "ArrowDown" ? 1 : -1)];
  if (i < 0 || !next) return;
  e.preventDefault();
  select(next.dataset.id);
  $("list").querySelector(`.item[aria-current="true"]`)?.focus();
});
// ---------- sağ tık menüsü ----------
// Liste öğesinde sağ tık, Shift+F10 ya da menü tuşu: bağlan/kes, düzenle,
// kopya oluştur, yeni profil, sil. Silme menü içinde ikinci tıklamayla onaylanır.
function closeMenu(refocus) {
  const m = $("ctx");
  if (m.hidden) return;
  m.hidden = true;
  m.replaceChildren();
  if (refocus) $("list").querySelector(`.item[aria-current="true"]`)?.focus();
}

function openMenu(id, x, y) {
  select(id);
  const v = current();
  if (!v) return;
  const m = $("ctx");
  m.replaceChildren();
  const live = v.conn.state === "connected" || v.conn.state === "connecting";
  const add = (label, run, cls) => {
    const b = el("button", "ctx-item" + (cls ? " " + cls : ""), label);
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.onclick = run;
    m.append(b);
    return b;
  };
  add(live ? "Bağlantıyı kes" : "Bağlan", () => {
    closeMenu(true);
    toggle();
  });
  add("Düzenle", () => {
    closeMenu(false);
    $("settings").open = true;
    $("form").name.focus();
  });
  add("Kopya oluştur", async () => {
    closeMenu(false);
    const copy = await call("duplicate_profile", { id: v.profile.id });
    selected = copy.id;
    formFor = undefined;
    await refresh();
    // Kopyada ilk iş ad ve ayarları değiştirmek.
    $("settings").open = true;
    $("form").name.focus();
    $("form").name.select();
    toast(`“${copy.name}” oluşturuldu.`);
  });
  add("Yeni profil", () => {
    closeMenu(false);
    newProfile();
  });
  m.append(el("div", "ctx-sep"));
  const del = add("Profili sil", async () => {
    if (!del.dataset.armed) {
      del.dataset.armed = "1";
      del.textContent = live ? "Bağlantı kesilip silinecek: onayla" : "Silmeyi onayla";
      del.focus();
      return;
    }
    closeMenu(false);
    const name = v.profile.name;
    await call("delete_profile", { id: v.profile.id });
    selected = null;
    formFor = undefined;
    await refresh();
    toast(`“${name}” silindi.`);
  }, "danger");
  m.hidden = false;
  // Pencerenin dışına taşmasın.
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(x, innerWidth - r.width - 4)) + "px";
  m.style.top = Math.max(4, Math.min(y, innerHeight - r.height - 4)) + "px";
  m.querySelector(".ctx-item").focus();
}

// Tarayıcının kendi sağ tık menüsü (yenile, yazdır, incele…) çıkmaz. Yalnız
// metin alanlarında ve seçili metinde kalır: kes, kopyala, yapıştır.
document.addEventListener("contextmenu", (e) => {
  const field = e.target.closest?.("textarea, input:not([type=checkbox], [type=radio], [type=button], [type=submit], [type=file])");
  if (!field && getSelection().isCollapsed) e.preventDefault();
});
$("list").addEventListener("contextmenu", (e) => {
  e.preventDefault();
  const item = e.target.closest(".item");
  if (item) openMenu(item.dataset.id, e.clientX, e.clientY);
});
$("list").addEventListener("keydown", (e) => {
  if (!(e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey))) return;
  const item = e.target.closest(".item");
  if (!item) return;
  e.preventDefault();
  const r = item.getBoundingClientRect();
  openMenu(item.dataset.id, r.left + 24, r.bottom);
});
$("ctx").addEventListener("keydown", (e) => {
  const items = [...$("ctx").querySelectorAll(".ctx-item")];
  const i = items.indexOf(document.activeElement);
  if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    closeMenu(true);
  } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    const n = items.length;
    items[(i + (e.key === "ArrowDown" ? 1 : n - 1)) % n].focus();
  } else if (e.key === "Tab") {
    closeMenu(true);
  }
});
document.addEventListener("mousedown", (e) => {
  if (!$("ctx").contains(e.target)) closeMenu(false);
});
window.addEventListener("blur", () => closeMenu(false));
window.addEventListener("resize", () => closeMenu(false));

$("form").kind.onchange = applyKind;
$("form").ike_version.onchange = applyKind;
for (const n of ["ask_otp", "ask_username", "remember_password", "connect_on_launch"]) $("form")[n].onchange = applyKind;
$("form").wgconf.dataset.ph = $("form").wgconf.placeholder;
$("form").ovpnconf.dataset.ph = $("form").ovpnconf.placeholder;
// auth-user-pass satırına göre kullanıcı adı/parola alanları açılır.
$("form").ovpnconf.addEventListener("input", applyKind);
$("ovpn-file").onclick = (e) => {
  e.preventDefault();
  $("ovpn-file-input").click();
};
$("ovpn-file-input").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const f = $("form");
  f.ovpnconf.value = await file.text();
  if (!f.name.value) f.name.value = file.name.replace(/\.(ovpn|conf)$/i, "");
  e.target.value = "";
  applyKind();
};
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
    secretField(v.profile).focus();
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

// ---------- güncelleme ----------

// Kurulum uygulamayı yeniden başlatır ve açık tünelleri keser: tünel varsa
// ikinci tıklamayla onay istenir. İndirilen paketin imzasını uygulama doğrular.
function showUpdate(info) {
  const b = $("update");
  b.replaceChildren();
  b.hidden = !info;
  if (!info) return;
  b.append(el("span", null, `MultiGate VPN ${info.version} hazır.`));
  const btn = el("button", "primary small", "Yükle ve yeniden başlat");
  btn.onclick = async () => {
    const open = profiles.filter((v) => ["connected", "connecting"].includes(v.conn.state)).length;
    if (open && !btn.dataset.armed) {
      btn.dataset.armed = "1";
      btn.textContent = `${open} tünel kesilecek: onaylamak için yeniden tıkla`;
      clearTimeout(showUpdate.timer);
      showUpdate.timer = setTimeout(() => {
        delete btn.dataset.armed;
        btn.textContent = "Yükle ve yeniden başlat";
      }, 6000);
      return;
    }
    clearTimeout(showUpdate.timer);
    btn.disabled = true;
    btn.textContent = "İndiriliyor…";
    try {
      await call("install_update");
    } catch {
      btn.disabled = false;
      delete btn.dataset.armed;
      btn.textContent = "Yeniden dene";
    }
  };
  b.append(btn);
}

listen("update-available", (e) => showUpdate(e.payload));

refresh();
checkSetup();
invoke("pending_update").then(showUpdate, () => {});
invoke("load_problem").then((text) => {
  $("load-problem").textContent = text || "";
  $("load-problem").hidden = !text;
}, () => {});
listen("update-none", (e) => toast(`MultiGate VPN güncel (sürüm ${e.payload}).`));
listen("update-error", (e) => toast(String(e.payload)));
listen("notice", (e) => toast(String(e.payload)));
invoke("about").then(([app, helper]) => {
  $("version").textContent = helper && helper !== app
    ? `Sürüm ${app} · yardımcı ${helper}`
    : `Sürüm ${app}`;
}, () => {});

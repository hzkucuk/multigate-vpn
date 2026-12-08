// FortiGate kurulum rehberi: şablonlar ve komut üretici.
// Değerler gerçek FortiGate'lerde (FortiOS 7.4) denenmiş ayarlardan gelir.
// Komutlar yalnızca bu sayfada üretilir; hiçbir yere gönderilmez.
"use strict";

const $ = (id) => document.getElementById(id);

// Windows'ta pencerenin kendi başlık çubuğu var; kısayol adları da farklı.
const ON_WINDOWS = /Windows/i.test(navigator.userAgent);
if (ON_WINDOWS) document.documentElement.dataset.platform = "windows";

// ---------- girdi denetimi ----------
// Üretilen satırlar FortiGate CLI'ına yapıştırılacağı için tırnak, boşluk
// ve satır sonu gibi karakterler kabul edilmez.
const NAME = /^[A-Za-z0-9_.-]{1,35}$/;
const GROUP = /^[A-Za-z0-9_.@ -]{1,35}$/;
const HOST = /^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$/;
const EMAIL = /^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$/;

function ip4(s) {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const o of p) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(o) || +o > 255) return null;
    n = n * 256 + +o;
  }
  return n;
}
function dotted(n) {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".");
}
function cidr(s) {
  const m = /^([0-9.]+)\/([0-9]{1,2})$/.exec(s.trim());
  if (!m) return null;
  const a = ip4(m[1]);
  const len = +m[2];
  if (a === null || len < 8 || len > 32) return null;
  const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
  if ((a & ~mask) >>> 0 !== 0) return null; // ana makine bitleri dolu
  return { addr: dotted(a), mask: dotted(mask), len };
}

// Uzun, rastgele bir ön paylaşımlı anahtar (yalnız harf ve rakam: CLI'da güvenli).
function randomPsk(len = 40) {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  return Array.from(buf, (x) => abc[x % abc.length]).join("");
}

// ---------- şablonlar ----------
// platform durumları: "ok" = gerçek ağ geçidinde denendi, "untested" = kodlandı
// ama denenmedi, "plan" = planlandı, "consider" = değerlendiriliyor,
// "no" = platformun istemcisi desteklemiyor.
const TEMPLATES = {
  eap: {
    title: "IKEv2 · Sertifika + EAP",
    short: "Önerilen. Her kullanıcı kendi adı ve parolasıyla girer; ağ geçidi Let's Encrypt sertifikasıyla kendini kanıtlar.",
    platforms: { macOS: "ok", Windows: "ok", iPhone: "consider", Android: "consider" },
    needs: ["acme", "group"],
  },
  psk: {
    title: "IKEv2 · Yalnız PSK",
    short: "Kullanıcı adı yok; ortak, uzun bir anahtarla girilir. Kişisel hesap ve tek tek iptal yok.",
    platforms: { macOS: "ok", Windows: "no", iPhone: "consider", Android: "consider" },
    needs: [],
  },
  pskeap: {
    title: "IKEv2 · PSK + EAP",
    short: "Ağ geçidi ortak anahtarla, kullanıcı kendi adı ve parolasıyla doğrulanır. Sertifika gerekmez; Windows'un kendi istemcisi bu birleşimi desteklemez.",
    platforms: { macOS: "untested", Windows: "no", iPhone: "consider", Android: "consider" },
    needs: ["group"],
  },
  xauth: {
    title: "IKEv1 · PSK + XAuth",
    short: "Eski FortiClient kurulumlarıyla uyumlu. Yeni kurulumda IKEv2 şablonlarından birini seç.",
    platforms: { macOS: "ok", Windows: "no", iPhone: "consider", Android: "consider" },
    needs: ["group"],
  },
};

const STATUS = { ok: "✓ denendi", untested: "kodlandı, denenmedi", plan: "planlandı", consider: "değerlendiriliyor", no: "desteklemiyor" };

// ---------- komut üretimi ----------
function common(v) {
  // Faz 1 / faz 2 için ortak, performans ve kararlılık ayarları.
  return {
    p1tail: [
      "set dhgrp 14",
      "set keylife 86400",
      "set dpd on-idle",
      "set dpd-retryinterval 20",
      "set nattraversal enable",
      "set fragmentation enable",
      "set keepalive 10",
      "set idle-timeout disable",
    ],
    policy: (dst, services) => [
      "config firewall policy",
      "edit 0",
      `set name "${v.name}_remote"`,
      `set srcintf "${v.name}"`,
      `set dstintf "${v.lanIf}"`,
      "set action accept",
      `set srcaddr "${v.name}_range"`,
      `set dstaddr "${dst}"`,
      'set schedule "always"',
      `set service ${services}`,
      "set logtraffic all",
      "set tcp-mss-sender 1320",
      "set tcp-mss-receiver 1320",
      `set comments "MultiGate ${v.tpl}"`,
      "next",
      "end",
    ],
  };
}

function addresses(v) {
  return [
    "config firewall address",
    `edit "${v.name}_range"`,
    "set type iprange",
    `set start-ip ${v.poolStart}`,
    `set end-ip ${v.poolEnd}`,
    "next",
    `edit "${v.name}_split"`,
    `set subnet ${v.net.addr} ${v.net.mask}`,
    "next",
    "end",
  ];
}

function acmeLines(v) {
  return [
    "config system acme",
    `set interface "${v.wanIf}"`,
    "end",
    "config vpn certificate local",
    `edit "${v.cert}"`,
    "set enroll-protocol acme2",
    `set acme-domain "${v.domain}"`,
    `set acme-email "${v.email}"`,
    "next",
    "end",
  ];
}

function phase2(v, proposal, pfs) {
  return [
    "config vpn ipsec phase2-interface",
    `edit "${v.name}"`,
    `set phase1name "${v.name}"`,
    `set proposal ${proposal}`,
    pfs ? "set pfs enable" : "set pfs disable",
    ...(pfs ? ["set dhgrp 14"] : []),
    "set keylifeseconds 43200",
    // IKEv2 istemcileri ağ geçidinin bölünmüş ağ listesini (INTERNAL_IP4_SUBNET)
    // her zaman uygulamaz; split'i traffic selector belirler.
    `set src-subnet ${v.net.addr} ${v.net.mask}`,
    "set dst-subnet 0.0.0.0 0.0.0.0",
    "next",
    "end",
  ];
}

function build(v) {
  const c = common(v);
  const out = [];
  if (v.tpl === "eap") out.push(...acmeLines(v), "");
  if (v.tpl !== "psk") {
    out.push(
      "config user group",
      `edit "${v.group}"`,
      "next",
      "end",
      ""
    );
  }
  out.push(...addresses(v), "");
  out.push("config vpn ipsec phase1-interface", `edit "${v.name}"`, "set type dynamic", `set interface "${v.wanIf}"`);
  if (v.tpl === "eap") {
    out.push(
      "set ike-version 2",
      "set authmethod signature",
      `set certificate "${v.cert}"`,
      "set peertype any",
      "set net-device disable",
      "set mode-cfg enable",
      "set proposal aes128gcm-prfsha256 aes256gcm-prfsha384 aes128-sha256 aes256-sha256",
      "set eap enable",
      "set eap-identity send-request",
      `set authusrgrp "${v.group}"`,
      "set reauth disable"
    );
  } else if (v.tpl === "pskeap") {
    out.push(
      "set ike-version 2",
      "set authmethod psk",
      "set peertype any",
      "set net-device disable",
      "set mode-cfg enable",
      "set proposal aes128gcm-prfsha256 aes256gcm-prfsha384 aes128-sha256 aes256-sha256",
      "set eap enable",
      "set eap-identity send-request",
      `set authusrgrp "${v.group}"`,
      `set psksecret ${v.psk}`,
      "set reauth disable"
    );
  } else if (v.tpl === "psk") {
    out.push(
      "set ike-version 2",
      "set authmethod psk",
      "set peertype any",
      "set net-device disable",
      "set mode-cfg enable",
      "set proposal aes128gcm-prfsha256 aes256gcm-prfsha384 aes128-sha256 aes256-sha256",
      `set psksecret ${v.psk}`,
      "set reauth disable"
    );
  } else {
    out.push(
      "set ike-version 1",
      "set mode aggressive",
      "set authmethod psk",
      "set peertype any",
      "set net-device disable",
      "set mode-cfg enable",
      "set proposal aes128-sha256 aes256-sha256",
      "set xauthtype auto",
      `set authusrgrp "${v.group}"`,
      `set psksecret ${v.psk}`
    );
  }
  out.push(
    `set ipv4-start-ip ${v.poolStart}`,
    `set ipv4-end-ip ${v.poolEnd}`,
    "set ipv4-netmask 255.255.255.255",
    `set ipv4-split-include "${v.name}_split"`,
    ...c.p1tail,
    `set comments "MultiGate ${v.tpl}"`,
    "next",
    "end",
    ""
  );
  // macOS istemcisi IKEv2'de ESP için GCM önermez (kernel yolu doğrulanmadı);
  // Windows GCM kullanır. Liste ikisini de kapsar.
  const p2 = v.tpl === "xauth" ? "aes128-sha256 aes256-sha256" : "aes128gcm aes256gcm aes128-sha256 aes256-sha256";
  out.push(...phase2(v, p2, true), "");
  out.push(...c.policy(v.dst, v.services));
  return out.join("\n");
}

function clientSteps(v) {
  const net = `${v.net.addr}/${v.net.len}`;
  if (v.tpl === "eap") {
    return [
      ["Windows", `MultiGate VPN'de: Yeni profil → Tür: Fortinet IPsec, IKE sürümü: “IKEv2 (sertifika + EAP)”, Sunucu: ${v.domain} (IP değil; sertifikadaki adla eşleşmeli), kullanıcı adı ve parola. Tüneli Windows'un yerleşik IKEv2 istemcisi kurar; şifreleme ayarları ve tünelden geçecek ağlar ağ geçidinden alınır, profilde ayrıca girilmez. Windows sürümü hâlâ geliştiriliyor: yayımlanmış bir yükleyici yok, derlemeler imzasız. Uygulama olmadan da Windows'un kendi VPN ayarlarıyla bağlanılabilir: tür IKEv2, kimlik doğrulama EAP-MSCHAPv2 (kullanıcı adı ve parola), split tünel açık.`],
      ["macOS", `Yeni profil → Tür: Fortinet IPsec, IKE sürümü: “IKEv2 (sertifika + EAP)”, Sunucu: ${v.domain} (IP değil; sertifikadaki ad), kullanıcı adı ve parola, DH: 14, PFS açık, Tünelden geçecek ağlar: ${net}. PSK gerekmez. Ağ geçidinin sertifikası Let's Encrypt kökleriyle ve sunucu adıyla doğrulanır; bunun için FortiGate'te faz 1'in localid'si boş kalmalı (varsayılan).`],
    ];
  }
  if (v.tpl === "psk") {
    return [
      ["macOS", `Yeni profil → Tür: Fortinet IPsec, IKE sürümü: “IKEv2 (yalnız PSK)”, Sunucu: ${v.domain || "ağ geçidi adresi"}, Ön paylaşımlı anahtar: yukarıdaki anahtar, DH: 14, PFS açık, Tünelden geçecek ağlar: ${net}.`],
      ["Windows", "Windows'un IKEv2 istemcisi PSK kabul etmez; Windows kullanıcıları için “Sertifika + EAP” şablonunu kur."],
    ];
  }
  if (v.tpl === "pskeap") {
    return [
      ["macOS", `Yeni profil → Tür: Fortinet IPsec, IKE sürümü: “IKEv2 (EAP)”, Sunucu: ${v.domain || "ağ geçidi adresi"}, kullanıcı adı ve parola, Ön paylaşımlı anahtar: yukarıdaki anahtar, DH: 14, PFS açık, Tünelden geçecek ağlar: ${net}. (Bu birleşim kodlandı ama gerçek ağ geçidinde henüz denenmedi.)`],
      ["Windows", "Windows'un IKEv2 istemcisi EAP'ta ağ geçidi sertifikası ister; Windows kullanıcıları için “Sertifika + EAP” şablonunu kur."],
    ];
  }
  return [
    ["macOS", `Yeni profil → Tür: Fortinet IPsec, IKE sürümü: “IKEv1 (XAuth)”, agresif mod açık, Sunucu: ${v.domain || "ağ geçidi adresi"}, kullanıcı adı ve parola, Ön paylaşımlı anahtar: yukarıdaki anahtar, DH: 14, PFS açık.`],
    ["Windows", "Windows'un kendi istemcisi IKEv1 + XAuth desteklemez."],
  ];
}

// ---------- sayfa ----------
let psk = randomPsk();

// Her şablonun kendi varsayılan adı ve havuzu var: iki şablon aynı
// FortiGate'te yan yana kurulabilsin. Kullanıcı değiştirdiyse dokunulmaz.
const DEFAULTS = {
  eap: { name: "mg-eap", pool: ["10.250.10.1", "10.250.10.50"] },
  psk: { name: "mg-psk", pool: ["10.250.11.1", "10.250.11.50"] },
  pskeap: { name: "mg-pskeap", pool: ["10.250.12.1", "10.250.12.50"] },
  xauth: { name: "mg-xauth", pool: ["10.250.13.1", "10.250.13.50"] },
};
const isDefault = (field, val) => Object.values(DEFAULTS).some((d) => field(d) === val);

function applyDefaults(tpl) {
  const d = DEFAULTS[tpl];
  if (isDefault((x) => x.name, $("g-name").value.trim())) $("g-name").value = d.name;
  if (isDefault((x) => x.pool[0], $("g-pool-start").value.trim())) $("g-pool-start").value = d.pool[0];
  if (isDefault((x) => x.pool[1], $("g-pool-end").value.trim())) $("g-pool-end").value = d.pool[1];
}

function read() {
  const v = {
    tpl: document.querySelector('input[name="tpl"]:checked').value,
    name: $("g-name").value.trim(),
    wanIf: $("g-wan").value.trim(),
    lanIf: $("g-lan").value.trim(),
    domain: $("g-domain").value.trim().toLowerCase(),
    email: $("g-email").value.trim(),
    cert: $("g-cert").value.trim(),
    group: $("g-group").value.trim(),
    poolStart: $("g-pool-start").value.trim(),
    poolEnd: $("g-pool-end").value.trim(),
    net: cidr($("g-net").value),
    dst: $("g-dst").value.trim(),
    services: $("g-svc").value.trim(),
    psk,
  };
  const errs = [];
  if (!NAME.test(v.name) || v.name.length > 15) errs.push("Tünel adı: en çok 15 karakter, harf/rakam/_ . -");
  if (!NAME.test(v.wanIf)) errs.push("WAN arayüzü adı geçersiz.");
  if (!NAME.test(v.lanIf)) errs.push("LAN arayüzü adı geçersiz.");
  if (v.tpl === "eap") {
    if (!HOST.test(v.domain)) errs.push("Alan adı geçersiz (ör. vpn.example.com).");
    if (!EMAIL.test(v.email)) errs.push("E-posta geçersiz.");
    if (!NAME.test(v.cert)) errs.push("Sertifika adı geçersiz.");
  } else if (v.domain && !HOST.test(v.domain)) {
    errs.push("Alan adı geçersiz.");
  }
  if (v.tpl !== "psk" && !GROUP.test(v.group)) errs.push("Kullanıcı grubu adı geçersiz.");
  const a = ip4(v.poolStart);
  const b = ip4(v.poolEnd);
  if (a === null || b === null || b < a || b - a > 1000) errs.push("Adres havuzu: geçerli bir aralık (en çok 1000 adres).");
  if (!v.net) errs.push("Tünelden geçecek ağ: CIDR, ör. 10.10.0.0/24 (ana makine bitleri sıfır).");
  if (v.net && a !== null) {
    const lo = ip4(v.net.addr);
    const hi = lo + 2 ** (32 - v.net.len) - 1;
    if ((a >= lo && a <= hi) || (b >= lo && b <= hi)) errs.push("Adres havuzu, tünelden geçecek ağın içinde olmamalı.");
  }
  if (!GROUP.test(v.dst)) errs.push("Hedef adres nesnesi geçersiz.");
  if (!/^("[A-Za-z0-9_. -]{1,35}" ?)+$/.test(v.services)) errs.push('Servisler: tırnak içinde, ör. "HTTPS" "RDP" "PING".');
  return { v, errs };
}

function render() {
  const tplName = document.querySelector('input[name="tpl"]:checked').value;
  const t = TEMPLATES[tplName];
  $("t-short").textContent = t.short;
  $("t-platforms").replaceChildren();
  for (const [p, s] of Object.entries(t.platforms)) {
    const li = document.createElement("li");
    li.className = "plat " + s;
    li.textContent = `${p}: ${STATUS[s]}`;
    $("t-platforms").append(li);
  }
  for (const el of document.querySelectorAll("[data-tpl]")) {
    el.hidden = !el.dataset.tpl.split(" ").includes(tplName);
  }
  const { v, errs } = read();
  $("g-errors").hidden = errs.length === 0;
  $("g-errors").replaceChildren();
  for (const e of errs) {
    const li = document.createElement("li");
    li.textContent = e;
    $("g-errors").append(li);
  }
  $("g-psk").textContent = psk;
  $("cli").textContent = errs.length ? "" : build(v);
  $("cli").hidden = errs.length > 0;
  $("cli-empty").hidden = errs.length === 0;
  $("btn-copy").disabled = errs.length > 0;
  $("client").replaceChildren();
  if (!errs.length) {
    for (const [p, txt] of clientSteps(v)) {
      const dt = document.createElement("dt");
      dt.textContent = p;
      const dd = document.createElement("dd");
      dd.textContent = txt;
      $("client").append(dt, dd);
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  for (const el of document.querySelectorAll("input, select")) el.addEventListener("input", render);
  for (const el of document.querySelectorAll('input[name="tpl"]')) {
    el.addEventListener("change", () => {
      applyDefaults(el.value);
      render();
    });
  }
  applyDefaults(document.querySelector('input[name="tpl"]:checked').value);
  $("btn-psk").addEventListener("click", () => {
    psk = randomPsk();
    render();
  });
  $("btn-copy").addEventListener("click", async () => {
    const text = $("cli").textContent;
    try {
      await navigator.clipboard.writeText(text);
      $("btn-copy").textContent = "Kopyalandı";
    } catch {
      // Pano izni yoksa metni seçili bırak; kullanıcı klavyeyle kopyalar.
      const r = document.createRange();
      r.selectNodeContents($("cli"));
      const s = getSelection();
      s.removeAllRanges();
      s.addRange(r);
      $("btn-copy").textContent = ON_WINDOWS ? "Seçildi: Ctrl+C" : "Seçildi: ⌘C";
    }
    setTimeout(() => ($("btn-copy").textContent = "Komutları kopyala"), 2000);
  });
  render();
});

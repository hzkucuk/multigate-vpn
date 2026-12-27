//! Profiller: diskte JSON (gizli bilgi içermez), parolalar, IPsec ön
//! paylaşımlı anahtarları, WireGuard ve OpenVPN yapılandırmaları macOS
//! Anahtar Zinciri'nde.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const KEYCHAIN_SERVICE: &str = "MultiGate VPN";
const FORTICLIENT_PLIST: &str = "/Library/Application Support/Fortinet/FortiClient/conf/vpn.plist";
pub const OC_PROTOCOLS: [&str; 7] = ["anyconnect", "gp", "pulse", "nc", "f5", "fortinet", "array"];
/// IPsec için desteklenen Diffie-Hellman grupları.
pub const DH_GROUPS: [u8; 14] = [2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 28, 29, 30, 31];
/// IPsec şifre listeleri (yardımcının `--ciphers` değerleri).
pub const CIPHERS: [&str; 3] = ["standard", "wide", "legacy"];
/// IPsec yerel kimlik türleri (yardımcının `--localid-type` değerleri).
pub const LOCAL_ID_TYPES: [&str; 3] = ["fqdn", "keyid", "email"];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Fortinet SSL VPN, openfortivpn ile.
    #[default]
    Fortinet,
    /// OpenConnect: AnyConnect, GlobalProtect, Pulse, F5, Array, Fortinet…
    Openconnect,
    /// WireGuard, wg-quick ile.
    Wireguard,
    /// Fortinet IPsec (IKEv1 XAuth ya da IKEv2 EAP), strongSwan ile.
    Ipsec,
    /// OpenVPN, .ovpn yapılandırmasıyla (macOS'ta yardımcı, Windows'ta
    /// OpenVPN Interactive Service).
    Openvpn,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: Kind,
    /// Fortinet: ana makine. OpenConnect: sunucu adresi (port/yol içerebilir).
    /// WireGuard: yalnızca gösterim için, yapılandırmadaki Endpoint.
    /// OpenVPN: yalnızca gösterim için, yapılandırmadaki ilk remote.
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    /// Fortinet: SHA-256 özetleri. OpenConnect: pin-sha256:… parmak izleri.
    #[serde(default)]
    pub trusted_certs: Vec<String>,
    #[serde(default)]
    pub realm: String,
    #[serde(default)]
    pub ask_otp: bool,
    /// OpenConnect protokolü: anyconnect, gp, pulse, nc, f5, fortinet, array.
    #[serde(default)]
    pub oc_protocol: String,
    /// OpenConnect kimlik doğrulama grubu (authgroup).
    #[serde(default)]
    pub authgroup: String,
    /// IPsec: IKE sürümü, 1 ya da 2.
    #[serde(default = "default_ike")]
    pub ike_version: u8,
    /// IPsec: Diffie-Hellman grubu (faz 1, PFS açıksa faz 2).
    #[serde(default = "default_dh")]
    pub dh_group: u8,
    /// IPsec: faz 2'de PFS.
    #[serde(default = "yes")]
    pub pfs: bool,
    /// IPsec (IKEv1): agresif mod. Kapalıysa ana mod.
    #[serde(default = "yes")]
    pub aggressive: bool,
    /// IPsec: yerel kimlik (FortiClient'taki "Local ID"), çoğu zaman boş.
    #[serde(default)]
    pub local_id: String,
    /// IPsec (macOS): yerel kimliğin türü, bkz. `LOCAL_ID_TYPES`.
    #[serde(default = "default_local_id_type")]
    pub local_id_type: String,
    /// IPsec (macOS): şifre listesi, bkz. `CIPHERS`.
    #[serde(default = "default_ciphers")]
    pub ciphers: String,
    /// IPsec (macOS): faz 2 (PFS) DH grubu; 0 ise faz 1'inki.
    #[serde(default)]
    pub dh_group2: u8,
    /// IPsec (PSK kipleri, macOS): ağ geçidi kendini bağlanılan IP'den başka bir
    /// kimlikle tanıtabilir (ör. modem arkasında iç adresiyle).
    #[serde(default)]
    pub any_peer_id: bool,
    /// IPsec (macOS): uzak ağ, Mac'in bulunduğu yerel ağla aynı olsa da
    /// tünele alınır.
    #[serde(default)]
    pub lan_overlap: bool,
    /// IPsec: yalnız ön paylaşımlı anahtar, kullanıcı adı/parola yok.
    #[serde(default)]
    pub psk_only: bool,
    /// IPsec: tünelden geçecek ağlar (CIDR). Boşsa ağ geçidinin seçtiği ağlar.
    #[serde(default)]
    pub split_nets: Vec<String>,
    /// IPsec (macOS): tünel DNS'i. Tünel açıkken bu alanlardaki adlar bu
    /// sunuculara (tünelin içinde) sorulur; bkz. helper/src/dns.rs.
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_domains: Vec<String>,
    /// Bağlıyken kendiliğinden düşerse yeniden bağlan.
    #[serde(default = "yes")]
    pub auto_reconnect: bool,
    /// Uygulama açılınca bağlan.
    #[serde(default)]
    pub connect_on_launch: bool,
    /// Kullanıcı parolası Anahtar Zinciri'nde saklanır. Kapalıysa her
    /// bağlantıda sorulur. IPsec PSK'sı ve WireGuard yapılandırması her
    /// zaman saklanır.
    #[serde(default = "yes")]
    pub remember_password: bool,
    /// Kullanıcı adı saklanmaz, her bağlantıda (parolayla birlikte) sorulur.
    #[serde(default)]
    pub ask_username: bool,
    /// IPsec (IKEv2): ağ geçidi Let's Encrypt sertifikasıyla, kullanıcı
    /// EAP-MSCHAPv2 ile doğrulanır. Ön paylaşımlı anahtar yok; sunucu, sertifikadaki
    /// alan adı olmalı.
    #[serde(default)]
    pub gw_cert: bool,
    /// OpenVPN: yapılandırmada `auth-user-pass` var; kullanıcı adı ve parola
    /// gerekir. Kaydederken yapılandırmadan çıkarılır, arayüzden gelen
    /// değere güvenilmez.
    #[serde(default)]
    pub ovpn_user_auth: bool,
}

fn default_local_id_type() -> String {
    "fqdn".into()
}

fn default_ciphers() -> String {
    "standard".into()
}

/// FortiClient öneri listelerine ("AES128|SHA1,3DES|MD5") yeten en güçlü
/// şifre listesi: her fazda en az bir çifti kapsayan. Listede 3DES/MD5
/// geçmesi tek başına zayıf listeyi açmaz.
fn ciphers_for(phases: &[String]) -> &'static str {
    let covers = |enc: &[&str], auth: &[&str]| {
        phases.iter().filter(|p| !p.trim().is_empty()).all(|p| {
            p.to_ascii_uppercase().split(',').any(|pair| {
                pair.split_once('|')
                    .is_some_and(|(e, a)| enc.contains(&e.trim()) && auth.contains(&a.trim()))
            })
        })
    };
    if covers(&["AES128", "AES256"], &["SHA1", "SHA256"]) {
        "standard"
    } else if covers(
        &["AES128", "AES192", "AES256"],
        &["SHA1", "SHA256", "SHA384", "SHA512"],
    ) {
        "wide"
    } else {
        "legacy"
    }
}

impl Profile {
    /// Kullanıcı adı/parola ile kimlik doğrulanıyor mu? WireGuard, IPsec
    /// yalnız PSK ve auth-user-pass içermeyen OpenVPN'de hayır.
    pub fn has_user_auth(&self) -> bool {
        match self.kind {
            Kind::Wireguard => false,
            Kind::Openvpn => self.ovpn_user_auth,
            Kind::Ipsec => !self.psk_only,
            Kind::Fortinet | Kind::Openconnect => true,
        }
    }

    /// Bağlanırken kullanıcıdan parola (ve gerekirse kullanıcı adı) istenir mi?
    pub fn needs_prompt(&self) -> bool {
        self.has_user_auth() && (self.ask_username || !self.remember_password)
    }
}

/// Profil kaydedilirken Anahtar Zinciri'nde yapılacak iş.
#[derive(Debug, PartialEq, Eq)]
pub enum SecretAction {
    /// Dokunma.
    Keep,
    /// Bu değeri yaz.
    Store(String),
    /// Kayıtlıysa sil.
    Delete,
}

/// Kaydetme sırasında gizli bilgiyle ne yapılacağına karar verir. `p`
/// normalize edilmiş olmalı. `old`, Anahtar Zinciri'ndeki kaydı yalnızca
/// gerektiğinde okur (izin sorusu açabilir). `was_prompting`: profilin
/// önceki hâli parolayı her bağlantıda soruyordu. `psk`: IPsec'te ön
/// paylaşımlı anahtar, OpenVPN'de yapılandırma (.ovpn). `kind_changed`:
/// profilin önceki türü gizli bilgiyi başka biçimde saklıyordu (bkz.
/// `same_secret_format`); eski kayıt okunmaz ve korunmaz.
pub fn plan_secret(
    p: &Profile,
    password: Option<&str>,
    psk: Option<&str>,
    was_prompting: bool,
    kind_changed: bool,
    old: impl FnOnce() -> Option<String>,
) -> Result<SecretAction, String> {
    let password = password.filter(|s| !s.trim().is_empty());
    let psk = psk.filter(|s| !s.trim().is_empty());
    if kind_changed && p.kind != Kind::Openvpn {
        // Eski kayıt başka bir türün biçiminde: yeni bilgi yoksa silinir,
        // parola ya da yapılandırma diye kullanılmaz.
        // fn işaretçisi: kapanış türüyle sonsuz örnekleme olmasın.
        let none: fn() -> Option<String> = || None;
        return Ok(
            match plan_secret(p, password, psk, was_prompting, false, none)? {
                SecretAction::Keep => SecretAction::Delete,
                a => a,
            },
        );
    }
    match p.kind {
        Kind::Wireguard => Ok(match password {
            Some(conf) => {
                check_wireguard(conf)?;
                SecretAction::Store(conf.to_string())
            }
            None => SecretAction::Keep,
        }),
        Kind::Openvpn => {
            let conf = psk;
            if let Some(c) = conf {
                check_openvpn(c)?;
            } else if kind_changed {
                // Başka türden kalmış kayıt (ör. IPsec'in "PSK\nparola"sı)
                // yapılandırma sanılmasın.
                return Err(
                    "Tür OpenVPN'e değişti: OpenVPN yapılandırmasını yapıştır ya da .ovpn dosyasından al"
                        .into(),
                );
            }
            // Parola yalnız auth-user-pass varsa ve her bağlantıda sorulmuyorsa saklanır.
            let want_pw = p.has_user_auth() && !p.needs_prompt();
            let new_pw = password.filter(|_| want_pw);
            if !p.id.is_empty()
                && conf.is_none()
                && new_pw.is_none()
                && !p.needs_prompt()
                && !was_prompting
            {
                return Ok(SecretAction::Keep);
            }
            // Her şey yeniden girildiyse eski kayda gerek yok (okunamıyor olabilir).
            let complete = conf.is_some() && (!want_pw || new_pw.is_some());
            let old = if p.id.is_empty() || kind_changed || complete {
                None
            } else {
                old()
            };
            let parts = old.as_deref().and_then(split_ovpn);
            let conf = conf
                .or(parts.map(|o| o.1))
                .ok_or("OpenVPN yapılandırmasını yapıştır ya da .ovpn dosyasından al")?;
            let pw = if want_pw {
                new_pw
                    .or(parts.map(|o| o.0).filter(|p| !p.is_empty()))
                    .ok_or("Parolayı gir")?
            } else {
                ""
            };
            let sec = ovpn_secret(pw, conf)?;
            Ok(if old.as_deref() == Some(sec.as_str()) {
                SecretAction::Keep
            } else {
                SecretAction::Store(sec)
            })
        }
        Kind::Fortinet | Kind::Openconnect => Ok(if p.needs_prompt() {
            SecretAction::Delete
        } else {
            match password {
                Some(pw) => SecretAction::Store(pw.to_string()),
                None => SecretAction::Keep,
            }
        }),
        Kind::Ipsec if p.gw_cert => {
            // PSK yok: kayıt yalnız parolayı taşır ("\nparola").
            if p.needs_prompt() {
                return Ok(SecretAction::Delete);
            }
            Ok(match password {
                Some(pw) => SecretAction::Store(cert_secret(pw)?),
                None => {
                    let old = if p.id.is_empty() { None } else { old() };
                    let has_pw = old
                        .as_deref()
                        .and_then(split_ipsec)
                        .is_some_and(|(_, pw)| !pw.is_empty());
                    if !has_pw {
                        return Err("Parolayı gir".into());
                    }
                    SecretAction::Keep
                }
            })
        }
        Kind::Ipsec => {
            let psk_only = !p.has_user_auth();
            if p.needs_prompt() {
                // Yalnız PSK saklanır; kayıtlı bir parola varsa atılır.
                if let Some(psk) = psk {
                    return Ok(SecretAction::Store(ipsec_secret(psk, "", true)?));
                }
                let old = old();
                return Ok(match old.as_deref().and_then(split_ipsec) {
                    Some((psk, pw)) if !pw.is_empty() => {
                        SecretAction::Store(ipsec_secret(psk, "", true)?)
                    }
                    _ => SecretAction::Keep,
                });
            }
            if password.is_none() && psk.is_none() {
                if was_prompting && !psk_only {
                    // Parola daha önce saklanmıyordu: kayıtta yalnız PSK var.
                    let old = old();
                    let has_pw = old
                        .as_deref()
                        .and_then(split_ipsec)
                        .is_some_and(|(_, pw)| !pw.is_empty());
                    if !has_pw {
                        return Err("Parolanın saklanması için parolayı da gir".into());
                    }
                }
                return Ok(SecretAction::Keep);
            }
            // Biri boş bırakıldıysa Anahtar Zinciri'ndeki değeri koru.
            // İkisi de girildiyse eski kayda gerek yok (okunamıyor olabilir).
            let complete = psk.is_some() && (psk_only || password.is_some());
            let old = if p.id.is_empty() || complete {
                None
            } else {
                old()
            };
            let old = old.as_deref().and_then(split_ipsec);
            let psk = psk.or(old.map(|o| o.0));
            let pw = if psk_only {
                Some("")
            } else {
                password.or(old.map(|o| o.1)).filter(|p| !p.is_empty())
            };
            let (Some(psk), Some(pw)) = (psk, pw) else {
                return Err(if psk_only {
                    "IPsec için ön paylaşımlı anahtar gerekli".into()
                } else {
                    "IPsec için ön paylaşımlı anahtar ve parola birlikte gerekli".into()
                });
            };
            Ok(SecretAction::Store(ipsec_secret(psk, pw, psk_only)?))
        }
    }
}

/// Bağlanırken sorulan parolanın denetimi (Anahtar Zinciri'ne yazılanla aynı).
pub fn valid_password(s: &str) -> bool {
    plain(s, 256)
}

/// IPsec split ağı: ana makine bitleri sıfır IPv4 CIDR, önek 1-32.
/// Tünel DNS alanı: yardımcıdaki kuralın aynısı (helper/src/dns.rs).
pub fn valid_dns_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || d.starts_with('.') || d.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = labels[labels.len() - 1];
    labels.len() >= 2
        && labels.iter().all(label_ok)
        && last.bytes().any(|b| b.is_ascii_lowercase())
        && last != "arpa"
}

fn validate_dns(p: &Profile) -> Result<(), String> {
    if p.dns_servers.is_empty() && p.dns_domains.is_empty() {
        return Ok(());
    }
    if p.dns_servers.is_empty() || p.dns_domains.is_empty() {
        return Err("Tünel DNS'i için hem alan adı hem DNS sunucusu yaz".into());
    }
    if p.dns_servers.len() > 2 {
        return Err("Tünel DNS'i: en çok 2 sunucu".into());
    }
    if p.dns_domains.len() > 8 {
        return Err("Tünel DNS'i: en çok 8 alan adı".into());
    }
    for sv in &p.dns_servers {
        match sv.parse::<std::net::Ipv4Addr>() {
            Ok(ip)
                if !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_broadcast()) => {}
            _ => {
                return Err(format!(
                    "Geçersiz DNS sunucusu: {sv} (IPv4 adresi, ör. 10.0.0.10)"
                ))
            }
        }
    }
    let host = p.host.trim_end_matches('.').to_ascii_lowercase();
    for d in &p.dns_domains {
        if !valid_dns_domain(d) {
            return Err(format!(
                "Geçersiz alan adı: {d} (ör. corp.example.com ya da sirket.local)"
            ));
        }
        if host == *d || host.ends_with(&format!(".{d}")) {
            return Err(format!(
                "{d}, ağ geçidinin kendi adını ({}) kapsıyor: tünel düşünce yeniden bağlanılamazdı. Daha dar bir alan yaz",
                p.host
            ));
        }
    }
    Ok(())
}

pub fn valid_split_net(s: &str) -> bool {
    let Some((a, p)) = s.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(p)) = (a.parse::<std::net::Ipv4Addr>(), p.parse::<u8>()) else {
        return false;
    };
    let v = u32::from(ip);
    let first = v >> 24;
    // 0/8, geri döngü, link-local, çoklu yayın ve ayrılmış bloklar (yardımcıyla aynı).
    let reserved = p < 3
        || first == 0
        || first == 127
        || first >= 224
        || (v >> 16) == 0xA9FE
        || (p < 8 && (first >> (8 - p)) == 0);
    (1..=32).contains(&p)
        && format!("{ip}/{p}") == s
        && v & !(u32::MAX << (32 - p as u32)) == 0
        && !reserved
}

fn default_port() -> u16 {
    443
}

fn default_ike() -> u8 {
    1
}

fn default_dh() -> u8 {
    5
}

fn yes() -> bool {
    true
}

pub struct Store {
    path: PathBuf,
    pub profiles: Vec<Profile>,
    /// Anahtar Zinciri'nde gizli bilgisi olan profiller. Listeyi göstermek
    /// için Anahtar Zinciri'ni açmayalım: her okuma, uygulamanın imzası
    /// değişince macOS'ta izin sorusu açar ve beklemeye yol açar.
    /// `None`: dizin henüz yok (eski sürümden geçiş), arka planda doldurulur.
    secrets: Option<std::collections::HashSet<String>>,
    /// Açılışta profil dosyası (bütünüyle) okunamadıysa kullanıcıya gösterilir.
    pub load_problem: Option<String>,
    /// Okunamayan dosyanın kopyası da alınamadı: üstüne yazılmaz.
    blocked: bool,
}

/// Önce yanına yazar, sonra yerine koyar: yazım yarıda kesilirse eski dosya
/// bütün kalır.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)
}

/// Okunabilen profiller ve hepsi okunabildi mi. Bozuk ya da bilinmeyen türde
/// bir kayıt ötekileri düşürmez.
fn parse_profiles(data: &[u8]) -> (Vec<Profile>, bool) {
    if let Ok(all) = serde_json::from_slice::<Vec<Profile>>(data) {
        return (all, true);
    }
    let good = serde_json::from_slice::<Vec<serde_json::Value>>(data)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    (good, false)
}

/// Okunamayan dosyanın içeriğini yanında saklar. Ad içeriğin özetinden
/// gelir: aynı dosya her açılışta yeniden kopyalanmaz.
fn keep_broken(path: &Path, data: &[u8]) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(data)[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let name = format!("profiles.bozuk-{hex}.json");
    let copy = path.with_file_name(&name);
    if fs::read(&copy).ok().as_deref() != Some(data) {
        write_atomic(&copy, data)?;
    }
    Ok(name)
}

impl Store {
    pub fn load(dir: &Path) -> Store {
        let path = dir.join("profiles.json");
        let mut load_problem = None;
        let mut blocked = false;
        let profiles = match fs::read(&path) {
            Ok(data) => {
                let (profiles, complete) = parse_profiles(&data);
                if !complete {
                    load_problem = Some(match keep_broken(&path, &data) {
                        Ok(name) => format!(
                            "Profil dosyasının bir bölümü okunamadı ({} profil okundu). Eski dosya silinmedi, {name} adıyla saklandı.",
                            profiles.len()
                        ),
                        Err(e) => {
                            blocked = true;
                            format!("Profil dosyası okunamadı ve kopyası alınamadı ({e}). Üstüne yazılmaması için değişiklikler kaydedilmeyecek.")
                        }
                    });
                }
                profiles
            }
            // Dosya yok: ilk açılış.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                blocked = true;
                load_problem = Some(format!(
                    "Profil dosyası açılamadı ({e}). Üstüne yazılmaması için değişiklikler kaydedilmeyecek; sorunu giderip uygulamayı yeniden başlat."
                ));
                Vec::new()
            }
        };
        let secrets = fs::read_to_string(dir.join("secrets.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        Store {
            path,
            profiles,
            secrets,
            load_problem,
            blocked,
        }
    }

    fn secrets_path(&self) -> PathBuf {
        self.path.with_file_name("secrets.json")
    }

    /// Gizli bilgi kayıtlı mı? Dizin henüz yoksa iyimser davranır.
    pub fn has_secret(&self, id: &str) -> bool {
        self.secrets
            .as_ref()
            .map(|s| s.contains(id))
            .unwrap_or(true)
    }

    pub fn needs_secret_index(&self) -> bool {
        self.secrets.is_none()
    }

    pub fn set_secret_index(&mut self, ids: std::collections::HashSet<String>) {
        self.secrets = Some(ids);
        self.save_secrets();
    }

    pub fn mark_secret(&mut self, id: &str, present: bool) {
        let set = self.secrets.get_or_insert_with(Default::default);
        if present {
            set.insert(id.to_string());
        } else {
            set.remove(id);
        }
        self.save_secrets();
    }

    fn save_secrets(&self) {
        if let Some(set) = &self.secrets {
            let mut ids: Vec<&String> = set.iter().collect();
            ids.sort();
            if let Ok(json) = serde_json::to_string_pretty(&ids) {
                let _ = write_atomic(&self.secrets_path(), json.as_bytes());
            }
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn save(&self) -> Result<(), String> {
        if self.blocked {
            return Err("Kaydedilmedi: açılışta profil dosyası okunamadı, üstüne yazılmadı. Sorunu giderip uygulamayı yeniden başlat".into());
        }
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&self.profiles).map_err(|e| e.to_string())?;
        write_atomic(&self.path, json.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn upsert(&mut self, mut p: Profile) -> Result<Profile, String> {
        normalize(&mut p);
        validate(&p)?;
        if p.id.is_empty() {
            p.id = self.unique_id(&p.name);
        }
        let before = self.profiles.clone();
        match self.profiles.iter_mut().find(|x| x.id == p.id) {
            Some(slot) => *slot = p.clone(),
            None => self.profiles.push(p.clone()),
        }
        self.save_or(before)?;
        Ok(p)
    }

    /// Profilin kopyasını aslının hemen altına ekler. Kopya açılışta kendiliğinden
    /// bağlanmaz: aynı ağ geçidine aynı kullanıcıyla ikinci oturum, aslını
    /// düşürebilir. Gizli bilgiyi çağıran taşır.
    pub fn duplicate(&mut self, id: &str) -> Result<Profile, String> {
        let i = self
            .profiles
            .iter()
            .position(|p| p.id == id)
            .ok_or("Profil bulunamadı")?;
        let mut p = self.profiles[i].clone();
        p.name = self.copy_name(&p.name);
        p.id = self.unique_id(&p.name);
        p.connect_on_launch = false;
        prepare(&mut p)?;
        let before = self.profiles.clone();
        self.profiles.insert(i + 1, p.clone());
        self.save_or(before)?;
        Ok(p)
    }

    /// "Ofis" → "Ofis kopyası", sonra "Ofis kopyası 2"… Uzun ad, ek 64 bayta
    /// sığacak kadar kısaltılır.
    fn copy_name(&self, name: &str) -> String {
        let mut n = 1;
        loop {
            let suffix = match n {
                1 => " kopyası".to_string(),
                n => format!(" kopyası {n}"),
            };
            let mut end = name.len().min(64 - suffix.len());
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            let c = format!("{}{suffix}", name[..end].trim_end());
            if self.profiles.iter().all(|p| p.name != c) {
                return c;
            }
            n += 1;
        }
    }

    /// Kaydeder; yazılamazsa listeyi eski hâline döndürür (ekranda görünen
    /// ile diskteki ayrışmasın).
    fn save_or(&mut self, before: Vec<Profile>) -> Result<(), String> {
        self.save().inspect_err(|_| self.profiles = before)
    }

    /// Yarım kalan bir kaydı geri alır: profil önceki hâline döner, önceden
    /// yoksa listeden çıkar.
    pub fn restore(&mut self, id: &str, old: Option<Profile>) -> Result<(), String> {
        let before = self.profiles.clone();
        match old {
            Some(o) => {
                if let Some(slot) = self.profiles.iter_mut().find(|x| x.id == id) {
                    *slot = o;
                }
            }
            None => self.profiles.retain(|p| p.id != id),
        }
        self.save_or(before)
    }

    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        let before = self.profiles.clone();
        self.profiles.retain(|p| p.id != id);
        self.save_or(before)?;
        let _ = delete_secret(id);
        self.mark_secret(id, false);
        Ok(())
    }

    fn unique_id(&self, name: &str) -> String {
        let base = slug(name);
        let mut id = base.clone();
        let mut n = 2;
        while self.get(&id).is_some() {
            id = format!("{base}-{n}");
            n += 1;
        }
        id
    }

    /// FortiClient'taki SSL VPN ve IPsec profillerini içeri alır. Var olan
    /// profiller (aynı tür ve sunucu) tekrar eklenmez. IPsec ön paylaşımlı
    /// anahtarı FortiClient'ta şifreli durur; kullanıcı girer.
    pub fn import_forticlient(&mut self) -> Result<usize, String> {
        let value = plist::Value::from_file(FORTICLIENT_PLIST)
            .map_err(|e| format!("FortiClient ayarları okunamadı: {e}"))?;
        let profiles = value
            .as_dictionary()
            .and_then(|d| d.get("Profiles"))
            .and_then(|p| p.as_dictionary())
            .ok_or("FortiClient ayarlarında profil yok")?;

        let mut added = 0;
        for (name, v) in profiles {
            let Some(d) = v.as_dictionary() else { continue };
            let int = |k: &str| d.get(k).and_then(|x| x.as_signed_integer());
            let text = |k: &str| {
                d.get(k)
                    .and_then(|x| x.as_string())
                    .unwrap_or("")
                    .to_string()
            };
            // IPsec profillerinde Phase1Proposals bulunur.
            if d.contains_key("Phase1Proposals") {
                // Yalnızca ön paylaşımlı anahtarlı profiller (sertifikalı değil).
                let host = text("Server");
                if int("AuthMethod").unwrap_or(0) != 0
                    || host.is_empty()
                    || self
                        .profiles
                        .iter()
                        .any(|p| p.kind == Kind::Ipsec && p.host == host)
                {
                    continue;
                }
                let dh = int("Phase1DHGroup")
                    .and_then(|g| u8::try_from(g).ok())
                    .filter(|g| DH_GROUPS.contains(g))
                    .unwrap_or(5);
                let local_id = text("LocalID");
                let p = Profile {
                    id: String::new(),
                    name: name.clone(),
                    kind: Kind::Ipsec,
                    host,
                    port: 500,
                    username: text("User"),
                    trusted_certs: vec![],
                    realm: String::new(),
                    ask_otp: false,
                    oc_protocol: String::new(),
                    authgroup: String::new(),
                    ike_version: if int("IKEVersion") == Some(2) { 2 } else { 1 },
                    dh_group: dh,
                    pfs: int("Phase2PFSEnabled") != Some(0),
                    aggressive: text("ExchangeMode") != "main",
                    local_id: if valid_ident(&local_id) {
                        local_id
                    } else {
                        String::new()
                    },
                    local_id_type: default_local_id_type(),
                    ciphers: ciphers_for(&[text("Phase1Proposals"), text("Phase2Proposals")])
                        .into(),
                    dh_group2: int("Phase2DHGroup")
                        .and_then(|g| u8::try_from(g).ok())
                        .filter(|g| *g != dh && DH_GROUPS.contains(g))
                        .unwrap_or(0),
                    any_peer_id: false,
                    lan_overlap: false,
                    psk_only: int("EnableXAuth") == Some(0) && int("IKEVersion") != Some(2),
                    gw_cert: false,
                    ovpn_user_auth: false,
                    split_nets: Vec::new(),
                    dns_servers: Vec::new(),
                    dns_domains: Vec::new(),
                    auto_reconnect: true,
                    connect_on_launch: false,
                    remember_password: true,
                    ask_username: false,
                };
                if self.upsert(p).is_ok() {
                    added += 1;
                }
                continue;
            }
            let host = d
                .get("Server")
                .and_then(|x| x.as_string())
                .unwrap_or("")
                .to_string();
            let port = d
                .get("ServerPort")
                .and_then(|x| x.as_signed_integer())
                .and_then(|x| u16::try_from(x).ok())
                .unwrap_or(443);
            let username = d
                .get("User")
                .and_then(|x| x.as_string())
                .unwrap_or("")
                .to_string();
            if host.is_empty()
                || self
                    .profiles
                    .iter()
                    .any(|p| p.kind == Kind::Fortinet && p.host == host && p.port == port)
            {
                continue;
            }
            let p = Profile {
                id: String::new(),
                name: name.clone(),
                kind: Kind::Fortinet,
                host,
                port,
                username,
                trusted_certs: vec![],
                realm: String::new(),
                ask_otp: d.get("ShowPasscode").and_then(|x| x.as_signed_integer()) == Some(1),
                oc_protocol: String::new(),
                authgroup: String::new(),
                ike_version: 1,
                dh_group: 5,
                pfs: true,
                aggressive: true,
                local_id: String::new(),
                local_id_type: default_local_id_type(),
                ciphers: default_ciphers(),
                dh_group2: 0,
                any_peer_id: false,
                lan_overlap: false,
                psk_only: false,
                gw_cert: false,
                ovpn_user_auth: false,
                split_nets: Vec::new(),
                dns_servers: Vec::new(),
                dns_domains: Vec::new(),
                auto_reconnect: true,
                connect_on_launch: false,
                remember_password: true,
                ask_username: false,
            };
            if self.upsert(p).is_ok() {
                added += 1;
            }
        }
        self.profiles.sort_by_key(|p| p.name.to_lowercase());
        self.save()?;
        Ok(added)
    }
}

/// Kaydetmeden önce: normalize edip doğrular (`Store::upsert` de aynısını yapar).
pub fn prepare(p: &mut Profile) -> Result<(), String> {
    normalize(p);
    validate(p)
}

/// Türe göre ilgisiz alanları temizler.
fn normalize(p: &mut Profile) {
    p.name = p.name.trim().to_string();
    p.host = p.host.trim().to_string();
    p.local_id = p.local_id.trim().to_string();
    if p.kind != Kind::Ipsec {
        p.local_id.clear();
    }
    if p.kind != Kind::Ipsec {
        p.psk_only = false;
        p.local_id_type = default_local_id_type();
        p.lan_overlap = false;
        p.ciphers = default_ciphers();
        p.dh_group2 = 0;
    }
    if p.kind != Kind::Ipsec || p.ike_version != 2 {
        p.gw_cert = false;
    }
    if p.kind != Kind::Ipsec || p.gw_cert {
        p.any_peer_id = false;
    }
    if p.dh_group2 == p.dh_group {
        p.dh_group2 = 0;
    }
    if p.gw_cert {
        p.psk_only = false;
        p.host = p.host.to_ascii_lowercase();
    }
    if p.kind != Kind::Ipsec {
        p.split_nets.clear();
        p.dns_servers.clear();
        p.dns_domains.clear();
    }
    let tidy = |v: &[String], lower: bool| {
        v.iter()
            .map(|x| {
                let x = x.trim().trim_end_matches('.');
                if lower {
                    x.to_ascii_lowercase()
                } else {
                    x.to_string()
                }
            })
            .filter(|x| !x.is_empty())
            .fold(Vec::new(), |mut out: Vec<String>, x| {
                if !out.contains(&x) {
                    out.push(x);
                }
                out
            })
    };
    p.dns_servers = tidy(&p.dns_servers, false);
    p.dns_domains = tidy(&p.dns_domains, true);
    if p.kind != Kind::Openvpn {
        p.ovpn_user_auth = false;
    }
    p.split_nets = p
        .split_nets
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .fold(Vec::new(), |mut v, n| {
            if !v.contains(&n) {
                v.push(n);
            }
            v
        });
    if p.psk_only {
        p.username.clear();
    }
    match p.kind {
        Kind::Fortinet => {
            p.oc_protocol.clear();
            p.authgroup.clear();
            p.trusted_certs = p
                .trusted_certs
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect();
        }
        Kind::Openconnect => {
            p.realm.clear();
            if p.oc_protocol.is_empty() {
                p.oc_protocol = "anyconnect".into();
            }
        }
        Kind::Wireguard => {
            p.username.clear();
            p.realm.clear();
            p.oc_protocol.clear();
            p.authgroup.clear();
            p.trusted_certs.clear();
            p.ask_otp = false;
        }
        Kind::Ipsec => {
            p.realm.clear();
            p.oc_protocol.clear();
            p.authgroup.clear();
            p.trusted_certs.clear();
            p.ask_otp = false;
            p.port = 500;
        }
        Kind::Openvpn => {
            p.realm.clear();
            p.oc_protocol.clear();
            p.authgroup.clear();
            p.trusted_certs.clear();
            p.ask_otp = false;
            if !p.ovpn_user_auth {
                p.username.clear();
            }
        }
    }
    // Kullanıcı kimliği olmayan türlerde (WireGuard, yalnız PSK) sorulacak
    // bir şey yok; gizli bilgi her zaman saklanır.
    if !p.has_user_auth() {
        p.remember_password = true;
        p.ask_username = false;
    }
    // Kullanıcı adı soruluyorsa parola da sorulur, kullanıcı adı saklanmaz.
    if p.ask_username {
        p.remember_password = false;
        p.username.clear();
    }
}

/// IPsec yerel kimliği: harf, rakam ve . @ _ - (yardımcıdaki denetimle aynı).
pub fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['-', '%', '@'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".@_-".contains(&b))
        && s.parse::<std::net::IpAddr>().is_err()
}

fn plain(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control()) && s.trim() == s
}

pub fn valid_oc_pin(s: &str) -> bool {
    if let Some(b) = s.strip_prefix("pin-sha256:") {
        return (43..=44).contains(&b.len())
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c));
    }
    let hex = |h: &str, n: usize| h.len() == n && h.bytes().all(|c| c.is_ascii_hexdigit());
    s.strip_prefix("sha256:").is_some_and(|h| hex(h, 64))
        || s.strip_prefix("sha1:").is_some_and(|h| hex(h, 40))
}

pub fn validate(p: &Profile) -> Result<(), String> {
    if p.name.is_empty() || p.name.len() > 64 {
        return Err("Profil adı 1–64 karakter olmalı".into());
    }
    match p.kind {
        Kind::Fortinet => {
            if p.host.is_empty()
                || p.host.len() > 253
                || p.host.starts_with('-')
                || !p
                    .host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
            {
                return Err("Sunucu adresi geçersiz".into());
            }
            if p.port == 0 {
                return Err("Port geçersiz".into());
            }
            for c in &p.trusted_certs {
                if c.len() != 64 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("Sertifika özeti 64 haneli onaltılık olmalı: {c}"));
                }
            }
            if !p.realm.is_empty()
                && !p
                    .realm
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("Realm geçersiz".into());
            }
        }
        Kind::Openconnect => {
            let body = p.host.strip_prefix("https://").unwrap_or(&p.host);
            if body.is_empty()
                || p.host.len() > 300
                || body.starts_with(['-', '/'])
                || !body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:/_~%".contains(&b))
            {
                return Err(
                    "Sunucu adresi geçersiz (ör. vpn.example.com ya da https://vpn.example.com/grup)"
                        .into(),
                );
            }
            if !OC_PROTOCOLS.contains(&p.oc_protocol.as_str()) {
                return Err("Bilinmeyen OpenConnect protokolü".into());
            }
            for c in &p.trusted_certs {
                if !valid_oc_pin(c) {
                    return Err(format!(
                        "Sertifika parmak izi pin-sha256:… biçiminde olmalı: {c}"
                    ));
                }
            }
            if !p.authgroup.is_empty()
                && (p.authgroup.starts_with('-')
                    || p.authgroup.len() > 64
                    || !p
                        .authgroup
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b)))
            {
                return Err("Grup adı geçersiz".into());
            }
        }
        Kind::Wireguard => return Ok(()),
        Kind::Openvpn => {
            // Yalnız gösterim; değer yapılandırmanın denetlenmiş remote satırından gelir.
            if p.host.len() > 300 || p.host.chars().any(|c| c.is_control()) {
                return Err("Sunucu adresi geçersiz".into());
            }
        }
        Kind::Ipsec => {
            if p.host.is_empty()
                || p.host.len() > 253
                || p.host.starts_with('-')
                || !p
                    .host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            {
                return Err(
                    "Sunucu adresi geçersiz (port yazmadan ana makine adı ya da IPv4)".into(),
                );
            }
            if p.username.starts_with(['%', '@'])
                || p.username.contains(['=', ',', '*', ':', '#'])
                || p.username.parse::<std::net::IpAddr>().is_ok()
            {
                return Err(
                    "Kullanıcı adı %, @ ile başlayamaz; = , * : # içeremez, IP adresi olamaz"
                        .into(),
                );
            }
            if !matches!(p.ike_version, 1 | 2) {
                return Err("IKE sürümü 1 ya da 2 olmalı".into());
            }
            if !DH_GROUPS.contains(&p.dh_group)
                || (p.dh_group2 != 0 && !DH_GROUPS.contains(&p.dh_group2))
            {
                return Err("Desteklenmeyen DH grubu".into());
            }
            if p.split_nets.len() > 16 {
                return Err("En çok 16 ağ yazılabilir".into());
            }
            if p.ike_version == 1 && p.split_nets.len() > 1 {
                return Err("IKEv1'de yalnızca bir ağ yazılabilir".into());
            }
            if let Some(bad) = p.split_nets.iter().find(|n| !valid_split_net(n)) {
                return Err(format!(
                    "Geçersiz ağ: {bad} (ör. 192.168.10.0/24; ana makine bitleri sıfır olmalı)"
                ));
            }
            if !CIPHERS.contains(&p.ciphers.as_str()) {
                return Err("Bilinmeyen şifre listesi".into());
            }
            if !LOCAL_ID_TYPES.contains(&p.local_id_type.as_str()) {
                return Err("Bilinmeyen yerel kimlik türü".into());
            }
            validate_dns(p)?;
            if !p.local_id.is_empty() && !valid_ident(&p.local_id) {
                return Err(
                    "Yerel kimlik yalnızca harf, rakam ve . @ _ - içerebilir; IP adresi olamaz"
                        .into(),
                );
            }
        }
    }
    if p.gw_cert && p.host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(
            "Sertifikalı bağlantıda sunucu, sertifikadaki alan adı olmalı (ör. vpn.example.com), IP değil"
                .into(),
        );
    }
    if p.has_user_auth() && !(p.ask_username && p.username.is_empty()) && !plain(&p.username, 128) {
        return Err("Kullanıcı adı geçersiz".into());
    }
    Ok(())
}

/// WireGuard yapılandırmasının ön denetimi. Asıl süzgeç root yardımcısında;
/// bu yalnızca kullanıcıya erken ve anlaşılır hata vermek için.
pub fn check_wireguard(conf: &str) -> Result<(), String> {
    let lower = conf.to_ascii_lowercase();
    for hook in ["preup", "postup", "predown", "postdown", "saveconfig"] {
        if lower
            .lines()
            .any(|l| l.split('=').next().unwrap_or("").trim().replace(' ', "") == hook)
        {
            return Err("PreUp/PostUp/PreDown/PostDown/SaveConfig satırları güvenlik nedeniyle desteklenmiyor; silip tekrar dene".into());
        }
    }
    if !lower.contains("[interface]") || !lower.contains("[peer]") || !lower.contains("privatekey")
    {
        return Err("Geçerli bir WireGuard yapılandırması değil: [Interface] (PrivateKey ile) ve [Peer] gerekli".into());
    }
    Ok(())
}

/// OpenVPN yapılandırmasının denetimi: root yardımcısındaki izin listesi
/// süzgecinin aynısı (bkz. helper/src/ovpn.rs), kullanıcıya kaydederken
/// erken ve aynı hatayı göstermek için.
pub fn check_openvpn(conf: &str) -> Result<crate::ovpn::Sanitized, String> {
    crate::ovpn::sanitize(conf).map_err(|e| format!("OpenVPN yapılandırması: {e}"))
}

/// İki tür gizli bilgiyi Anahtar Zinciri'nde aynı biçimde saklar mı. Tür
/// değişip biçim değişirse eski kayıt yeni türe göre okunmamalı.
pub fn same_secret_format(a: Kind, b: Kind) -> bool {
    let plain = |k| matches!(k, Kind::Fortinet | Kind::Openconnect);
    a == b || (plain(a) && plain(b))
}

/// OpenVPN gizli bilgisi: Anahtar Zinciri'nde tek kayıt, "parola\nyapılandırma".
/// auth-user-pass yoksa ya da parola her bağlantıda soruluyorsa parola boştur.
pub fn ovpn_secret(password: &str, conf: &str) -> Result<String, String> {
    if !password.is_empty() && !plain(password, 256) {
        return Err("Parola satır sonu ya da baş/son boşluk içeremez".into());
    }
    if conf.trim().is_empty() {
        return Err("OpenVPN yapılandırması boş".into());
    }
    Ok(format!("{password}\n{conf}"))
}

/// "parola\nyapılandırma" kaydını (parola, yapılandırma) olarak ayırır.
pub fn split_ovpn(secret: &str) -> Option<(&str, &str)> {
    let (pw, conf) = secret.split_once('\n')?;
    ((pw.is_empty() || plain(pw, 256)) && !conf.trim().is_empty()).then_some((pw, conf))
}

/// Listede göstermek için yapılandırmadaki ilk Endpoint.
pub fn wireguard_endpoint(conf: &str) -> Option<String> {
    conf.lines().find_map(|l| {
        let l = l.split('#').next()?.trim();
        let (k, v) = l.split_once('=')?;
        (k.trim().eq_ignore_ascii_case("endpoint")).then(|| v.trim().to_string())
    })
}

pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        let c = match c {
            'ç' => 'c',
            'ğ' => 'g',
            'ı' | 'i' => 'i',
            'ö' => 'o',
            'ş' => 's',
            'ü' => 'u',
            c => c,
        };
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out
        .trim_end_matches('-')
        .chars()
        .take(40)
        .collect::<String>();
    if out.is_empty() {
        "profil".into()
    } else {
        out
    }
}

// ---------- Anahtar Zinciri ----------

fn entry(id: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYCHAIN_SERVICE, id).map_err(|e| e.to_string())
}

/// Parola (Fortinet, OpenConnect), WireGuard yapılandırmasının tamamı,
/// IPsec için "PSK\nparola" (bkz. `ipsec_secret`) ya da OpenVPN için
/// "parola\nyapılandırma" (bkz. `ovpn_secret`).
pub fn set_secret(kind: Kind, id: &str, secret: &str) -> Result<(), String> {
    match kind {
        Kind::Wireguard => check_wireguard(secret)?,
        Kind::Openvpn => {
            let (_, conf) = split_ovpn(secret).ok_or("OpenVPN kaydı geçersiz")?;
            check_openvpn(conf)?;
        }
        Kind::Ipsec => {
            split_ipsec(secret).ok_or("IPsec için ön paylaşımlı anahtar ve parola gerekli")?;
        }
        _ => {
            if !plain(secret, 256) {
                return Err("Parola boş olamaz; satır sonu ya da baş/son boşluk içeremez".into());
            }
        }
    }
    store_secret(id, secret)
}

// Windows Kimlik Bilgisi Yöneticisi bir kaydı 2560 baytla sınırlar; keyring
// metni UTF-16 yazar (1280 birim). Satır içi sertifikalı bir OpenVPN
// yapılandırması buna sığmaz: Windows'ta uzun kayıt `<id>#<nesil>#1`,
// `<id>#<nesil>#2`, … parçalarına bölünür; ana kayıtta yalnız başlık durur
// (nesil, parça sayısı, bütün metnin SHA-256 özeti). Yeni nesil önce
// parçalarıyla yazılır, başlık en son: yazım yarıda kesilirse ana kayıt eski
// nesli gösterir ve eski parçalar yerindedir. Okurken özet tutmazsa kayıt yok
// sayılır.

/// Parça başına UTF-16 birimi (sınırın altında).
#[cfg_attr(not(windows), allow(dead_code))]
const CRED_UNITS: usize = 1200;
/// En çok parça: OpenVPN yapılandırması en çok 64 KB.
const MAX_CHUNKS: usize = 64;
/// Ana kaydın parça başlığı. Gerçek bir gizli bilgi kontrol karakteriyle başlamaz.
const CHUNK_MARK: &str = "\u{1}multigate-chunks:";

/// Metni, her biri `CRED_UNITS` UTF-16 biriminden kısa parçalara böler
/// (karakter ortasından bölmez).
#[cfg_attr(not(windows), allow(dead_code))]
fn split_chunks(secret: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut units) = (0, 0);
    for (i, c) in secret.char_indices() {
        if units + c.len_utf16() > CRED_UNITS {
            out.push(&secret[start..i]);
            start = i;
            units = 0;
        }
        units += c.len_utf16();
    }
    if start < secret.len() || out.is_empty() {
        out.push(&secret[start..]);
    }
    out
}

/// Parçalı kaydın başlığı.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ChunkHeader {
    generation: u32,
    count: usize,
    sha256: String,
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn chunk_header(h: &ChunkHeader) -> String {
    format!("{CHUNK_MARK}v2:{}:{}:{}", h.generation, h.count, h.sha256)
}

/// Geçerli bir başlık değilse (eski biçim dahil) `None`.
fn parse_chunk_header(s: &str) -> Option<ChunkHeader> {
    let mut it = s.strip_prefix(CHUNK_MARK)?.strip_prefix("v2:")?.split(':');
    let generation: u32 = it.next()?.parse().ok().filter(|g| *g != 0)?;
    let count: usize = it
        .next()?
        .parse()
        .ok()
        .filter(|n| (2..=MAX_CHUNKS).contains(n))?;
    let sha256 = it.next()?;
    let hex = sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (hex && it.next().is_none()).then(|| ChunkHeader {
        generation,
        count,
        sha256: sha256.to_string(),
    })
}

/// Şimdiki neslin bir sonrakisi (hiçbir zaman şimdikine eşit değil, 0 değil).
#[cfg_attr(not(windows), allow(dead_code))]
fn next_generation(current: Option<u32>) -> u32 {
    match current {
        Some(g) if g < u32::MAX => g + 1,
        _ => 1,
    }
}

fn chunk_key(id: &str, generation: u32, i: usize) -> String {
    format!("{id}#{generation}#{i}")
}

/// Nesilsiz eski biçimin parça adı (`<id>#<i>`): yalnız silinir.
#[cfg_attr(not(windows), allow(dead_code))]
fn legacy_chunk_key(id: &str, i: usize) -> String {
    format!("{id}#{i}")
}

/// Gizli bilgi deposu: gerçekte işletim sisteminin anahtar deposu, testlerde
/// bellek.
trait SecretStore {
    /// `Ok(None)`: kayıt yok. `Err`: depo okunamadı (kilitli, izin
    /// verilmedi); kaydın olup olmadığı bilinmiyor.
    fn get(&self, key: &str) -> Result<Option<String>, String>;
    fn set(&self, key: &str, value: &str) -> Result<(), String>;
    #[cfg_attr(not(windows), allow(dead_code))]
    fn delete(&self, key: &str) -> Result<(), String>;
}

/// macOS Anahtar Zinciri ya da Windows Kimlik Bilgisi Yöneticisi.
struct Keyring;

impl SecretStore for Keyring {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        match entry(key)?.get_password() {
            Ok(s) => Ok(Some(s)),
            // Metin olmayan kayıt da kullanılamaz: yok sayılır, yeniden yazılabilir.
            Err(keyring::Error::NoEntry | keyring::Error::BadEncoding(_)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        entry(key)?.set_password(value).map_err(|e| e.to_string())
    }
    fn delete(&self, key: &str) -> Result<(), String> {
        entry(key)?.delete_credential().map_err(|e| e.to_string())
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn current_generation(s: &impl SecretStore, id: &str) -> Result<Option<u32>, String> {
    Ok(s.get(id)?
        .and_then(|m| parse_chunk_header(&m))
        .map(|h| h.generation))
}

/// Bir neslin (`None`: eski biçimin) `from` ve sonrasındaki parçalarını
/// siler. Eksik parça ya da hata aramayı durdurmaz: aradaki bir boşluk
/// sonrakileri yetim bırakmasın.
#[cfg_attr(not(windows), allow(dead_code))]
fn delete_chunks(s: &impl SecretStore, id: &str, generation: Option<u32>, from: usize) {
    for i in from.max(1)..=MAX_CHUNKS {
        let key = match generation {
            Some(g) => chunk_key(id, g, i),
            None => legacy_chunk_key(id, i),
        };
        let _ = s.delete(&key);
    }
}

/// Bu kimliğin bütün parçaları: şimdiki nesil, yarıda kalmış bir yazımın
/// bırakmış olabileceği sonraki nesil ve eski biçim.
#[cfg_attr(not(windows), allow(dead_code))]
fn delete_all_chunks(s: &impl SecretStore, id: &str) {
    let current = current_generation(s, id).unwrap_or(None);
    if let Some(g) = current {
        delete_chunks(s, id, Some(g), 1);
    }
    delete_chunks(s, id, Some(next_generation(current)), 1);
    delete_chunks(s, id, None, 1);
}

/// Uzun gizli bilgiyi parçalara bölerek yazar (bkz. yukarıdaki açıklama).
#[cfg_attr(not(windows), allow(dead_code))]
fn store_chunked(s: &impl SecretStore, id: &str, secret: &str) -> Result<(), String> {
    let parts = split_chunks(secret);
    if parts.len() > MAX_CHUNKS {
        return Err("Gizli bilgi Kimlik Bilgisi Yöneticisi'ne sığmayacak kadar büyük".into());
    }
    let old = current_generation(s, id)?;
    let generation = next_generation(old);
    if parts.len() == 1 {
        s.set(id, secret)?;
        delete_chunks(s, id, Some(generation), 1);
    } else {
        for (i, p) in parts.iter().enumerate() {
            s.set(&chunk_key(id, generation, i + 1), p)?;
        }
        let header = ChunkHeader {
            generation,
            count: parts.len(),
            sha256: sha256_hex(secret),
        };
        s.set(id, &chunk_header(&header))?;
        // Önceki yarım yazımdan bu neslin fazla parçaları kalmış olabilir.
        delete_chunks(s, id, Some(generation), parts.len() + 1);
    }
    if let Some(g) = old {
        delete_chunks(s, id, Some(g), 1);
    }
    delete_chunks(s, id, None, 1);
    Ok(())
}

/// Ana kayıt parça başlığıysa parçaları birleştirir ve özeti doğrular.
fn load_chunked(s: &impl SecretStore, id: &str) -> Result<Option<String>, String> {
    let Some(main) = s.get(id)? else {
        return Ok(None);
    };
    if !main.starts_with(CHUNK_MARK) {
        return Ok(Some(main));
    }
    let Some(h) = parse_chunk_header(&main) else {
        return Ok(None);
    };
    let mut out = String::new();
    for i in 1..=h.count {
        match s.get(&chunk_key(id, h.generation, i))? {
            Some(part) => out.push_str(&part),
            None => return Ok(None),
        }
    }
    Ok((sha256_hex(&out) == h.sha256).then_some(out))
}

#[cfg(not(windows))]
fn store_secret(id: &str, secret: &str) -> Result<(), String> {
    Keyring.set(id, secret)
}

#[cfg(windows)]
fn store_secret(id: &str, secret: &str) -> Result<(), String> {
    store_chunked(&Keyring, id, secret)
}

/// IPsec gizli bilgisi: Anahtar Zinciri'nde tek kayıt (tek izin sorusu).
/// Yalnız PSK kipinde parola boştur.
pub fn ipsec_secret(psk: &str, password: &str, psk_only: bool) -> Result<String, String> {
    if !plain(psk, 256) {
        return Err(
            "Ön paylaşımlı anahtar boş olamaz; satır sonu ya da baş/son boşluk içeremez".into(),
        );
    }
    let password = if psk_only { "" } else { password };
    if !psk_only && !plain(password, 256) {
        return Err("Parola boş olamaz; satır sonu ya da baş/son boşluk içeremez".into());
    }
    Ok(format!("{psk}\n{password}"))
}

/// Sertifika kipinin kaydı: PSK yok, yalnız parola ("\nparola").
pub fn cert_secret(password: &str) -> Result<String, String> {
    if !plain(password, 256) {
        return Err("Parola boş olamaz; satır sonu ya da baş/son boşluk içeremez".into());
    }
    Ok(format!("\n{password}"))
}

/// "PSK\nparola" kaydını (psk, parola) olarak ayırır. Parola, yalnız PSK
/// kipinde boştur; PSK yalnız sertifika kipinde (o zaman parola dolu) boştur.
pub fn split_ipsec(secret: &str) -> Option<(&str, &str)> {
    let (psk, pw) = secret.split_once('\n')?;
    let ok = match (psk.is_empty(), pw.is_empty()) {
        (true, true) => false,
        (true, false) => plain(pw, 256),
        (false, _) => plain(psk, 256) && (pw.is_empty() || plain(pw, 256)),
    };
    ok.then_some((psk, pw))
}

/// `Ok(None)`: kayıt yok. `Err`: anahtar deposu okunamadı; kayıt duruyor
/// olabilir, "yok" sayılmaz.
pub fn get_secret(id: &str) -> Result<Option<String>, String> {
    load_chunked(&Keyring, id).map_err(|e| {
        let store = if cfg!(windows) {
            "Kimlik Bilgisi Yöneticisi"
        } else {
            "Anahtar Zinciri"
        };
        format!("{store} okunamadı ({e}); izin verip yeniden dene")
    })
}

/// Anahtar Zinciri'ne gerçekten bakar (izin sorusu açabilir). Yalnızca
/// arka plan iş parçacığında, eski sürümden geçişte kullanılır. Depo
/// okunamazsa kayıt var sayılır: bağlanırken yeniden bakılır.
pub fn keychain_has_secret(id: &str) -> bool {
    !matches!(get_secret(id), Ok(None))
}

pub fn delete_secret(id: &str) -> Result<(), String> {
    #[cfg(windows)]
    delete_all_chunks(&Keyring, id);
    entry(id)?.delete_credential().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Testin kendi boş klasörü.
    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mg-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn ssl(name: &str) -> Profile {
        serde_json::from_value(serde_json::json!({
            "id": "", "name": name, "host": "vpn.example.com", "port": 443, "username": "ali"
        }))
        .unwrap()
    }

    /// Okunamayan profil dosyasının üstüne yazılmaz: içeriği yanında kalır.
    #[test]
    fn unreadable_profiles_are_kept() {
        let d = temp_dir("bozuk");
        let broken = r#"[{"id":"ofis","name":"Ofis","host":"vpn.exa"#;
        fs::write(d.join("profiles.json"), broken).unwrap();
        let mut s = Store::load(&d);
        s.upsert(ssl("Yeni")).unwrap();
        let kept = fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| fs::read_to_string(e.unwrap().path()).ok())
            .any(|c| c == broken);
        assert!(kept, "eski dosyanın içeriği kayboldu");
        assert!(s.load_problem.is_some());
        fs::remove_dir_all(&d).unwrap();
    }

    /// Tek bozuk (ya da yeni sürümden kalma, bilinmeyen türde) kayıt öteki
    /// profilleri düşürmez.
    #[test]
    fn one_bad_entry_does_not_drop_the_rest() {
        let d = temp_dir("tekbozuk");
        let mut s = Store::load(&d);
        assert!(s.load_problem.is_none(), "dosya yokken sorun yok");
        s.upsert(ssl("Ofis")).unwrap();
        let mut all: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(d.join("profiles.json")).unwrap()).unwrap();
        let mut odd = all[0].clone();
        odd["id"] = "yeni".into();
        odd["kind"] = "gelecekten".into();
        all.push(odd);
        fs::write(d.join("profiles.json"), serde_json::to_vec(&all).unwrap()).unwrap();
        for _ in 0..2 {
            let s = Store::load(&d);
            assert_eq!(s.profiles.len(), 1);
            assert_eq!(s.profiles[0].name, "Ofis");
            assert!(s.load_problem.is_some());
        }
        let copies = fs::read_dir(&d)
            .unwrap()
            .filter(|e| {
                let n = e.as_ref().unwrap().file_name();
                n.to_string_lossy().starts_with("profiles.bozuk-")
            })
            .count();
        assert_eq!(copies, 1);
        fs::remove_dir_all(&d).unwrap();
    }

    /// Açılamayan dosyanın üstüne yazılmaz.
    #[test]
    fn unopenable_profiles_block_saving() {
        let d = temp_dir("acilamaz");
        // Dosya yerine klasör: okuma "yok"tan başka bir hata verir.
        fs::create_dir(d.join("profiles.json")).unwrap();
        let mut s = Store::load(&d);
        assert!(s.load_problem.is_some());
        assert!(s.upsert(ssl("Ofis")).is_err());
        assert!(s.profiles.is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn restore_undoes_a_half_saved_profile() {
        let d = temp_dir("geri");
        let mut s = Store::load(&d);
        let first = s.upsert(ssl("Ofis")).unwrap();
        let mut changed = first.clone();
        changed.host = "vpn2.example.com".into();
        s.upsert(changed).unwrap();
        s.restore(&first.id, Some(first.clone())).unwrap();
        assert_eq!(s.get(&first.id).unwrap().host, "vpn.example.com");
        s.restore(&first.id, None).unwrap();
        assert!(Store::load(&d).profiles.is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn duplicate_is_independent_and_next_to_the_original() {
        let dir = temp_dir("duplicate");
        let mut store = Store::load(&dir);
        let mut a = ssl("Ofis");
        a.connect_on_launch = true;
        let a = store.upsert(a).unwrap();
        store.upsert(ssl("Depo")).unwrap();
        let c1 = store.duplicate(&a.id).unwrap();
        let c2 = store.duplicate(&a.id).unwrap();
        assert_eq!(c1.name, "Ofis kopyası");
        assert_eq!(c2.name, "Ofis kopyası 2");
        assert!(c1.id != a.id && c2.id != a.id && c1.id != c2.id);
        assert_eq!((&c1.host, &c1.username), (&a.host, &a.username));
        // Kopya açılışta bağlanmaz; aslı değişmez.
        assert!(!c1.connect_on_launch);
        assert!(store.get(&a.id).unwrap().connect_on_launch);
        let again = Store::load(&dir);
        let names: Vec<_> = again.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["Ofis", "Ofis kopyası 2", "Ofis kopyası", "Depo"]);
        assert!(store.duplicate("yok").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_shortens_long_names() {
        let dir = temp_dir("duplicate-long");
        let mut store = Store::load(&dir);
        let a = store.upsert(ssl(&"ş".repeat(32))).unwrap();
        for _ in 0..11 {
            let c = store.duplicate(&a.id).unwrap();
            assert!(c.name.len() <= 64 && c.name.contains("ş kopyası"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Diske yazılamayan profil listede de kalmaz (yeniden denenince ikinci
    /// bir kopya oluşmasın).
    #[test]
    fn failed_save_leaves_no_ghost_profile() {
        let d = temp_dir("yazilamaz");
        let mut s = Store::load(&d.join("dosya/alt"));
        fs::write(d.join("dosya"), b"klasor degil").unwrap();
        assert!(s.upsert(ssl("Ofis")).is_err());
        assert!(s.profiles.is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn long_secrets_are_chunked() {
        assert_eq!(split_chunks("kısa"), vec!["kısa"]);
        assert_eq!(split_chunks(""), vec![""]);
        let s = "a".repeat(CRED_UNITS);
        assert_eq!(split_chunks(&s).len(), 1);
        let s = format!("{}b", "a".repeat(CRED_UNITS));
        assert_eq!(split_chunks(&s), vec![&s[..CRED_UNITS], "b"]);
        // Çok baytlı ve vekil çiftli karakterler ortadan bölünmez; parçalar
        // UTF-16 sınırının altında kalır ve birleşince aslı çıkar.
        let s = "ş𝄞x".repeat(2000);
        let parts = split_chunks(&s);
        assert!(parts.iter().all(|p| p.encode_utf16().count() <= CRED_UNITS));
        assert!(parts.iter().all(|p| p.encode_utf16().count() * 2 <= 2560));
        assert_eq!(parts.concat(), s);
        // 64 KB yapılandırma sığar.
        assert!(split_chunks(&"a".repeat(64 * 1024 + 300)).len() <= MAX_CHUNKS);

        let h = ChunkHeader {
            generation: 7,
            count: 3,
            sha256: sha256_hex("x"),
        };
        assert_eq!(parse_chunk_header(&chunk_header(&h)), Some(h.clone()));
        let with = |generation, count, sha256: &str| {
            chunk_header(&ChunkHeader {
                generation,
                count,
                sha256: sha256.into(),
            })
        };
        let hx = sha256_hex("x");
        assert_eq!(parse_chunk_header(&with(7, 1, &hx)), None);
        assert_eq!(parse_chunk_header(&with(7, MAX_CHUNKS + 1, &hx)), None);
        assert_eq!(parse_chunk_header(&with(0, 3, &hx)), None);
        assert_eq!(parse_chunk_header(&with(7, 3, &hx.to_uppercase())), None);
        assert_eq!(parse_chunk_header(&with(7, 3, &hx[1..])), None);
        assert_eq!(parse_chunk_header(&format!("{}:x", chunk_header(&h))), None);
        // Nesilsiz eski biçim ve işaretsiz metin başlık değildir.
        assert_eq!(parse_chunk_header(&format!("{CHUNK_MARK}3")), None);
        assert_eq!(parse_chunk_header("multigate-chunks:v2:1:3:x"), None);
        assert_eq!(parse_chunk_header("pw"), None);
        // Başlık, hiçbir geçerli gizli bilgiyle karışmaz.
        let hdr = chunk_header(&h);
        assert!(split_ovpn(&hdr).is_none());
        assert!(split_ipsec(&hdr).is_none());
        assert!(!plain(&hdr, 256));
        assert_eq!(next_generation(None), 1);
        assert_eq!(next_generation(Some(4)), 5);
        assert_eq!(next_generation(Some(u32::MAX)), 1);
    }

    /// Bellekte anahtar deposu; `fail_after` yazımdan sonra yazımlar hata
    /// verir (yarıda kesilen kayıt).
    #[derive(Default)]
    struct MemStore {
        map: std::cell::RefCell<std::collections::BTreeMap<String, String>>,
        fail_after: std::cell::Cell<Option<usize>>,
        fail_deletes: std::cell::Cell<bool>,
        locked: std::cell::Cell<bool>,
    }

    impl SecretStore for MemStore {
        fn get(&self, key: &str) -> Result<Option<String>, String> {
            if self.locked.get() {
                return Err("kilitli".into());
            }
            Ok(self.map.borrow().get(key).cloned())
        }
        fn set(&self, key: &str, value: &str) -> Result<(), String> {
            match self.fail_after.get() {
                Some(0) => return Err("kesildi".into()),
                Some(n) => self.fail_after.set(Some(n - 1)),
                None => {}
            }
            self.map.borrow_mut().insert(key.into(), value.into());
            Ok(())
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            if self.fail_deletes.get() {
                return Err("silinemedi".into());
            }
            self.map
                .borrow_mut()
                .remove(key)
                .map(|_| ())
                .ok_or_else(|| "yok".into())
        }
    }

    impl MemStore {
        fn keys(&self) -> Vec<String> {
            self.map.borrow().keys().cloned().collect()
        }
    }

    fn long(c: char, n: usize) -> String {
        std::iter::repeat_n(c, n).collect()
    }

    #[test]
    fn chunked_secret_round_trip_and_generations() {
        let s = MemStore::default();
        let a = long('a', CRED_UNITS * 2 + 10);
        store_chunked(&s, "p", &a).unwrap();
        assert_eq!(s.keys(), ["p", "p#1#1", "p#1#2", "p#1#3"]);
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some(a.as_str()));
        // Yeni nesil yazılınca eskisi silinir.
        let b = long('b', CRED_UNITS + 1);
        store_chunked(&s, "p", &b).unwrap();
        assert_eq!(s.keys(), ["p", "p#2#1", "p#2#2"]);
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some(b.as_str()));
        // Tek parçaya dönünce bütün parçalar gider.
        store_chunked(&s, "p", "kısa").unwrap();
        assert_eq!(s.keys(), ["p"]);
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some("kısa"));
        // Başka profilin parçalarına dokunulmaz.
        store_chunked(&s, "q", &a).unwrap();
        store_chunked(&s, "p", &b).unwrap();
        assert_eq!(load_chunked(&s, "q").unwrap().as_deref(), Some(a.as_str()));
    }

    /// Kilitli depo "kayıt yok" sayılmaz, üstüne de yazılmaz.
    #[test]
    fn locked_store_is_not_a_missing_secret() {
        let s = MemStore::default();
        assert_eq!(load_chunked(&s, "p"), Ok(None));
        store_chunked(&s, "p", "gizli").unwrap();
        s.locked.set(true);
        assert!(load_chunked(&s, "p").is_err());
        assert!(store_chunked(&s, "p", "yeni").is_err());
        s.locked.set(false);
        assert_eq!(load_chunked(&s, "p"), Ok(Some("gizli".into())));
    }

    #[test]
    fn interrupted_write_keeps_old_secret() {
        let s = MemStore::default();
        let a = long('a', CRED_UNITS * 3 + 5);
        store_chunked(&s, "p", &a).unwrap();
        // Yeni neslin ikinci parçasında kesilir: başlık eski nesilde kalır.
        let b = long('b', CRED_UNITS * 3 + 5);
        s.fail_after.set(Some(1));
        assert!(store_chunked(&s, "p", &b).is_err());
        s.fail_after.set(None);
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some(a.as_str()));
        // Başlıktan hemen önce kesilir: eski kayıt yine bütün.
        s.fail_after.set(Some(4));
        assert!(store_chunked(&s, "p", &b).is_err());
        s.fail_after.set(None);
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some(a.as_str()));
        // Sonraki başarılı yazım yarım neslin artıklarını da temizler.
        let c = long('c', CRED_UNITS + 5);
        store_chunked(&s, "p", &c).unwrap();
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some(c.as_str()));
        assert_eq!(s.keys(), ["p", "p#2#1", "p#2#2"]);
    }

    #[test]
    fn chunk_digest_is_verified() {
        let s = MemStore::default();
        let a = long('a', CRED_UNITS * 2);
        store_chunked(&s, "p", &a).unwrap();
        // Başka bir yazımın parçasıyla karışmış kayıt okunmaz.
        s.map.borrow_mut().insert("p#1#2".into(), "b".into());
        assert_eq!(load_chunked(&s, "p").unwrap(), None);
        // Eksik parça.
        s.map.borrow_mut().remove("p#1#2");
        assert_eq!(load_chunked(&s, "p").unwrap(), None);
        // Eski (nesilsiz) başlık gizli bilgi diye döndürülmez.
        s.map
            .borrow_mut()
            .insert("p".into(), format!("{CHUNK_MARK}2"));
        assert_eq!(load_chunked(&s, "p").unwrap(), None);
    }

    #[test]
    fn deleting_chunks_ignores_gaps_and_errors() {
        let s = MemStore::default();
        let a = long('a', CRED_UNITS * 4);
        store_chunked(&s, "p", &a).unwrap();
        // Aradaki eksik parça ve eski biçim, yarım kalmış sonraki nesil.
        s.map.borrow_mut().remove("p#1#2");
        for k in ["p#1", "p#5", "p#2#1", "p#2#9"] {
            s.map.borrow_mut().insert(k.into(), "x".into());
        }
        delete_all_chunks(&s, "p");
        assert_eq!(s.keys(), ["p"]);
        // Silme hataları yazımı bozmaz.
        store_chunked(&s, "p", &a).unwrap();
        s.fail_deletes.set(true);
        let b = long('b', CRED_UNITS * 2);
        store_chunked(&s, "p", &b).unwrap();
        assert_eq!(load_chunked(&s, "p").unwrap().as_deref(), Some(b.as_str()));
    }

    #[test]
    fn old_profiles_still_load() {
        let json = r#"[{"id":"a","name":"A","host":"1.2.3.4","port":443,"username":"u","trusted_certs":[],"realm":"","ask_otp":false}]"#;
        let v: Vec<Profile> = serde_json::from_str(json).unwrap();
        assert_eq!(v[0].kind, Kind::Fortinet);
    }

    #[test]
    fn tunnel_dns_rules() {
        let json = r#"[{"id":"d","name":"D","kind":"ipsec","host":"vpn.example.com","username":"ali","ike_version":2,"gw_cert":true}]"#;
        let mut v: Vec<Profile> = serde_json::from_str(json).unwrap();
        let p = &mut v[0];
        assert!(p.dns_servers.is_empty() && p.dns_domains.is_empty());
        p.dns_domains = vec![
            " Corp.Example.NET. ".into(),
            "corp.example.net".into(),
            "".into(),
        ];
        p.dns_servers = vec!["10.0.0.10".into()];
        normalize(p);
        assert_eq!(p.dns_domains, vec!["corp.example.net"]);
        assert!(validate(p).is_ok());
        // Ağ geçidinin adını kapsayan alan reddedilir.
        p.dns_domains = vec!["example.com".into()];
        assert!(validate(p).unwrap_err().contains("ağ geçidinin"));
        p.dns_domains = vec!["sirket.local".into()];
        assert!(validate(p).is_ok());
        // Biri olmadan öbürü olmaz; biçim ve sayı sınırları.
        p.dns_servers.clear();
        assert!(validate(p).is_err());
        p.dns_servers = vec!["10.0.0.300".into()];
        assert!(validate(p).is_err());
        p.dns_servers = vec!["127.0.0.1".into()];
        assert!(validate(p).is_err());
        p.dns_servers = vec!["10.0.0.10".into()];
        for bad in [
            "local",
            "com",
            "*.example.com",
            "10.in-addr.arpa",
            "a_b.example.com",
        ] {
            p.dns_domains = vec![bad.into()];
            assert!(validate(p).is_err(), "{bad}");
        }
        // IPsec dışında alanlar temizlenir.
        p.kind = Kind::Openvpn;
        normalize(p);
        assert!(p.dns_servers.is_empty() && p.dns_domains.is_empty());
    }

    #[test]
    fn ipsec_profile_rules() {
        let json =
            r#"[{"id":"b","name":"B","kind":"ipsec","host":"203.0.113.7","username":"ali"}]"#;
        let mut v: Vec<Profile> = serde_json::from_str(json).unwrap();
        let p = &mut v[0];
        assert_eq!(
            (p.ike_version, p.dh_group, p.pfs, p.aggressive),
            (1, 5, true, true)
        );
        normalize(p);
        assert!(validate(p).is_ok());
        p.host = "203.0.113.7:500".into();
        assert!(validate(p).is_err());
        p.host = "vpn.example.com".into();
        p.local_id = "%any".into();
        assert!(validate(p).is_err());
        p.local_id = "office-1".into();
        p.dh_group = 1;
        assert!(validate(p).is_err());
        p.dh_group = 14;
        p.username = "CN=x".into();
        assert!(validate(p).is_err());
        // IKEv2 yalnız PSK: kullanıcı adı temizlenir, boş kullanıcı adı geçerli.
        p.ike_version = 2;
        p.psk_only = true;
        normalize(p);
        assert!(p.username.is_empty());
        assert!(validate(p).is_ok());
        p.split_nets = vec!["192.0.2.0/24".into()];
        assert!(validate(p).is_ok());
        for bad in [
            "192.0.2.1/24",
            "192.0.2.0",
            "0.0.0.0/0",
            "192.0.2.0/24 x",
            "127.0.0.0/8",
            "224.0.0.0/4",
            "169.254.0.0/16",
            "0.0.0.0/1",
        ] {
            p.split_nets = vec![bad.into()];
            assert!(validate(p).is_err(), "{bad}");
        }
        p.split_nets.clear();
        // IKEv1'de de yalnız PSK olur (eski ağ geçitleri).
        p.ike_version = 1;
        p.any_peer_id = true;
        p.dh_group2 = p.dh_group;
        normalize(p);
        assert!(p.psk_only && p.any_peer_id && !p.has_user_auth());
        assert_eq!(p.dh_group2, 0);
        assert!(validate(p).is_ok());
        for (c, t, g) in [
            ("des", "fqdn", 0),
            ("wide", "asn1dn", 0),
            ("wide", "fqdn", 1),
        ] {
            let mut q = p.clone();
            (q.ciphers, q.local_id_type, q.dh_group2) = (c.into(), t.into(), g);
            assert!(validate(&q).is_err(), "{c} {t} {g}");
        }
        // FortiClient önerilerinden şifre listesi.
        let list = |x: &str| ciphers_for(&[x.to_string()]);
        assert_eq!(list("AES128|SHA1,AES256|SHA256"), "standard");
        assert_eq!(list("AES256|SHA512"), "wide");
        assert_eq!(list("AES256|SHA512,3DES|MD5"), "wide");
        assert_eq!(list("3DES|MD5,AES128|SHA1"), "standard");
        assert_eq!(list("3DES|SHA1,AES128|MD5"), "legacy");
        assert_eq!(
            ciphers_for(&["AES128|SHA1".into(), "3DES|MD5".into()]),
            "legacy"
        );
        p.psk_only = false;
        p.username = "CN=x".into();
        p.username = "*".into();
        assert!(validate(p).is_err());
        p.username = "ali".into();
        p.local_id = "0.0.0.0".into();
        assert!(validate(p).is_err());

        let s = ipsec_secret("psk with spaces", "pw", false).unwrap();
        assert_eq!(split_ipsec(&s), Some(("psk with spaces", "pw")));
        assert!(ipsec_secret("a\nb", "pw", false).is_err());
        assert!(ipsec_secret("", "pw", false).is_err());
        assert!(ipsec_secret("psk", "", false).is_err());
        // Yalnız PSK: parola yok sayılır, kayıt "psk\n" olur.
        let s = ipsec_secret("psk", "ignored", true).unwrap();
        assert_eq!(split_ipsec(&s), Some(("psk", "")));
    }

    fn sample(kind: &str) -> Profile {
        let json = format!(
            r#"{{"id":"x","name":"X","kind":"{kind}","host":"vpn.example.com","username":"ali"}}"#
        );
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn ipsec_gateway_certificate_mode() {
        let mut p = sample("ipsec");
        p.ike_version = 2;
        p.gw_cert = true;
        p.psk_only = true;
        p.host = "VPN.Example.com".into();
        normalize(&mut p);
        assert!(p.gw_cert && !p.psk_only);
        assert_eq!(p.host, "vpn.example.com");
        assert!(p.has_user_auth());
        assert!(validate(&p).is_ok());
        // Sertifikadaki adla karşılaştırılacağı için IP olmaz.
        p.host = "203.0.113.7".into();
        assert!(validate(&p).is_err());
        // IKEv1'de sertifika kipi kapanır.
        p.host = "vpn.example.com".into();
        p.ike_version = 1;
        normalize(&mut p);
        assert!(!p.gw_cert);
        // Kayıt yalnız parolayı taşır; boş kayıt geçersiz.
        let sec = cert_secret("pw").unwrap();
        assert_eq!(split_ipsec(&sec), Some(("", "pw")));
        assert_eq!(split_ipsec("\n"), None);
        assert!(cert_secret("").is_err());
        // Saklama kararı: parola girildiyse yaz, sorulan profilde sil.
        let mut p = sample("ipsec");
        p.ike_version = 2;
        p.gw_cert = true;
        assert_eq!(
            plan_secret(&p, Some("pw"), None, false, false, || None),
            Ok(SecretAction::Store("\npw".into()))
        );
        assert!(plan_secret(&p, None, None, false, false, || None).is_err());
        p.remember_password = false;
        assert_eq!(
            plan_secret(&p, None, None, false, false, || None),
            Ok(SecretAction::Delete)
        );
    }

    #[test]
    fn connection_options_default_for_old_profiles() {
        let p = sample("fortinet");
        assert!(p.auto_reconnect && p.remember_password);
        assert!(!p.connect_on_launch && !p.ask_username);
        assert!(!p.needs_prompt());
    }

    #[test]
    fn connection_options_normalized() {
        // Kullanıcı adı sorulursa parola da sorulur, kullanıcı adı saklanmaz.
        let mut p = sample("openconnect");
        p.ask_username = true;
        normalize(&mut p);
        assert!(p.username.is_empty() && !p.remember_password && p.needs_prompt());
        assert!(validate(&p).is_ok());
        // Kullanıcı adı sorulmuyorsa boş kullanıcı adı geçersiz.
        p.ask_username = false;
        assert!(validate(&p).is_err());

        // WireGuard: sorulacak bir şey yok.
        let mut w = sample("wireguard");
        w.ask_username = true;
        w.remember_password = false;
        normalize(&mut w);
        assert!(w.remember_password && !w.ask_username && !w.needs_prompt());

        // Yalnız PSK: aynı.
        let mut i = sample("ipsec");
        i.ike_version = 2;
        i.psk_only = true;
        i.ask_username = true;
        normalize(&mut i);
        assert!(i.remember_password && !i.ask_username && !i.needs_prompt());

        // IKEv1 XAuth: parola sorulabilir.
        let mut i = sample("ipsec");
        i.remember_password = false;
        normalize(&mut i);
        assert!(i.needs_prompt() && i.username == "ali");
        assert!(validate(&i).is_ok());
    }

    #[test]
    fn secret_plan_respects_remember_password() {
        let none = || -> Option<String> { None };
        let mut p = sample("fortinet");
        assert_eq!(
            plan_secret(&p, Some("pw"), None, false, false, none),
            Ok(SecretAction::Store("pw".into()))
        );
        assert_eq!(
            plan_secret(&p, None, None, false, false, none),
            Ok(SecretAction::Keep)
        );
        // Parola saklanmıyorsa kayıtlı olan silinir, yazılan yok sayılır.
        p.remember_password = false;
        assert_eq!(
            plan_secret(&p, Some("pw"), None, false, false, none),
            Ok(SecretAction::Delete)
        );

        // IPsec: PSK her zaman saklanır, parola atılır.
        let mut i = sample("ipsec");
        i.remember_password = false;
        let old = || Some("psk\nsecret".to_string());
        assert_eq!(
            plan_secret(&i, None, None, false, false, old),
            Ok(SecretAction::Store("psk\n".into()))
        );
        assert_eq!(
            plan_secret(&i, Some("pw"), Some("new"), false, false, none),
            Ok(SecretAction::Store("new\n".into()))
        );
        assert_eq!(
            plan_secret(&i, None, None, false, false, || Some("psk\n".into())),
            Ok(SecretAction::Keep)
        );
        // Yeniden saklamaya geçerken kayıtta parola yoksa parola istenir.
        i.remember_password = true;
        assert!(plan_secret(&i, None, None, true, false, || Some("psk\n".into())).is_err());
        assert_eq!(
            plan_secret(&i, Some("pw"), None, true, false, || Some("psk\n".into())),
            Ok(SecretAction::Store("psk\npw".into()))
        );
        assert_eq!(
            plan_secret(&i, None, None, true, false, old),
            Ok(SecretAction::Keep)
        );
    }

    /// Her parça yeniden girildiyse kayıtlı olana bakılmaz: okunamayan bir
    /// kayıt üstüne yazılarak onarılabilir.
    #[test]
    fn full_reentry_does_not_read_the_old_secret() {
        let read = || -> Option<String> { panic!("eski kayıt okundu") };
        let i = sample("ipsec");
        assert_eq!(
            plan_secret(&i, Some("pw"), Some("psk"), false, false, read),
            Ok(SecretAction::Store("psk\npw".into()))
        );
        let mut o = sample("openvpn");
        o.ovpn_user_auth = true;
        assert!(matches!(
            plan_secret(&o, Some("pw"), Some(OVPN), false, false, read),
            Ok(SecretAction::Store(_))
        ));
    }

    const OVPN: &str = "client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n";

    #[test]
    fn openvpn_profile_and_secret() {
        let mut p = sample("openvpn");
        p.ovpn_user_auth = false;
        p.realm = "x".into();
        normalize(&mut p);
        // auth-user-pass yoksa kullanıcı adı yok, sorulacak bir şey yok.
        assert!(p.username.is_empty() && p.realm.is_empty());
        assert!(!p.has_user_auth() && !p.needs_prompt() && p.remember_password);
        assert!(validate(&p).is_ok());
        // Başka türde bayrak temizlenir.
        let mut f = sample("fortinet");
        f.ovpn_user_auth = true;
        normalize(&mut f);
        assert!(!f.ovpn_user_auth);

        // Kayıt: "parola\nyapılandırma"; parola boş olabilir.
        let sec = ovpn_secret("pw", OVPN).unwrap();
        assert_eq!(split_ovpn(&sec), Some(("pw", OVPN)));
        assert_eq!(
            split_ovpn(&ovpn_secret("", OVPN).unwrap()),
            Some(("", OVPN))
        );
        assert!(ovpn_secret(" pw", OVPN).is_err());
        assert!(ovpn_secret("pw", " ").is_err());
        assert_eq!(split_ovpn("pw\n"), None);

        // Yapılandırma her zaman saklanır; auth-user-pass varsa parola da.
        let mut p = sample("openvpn");
        p.ovpn_user_auth = true;
        normalize(&mut p);
        assert!(p.has_user_auth() && validate(&p).is_ok());
        assert_eq!(
            plan_secret(&p, Some("pw"), Some(OVPN), false, false, || None),
            Ok(SecretAction::Store(format!("pw\n{OVPN}")))
        );
        assert!(plan_secret(&p, None, Some(OVPN), false, false, || None).is_err());
        assert!(plan_secret(
            &p,
            Some("pw"),
            Some("client\nup /tmp/x.sh\n"),
            false,
            false,
            || None
        )
        .is_err());
        // Yalnız parola değişti: kayıtlı yapılandırma korunur.
        let old = || Some(format!("old\n{OVPN}"));
        assert_eq!(
            plan_secret(&p, Some("new"), None, false, false, old),
            Ok(SecretAction::Store(format!("new\n{OVPN}")))
        );
        assert_eq!(
            plan_secret(&p, None, None, false, false, old),
            Ok(SecretAction::Keep)
        );
        // Parola sorulursa kayıttan atılır, yapılandırma kalır.
        p.remember_password = false;
        normalize(&mut p);
        assert_eq!(
            plan_secret(&p, Some("pw"), None, false, false, old),
            Ok(SecretAction::Store(format!("\n{OVPN}")))
        );
        // Yeni profilde yapılandırma şart.
        p.id.clear();
        assert!(plan_secret(&p, None, None, false, false, || None).is_err());
        let mut n = sample("openvpn");
        n.id.clear();
        normalize(&mut n);
        assert!(plan_secret(&n, None, None, false, false, || None).is_err());
    }

    #[test]
    fn kind_change_does_not_reuse_foreign_secret() {
        // Başka türün kaydı hiç okunmaz.
        let never = || -> Option<String> { panic!("eski kayıt okunmamalı") };
        let mut p = sample("openvpn");
        p.ovpn_user_auth = true;
        normalize(&mut p);
        // IPsec'ten OpenVPN'e: yapılandırma yapıştırılmadan kaydedilemez.
        let e = plan_secret(&p, Some("pw"), None, false, true, never).unwrap_err();
        assert!(e.contains("yapıştır"), "{e}");
        assert!(plan_secret(&p, None, None, false, true, never).is_err());
        assert_eq!(
            plan_secret(&p, Some("pw"), Some(OVPN), false, true, never),
            Ok(SecretAction::Store(format!("pw\n{OVPN}")))
        );
        // Parola eski kayıttan alınmaz.
        assert!(plan_secret(&p, None, Some(OVPN), false, true, never).is_err());
        let mut n = sample("openvpn");
        n.ovpn_user_auth = false;
        normalize(&mut n);
        assert_eq!(
            plan_secret(&n, None, Some(OVPN), false, true, never),
            Ok(SecretAction::Store(format!("\n{OVPN}")))
        );

        // OpenVPN'den başka türe: yeni bilgi yoksa eski kayıt silinir.
        let f = sample("fortinet");
        assert_eq!(
            plan_secret(&f, None, None, false, true, never),
            Ok(SecretAction::Delete)
        );
        assert_eq!(
            plan_secret(&f, Some("pw"), None, false, true, never),
            Ok(SecretAction::Store("pw".into()))
        );
        let w = sample("wireguard");
        assert_eq!(
            plan_secret(&w, None, None, false, true, never),
            Ok(SecretAction::Delete)
        );

        assert!(same_secret_format(Kind::Fortinet, Kind::Openconnect));
        assert!(same_secret_format(Kind::Openvpn, Kind::Openvpn));
        assert!(!same_secret_format(Kind::Ipsec, Kind::Openvpn));
        assert!(!same_secret_format(Kind::Openvpn, Kind::Fortinet));
    }

    #[test]
    fn wireguard_hooks_rejected() {
        let ok = "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = p\nEndpoint = 203.0.113.5:51820\n";
        assert!(check_wireguard(ok).is_ok());
        assert_eq!(wireguard_endpoint(ok).as_deref(), Some("203.0.113.5:51820"));
        assert!(check_wireguard(&ok.replace("Address", "PostUp = id\nAddress")).is_err());
        assert!(check_wireguard(&ok.replace("Address", "Post Up = id\nAddress")).is_err());
    }
}

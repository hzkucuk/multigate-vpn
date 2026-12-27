//! Bağlantı yöneticisi: her profil için ayrı bir tünel.
//!
//! Her tünel için yardımcı (sudo multigate-helper) tünel açık kaldıkça
//! çalışır ve çıktısı satır satır okunur. Yardımcının stdin'i bağlantı
//! boyunca açık tutulur: kapatmak tüneli indirir. Uygulama hangi yolla
//! kapanırsa kapansın macOS bu boruyu kapatır, tünel açık kalmaz.

use crate::profiles::{Kind, Profile};
use crate::routes;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::Command;
#[cfg(windows)]
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg_attr(windows, allow(dead_code))]
pub const HELPER: &str = "/usr/local/libexec/multigate-helper";
const LOG_LINES: usize = 600;
/// Yardımcının `status` yanıtı için en uzun bekleme.
#[cfg(not(windows))]
const HELPER_STATUS_TIMEOUT: Duration = Duration::from_secs(20);
/// Yardımcının `disconnect` komutuna tanınan süre (motora 10 sn tanır).
#[cfg(not(windows))]
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// Çıkarken kendi tünellerimizin inmesi için beklenen süre.
const OWN_STOP_WAIT: Duration = Duration::from_secs(12);

/// Başlatılmış tünel süreci: stdin, stdout, stderr ve bitişini bekleyen iş.
type Spawned = (
    Box<dyn Write + Send>,
    Box<dyn std::io::Read + Send>,
    Box<dyn std::io::Read + Send>,
    Box<dyn FnOnce() + Send>,
);

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct ConnInfo {
    pub state: State,
    pub iface: Option<String>,
    pub ip: Option<String>,
    pub error: Option<String>,
    pub pending_cert: Option<String>,
    pub routes: Vec<String>,
    pub warnings: Vec<String>,
    /// Beklenen durumlar (kullanıcının açtığı bir seçeneğin sonucu). Uyarı
    /// değildir: menü çubuğu simgesini sarı yapmaz.
    pub notes: Vec<String>,
    pub since: Option<u64>,
    /// Uygulama yeniden açıldığında bulunan, önceki oturumdan kalma tünel.
    pub external: bool,
    /// Arayüz yardımcının tespitinden geldi (`MULTIGATE-IFACE`); motorun
    /// "Interface … is UP." satırı onu ezmez.
    #[serde(skip)]
    pub iface_pinned: bool,
    /// Kendiliğinden düşen tünel yeniden kuruluyor. Durum bu sırada
    /// `Connecting` kalır; menü çubuğu sayacı yalnız `Connected`'ı sayar.
    pub reconnect: Option<Reconnect>,
}

/// Yeniden bağlanma durumu (arayüzde gösterilir).
#[derive(Clone, Debug, Serialize, Default, PartialEq, Eq)]
pub struct Reconnect {
    /// Kaçıncı deneme (1'den başlar).
    pub attempt: u32,
    /// Bu denemeden önceki bekleme, saniye.
    pub delay: u64,
    /// Bekleniyorsa denemenin başlayacağı an (Unix saniyesi); deneme
    /// sürüyorsa `None`.
    pub next_at: Option<u64>,
}

/// Bağlanırken kullanıcıdan alınan kimlik bilgisi. Yalnızca bellekte,
/// bağlantı (ve yeniden bağlanma denemeleri) sürdükçe tutulur; diske,
/// günlüğe ya da arayüze giden duruma yazılmaz. `Debug` bilerek yok.
#[derive(Clone)]
pub struct Session {
    pub username: Option<String>,
    pub password: String,
}

impl Drop for Session {
    fn drop(&mut self) {
        // En iyi çaba: bellekteki parolanın üzerine yaz.
        let mut b = std::mem::take(&mut self.password).into_bytes();
        b.fill(0);
        std::hint::black_box(&b);
    }
}

/// Yeniden bağlanmadan önceki bekleme: 5, 10, 30, sonra hep 60 saniye.
pub fn reconnect_delay(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 5,
        2 => 10,
        3 => 30,
        _ => 60,
    }
}

/// Tünel bittiğinde bilinenler.
#[derive(Clone, Copy)]
struct RetryInput {
    /// Kullanıcı "Kes"e bastı.
    user_stopped: bool,
    /// Uygulama çıkıyor.
    quitting: bool,
    /// Profilde açık ve doğrulama kodu istenmiyor.
    auto_reconnect: bool,
    /// Tünel bir kez kuruldu, zaten yeniden deneniyordu ya da açılışta
    /// kalıcı bağlanma istendi.
    was_up: bool,
    /// Kimlik doğrulama hatası, sertifika onayı ya da kurulu olmayan yardımcı.
    fatal: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum RetryDecision {
    Retry,
    /// Yeniden bağlanılmaz; varsa günlüğe yazılacak neden.
    Stop(Option<&'static str>),
}

fn retry_decision(i: &RetryInput) -> RetryDecision {
    if i.user_stopped || i.quitting || !i.auto_reconnect || !i.was_up {
        return RetryDecision::Stop(None);
    }
    if i.fatal {
        return RetryDecision::Stop(Some("kimlik doğrulama ya da sertifika onayı gerekiyor"));
    }
    RetryDecision::Retry
}

/// Satır, yeniden denemekle düzelmeyecek bir kimlik doğrulama sorunu mu
/// (yanlış parola, PSK, doğrulama kodu isteniyor)? Metinler motorların
/// kendi iletileri: openfortivpn 1.24, openconnect 9.21 (`strings` ile
/// doğrulandı), strongSwan için `ipsec_error` ile aynı kalıplar.
fn auth_failure(kind: Kind, line: &str) -> bool {
    // Windows tünel süreci (RAS) kimlik doğrulama hatasını açıkça bildirir.
    if helper_mark(line, "MULTIGATE-AUTH-FAILED").is_some() {
        return true;
    }
    let l = line.to_ascii_lowercase();
    match kind {
        Kind::Fortinet => {
            l.contains("could not authenticate to gateway")
                || l.contains("could not authenticate to the gateway")
                || l.contains("two-factor authentication token")
                || l.contains("please enter one-time password")
        }
        Kind::Openconnect => {
            l.contains("login failed")
                || l.contains("authentication failure")
                || l.contains("incorrect device id or password")
                || l.contains("password expired")
        }
        Kind::Ipsec => {
            l.contains("hash does not match")
                || l.contains("integrity check failed")
                || l.contains("authentication_failed")
                || (l.contains("xauth") && l.contains("failed"))
                || (l.contains("eap method") && l.contains("failed"))
        }
        // openvpn 2.7.10: "AUTH: Received control message: AUTH_FAILED[,neden]"
        // ve ardından "SIGTERM[soft,auth-failure] received, process exiting"
        // (`strings` ile doğrulandı).
        Kind::Openvpn => {
            let m = ovpn_msg(line).to_ascii_lowercase();
            m.starts_with("auth: received control message: auth_failed")
                || m.starts_with("sigterm[soft,auth-failure]")
        }
        Kind::Wireguard => false,
    }
}

#[derive(Default)]
struct Conn {
    kind: Kind,
    info: ConnInfo,
    log: VecDeque<String>,
    ever_up: bool,
    /// Yardımcının stdin'i. Bırakılınca yardımcı tüneli indirir.
    pipe: Option<Box<dyn Write + Send>>,
    /// Profilde yeniden bağlanma açık (ve doğrulama kodu istenmiyor).
    auto_reconnect: bool,
    /// İlk bağlantı kurulamasa da yeniden denenir (açılışta bağlanma).
    persistent: bool,
    /// Bu denemede kimlik doğrulama hatası ya da kurulu olmayan yardımcı
    /// görüldü: yeniden denemek işe yaramaz.
    fatal: bool,
    /// Bu deneme için kullanıcı "Kes"e bastı ya da uygulama kapatıyor. Durum
    /// süreç bitmeden sıfırlanmış olsa da `finish` bunu bilir.
    stop_requested: bool,
    /// Ardışık yeniden bağlanma denemesi sayısı; bağlanınca sıfırlanır.
    retry: u32,
    /// OpenVPN: ilk bağlantı kurulmadan görülen iç yeniden başlatmalar.
    soft_restarts: u32,
    /// OpenVPN: vazgeçmeden önceki deneme sayısı (0: OVPN_FIRST_TRIES).
    first_tries: u32,
    /// Bekleme zamanlayıcısı kuruldu, deneme henüz başlamadı.
    waiting: bool,
    /// Zamanlayıcı kuşağı: iptal edilen beklemeler eski kuşakta kalır.
    timer: u64,
    /// Kullanıcının bu bağlantı için girdiği kimlik bilgisi.
    session: Option<Session>,
    /// IPsec tünel DNS'i: tünel kurulunca yanıt verdiği denenecek
    /// sunucular ve soru için ilk alan.
    dns_probe: Option<(Vec<String>, String)>,
    /// DNS denetimi kuşağı: yeniden bağlanınca eski denetim kendini bırakır.
    #[cfg(not(windows))]
    dns_gen: u64,
    /// Deneme sonucu uyarı (analiz her seferinde uyarılara ekler).
    dns_warning: Option<String>,
    /// Yardımcının bildirdiği uyarı (`MULTIGATE-WARN:`; ör. başka bir tünel
    /// yüzünden kurulmayan rotalar). Analiz uyarılara ekler.
    helper_warning: Option<String>,
    /// Windows: bu tünelin kurduğu tünel DNS alanları (NRPT kuralları).
    /// Aynı alan ikinci bir tünelde kurulmaz.
    #[cfg(windows)]
    dns_domains: Vec<String>,
}

/// Tünel DNS denetimi: uyarı konmadan önceki deneme sayısı ve aralığı.
#[cfg(not(windows))]
const DNS_PROBE_TRIES: u32 = 3;
#[cfg(not(windows))]
const DNS_PROBE_GAP: Duration = Duration::from_secs(3);
/// Uyarı varken denetimin yinelenme aralığı.
#[cfg(not(windows))]
const DNS_RECHECK: Duration = Duration::from_secs(30);

/// Tünel DNS sunucularını bir kez dener; sorun varsa uyarı metni.
#[cfg(not(windows))]
fn dns_check(servers: &[String], domain: &str, iface: Option<&str>) -> Option<String> {
    // Sunucuya giden yol tünelden geçmiyorsa soru gönderilmez: iç alan adı
    // tünel dışına açık metin gitmesin.
    let mut outside = Vec::new();
    let mut silent = Vec::new();
    for s in servers {
        let Ok(ip) = s.parse() else {
            silent.push(s.clone());
            continue;
        };
        if !iface.is_some_and(|i| crate::dnsprobe::via(ip, i)) {
            outside.push(s.clone());
        } else if !crate::dnsprobe::answers(ip, domain, Duration::from_secs(2)) {
            silent.push(s.clone());
        }
    }
    let mut parts = Vec::new();
    if !outside.is_empty() {
        parts.push(format!(
            "Tünel DNS sunucusu tünelin ağlarında değil: {}.",
            outside.join(", ")
        ));
    }
    if !silent.is_empty() {
        parts.push(format!(
            "Tünel DNS sunucusu yanıt vermiyor: {}.",
            silent.join(", ")
        ));
    }
    (!parts.is_empty()).then(|| {
        format!(
            "{} {domain} altındaki adlar çözülemez; profilde DNS sunucusunun adresini denetle.",
            parts.join(" ")
        )
    })
}

/// Yardımcının uyarı satırı: `Some(Some(metin))` uyarıyı koyar ya da
/// değiştirir, `Some(None)` kaldırır (`MULTIGATE-WARN-CLEAR`). Yalnız satır
/// başında sayılır; motor satırlarını yardımcı önekler.
fn helper_warning_line(line: &str) -> Option<Option<String>> {
    if let Some(rest) = helper_mark(line, "MULTIGATE-WARN: ") {
        let text = rest.trim();
        return (!text.is_empty()).then(|| Some(text.to_string()));
    }
    (line == "MULTIGATE-WARN-CLEAR").then_some(None)
}

pub type Notify = Arc<dyn Fn() + Send + Sync>;

/// Yeniden bağlanma bilgisi neden alınamadı.
#[derive(Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// Kullanıcı bir şey yapmadan düzelmez: yeniden bağlanma durur.
    Stop(String),
    /// Geçici (ör. yardımcı şu an yanıt vermiyor): sonra yeniden denenir.
    Later(String),
}

/// Yeniden bağlanırken güncel profili ve gizli bilgiyi verir.
pub type Resolver =
    Arc<dyn Fn(&str, Option<&Session>) -> Result<(Profile, String), ResolveError> + Send + Sync>;

pub struct Manager {
    conns: Mutex<HashMap<String, Conn>>,
    notify: Mutex<Option<Notify>>,
    names: Mutex<HashMap<String, String>>,
    /// "Yerel ağımla çakışsa da tünele al" seçeneği açık profiller.
    lan_overlap: Mutex<HashSet<String>>,
    resolver: Mutex<Option<Resolver>>,
    /// Uygulama çıkıyor: düşen tüneller yeniden kurulmaz.
    quitting: AtomicBool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Yardımcının kendi işareti: yalnızca satır başında sayılır. Yardımcı,
/// motordan gelen ve "MULTIGATE-" ile başlayan satırları önekler.
fn helper_mark<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.strip_prefix(marker)
}

fn after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.find(marker).map(|i| &line[i + marker.len()..])
}

/// Metnin başındaki IPv4 adresi.
fn leading_ipv4(s: &str) -> Option<String> {
    let ip: String = s
        .trim_start_matches(['[', ' '])
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    (ip.split('.').count() == 4 && ip.split('.').all(|o| o.parse::<u8>().is_ok())).then_some(ip)
}

/// charon'un günlük satırından kullanıcıya anlaşılır bir hata çıkarır.
fn ipsec_error(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    let msg = if l.contains("hash does not match")
        || l.contains("integrity check failed")
        || l.contains("invalid hash_v1 payload length")
    {
        "Ön paylaşımlı anahtar (PSK) yanlış görünüyor."
    } else if l.contains("authentication_failed")
        || (l.contains("xauth") && l.contains("failed"))
        || l.contains("eap method") && l.contains("failed")
    {
        "Kullanıcı adı ya da parola kabul edilmedi."
    } else if l.contains("no_proposal_chosen") || l.contains("no acceptable proposal") {
        "Şifreleme önerileri eşleşmedi: IKE sürümünü, DH gruplarını, PFS'yi ve şifre listesini ağ geçidindekiyle karşılaştır."
    } else if l.contains("no matching peer config") {
        "Ağ geçidinin bildirdiği kimlik, adresiyle eşleşmiyor (ağ geçidi NAT arkasında ya da kendi kimliği ayarlı olabilir). Bu kurulum henüz desteklenmiyor."
    } else if l.contains("invalid_id_information") {
        "Ağ geçidi kimliği kabul etmedi: Yerel kimlik (Local ID) ayarını kontrol et."
    } else if l.contains("giving up after") {
        "Ağ geçidi yanıt vermiyor: adres yanlış olabilir ya da UDP 500/4500 engelleniyor."
    } else if l.contains("unable to bind") || l.contains("address already in use") {
        "UDP 500/4500 başka bir IPsec istemcisi tarafından kullanılıyor (ör. FortiClient IPsec)."
    } else {
        return None;
    };
    Some(msg.into())
}

// ---------- OpenVPN çıktısı ----------
//
// Biçimler openvpn 2.7.10 ikilisindeki biçim dizgelerinden (`strings`)
// doğrulandı: "Opened utun device %s", "%s %s %s %s mtu %d netmask
// 255.255.255.255 up" (net30/p2p), "%s %s %s %s netmask %s mtu %d up"
// (subnet), "%s With Errors", "AUTH: Received control message: %s".
// Yardımcı openvpn'i --suppress-timestamps ile çalıştırır; yine de baştaki
// zaman damgası varsa atılır. Satırlar başından eşleştirilir: sunucunun
// ittiği metinler ("PUSH: Received control message: '…'") satır ortasında
// kalır ve bir durum değişikliği taklit edemez.

/// openvpn satırının ileti kısmı: baştaki "YYYY-MM-DD HH:MM:SS " atılır.
fn ovpn_msg(line: &str) -> &str {
    let b = line.as_bytes();
    let stamp = b.len() > 20
        && b[..19].iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b' ',
            13 | 16 => *c == b':',
            _ => c.is_ascii_digit(),
        })
        && b[19] == b' ';
    if stamp {
        &line[20..]
    } else {
        line
    }
}

fn is_utun_name(s: &str) -> bool {
    s.strip_prefix("utun")
        .is_some_and(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// "Opened utun device utun8" -> utun8.
fn ovpn_utun(msg: &str) -> Option<String> {
    let name = msg.strip_prefix("Opened utun device ")?.trim();
    is_utun_name(name).then(|| name.to_string())
}

/// macOS'ta openvpn'in çalıştırdığı ifconfig komutu (günlüğe yazılır):
/// "/sbin/ifconfig utun8 10.8.0.6 10.8.0.5 mtu 1500 netmask 255.255.255.255 up"
/// -> (utun8, 10.8.0.6). IPv6 satırı ("… inet6 …") atlanır.
fn ovpn_ifconfig(msg: &str) -> Option<(String, String)> {
    let mut it = msg.strip_prefix("/sbin/ifconfig ")?.split_whitespace();
    let iface = it.next().filter(|n| is_utun_name(n))?;
    let ip = it.next()?.parse::<std::net::Ipv4Addr>().ok()?;
    Some((iface.to_string(), ip.to_string()))
}

/// openvpn kendi içinde yeniden başlıyor (ping-restart, TLS zaman aşımı,
/// bağlantı ya da ad çözme hatası):
/// "SIGUSR1[soft,ping-restart] received, process restarting",
/// "SIGUSR1[connection failed(soft),connection-failed] received, process restarting".
fn ovpn_soft_restart(msg: &str) -> bool {
    msg.starts_with("SIGUSR1[") && msg.ends_with("received, process restarting")
}

/// İlk bağlantıda en az bu kadar iç yeniden başlatmadan sonra vazgeçilir.
const OVPN_FIRST_TRIES: u32 = 3;

/// Vazgeçmeden önceki deneme sayısı: openvpn her yeniden başlatmada sıradaki
/// `remote`a geçer, her biri en az bir kez denensin (en çok 32).
fn ovpn_first_tries(conf: &str) -> u32 {
    let remotes = conf
        .lines()
        .filter(|l| {
            let l = l.trim_start();
            l.strip_prefix("remote")
                .is_some_and(|r| r.starts_with([' ', '\t']))
        })
        .count() as u32;
    remotes.clamp(OVPN_FIRST_TRIES, 32)
}

fn ovpn_up(msg: &str) -> bool {
    msg == "Initialization Sequence Completed"
        || msg.starts_with("Initialization Sequence Completed With Errors")
}

/// openvpn satırından kullanıcıya anlaşılır bir hata.
fn ovpn_error(msg: &str) -> Option<String> {
    let s = if let Some(rest) = msg.strip_prefix("AUTH: Received control message: AUTH_FAILED") {
        let why: String = rest
            .trim_start_matches(',')
            .trim()
            .chars()
            .take(200)
            .collect();
        if why.is_empty() {
            "Kullanıcı adı ya da parola kabul edilmedi.".to_string()
        } else {
            format!("Kullanıcı adı ya da parola kabul edilmedi ({why}).")
        }
    } else if let Some(rest) = msg.strip_prefix("Options error:") {
        format!("OpenVPN yapılandırma hatası: {}", rest.trim())
    } else if msg.starts_with("RESOLVE: Cannot resolve host address") {
        "Sunucu adresi çözülemedi: adresi ve internet bağlantısını kontrol et.".into()
    } else if msg.starts_with("TLS Error: TLS key negotiation failed") {
        "Sunucuyla TLS bağlantısı kurulamadı: adres, port, protokol (udp/tcp) ya da tls-auth/tls-crypt anahtarı yanlış olabilir; sunucuya erişim engelleniyor olabilir."
            .into()
    } else if msg.starts_with("VERIFY ERROR") {
        format!("Sunucu sertifikası doğrulanamadı: {msg}")
    } else if msg.starts_with("OPTIONS ERROR:") {
        msg.to_string()
    } else if msg.starts_with("Cannot open TUN/TAP dev")
        || msg.starts_with("Cannot open utun device")
    {
        "Tünel arayüzü (utun) açılamadı.".into()
    } else if msg.starts_with("Cannot load inline certificate file")
        || msg.starts_with("Cannot load private key")
        || msg.starts_with("Private key does not match the certificate")
    {
        format!("Yapılandırmadaki sertifika ya da anahtar yüklenemedi: {msg}")
    } else if msg.starts_with("Error: private key password verification failed") {
        "Özel anahtar parolalı; parolalı anahtarlar henüz desteklenmiyor.".into()
    } else if msg.starts_with("Exiting due to fatal error") {
        "OpenVPN bir hatayla kapandı. Ayrıntı günlükte.".into()
    } else {
        return None;
    };
    Some(s)
}

/// Windows tünel sürecinin "MULTIGATE-OVPN-UP: <ipv4|-> <adaptör|->" satırı.
/// Adaptör adı boşluk içerebilir ("OpenVPN Data Channel Offload #2").
fn ovpn_win_up(line: &str) -> Option<(Option<String>, Option<String>)> {
    let rest = helper_mark(line, crate::ovpn_win::MARK_UP)?.trim();
    let (ip, iface) = rest.split_once(' ').unwrap_or((rest, "-"));
    let ip = leading_ipv4(ip).filter(|v| v == ip);
    let iface = iface.trim();
    let iface = (!iface.is_empty() && iface != "-").then(|| iface.to_string());
    Some((ip, iface))
}

/// Satırdaki ilk "utunN" sözcüğü.
fn utun_token(line: &str) -> Option<String> {
    let i = line.find("utun")?;
    let rest = &line[i + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!digits.is_empty()).then(|| format!("utun{digits}"))
}

impl Manager {
    pub fn new() -> Arc<Manager> {
        Arc::new(Manager {
            conns: Mutex::default(),
            notify: Mutex::default(),
            names: Mutex::default(),
            lan_overlap: Mutex::default(),
            resolver: Mutex::default(),
            quitting: AtomicBool::new(false),
        })
    }

    pub fn set_notify(&self, f: Notify) {
        *self.notify.lock().unwrap() = Some(f);
    }

    pub fn set_resolver(&self, f: Resolver) {
        *self.resolver.lock().unwrap() = Some(f);
    }

    /// Uygulamanın kendi notu: pencere günlüğüne ve dosyaya yazılır.
    pub fn note(&self, id: &str, line: &str) {
        self.push_log(id, line);
        self.changed();
    }

    /// Profil silinirken: bellekteki kimlik bilgisini bırak.
    pub fn forget(&self, id: &str) {
        if let Some(c) = self.conns.lock().unwrap().get_mut(id) {
            c.session = None;
        }
    }

    /// Uyarı metinlerinde profil adlarını gösterebilmek için.
    pub fn set_names(&self, names: HashMap<String, String>) {
        *self.names.lock().unwrap() = names;
    }

    /// Yerel ağla çakışmayı bilerek kabul eden profiller.
    pub fn set_lan_overlap(&self, ids: HashSet<String>) {
        *self.lan_overlap.lock().unwrap() = ids;
    }

    fn changed(&self) {
        let f = self.notify.lock().unwrap().clone();
        if let Some(f) = f {
            f();
        }
    }

    pub fn info(&self, id: &str) -> ConnInfo {
        self.conns
            .lock()
            .unwrap()
            .get(id)
            .map(|c| c.info.clone())
            .unwrap_or_default()
    }

    pub fn log(&self, id: &str) -> Vec<String> {
        self.conns
            .lock()
            .unwrap()
            .get(id)
            .map(|c| c.log.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn active_ids(&self) -> Vec<String> {
        self.conns
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, c)| matches!(c.info.state, State::Connected | State::Connecting))
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn clear_error(&self, id: &str) {
        if let Some(c) = self.conns.lock().unwrap().get_mut(id) {
            c.info.error = None;
            c.info.pending_cert = None;
            if c.info.state == State::Error {
                c.info.state = State::Disconnected;
            }
        }
        self.changed();
    }

    fn push_log(&self, id: &str, line: &str) {
        let mut conns = self.conns.lock().unwrap();
        let c = conns.entry(id.to_string()).or_default();
        if c.log.len() >= LOG_LINES {
            c.log.pop_front();
        }
        c.log.push_back(line.to_string());
        drop(conns);
        log_to_file(id, line);
    }

    fn mark_up(&self, id: &str) {
        let back = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else { return };
            c.info.state = State::Connected;
            // OpenVPN'in kendi içinde yeniden başlaması (ping-restart) aynı
            // oturumdur: bağlı kalınan süre sıfırlanmaz.
            if !(c.ever_up && c.info.since.is_some()) {
                c.info.since = Some(now());
            }
            c.info.error = None;
            c.info.reconnect = None;
            c.ever_up = true;
            std::mem::take(&mut c.retry)
        };
        if back > 0 {
            self.push_log(
                id,
                &format!("[yeniden bağlan] bağlantı geri geldi ({back}. deneme)"),
            );
        }
        self.changed();
    }

    /// Motorlardan ve yardımcıdan gelen her satırı yorumlar.
    fn handle_line(self: &Arc<Self>, id: &str, raw: &str) {
        let line = raw.trim_end();
        if line.is_empty() {
            return;
        }
        self.push_log(id, line);

        let mut went_up = false;
        let mut reanalyze = false;
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(id.to_string()).or_default();
            if let Some(w) = helper_warning_line(line) {
                if c.helper_warning != w {
                    c.helper_warning = w;
                    // Bağlıyken gelen uyarı hemen görünsün; bağlanırken
                    // gelen, bağlanınca yapılan analizde görünür.
                    reanalyze = c.info.state == State::Connected;
                }
            }
            let kind = c.kind;
            let ever_up = c.ever_up;
            let mut soft_restart = false;
            if !ever_up && auth_failure(kind, line) {
                c.fatal = true;
            }
            let i = &mut c.info;

            // Ortak: yardımcı ve sudo.
            if let Some(rest) = helper_mark(line, "MULTIGATE-ERROR: ") {
                // IPsec'te charon'un satırlarından çıkarılan açıklama daha net.
                if kind != Kind::Ipsec || i.error.is_none() {
                    i.error = Some(rest.trim().to_string());
                }
            } else if line.contains("a password is required")
                || line.contains("sudo: a terminal is required")
            {
                i.error = Some(
                    "Yardımcı kurulu değil. Pencerenin üstündeki “Yardımcıyı kur”a bas.".into(),
                );
                c.fatal = true;
            }
            let i = &mut c.info;

            match kind {
                Kind::Fortinet => {
                    if line.contains("Tunnel is up and running") {
                        went_up = true;
                    } else if let Some(name) = helper_mark(line, "MULTIGATE-IFACE: ")
                        .filter(|_| !i.iface_pinned)
                        .map(str::trim)
                        .filter(|n| is_ppp_name(n))
                    {
                        // Yardımcının tespiti openfortivpn'inkinden önce gelir:
                        // aynı tünel IP'sinde openfortivpn yanlış arayüzü bildirir.
                        i.iface = Some(name.to_string());
                        i.iface_pinned = true;
                    } else if let Some(rest) = after(line, "Interface ") {
                        if let Some(name) = rest
                            .strip_suffix(" is UP.")
                            .or_else(|| rest.strip_suffix(" is UP"))
                        {
                            if !i.iface_pinned {
                                i.iface = Some(name.trim().to_string());
                            }
                        }
                    } else if let Some(rest) = after(line, "Got addresses: ") {
                        i.ip = leading_ipv4(rest).or(i.ip.take());
                    }
                    if let Some(rest) = after(line, "--trusted-cert ") {
                        let h: String = rest
                            .trim()
                            .chars()
                            .take_while(|c| c.is_ascii_hexdigit())
                            .collect();
                        if h.len() == 64 {
                            i.pending_cert = Some(h.to_ascii_lowercase());
                            i.error = Some(
                                "Sunucu sertifikası tanınmıyor. Özeti kontrol edip güvenebilirsin."
                                    .into(),
                            );
                        }
                    } else if let Some(rest) = line.strip_prefix("ERROR:") {
                        let msg = rest.trim();
                        // İlk anlamlı hata genelde asıl sebeptir; sonrakiler zincirleme.
                        if i.pending_cert.is_none()
                            && i.error.is_none()
                            && !msg.is_empty()
                            && !msg.starts_with("--")
                        {
                            i.error = Some(msg.to_string());
                        }
                    }
                }
                Kind::Openconnect => {
                    if let Some(rest) =
                        after(line, "Configured as ").or_else(|| after(line, "Connected as "))
                    {
                        i.ip = leading_ipv4(rest).or(i.ip.take());
                        went_up = !ever_up;
                    }
                    if i.iface.is_none() {
                        if let Some(t) = utun_token(line) {
                            i.iface = Some(t);
                        }
                    }
                    if let Some(rest) = after(line, "--servercert ") {
                        let pin = rest.split_whitespace().next().unwrap_or("").to_string();
                        if crate::profiles::valid_oc_pin(&pin) {
                            i.pending_cert = Some(pin);
                            i.error = Some("Sunucu sertifikası doğrulanamadı. Parmak izini kontrol edip güvenebilirsin.".into());
                        }
                    } else if !ever_up && i.error.is_none() && i.pending_cert.is_none() {
                        let l = line.to_ascii_lowercase();
                        let looks_bad = l.contains("login failed")
                            || l.contains("authentication failed")
                            || l.starts_with("failed")
                            || l.contains("error")
                            || l.contains("unknown vpn protocol")
                            || l.contains("connection refused")
                            || l.contains("not found");
                        if looks_bad && !l.contains("dtls") {
                            i.error = Some(line.trim().to_string());
                        }
                    }
                }
                Kind::Ipsec => {
                    if let Some(rest) = helper_mark(line, "MULTIGATE-IPSEC-UP: ") {
                        let mut it = rest.split_whitespace();
                        let known = |v: Option<&str>| v.filter(|x| *x != "-").map(str::to_string);
                        i.ip = known(it.next()).and_then(|v| leading_ipv4(&v));
                        i.iface = known(it.next());
                        went_up = true;
                    } else if !ever_up && i.error.is_none() {
                        i.error = ipsec_error(line);
                    }
                }
                Kind::Openvpn => {
                    let m = ovpn_msg(line);
                    if let Some((ip, iface)) = ovpn_win_up(line) {
                        // Windows tünel süreci: management'tan CONNECTED.
                        i.ip = ip.or(i.ip.take());
                        i.iface = iface.or(i.iface.take());
                        went_up = i.state != State::Connected;
                    } else if helper_mark(line, crate::ovpn_win::MARK_RECONNECTING).is_some() {
                        // Sayım "SIGUSR1[soft,…]" satırından yapılır; bu
                        // işaret yalnız "Bağlı" görünmeyi bitirir.
                        if i.state == State::Connected {
                            i.state = State::Connecting;
                            i.error = Some(
                                "Sunucuyla bağlantı koptu; OpenVPN yeniden bağlanıyor…".into(),
                            );
                        }
                    } else if ovpn_soft_restart(m) {
                        soft_restart = true;
                    } else if ovpn_up(m) {
                        // Yumuşak yeniden başlatmadan (ping-restart) sonra da
                        // gelir; bağlı kalınan süre sıfırlanmasın.
                        went_up = i.state != State::Connected;
                    } else if let Some(u) = ovpn_utun(m) {
                        i.iface = Some(u);
                    } else if let Some((u, ip)) = ovpn_ifconfig(m) {
                        i.iface = Some(u);
                        i.ip = Some(ip);
                    } else if m.starts_with("AUTH: Received control message: AUTH_FAILED") {
                        // Bağlıyken de (yeniden anahtarlamada) gelebilir.
                        i.error = ovpn_error(m);
                    } else if !ever_up && i.error.is_none() {
                        i.error = ovpn_error(m);
                    }
                }
                Kind::Wireguard => {
                    if let Some(rest) = helper_mark(line, "MULTIGATE-WG-UP: ") {
                        i.iface = Some(rest.trim().to_string());
                        went_up = true;
                    } else if let Some(rest) = after(line, "[+] Interface for ") {
                        if let Some((_, iface)) = rest.rsplit_once(" is ") {
                            i.iface = Some(iface.trim().to_string());
                        }
                    } else if line.starts_with("[#] ifconfig")
                        && line.contains(" inet ")
                        && i.ip.is_none()
                    {
                        i.ip = after(line, " inet ").and_then(leading_ipv4);
                    } else if (line.starts_with("wg-quick:") || line.contains("Line unrecognized"))
                        && i.error.is_none()
                    {
                        i.error = Some(line.trim_start_matches("wg-quick:").trim().to_string());
                    }
                }
            }
            if soft_restart {
                if c.info.state == State::Connected {
                    // Süreç yaşıyor ama tünel çalışmıyor: "Bağlı" görünmesin.
                    c.info.state = State::Connecting;
                    c.info.error =
                        Some("Sunucuyla bağlantı koptu; OpenVPN yeniden bağlanıyor…".into());
                } else if !ever_up {
                    c.soft_restarts += 1;
                    let limit = if c.first_tries == 0 {
                        OVPN_FIRST_TRIES
                    } else {
                        c.first_tries
                    };
                    if c.soft_restarts >= limit {
                        // openvpn sonsuza dek dener; vazgeçip hatayı göster.
                        // `fatal` değil: ağ yokken açılışta bağlanan profil
                        // her zamanki gibi beklemeyle yeniden denenir.
                        if c.info.error.is_none() {
                            c.info.error = Some("Sunucuya bağlanılamadı.".into());
                        }
                        drop(c.pipe.take());
                    }
                }
            }
        }
        if went_up {
            self.mark_up(id);
            self.schedule_analyze();
            #[cfg(not(windows))]
            self.probe_dns(id);
        } else if reanalyze {
            self.analyze();
        } else {
            self.changed();
        }
    }

    /// Tünel DNS sunucuları yanıt veriyor mu? Vermeyen varsa uyarı.
    ///
    /// Tünel yeni kurulduğunda ilk sorular kaybolabilir; uyarı yalnız birkaç
    /// deneme üst üste olumsuzsa konur. Uyarı varken denetim arada bir
    /// yinelenir: sunucu yanıt vermeye başlayınca uyarı kendiliğinden kalkar.
    #[cfg(not(windows))]
    fn probe_dns(self: &Arc<Self>, id: &str) {
        let generation = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else {
                return;
            };
            if c.dns_probe.is_none() {
                return;
            }
            c.dns_gen = c.dns_gen.wrapping_add(1);
            c.dns_gen
        };
        let me = self.clone();
        let id = id.to_string();
        thread::spawn(move || {
            // Rotalar tünelden biraz sonra yerleşir.
            thread::sleep(Duration::from_secs(2));
            loop {
                let mut warning = None;
                for attempt in 0..DNS_PROBE_TRIES {
                    if attempt > 0 {
                        thread::sleep(DNS_PROBE_GAP);
                    }
                    // Bu denetim hâlâ geçerli mi (kesildi ya da yeniden
                    // bağlandıysa yeni denetim başlamıştır)?
                    let Some((servers, domain, iface)) = me.dns_target(&id, generation) else {
                        return;
                    };
                    warning = dns_check(&servers, &domain, iface.as_deref());
                    if warning.is_none() {
                        break;
                    }
                }
                let servers = {
                    let mut conns = me.conns.lock().unwrap();
                    let Some(c) = conns.get_mut(&id) else {
                        return;
                    };
                    if c.info.state != State::Connected || c.dns_gen != generation {
                        return;
                    }
                    c.dns_warning = warning.clone();
                    c.dns_probe
                        .as_ref()
                        .map(|(s, _)| s.join(", "))
                        .unwrap_or_default()
                };
                match warning {
                    None => {
                        me.push_log(&id, &format!("[dns] {servers} yanıt veriyor"));
                        me.analyze();
                        return;
                    }
                    Some(_) => {
                        me.analyze();
                        thread::sleep(DNS_RECHECK);
                    }
                }
            }
        });
    }

    /// Geçerli DNS denetiminin hedefi: bağlıysa ve denetim kuşağı aynıysa.
    #[cfg(not(windows))]
    fn dns_target(
        &self,
        id: &str,
        generation: u64,
    ) -> Option<(Vec<String>, String, Option<String>)> {
        let conns = self.conns.lock().unwrap();
        let c = conns.get(id)?;
        if c.info.state != State::Connected || c.dns_gen != generation {
            return None;
        }
        c.dns_probe
            .clone()
            .map(|(s, d)| (s, d, c.info.iface.clone()))
    }

    fn schedule_analyze(self: &Arc<Self>) {
        let me = self.clone();
        thread::spawn(move || {
            // Yollar tünelden biraz sonra eklenir.
            thread::sleep(Duration::from_millis(1500));
            me.analyze();
            thread::sleep(Duration::from_secs(4));
            me.analyze();
        });
    }

    /// Kullanıcının (ya da açılışta bağlanmanın) başlattığı bağlantı.
    /// `secret`: Fortinet/OpenConnect için parola, WireGuard için yapılandırma,
    /// IPsec için "PSK\nparola", OpenVPN için "parola\nyapılandırma". `session`: kullanıcıdan alınan kimlik
    /// bilgisi; yeniden bağlanırken kullanılmak üzere bellekte tutulur.
    /// `persistent`: ilk deneme başarısız olsa da yeniden denenir.
    pub fn connect(
        self: &Arc<Self>,
        p: &Profile,
        secret: &str,
        otp: Option<&str>,
        session: Option<Session>,
        persistent: bool,
    ) -> Result<(), String> {
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(p.id.clone()).or_default();
            if matches!(
                c.info.state,
                State::Connected | State::Connecting | State::Disconnecting
            ) {
                return Err("Bu profil zaten bağlı ya da bağlanıyor".into());
            }
            c.info = ConnInfo {
                state: State::Connecting,
                ..Default::default()
            };
            c.log.clear();
            c.retry = 0;
            c.persistent = persistent;
            // Kimlik bilgisi yalnız yeniden bağlanmada işe yarar; gerekmiyorsa
            // bellekte tutulmaz.
            c.session = session.filter(|_| p.auto_reconnect && !p.ask_otp);
            c.timer += 1;
            c.waiting = false;
            c.stop_requested = false;
        }
        self.start(p, secret, otp)
    }

    /// Bekleme bitti: güncel bilgilerle yeniden bağlan.
    fn retry_now(self: &Arc<Self>, id: &str, gen: u64) {
        let session = {
            let conns = self.conns.lock().unwrap();
            let Some(c) = conns.get(id) else { return };
            if c.timer != gen || !c.waiting {
                return;
            }
            c.session.clone()
        };
        let resolver = self.resolver.lock().unwrap().clone();
        let resolved = match resolver {
            Some(r) => r(id, session.as_ref()),
            None => Err(ResolveError::Later("uygulama hazır değil".into())),
        };
        drop(session);
        // Çözümleme sırasında (Anahtar Zinciri, yardımcı denetimi) kullanıcı
        // "Kes"e basmış olabilir.
        let attempt = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else { return };
            if c.timer != gen || !c.waiting {
                return;
            }
            c.waiting = false;
            c.stop_requested = false;
            if let Err(ResolveError::Later(why)) = &resolved {
                c.info.error = Some(why.clone());
            } else if let Err(ResolveError::Stop(why)) = &resolved {
                c.retry = 0;
                c.session = None;
                c.info = ConnInfo {
                    state: State::Error,
                    error: Some(format!("Bağlantı koptu; yeniden bağlanılmadı: {why}.")),
                    ..Default::default()
                };
            } else if let Some(r) = c.info.reconnect.as_mut() {
                r.next_at = None;
            }
            c.retry
        };
        match resolved {
            Ok((p, secret)) => {
                self.push_log(id, &format!("[yeniden bağlan] {attempt}. deneme başlıyor"));
                let _ = self.start(&p, &secret, None);
            }
            // Sıradaki denemeyi `finish` kurar.
            Err(ResolveError::Later(_)) => self.finish(id),
            Err(ResolveError::Stop(why)) => {
                self.push_log(id, &format!("[yeniden bağlan] durduruldu: {why}"));
                self.changed();
            }
        }
    }

    /// Yardımcıyı başlatır. Durum önceden `Connecting` yapılmış olmalı.
    fn start(self: &Arc<Self>, p: &Profile, secret: &str, otp: Option<&str>) -> Result<(), String> {
        #[cfg(windows)]
        let names = self.names.lock().unwrap().clone();
        #[cfg(windows)]
        let win_dns: Vec<String>;
        {
            let mut conns = self.conns.lock().unwrap();
            // Windows: başka bir açık tünelin kurduğu alan bu tünelde
            // kurulmaz (aynı ada iki kural hangi sunucuya sorulacağını
            // belirsizleştirir). macOS'ta yardımcı aynı kuralı uygular.
            #[cfg(windows)]
            let (keep, taken_notes) = {
                let taken: Vec<(String, Vec<String>)> = conns
                    .iter()
                    .filter(|(k, c)| {
                        **k != p.id
                            && matches!(c.info.state, State::Connecting | State::Connected)
                            && !c.dns_domains.is_empty()
                    })
                    .map(|(k, c)| {
                        let who = names.get(k).cloned().unwrap_or_else(|| k.clone());
                        (who, c.dns_domains.clone())
                    })
                    .collect();
                let mine = if p.kind == Kind::Ipsec {
                    &p.dns_domains[..]
                } else {
                    &[]
                };
                crate::ras::split_taken(mine, &taken)
            };
            let c = conns.entry(p.id.clone()).or_default();
            if c.info.state != State::Connecting {
                // Bu arada kullanıcı kesti.
                return Err("Bağlantı iptal edildi".into());
            }
            c.kind = p.kind;
            c.dns_probe = (p.kind == Kind::Ipsec && !p.dns_servers.is_empty() && !cfg!(windows))
                .then(|| {
                    p.dns_domains
                        .first()
                        .map(|d| (p.dns_servers.clone(), d.clone()))
                })
                .flatten();
            c.dns_warning = None;
            c.helper_warning = None;
            #[cfg(windows)]
            {
                if !taken_notes.is_empty() {
                    c.dns_warning = Some(format!(
                        "Tünel DNS'i bu tünelde kurulmadı: {}. Bu alandaki adlar o profilin DNS sunucusundan çözülür.",
                        taken_notes.join("; ")
                    ));
                }
                c.dns_domains = keep.clone();
                win_dns = keep;
            }
            c.ever_up = false;
            c.fatal = false;
            c.soft_restarts = 0;
            c.first_tries = if p.kind == Kind::Openvpn {
                ovpn_first_tries(secret)
            } else {
                0
            };
            // Doğrulama kodu isteyen profil kendiliğinden yeniden bağlanamaz.
            c.auto_reconnect = p.auto_reconnect && !p.ask_otp;
            let reconnect = c.info.reconnect.take();
            c.info = ConnInfo {
                state: State::Connecting,
                reconnect,
                ..Default::default()
            };
        }
        self.changed();

        // Windows: uygulamanın kendi .exe'si `--ras-tunnel` kipinde tüneli
        // Windows'un IKEv2 istemcisiyle (bkz. ras.rs), `--ovpn-tunnel`
        // kipinde OpenVPN Interactive Service'le (bkz. ovpn_win.rs) kurar.
        #[cfg(windows)]
        let (program, args, stdin_text) = {
            let _ = otp;
            let cmd = if p.kind == Kind::Openvpn {
                crate::ovpn_win::tunnel_command(p, secret)
            } else {
                crate::ras::tunnel_command(p, secret, &win_dns)
            };
            match cmd {
                Ok((exe, args, stdin_text)) => {
                    let warning = self
                        .conns
                        .lock()
                        .unwrap()
                        .get(&p.id)
                        .and_then(|c| c.dns_warning.clone());
                    if let Some(w) = warning {
                        self.push_log(&p.id, &format!("[dns] {w}"));
                    }
                    if p.kind == Kind::Ipsec && !p.split_nets.is_empty() {
                        self.push_log(
                            &p.id,
                            "[windows] Tünelden geçen ağlar ağ geçidinden alınır; profildeki ağ listesi kullanılmaz.",
                        );
                    }
                    (exe.into_os_string(), args, stdin_text)
                }
                Err(msg) => {
                    self.fail(&p.id, msg.clone());
                    return Err(msg);
                }
            }
        };
        #[cfg(not(windows))]
        let (args, stdin_text) = {
            let otp = otp.filter(|o| !o.is_empty());
            let mut args: Vec<String> = Vec::new();
            let stdin_text = match p.kind {
                Kind::Fortinet => {
                    args.extend(["connect".into(), p.id.clone()]);
                    args.extend([
                        "--host".into(),
                        p.host.clone(),
                        "--port".into(),
                        p.port.to_string(),
                    ]);
                    args.extend(["--user".into(), p.username.clone()]);
                    for c in &p.trusted_certs {
                        args.extend(["--cert".into(), c.clone()]);
                    }
                    if !p.realm.is_empty() {
                        args.extend(["--realm".into(), p.realm.clone()]);
                    }
                    if let Some(o) = otp {
                        args.extend(["--otp".into(), o.to_string()]);
                    }
                    format!("{secret}\n")
                }
                Kind::Openconnect => {
                    args.extend(["oc-connect".into(), p.id.clone()]);
                    args.extend([
                        "--server".into(),
                        p.host.clone(),
                        "--protocol".into(),
                        p.oc_protocol.clone(),
                    ]);
                    args.extend(["--user".into(), p.username.clone()]);
                    for c in &p.trusted_certs {
                        args.extend(["--pin".into(), c.clone()]);
                    }
                    if !p.authgroup.is_empty() {
                        args.extend(["--authgroup".into(), p.authgroup.clone()]);
                    }
                    // Her zaman iki satır: parola ve (boş olabilen) doğrulama kodu.
                    format!("{secret}\n{}\n", otp.unwrap_or(""))
                }
                Kind::Ipsec => {
                    let psk_only = p.psk_only;
                    let gw_cert = p.gw_cert && p.ike_version == 2;
                    let Some((psk, password)) =
                        crate::profiles::split_ipsec(secret).filter(|(psk, pw)| {
                            (psk_only || !pw.is_empty()) && (gw_cert || !psk.is_empty())
                        })
                    else {
                        let msg = "Kayıtlı IPsec bilgisi eksik; PSK ve parolayı yeniden kaydet";
                        self.fail(&p.id, msg.into());
                        return Err(msg.into());
                    };
                    let password = if psk_only { "" } else { password };
                    args.extend(["ipsec-up".into(), p.id.clone()]);
                    args.extend(["--server".into(), p.host.clone()]);
                    if psk_only {
                        args.extend(["--auth".into(), "psk".into()]);
                    } else {
                        if gw_cert {
                            args.extend(["--auth".into(), "cert".into()]);
                        }
                        args.extend(["--user".into(), p.username.clone()]);
                    }
                    // Sertifika kipinde yardımcı PSK satırını boş bekler.
                    let psk = if gw_cert { "" } else { psk };
                    args.extend(["--ike".into(), p.ike_version.to_string()]);
                    args.extend(["--dh".into(), p.dh_group.to_string()]);
                    args.extend(["--pfs".into(), if p.pfs { "on" } else { "off" }.into()]);
                    // Yerel adres yalnız tünel düşünce yeniden bağlanacak
                    // profilde sabitlenir (bkz. yardımcı `Opts::pin_local`).
                    let pin = p.auto_reconnect && !p.ask_otp;
                    args.extend(["--pin-local".into(), if pin { "on" } else { "off" }.into()]);
                    args.extend([
                        "--mode".into(),
                        if p.aggressive { "aggressive" } else { "main" }.into(),
                    ]);
                    if !p.local_id.is_empty() {
                        args.extend(["--localid".into(), p.local_id.clone()]);
                    }
                    if !p.local_id.is_empty() && p.local_id_type != "fqdn" {
                        args.extend(["--localid-type".into(), p.local_id_type.clone()]);
                    }
                    if p.ciphers != "standard" {
                        args.extend(["--ciphers".into(), p.ciphers.clone()]);
                    }
                    if p.dh_group2 != 0 {
                        args.extend(["--dh2".into(), p.dh_group2.to_string()]);
                    }
                    if p.lan_overlap {
                        args.extend(["--lan-overlap".into(), "on".into()]);
                    }
                    if p.any_peer_id {
                        args.extend(["--peer-id".into(), "any".into()]);
                    }
                    for n in &p.split_nets {
                        args.extend(["--net".into(), n.clone()]);
                    }
                    for d in &p.dns_domains {
                        args.extend(["--dns-domain".into(), d.clone()]);
                    }
                    for sv in &p.dns_servers {
                        args.extend(["--dns-server".into(), sv.clone()]);
                    }
                    format!("{password}\n{psk}\n")
                }
                Kind::Openvpn => {
                    let Some((password, conf)) = crate::profiles::split_ovpn(secret)
                        .filter(|(pw, _)| !p.has_user_auth() || !pw.is_empty())
                    else {
                        let msg = "Kayıtlı OpenVPN bilgisi eksik; yapılandırmayı (ve parolayı) yeniden kaydet";
                        self.fail(&p.id, msg.into());
                        return Err(msg.into());
                    };
                    args.extend(["ovpn-up".into(), p.id.clone()]);
                    let password = if p.has_user_auth() {
                        args.extend(["--user".into(), p.username.clone()]);
                        password
                    } else {
                        ""
                    };
                    // Parola satırı (boş olabilir), sonra uzunluk ön ekli yapılandırma:
                    // stdin açık kalacağı için EOF'a güvenemeyiz.
                    format!("{password}\n{}\n{conf}", conf.len())
                }
                Kind::Wireguard => {
                    args.extend(["wg-up".into(), p.id.clone()]);
                    // Uzunluk ön ekli: stdin açık kalacağı için EOF'a güvenemeyiz.
                    format!("{}\n{secret}", secret.len())
                }
            };

            (args, stdin_text)
        };

        #[cfg(windows)]
        let spawned = {
            let mut cmd = Command::new(&program);
            cmd.args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // Alt süreç için konsol penceresi açılmasın (CREATE_NO_WINDOW).
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
            cmd.spawn().map(|mut child| -> Spawned {
                let stdin: Box<dyn Write + Send> = Box::new(child.stdin.take().expect("stdin"));
                let stdout: Box<dyn std::io::Read + Send> =
                    Box::new(child.stdout.take().expect("stdout"));
                let stderr: Box<dyn std::io::Read + Send> =
                    Box::new(child.stderr.take().expect("stderr"));
                let wait: Box<dyn FnOnce() + Send> = Box::new(move || {
                    let _ = child.wait();
                });
                (stdin, stdout, stderr, wait)
            })
        };
        // macOS: yardımcı, servis ya da sudo yoluyla (bkz. helper.rs).
        #[cfg(not(windows))]
        let spawned = crate::helper::spawn(&args).map(|p| -> Spawned {
            let (stdin, stdout, stderr, wait) = p.into_parts();
            (
                Box::new(stdin),
                Box::new(stdout),
                Box::new(stderr),
                Box::new(move || {
                    let _ = wait();
                }),
            )
        });
        let (mut stdin, out, err, wait) = match spawned {
            Ok(s) => s,
            Err(e) => {
                // Yeniden bağlanırken geçici olabilir (ör. yardımcı yeniden
                // başlıyor): sıradaki denemeye `finish` karar verir.
                if let Some(c) = self.conns.lock().unwrap().get_mut(&p.id) {
                    c.info.error = Some(format!("Başlatılamadı: {e}"));
                }
                self.finish(&p.id);
                return Err(e.to_string());
            }
        };
        let _ = stdin.write_all(stdin_text.as_bytes());
        let _ = stdin.flush();
        if let Some(c) = self.conns.lock().unwrap().get_mut(&p.id) {
            // Süreç başlarken kullanıcı kestiyse (ya da uygulama çıkıyorsa)
            // boru burada bırakılır: yardımcı tüneli hemen indirir.
            if c.info.state == State::Connecting {
                c.pipe = Some(stdin);
            }
        }

        let mut readers = Vec::new();
        for stream in [out, err] {
            let (me, id) = (self.clone(), p.id.clone());
            readers.push(thread::spawn(move || {
                for l in BufReader::new(stream).lines().map_while(Result::ok) {
                    me.handle_line(&id, &l);
                }
            }));
        }

        let (me, id) = (self.clone(), p.id.clone());
        thread::spawn(move || {
            wait();
            for r in readers {
                let _ = r.join();
            }
            me.finish(&id);
        });
        Ok(())
    }

    /// Süreç tabanlı bir tünel bittiğinde durumu toparlar. Tünel kullanıcı
    /// istemeden düştüyse ve profil izin veriyorsa yeniden bağlanmayı kurar.
    fn finish(self: &Arc<Self>, id: &str) {
        // Windows: RAS bağlantısının sahibi Windows'tur; tünel süreci
        // öldürüldüyse bağlantı açık kalabilir. Sahipsizse kapatılır.
        #[cfg(windows)]
        {
            crate::ras::hangup_if_unowned(id);
            // OpenVPN: tünel süreci öldürüldüyse openvpn sahipsiz kalır.
            crate::ovpn_win::reap_orphans();
        }
        let mut retry = None;
        let mut stopped = None;
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(id.to_string()).or_default();
            c.pipe = None;
            let user_stopped =
                std::mem::take(&mut c.stop_requested) || c.info.state == State::Disconnecting;
            let (pending, err) = (c.info.pending_cert.take(), c.info.error.take());
            let log = std::mem::take(&mut c.log);
            c.info = ConnInfo::default();
            c.log = log;
            let decision = retry_decision(&RetryInput {
                user_stopped,
                quitting: self.quitting.load(Ordering::SeqCst),
                auto_reconnect: c.auto_reconnect,
                was_up: c.ever_up || c.retry > 0 || c.persistent,
                fatal: c.fatal || pending.is_some(),
            });
            match decision {
                RetryDecision::Retry => {
                    c.retry += 1;
                    let delay = reconnect_delay(c.retry);
                    c.info.state = State::Connecting;
                    c.info.reconnect = Some(Reconnect {
                        attempt: c.retry,
                        delay,
                        next_at: Some(now() + delay),
                    });
                    c.waiting = true;
                    c.timer += 1;
                    let why = err.unwrap_or_else(|| {
                        if c.ever_up {
                            "tünel kapandı".into()
                        } else {
                            "bağlantı kurulamadı".into()
                        }
                    });
                    retry = Some((c.timer, c.retry, delay, why));
                }
                RetryDecision::Stop(why) => {
                    c.retry = 0;
                    c.session = None;
                    stopped = why;
                    if !user_stopped {
                        c.info.state = State::Error;
                        c.info.error = if err.is_some() || pending.is_some() {
                            c.info.pending_cert = pending;
                            err
                        } else if !c.ever_up {
                            Some("Bağlantı kurulamadı. Ayrıntı günlükte.".into())
                        } else {
                            Some("Bağlantı beklenmedik biçimde koptu.".into())
                        };
                    }
                }
            }
        }
        if let Some((gen, attempt, delay, why)) = retry {
            self.push_log(
                id,
                &format!("[yeniden bağlan] {why}; {attempt}. deneme {delay} sn sonra"),
            );
            let (me, id) = (self.clone(), id.to_string());
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(delay));
                me.retry_now(&id, gen);
            });
        } else if let Some(why) = stopped {
            self.push_log(id, &format!("[yeniden bağlan] yapılmadı: {why}"));
        }
        self.changed();
        self.analyze();
    }

    fn fail(&self, id: &str, msg: String) {
        if let Some(c) = self.conns.lock().unwrap().get_mut(id) {
            c.info.state = State::Error;
            c.info.error = Some(msg);
            c.info.reconnect = None;
            c.retry = 0;
            c.session = None;
        }
        self.changed();
    }

    pub fn disconnect(self: &Arc<Self>, id: &str) {
        // Kendi başlattığımız tünelde boruyu bırakmak yeter: yardımcı tüneli
        // indirir, bekleyen iş parçacığı da durumu toparlar. Önceki oturumdan
        // kalanlarda yardımcının disconnect komutunu kullanırız.
        let mut cancelled = false;
        let mut external = false;
        let pipe = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else { return };
            // Kullanıcı kesti: bellekteki kimlik bilgisi bırakılır.
            c.session = None;
            if c.waiting {
                // Yeniden bağlanma beklemesi: süreç yok, zamanlayıcıyı iptal et.
                c.waiting = false;
                c.timer += 1;
                c.retry = 0;
                c.info = ConnInfo::default();
                cancelled = true;
                None
            } else {
                if !matches!(c.info.state, State::Connected | State::Connecting) {
                    return;
                }
                external = c.info.state == State::Connected;
                c.stop_requested = true;
                c.info.state = State::Disconnecting;
                c.info.error = None;
                c.pipe.take()
            }
        };
        if cancelled {
            self.push_log(id, "[yeniden bağlan] kullanıcı iptal etti");
            self.changed();
            return;
        }
        self.changed();
        if let Some(pipe) = pipe {
            drop(pipe);
            return;
        }
        let (me, id) = (self.clone(), id.to_string());
        thread::spawn(move || {
            let result = stop_tunnel(&id);
            if let Err(e) = &result {
                me.push_log(&id, &format!("[kes] başarısız: {e}"));
            }
            me.stopped(&id, external, result);
            me.changed();
            me.analyze();
        });
    }

    /// Borusu bizde olmayan tünelin kesme sonucu. Kesilemediyse tünel hâlâ
    /// açıktır: "bağlı değil" denmez.
    fn stopped(&self, id: &str, was_connected: bool, result: Result<(), String>) {
        let mut conns = self.conns.lock().unwrap();
        let Some(c) = conns.get_mut(id) else { return };
        if c.info.state != State::Disconnecting {
            return;
        }
        match result {
            Err(e) if was_connected => {
                c.info.state = State::Connected;
                c.info.error = Some(format!("Bağlantı kesilemedi: {e}"));
            }
            _ => c.info = ConnInfo::default(),
        }
    }

    /// Çıkarken: hepsini kes ve bitmesini bekle. Bundan sonra düşen
    /// tüneller yeniden kurulmaz.
    pub fn disconnect_all_blocking(&self) {
        self.disconnect_all_with(OWN_STOP_WAIT, stop_tunnel);
    }

    /// `own_wait`: kendi tünellerimizin inmesi için tanınan süre. `stop`:
    /// borusu bizde olmayan (önceki oturumdan kalan) ya da süresinde inmeyen
    /// tüneli indirir.
    fn disconnect_all_with(
        &self,
        own_wait: Duration,
        stop: impl Fn(&str) -> Result<(), String> + Sync,
    ) {
        self.quitting.store(true, Ordering::SeqCst);
        // Kimlikler durum değiştirilirken toplanır: sonradan sorulursa hepsi
        // "Kesiliyor" görünür ve hiçbiri bulunmaz.
        let (mut own, mut external, mut pipes) = (Vec::new(), Vec::new(), Vec::new());
        for (id, c) in self.conns.lock().unwrap().iter_mut() {
            c.session = None;
            if c.waiting {
                c.waiting = false;
                c.timer += 1;
                c.retry = 0;
                c.info = ConnInfo::default();
                continue;
            }
            match c.info.state {
                State::Connected | State::Connecting => {
                    let connected = c.info.state == State::Connected;
                    // Kullanıcının isteğiyle iniyor: "beklenmedik koptu" hatası değil.
                    c.info.state = State::Disconnecting;
                    c.stop_requested = true;
                    match c.pipe.take() {
                        Some(p) => {
                            pipes.push(p);
                            own.push(id.clone());
                        }
                        None => external.push((id.clone(), connected)),
                    }
                }
                // Kullanıcı az önce kesti: inmesi beklenir.
                State::Disconnecting => own.push(id.clone()),
                _ => {}
            }
        }
        self.changed();
        // Borular bırakılınca yardımcılar tünelleri indirir; durumu her
        // tünelin bekleyen iş parçacığı (`finish`) toparlar.
        drop(pipes);
        let stop = &stop;
        thread::scope(|s| {
            for (id, connected) in &external {
                s.spawn(move || self.stopped(id, *connected, stop(id)));
            }
            let start = Instant::now();
            while !own.is_empty() {
                own.retain(|id| self.info(id).state == State::Disconnecting);
                if start.elapsed() >= own_wait {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            for id in &own {
                s.spawn(move || {
                    let _ = stop(id);
                });
            }
        });
        self.changed();
    }

    /// `disconnect_all_blocking` sonrası uygulama kapanmadıysa (güncelleme
    /// kurulamadı) yeniden bağlanma davranışını geri açar.
    pub fn resume(&self) {
        self.quitting.store(false, Ordering::SeqCst);
    }

    /// Windows: sahibi yaşayan RAS bağlantıları (kimlik -> girdi adı) ve
    /// OpenVPN tünelleri (arayüz adı bilinmez).
    #[cfg(windows)]
    fn helper_status() -> Option<HashMap<String, Option<String>>> {
        let mut m: HashMap<String, Option<String>> = crate::ras::status()
            .into_iter()
            .map(|(id, entry)| (id, Some(entry)))
            .collect();
        for id in crate::ovpn_win::owned_status() {
            m.entry(id).or_insert(None);
        }
        Some(m)
    }

    /// Yardımcıya göre şu an açık olan tüneller: kimlik -> (wg ise arayüz).
    #[cfg(not(windows))]
    fn helper_status() -> Option<HashMap<String, Option<String>>> {
        // Takılan bir yardımcı (ör. yanıt vermeyen charon) durum turunu
        // bekletmesin; süre dolarsa bu tur durum bilinmiyor sayılır.
        let (ok, text) =
            crate::helper::output_within(&["status".into()], HELPER_STATUS_TIMEOUT).ok()?;
        if !ok {
            return None;
        }
        Some(
            text.lines()
                .filter_map(|l| {
                    let mut it = l.split_whitespace();
                    let (id, kind, val) = (it.next()?, it.next()?, it.next()?);
                    let iface = matches!(kind, "wg" | "ipsec") && val.starts_with("utun");
                    Some((id.to_string(), iface.then(|| val.to_string())))
                })
                .collect(),
        )
    }

    /// Uygulama açılırken, önceki oturumdan açık kalan tünelleri bul.
    pub fn reconcile(self: &Arc<Self>, known: &[(String, Kind)]) {
        // Windows: sahibi (tünel süreci) ölmüş bağlantılar açık kalmasın.
        // macOS'ta yardımcı bunu kendisi yapar.
        #[cfg(windows)]
        {
            crate::ras::reap_orphans();
            crate::ovpn_win::reap_orphans();
        }
        let Some(running) = Self::helper_status() else {
            return;
        };
        let mut found = false;
        {
            let mut conns = self.conns.lock().unwrap();
            for (id, kind) in known {
                let Some(iface) = running.get(id) else {
                    continue;
                };
                let c = conns.entry(id.clone()).or_default();
                c.kind = *kind;
                c.info = ConnInfo {
                    state: State::Connected,
                    external: *kind != Kind::Wireguard,
                    iface: iface.clone(),
                    ..Default::default()
                };
                c.ever_up = true;
                c.log
                    .push_back("Önceki oturumdan açık kalan tünel bulundu.".into());
                found = true;
            }
        }
        self.changed();
        if found {
            self.analyze();
        }
    }

    /// WireGuard ve önceki oturumdan kalan tünellerin kendi süreçleri bizde
    /// değil; kapanırlarsa fark etmek için ara ara yardımcıya sorarız.
    pub fn watch(self: &Arc<Self>) {
        let me = self.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(15));
            let watched: Vec<String> = me
                .conns
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, c)| c.info.state == State::Connected && c.info.external)
                .map(|(id, _)| id.clone())
                .collect();
            if watched.is_empty() {
                continue;
            }
            let Some(running) = Self::helper_status() else {
                continue;
            };
            let mut changed = false;
            {
                let mut conns = me.conns.lock().unwrap();
                for id in watched {
                    if running.contains_key(&id) {
                        continue;
                    }
                    if let Some(c) = conns.get_mut(&id) {
                        if c.info.state == State::Connected {
                            c.info = ConnInfo {
                                state: State::Error,
                                error: Some("Tünel kapandı.".into()),
                                ..Default::default()
                            };
                            changed = true;
                        }
                    }
                }
            }
            if changed {
                me.changed();
                me.analyze();
            }
        });
    }

    /// Bağlı tünellerin yollarını okur, çakışmaları ve tam tüneli işaretler.
    pub fn analyze(&self) {
        let table = routes::read_table();
        let names = self.names.lock().unwrap().clone();
        let lan_ok = self.lan_overlap.lock().unwrap().clone();
        let mut conns = self.conns.lock().unwrap();

        // Arayüzü günlükte yakalayamadıysak IP'den bul.
        // Windows'ta Unix yolu çalıştırılmaz (bkz. routes::read_table).
        #[cfg(windows)]
        let ifcfg = String::new();
        #[cfg(not(windows))]
        let ifcfg = Command::new("/sbin/ifconfig")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let addrs = inet_addrs(&ifcfg);
        // İki FortiGate aynı tünel IP'sini verebilir: bir arayüz yalnızca bir
        // bağlantıya eşlenir, yoksa iki tünel aynı rotaları "paylaşır" görünür.
        let mut used: Vec<String> = conns
            .values()
            .filter(|c| c.info.state == State::Connected)
            .filter_map(|c| c.info.iface.clone())
            .collect();
        for c in conns.values_mut() {
            if c.info.state != State::Connected {
                continue;
            }
            if c.info.iface.is_none() {
                if let Some(ip) = c.info.ip.as_deref() {
                    if let Some((i, _)) = addrs.iter().find(|(i, a)| a == ip && !used.contains(i)) {
                        c.info.iface = Some(i.clone());
                        used.push(i.clone());
                    }
                }
            }
            // Önceki oturumdan kalan tünelin IP'sini arayüzden doldur.
            if c.info.ip.is_none() {
                if let Some(cur) = c.info.iface.as_deref() {
                    c.info.ip = addrs.iter().find(|(i, _)| i == cur).map(|(_, a)| a.clone());
                }
            }
        }

        let active: Vec<(String, String)> = conns
            .iter()
            .filter(|(_, c)| c.info.state == State::Connected)
            .filter_map(|(id, c)| c.info.iface.clone().map(|i| (id.clone(), i)))
            .collect();

        for (id, c) in conns.iter_mut() {
            if c.info.state != State::Connected {
                c.info.routes.clear();
                c.info.warnings.clear();
                c.info.notes.clear();
                continue;
            }
            let Some(iface) = c.info.iface.clone() else {
                continue;
            };
            let mine = table.by_iface.get(&iface).cloned().unwrap_or_default();
            let mut warnings = Vec::new();

            if mine.iter().any(|n| n.is_default_like()) {
                warnings.push(
                    "Tam tünel: bütün trafik bu VPN'den geçiyor. Aynı anda açık başka bağlantıları bozabilir; \
                     karşı tarafta split tunnel açılmalı (WireGuard'da AllowedIPs daraltılmalı)."
                        .to_string(),
                );
            }
            for (other_id, other_iface) in &active {
                if other_id == id {
                    continue;
                }
                let who = names
                    .get(other_id)
                    .cloned()
                    .unwrap_or_else(|| other_id.clone());
                if *other_iface == iface {
                    warnings.push(format!(
                        "{who} ile aynı arayüzde ({iface}) görünüyor; iki tünelin trafiği karışabilir. \
                         Bağlantıları kapatıp yeniden aç."
                    ));
                    continue;
                }
                let theirs = table.by_iface.get(other_iface).cloned().unwrap_or_default();
                for a in mine.iter().filter(|n| !n.is_default_like()) {
                    for b in theirs.iter().filter(|n| !n.is_default_like()) {
                        if a.overlaps(b) {
                            warnings.push(format!(
                                "{who} ile çakışan ağ: {a} ↔ {b}. Bu adreslere giden trafik yalnızca birinden geçer."
                            ));
                        }
                    }
                }
            }
            let (lan_warnings, notes) = lan_conflicts(&mine, &table.local, lan_ok.contains(id));
            warnings.extend(lan_warnings);
            if let Some(w) = &c.helper_warning {
                warnings.push(w.clone());
            }
            if let Some(w) = &c.dns_warning {
                warnings.push(w.clone());
            }
            let routes: Vec<String> = mine.iter().map(|n| n.to_string()).collect();
            // Yalnız değişince dosyaya yazılır; analiz sık çalışır.
            if routes != c.info.routes || warnings != c.info.warnings {
                let iface = c.info.iface.clone().unwrap_or_else(|| "?".into());
                log_to_file(
                    id,
                    &format!("[analiz] arayüz {iface}, rotalar: {}", routes.join(" ")),
                );
                for w in &warnings {
                    log_to_file(id, &format!("[uyarı] {w}"));
                }
            }
            c.info.routes = routes;
            c.info.warnings = warnings;
            c.info.notes = notes;
        }
        drop(conns);
        self.changed();
    }
}

/// Tünel rotalarının yerel ağla çakışması: (uyarılar, bilgiler). Kullanıcı
/// profilde çakışmayı kabul ettiyse bu beklenen durumdur, uyarı sayılmaz.
fn lan_conflicts(
    mine: &[routes::Net],
    local: &[(String, routes::Net)],
    accepted: bool,
) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    for (liface, l) in local {
        let hits: Vec<_> = mine
            .iter()
            .filter(|n| !n.is_default_like() && n.overlaps(l))
            .collect();
        if hits.is_empty() {
            continue;
        }
        if accepted {
            notes.push(format!(
                "Yerel ağındaki {l} ({liface}) adresleri, profilde seçtiğin gibi tünele gidiyor."
            ));
        } else {
            for a in hits {
                warnings.push(format!("Yerel ağınla çakışıyor: {a} ↔ {l} ({liface})."));
            }
        }
    }
    (warnings, notes)
}

/// Bu oturumun başlatmadığı (önceki oturumdan kalan) ya da çıkışta
/// kapatılan tüneli indirir. `Err`: tünel hâlâ açık olabilir.
fn stop_tunnel(id: &str) -> Result<(), String> {
    #[cfg(windows)]
    let result = {
        let r = crate::ras::hangup(id);
        crate::ovpn_win::stop(id);
        // OpenVPN'i kesme sonuç bildirmez: hâlâ açık mı diye bakılır.
        match crate::ovpn_win::owned_status().iter().any(|x| x == id) {
            true => Err("OpenVPN tüneli kapanmadı".to_string()),
            false => r,
        }
    };
    #[cfg(not(windows))]
    let result =
        match crate::helper::output_within(&["disconnect".into(), id.to_string()], STOP_TIMEOUT) {
            Ok((true, _)) => Ok(()),
            Ok((false, _)) => Err("VPN yardımcısı tüneli kapatamadı".to_string()),
            Err(e) => Err(format!("VPN yardımcısına ulaşılamadı: {e}")),
        };
    // Komut hata verse de tünel gitmiş olabilir.
    result.or_else(|e| match Manager::helper_status() {
        Some(running) if !running.contains_key(id) => Ok(()),
        _ => Err(e),
    })
}

/// Günlük dosyalarının klasörü: macOS'ta `~/Library/Logs/MultiGate VPN/`,
/// Windows'ta `%LOCALAPPDATA%\MultiGate VPN\Logs\`.
pub fn log_dir() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")?;
        Some(
            std::path::Path::new(&base)
                .join("MultiGate VPN")
                .join("Logs"),
        )
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME")?;
        Some(std::path::Path::new(&home).join("Library/Logs/MultiGate VPN"))
    }
}

/// Yerel saat, `2026-12-06 11:39:13` biçiminde.
#[cfg(windows)]
fn local_stamp() -> String {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    )
}

/// Yerel saat, `2026-12-06 11:39:13` biçiminde.
#[cfg(not(windows))]
fn local_stamp() -> String {
    let t = now() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return t.to_string();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Bir profilin satırını `<id>.log` dosyasına ekler. Dosya 1 MiB'ı geçince
/// `<id>.log.1` olarak saklanır ve yenisi açılır. Yazılamazsa sessizce geçer.
fn log_to_file(id: &str, line: &str) {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    if cfg!(test) {
        // Testler kullanıcının günlük klasörüne yazmaz.
        return;
    }
    let Some(dir) = log_dir() else { return };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join(format!("{id}.log"));
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1024 * 1024) {
        let _ = std::fs::rename(&path, dir.join(format!("{id}.log.1")));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    // Windows'ta %LOCALAPPDATA% zaten yalnız kullanıcıya açık.
    #[cfg(unix)]
    opts.mode(0o600);
    if let Ok(mut f) = opts.open(&path) {
        let _ = writeln!(f, "{} {line}", local_stamp());
    }
}

fn is_ppp_name(s: &str) -> bool {
    s.strip_prefix("ppp")
        .is_some_and(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `ifconfig` çıktısından (arayüz, IPv4) çiftleri, göründükleri sırayla.
fn inet_addrs(ifcfg: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut cur = String::new();
    for l in ifcfg.lines() {
        if !l.starts_with(['\t', ' ']) {
            cur = l.split(':').next().unwrap_or("").to_string();
        } else if let Some(rest) = l.trim_start().strip_prefix("inet ") {
            if let Some(addr) = rest.split_whitespace().next() {
                v.push((cur.clone(), addr.to_string()));
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bırakıldığında (yardımcı gibi) tüneli bitiren boru.
    struct TunnelPipe(Arc<Manager>, &'static str);
    impl Write for TunnelPipe {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Drop for TunnelPipe {
        fn drop(&mut self) {
            let (m, id) = (self.0.clone(), self.1);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(100));
                m.finish(id);
            });
        }
    }

    /// Çık ve güncelleme: işlev dönünce kendi tünelimiz gerçekten kapanmış olur.
    #[test]
    fn quitting_closes_our_tunnels() {
        let m = Manager::new();
        {
            let mut conns = m.conns.lock().unwrap();
            let c = conns.entry("ofis".into()).or_default();
            c.info.state = State::Connected;
            c.pipe = Some(Box::new(TunnelPipe(m.clone(), "ofis")));
        }
        m.disconnect_all_with(Duration::from_secs(5), |id| {
            panic!("{id}: kendi tünelimiz boruyla iner")
        });
        assert_eq!(m.info("ofis").state, State::Disconnected);
    }

    /// Önceki oturumdan kalan tünel de kesilir; kesilemezse "Kesiliyor"da
    /// takılmaz ve bağlı değil denmez. İnmeyen kendi tünelimiz zorlanır.
    #[test]
    fn quitting_stops_external_and_stuck_tunnels() {
        let m = Manager::new();
        {
            let mut conns = m.conns.lock().unwrap();
            for id in ["eski", "inatci", "takili"] {
                let c = conns.entry(id.into()).or_default();
                c.info.state = State::Connected;
                c.info.external = id != "takili";
            }
            conns.get_mut("takili").unwrap().pipe = Some(Box::new(std::io::sink()));
        }
        let asked = Mutex::new(Vec::new());
        m.disconnect_all_with(Duration::from_millis(100), |id| {
            asked.lock().unwrap().push(id.to_string());
            if id == "inatci" {
                Err("olmadı".into())
            } else {
                Ok(())
            }
        });
        let mut asked = asked.into_inner().unwrap();
        asked.sort();
        assert_eq!(asked, ["eski", "inatci", "takili"]);
        assert_eq!(m.info("eski").state, State::Disconnected);
        let left = m.info("inatci");
        assert_eq!(left.state, State::Connected);
        assert!(left.error.unwrap().contains("olmadı"));
    }

    /// Süreç başlarken kesilen bağlantı, süreç bitince hataya dönüşmez ve
    /// kendiliğinden yeniden kurulmaz.
    #[test]
    fn cancel_while_starting_is_final() {
        let m = Manager::new();
        {
            let mut conns = m.conns.lock().unwrap();
            let c = conns.entry("ofis".into()).or_default();
            c.info.state = State::Connecting;
            c.auto_reconnect = true;
            c.retry = 1;
        }
        m.disconnect_all_with(Duration::ZERO, |_| Ok(()));
        m.resume();
        m.finish("ofis");
        assert_eq!(m.info("ofis").state, State::Disconnected);
    }

    /// Yeniden bağlanırken geçici engel denemeyi bitirmez, kalıcı engel bitirir.
    #[test]
    fn temporary_obstacle_keeps_reconnecting() {
        for later in [true, false] {
            let m = Manager::new();
            m.set_resolver(Arc::new(move |_, _| {
                Err(if later {
                    ResolveError::Later("yardımcı yanıt vermiyor".into())
                } else {
                    ResolveError::Stop("profil silinmiş".into())
                })
            }));
            {
                let mut conns = m.conns.lock().unwrap();
                let c = conns.entry("ofis".into()).or_default();
                c.info.state = State::Connecting;
                c.auto_reconnect = true;
                c.retry = 1;
                c.waiting = true;
                c.timer = 7;
            }
            m.retry_now("ofis", 7);
            let i = m.info("ofis");
            if later {
                assert_eq!(i.state, State::Connecting);
                assert_eq!(i.reconnect.unwrap().attempt, 2);
            } else {
                assert_eq!(i.state, State::Error);
                assert!(i.reconnect.is_none());
            }
        }
    }

    #[test]
    fn accepted_lan_overlap_is_a_note_not_a_warning() {
        let table = routes::parse_table(
            "Destination Gateway Flags Netif Expire\n\
             192.168.1 link#4 UCS en0 !\n\
             192.168.1.0/25 utun4 USc utun4\n\
             192.168.1.128/25 utun4 USc utun4\n\
             10.20/16 utun4 USc utun4\n",
        );
        let mine = &table.by_iface["utun4"];
        assert_eq!(mine.len(), 3);

        let (warnings, notes) = lan_conflicts(mine, &table.local, false);
        assert_eq!((warnings.len(), notes.len()), (2, 0));

        // İki yarım rota tek bilgi satırı olur.
        let (warnings, notes) = lan_conflicts(mine, &table.local, true);
        assert_eq!((warnings.len(), notes.len()), (0, 1));
        assert!(notes[0].contains("192.168.1.0/24"));

        let (warnings, notes) = lan_conflicts(&mine[2..], &table.local, true);
        assert!(warnings.is_empty() && notes.is_empty());
    }

    #[test]
    fn ifconfig_keeps_duplicate_addresses_apart() {
        let out = "ppp0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1354\n\tinet 10.212.134.200 --> 169.254.2.1 netmask 0xff000000\nen0: flags=8863<UP> mtu 1500\n\tinet6 fe80::1%en0 prefixlen 64\n\tinet 192.0.2.10 netmask 0xffffff00\nppp1: flags=8051<UP> mtu 1354\n\tinet 10.212.134.200 --> 169.254.2.1 netmask 0xff000000\n";
        assert_eq!(
            inet_addrs(out),
            vec![
                ("ppp0".to_string(), "10.212.134.200".to_string()),
                ("en0".to_string(), "192.0.2.10".to_string()),
                ("ppp1".to_string(), "10.212.134.200".to_string()),
            ]
        );
    }

    #[test]
    fn helper_marks_only_at_line_start() {
        assert_eq!(
            helper_mark("MULTIGATE-IFACE: ppp1", "MULTIGATE-IFACE: "),
            Some("ppp1")
        );
        assert_eq!(
            helper_mark("motor: MULTIGATE-IFACE: ppp0", "MULTIGATE-IFACE: "),
            None
        );
        assert_eq!(
            helper_mark("INFO: x MULTIGATE-IFACE: ppp0", "MULTIGATE-IFACE: "),
            None
        );
        assert!(is_ppp_name("ppp0") && is_ppp_name("ppp12"));
        assert!(!is_ppp_name("ppp") && !is_ppp_name("ppp0 ") && !is_ppp_name("utun1"));
        assert!(!is_ppp_name("ppp12345"));
    }

    #[test]
    fn parsers() {
        assert_eq!(
            leading_ipv4("[10.212.134.200], ns [8.8.8.8]").as_deref(),
            Some("10.212.134.200")
        );
        assert_eq!(
            leading_ipv4("10.8.0.2/24 10.8.0.2 alias").as_deref(),
            Some("10.8.0.2")
        );
        assert_eq!(leading_ipv4("999.1.1.1"), None);
        assert_eq!(
            utun_token("Opened tun device utun7").as_deref(),
            Some("utun7")
        );
        assert_eq!(utun_token("utun"), None);
        assert!(ipsec_error("calculated HASH does not match HASH payload")
            .unwrap()
            .contains("PSK"));
        assert!(ipsec_error("received NO_PROPOSAL_CHOSEN error notify")
            .unwrap()
            .contains("DH"));
        assert!(ipsec_error("giving up after 3 retransmits").is_some());
        assert_eq!(ipsec_error("establishing CHILD_SA acme"), None);
        // Kimlik uyuşmazlığını yardımcı açıklar (MULTIGATE-ERROR); buradan
        // üretilen bir hata onu gizlerdi.
        for l in [
            "IDir '192.168.3.2' does not match to '203.0.113.7'",
            "no shared key found for '192.0.2.10' - '192.168.3.2'",
        ] {
            assert_eq!(ipsec_error(l), None);
        }
    }

    /// openvpn 2.7.10 satırları. Biçimler ikilideki biçim dizgelerinden
    /// (`strings`) alındı; gerçek bir sunucuya bağlanılarak görülmedi.
    #[test]
    fn openvpn_soft_restart() {
        assert!(ovpn_soft_restart(ovpn_msg(
            "SIGUSR1[soft,ping-restart] received, process restarting"
        )));
        assert!(ovpn_soft_restart(
            "SIGUSR1[soft,tls-error] received, process restarting"
        ));
        // TCP bağlantısı ya da ad çözme başarısız.
        assert!(ovpn_soft_restart(
            "SIGUSR1[connection failed(soft),connection-failed] received, process restarting"
        ));
        // Kapanış (SIGTERM) ve sert yeniden başlatma iç yeniden başlatma değil.
        assert!(!ovpn_soft_restart(
            "SIGTERM[hard,] received, process exiting"
        ));
        assert!(!ovpn_soft_restart(
            "PUSH: Received control message: 'SIGUSR1[soft,x]'"
        ));
    }

    #[test]
    fn openvpn_session_sequence() {
        let m = Manager::new();
        let id = "ovpn-seq";
        let state = |m: &Arc<Manager>| m.conns.lock().unwrap()[id].info.clone();
        {
            let mut conns = m.conns.lock().unwrap();
            let c = conns.entry(id.into()).or_default();
            c.kind = Kind::Openvpn;
            c.info.state = State::Connecting;
        }
        m.handle_line(id, "Opened utun device utun9");
        m.handle_line(
            id,
            "/sbin/ifconfig utun9 10.8.0.6 10.8.0.5 mtu 1500 netmask 255.255.255.255 up",
        );
        m.handle_line(id, "Initialization Sequence Completed");
        let i = state(&m);
        assert_eq!(i.state, State::Connected);
        assert_eq!(i.iface.as_deref(), Some("utun9"));
        assert_eq!(i.ip.as_deref(), Some("10.8.0.6"));

        // Bağlıyken iç yeniden başlatma: Bağlı görünmez, sonra geri gelir.
        m.handle_line(
            id,
            "SIGUSR1[soft,ping-restart] received, process restarting",
        );
        let i = state(&m);
        assert_eq!(i.state, State::Connecting);
        assert!(i.error.is_some());
        m.handle_line(id, "Initialization Sequence Completed");
        let i = state(&m);
        assert_eq!(i.state, State::Connected);
        assert!(i.error.is_none());

        // Bağlıyken kimlik hatası gösterilir.
        m.handle_line(id, "AUTH: Received control message: AUTH_FAILED");
        assert!(state(&m).error.is_some());
    }

    #[test]
    fn helper_warning_lines() {
        // Yardımcının birleşik uyarı satırı (bkz. helper ipsec::warning_text).
        let text = "Başka bir tünelle çakıştığı için bu tünele alınmayan ağlar: \
                    10.0.0.0/24 (başka bir tünelin 10.0.0.0/16 rotası içinde, utun5); \
                    bu ağlara giden trafik bu tünelden geçmez. Başka bir tünelin geniş \
                    rotasının içinden bu tünele alınan ağlar: 10.1.2.0/24 (başka bir \
                    tünelin 10.0.0.0/8 rotasının içinden alındı, ppp0). Özel ağ dışında \
                    olup bu tünele alınan ağlar: 192.0.2.0/24.";
        assert_eq!(
            helper_warning_line(&format!("MULTIGATE-WARN: {text}")),
            Some(Some(text.to_string()))
        );
        assert_eq!(helper_warning_line("MULTIGATE-WARN-CLEAR"), Some(None));
        // Motor satırları (yardımcı önekler) ve boş uyarı sayılmaz.
        assert_eq!(helper_warning_line("motor: MULTIGATE-WARN: x"), None);
        assert_eq!(helper_warning_line("MULTIGATE-WARN: "), None);
        assert_eq!(helper_warning_line("MULTIGATE-WARN-CLEARX"), None);
        assert_eq!(helper_warning_line("MULTIGATE-INFO: x"), None);

        let m = Manager::new();
        let id = "ipsec-warn";
        {
            let mut conns = m.conns.lock().unwrap();
            let c = conns.entry(id.into()).or_default();
            c.kind = Kind::Ipsec;
            c.info.state = State::Connecting;
        }
        let warning = |m: &Arc<Manager>| m.conns.lock().unwrap()[id].helper_warning.clone();
        m.handle_line(id, &format!("MULTIGATE-WARN: {text}"));
        assert_eq!(warning(&m).as_deref(), Some(text));
        // IPsec hatası sanılmaz.
        assert!(m.conns.lock().unwrap()[id].info.error.is_none());
        m.handle_line(id, "MULTIGATE-WARN-CLEAR");
        assert_eq!(warning(&m), None);
    }

    #[test]
    fn openvpn_windows_marks() {
        assert_eq!(
            ovpn_win_up("MULTIGATE-OVPN-UP: 10.8.0.6 OpenVPN Data Channel Offload #2"),
            Some((
                Some("10.8.0.6".into()),
                Some("OpenVPN Data Channel Offload #2".into())
            ))
        );
        assert_eq!(ovpn_win_up("MULTIGATE-OVPN-UP: - -"), Some((None, None)));
        assert_eq!(
            ovpn_win_up("MULTIGATE-OVPN-UP: 10.1.2.3x -"),
            Some((None, None))
        );
        assert_eq!(ovpn_win_up("openvpn: MULTIGATE-OVPN-UP: 1.2.3.4 x"), None);

        let m = Manager::new();
        let id = "ovpn-win";
        let state = |m: &Arc<Manager>| m.conns.lock().unwrap()[id].info.clone();
        {
            let mut conns = m.conns.lock().unwrap();
            let c = conns.entry(id.into()).or_default();
            c.kind = Kind::Openvpn;
            c.info.state = State::Connecting;
        }
        // Tünel sürecinin ilettiği openvpn günlük satırları ve işaretler
        // (Windows'ta management `>LOG:` iletisinin metni, zaman damgasız).
        m.handle_line(
            id,
            "ovpn-dco device [OpenVPN Data Channel Offload #2] opened",
        );
        m.handle_line(id, "Initialization Sequence Completed");
        m.handle_line(
            id,
            "MULTIGATE-OVPN-UP: 10.8.0.6 OpenVPN Data Channel Offload #2",
        );
        let i = state(&m);
        assert_eq!(i.state, State::Connected);
        assert_eq!(i.ip.as_deref(), Some("10.8.0.6"));
        assert_eq!(i.iface.as_deref(), Some("OpenVPN Data Channel Offload #2"));

        // Yeniden bağlanma: işaret ve SIGUSR1 satırı birlikte gelir; ikisi
        // de "Bağlı"yı bitirir, ilk bağlantı denemesi sayılmaz.
        m.handle_line(id, "MULTIGATE-OVPN-RECONNECTING");
        m.handle_line(
            id,
            "SIGUSR1[soft,ping-restart] received, process restarting",
        );
        let i = state(&m);
        assert_eq!(i.state, State::Connecting);
        assert!(i.error.is_some());
        assert_eq!(m.conns.lock().unwrap()[id].soft_restarts, 0);
        m.handle_line(id, "MULTIGATE-OVPN-UP: 10.8.0.6 -");
        let i = state(&m);
        assert_eq!(i.state, State::Connected);
        assert!(i.error.is_none());
        // Adaptör adı bilinmiyorsa öncekisi kalır.
        assert_eq!(i.iface.as_deref(), Some("OpenVPN Data Channel Offload #2"));

        // Yanlış parola: yeniden deneme yok.
        assert!(auth_failure(Kind::Openvpn, "MULTIGATE-AUTH-FAILED"));
    }

    #[test]
    fn openvpn_gives_up_on_first_connect() {
        let m = Manager::new();
        let id = "ovpn-first";
        {
            let mut conns = m.conns.lock().unwrap();
            let c = conns.entry(id.into()).or_default();
            c.kind = Kind::Openvpn;
            c.info.state = State::Connecting;
        }
        for n in 1..=OVPN_FIRST_TRIES {
            m.handle_line(id, "SIGUSR1[soft,tls-error] received, process restarting");
            let conns = m.conns.lock().unwrap();
            // Vazgeçmek kimlik doğrulama hatası sayılmaz: yeniden deneme
            // kararı her zamanki kurallarla verilir.
            assert!(!conns[id].fatal);
            assert_eq!(conns[id].info.error.is_some(), n == OVPN_FIRST_TRIES);
        }
    }

    #[test]
    fn openvpn_tries_every_remote() {
        assert_eq!(ovpn_first_tries("client\nremote vpn.example.com 1194\n"), 3);
        let four = "remote a.example.com 1194 udp\nremote a.example.com 1195 udp\n\
                    remote a.example.com 443 tcp\n  remote\ta.example.com 80 tcp\n\
                    remote-cert-tls server\nremote-random\n";
        assert_eq!(ovpn_first_tries(four), 4);
        assert_eq!(ovpn_first_tries(&"remote x 1\n".repeat(40)), 32);
    }

    #[test]
    fn openvpn_lines() {
        // Zaman damgası (--suppress-timestamps olmadan) atılır.
        assert_eq!(
            ovpn_msg("2026-12-08 13:37:47 Initialization Sequence Completed"),
            "Initialization Sequence Completed"
        );
        assert_eq!(
            ovpn_msg("Opened utun device utun8"),
            "Opened utun device utun8"
        );
        assert!(ovpn_up("Initialization Sequence Completed"));
        assert!(ovpn_up(
            "Initialization Sequence Completed With Errors ( see http://openvpn.net/faq.html#dhcpclientserv )"
        ));
        assert!(!ovpn_up(
            "PUSH: Received control message: 'PUSH_REPLY,echo Initialization Sequence Completed'"
        ));
        assert_eq!(
            ovpn_utun("Opened utun device utun8").as_deref(),
            Some("utun8")
        );
        assert_eq!(ovpn_utun("Opened utun device utun8; x"), None);
        // "%s %s %s %s mtu %d netmask 255.255.255.255 up" (net30/p2p)
        assert_eq!(
            ovpn_ifconfig(
                "/sbin/ifconfig utun8 10.8.0.6 10.8.0.5 mtu 1500 netmask 255.255.255.255 up"
            ),
            Some(("utun8".into(), "10.8.0.6".into()))
        );
        // "%s %s %s %s netmask %s mtu %d up" (subnet)
        assert_eq!(
            ovpn_ifconfig(
                "/sbin/ifconfig utun3 10.8.0.2 10.8.0.2 netmask 255.255.255.0 mtu 1500 up"
            ),
            Some(("utun3".into(), "10.8.0.2".into()))
        );
        assert_eq!(
            ovpn_ifconfig("/sbin/ifconfig utun3 inet6 fd00::2/64 mtu 1500 up"),
            None
        );
        assert_eq!(ovpn_ifconfig("x /sbin/ifconfig utun3 10.8.0.2"), None);
    }

    #[test]
    fn openvpn_errors() {
        assert!(auth_failure(
            Kind::Openvpn,
            "AUTH: Received control message: AUTH_FAILED"
        ));
        assert!(auth_failure(
            Kind::Openvpn,
            "SIGTERM[soft,auth-failure] received, process exiting"
        ));
        assert!(!auth_failure(
            Kind::Openvpn,
            "PUSH: Received control message: 'AUTH: Received control message: AUTH_FAILED'"
        ));
        assert!(!auth_failure(Kind::Openvpn, "Exiting due to fatal error"));
        assert!(
            ovpn_error("AUTH: Received control message: AUTH_FAILED,Account expired")
                .unwrap()
                .contains("Account expired")
        );
        assert!(ovpn_error(
            "Options error: Unrecognized option or missing or extra parameter(s) in x:3: foo (2.7.10)"
        )
        .unwrap()
        .contains("yapılandırma hatası"));
        assert!(ovpn_error(
            "RESOLVE: Cannot resolve host address: vpn.example.com:1194 (nodename nor servname provided, or not known)"
        )
        .is_some());
        assert!(ovpn_error(
            "TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)"
        )
        .unwrap()
        .contains("TLS"));
        assert!(ovpn_error(
            "VERIFY ERROR: depth=0, error=certificate has expired: CN=vpn.example.com, serial=1"
        )
        .is_some());
        assert!(ovpn_error("Error: private key password verification failed").is_some());
        assert!(ovpn_error("Exiting due to fatal error").is_some());
        assert_eq!(
            ovpn_error("TCP connection established with [AF_INET]203.0.113.10:443"),
            None
        );
    }

    #[test]
    fn reconnect_backoff() {
        let d: Vec<u64> = (1..=7).map(reconnect_delay).collect();
        assert_eq!(d, vec![5, 10, 30, 60, 60, 60, 60]);
        assert_eq!(reconnect_delay(u32::MAX), 60);
    }

    #[test]
    fn reconnect_only_after_unexpected_drop() {
        let base = RetryInput {
            user_stopped: false,
            quitting: false,
            auto_reconnect: true,
            was_up: true,
            fatal: false,
        };
        assert_eq!(retry_decision(&base), RetryDecision::Retry);
        for i in [
            RetryInput {
                user_stopped: true,
                ..base
            },
            RetryInput {
                quitting: true,
                ..base
            },
            RetryInput {
                auto_reconnect: false,
                ..base
            },
            // İlk bağlantı hiç kurulamadı.
            RetryInput {
                was_up: false,
                ..base
            },
        ] {
            assert_eq!(retry_decision(&i), RetryDecision::Stop(None));
        }
        assert!(matches!(
            retry_decision(&RetryInput {
                fatal: true,
                ..base
            }),
            RetryDecision::Stop(Some(_))
        ));
    }

    #[test]
    fn auth_failures_stop_reconnect() {
        // Windows tünel süreci (RAS 645/691); yalnız satır başında.
        assert!(auth_failure(Kind::Ipsec, "MULTIGATE-AUTH-FAILED"));
        assert!(!auth_failure(Kind::Ipsec, "motor: MULTIGATE-AUTH-FAILED"));
        // openfortivpn 1.24
        assert!(auth_failure(
            Kind::Fortinet,
            "ERROR:  Could not authenticate to gateway. Please check the password, client certificate, etc."
        ));
        assert!(auth_failure(
            Kind::Fortinet,
            "Two-factor authentication token: "
        ));
        assert!(!auth_failure(
            Kind::Fortinet,
            "ERROR:  connect: Operation timed out"
        ));
        // openconnect 9.21 (AnyConnect sunucu iletisi ve Pulse)
        assert!(auth_failure(Kind::Openconnect, "Login failed."));
        assert!(auth_failure(
            Kind::Openconnect,
            "Authentication failure: Account locked out"
        ));
        assert!(!auth_failure(
            Kind::Openconnect,
            "Failed to connect to host vpn.example.com"
        ));
        // strongSwan
        assert!(auth_failure(
            Kind::Ipsec,
            "received AUTHENTICATION_FAILED notify error"
        ));
        assert!(auth_failure(
            Kind::Ipsec,
            "calculated HASH does not match HASH payload"
        ));
        assert!(!auth_failure(Kind::Ipsec, "giving up after 5 retransmits"));
        assert!(!auth_failure(Kind::Wireguard, "Login failed."));
    }
}

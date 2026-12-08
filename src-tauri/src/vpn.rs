//! Bağlantı yöneticisi: her profil için ayrı bir tünel.
//!
//! Her tünel için yardımcı (sudo multigate-helper) tünel açık kaldıkça
//! çalışır ve çıktısı satır satır okunur. Yardımcının stdin'i bağlantı
//! boyunca açık tutulur: kapatmak tüneli indirir. Uygulama hangi yolla
//! kapanırsa kapansın macOS bu boruyu kapatır, tünel açık kalmaz.

use crate::profiles::{Kind, Profile};
use crate::routes;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg_attr(windows, allow(dead_code))]
pub const HELPER: &str = "/usr/local/libexec/multigate-helper";
#[cfg_attr(windows, allow(dead_code))]
const SUDO: &str = "/usr/bin/sudo";
const LOG_LINES: usize = 600;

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
    pipe: Option<ChildStdin>,
    /// Profilde yeniden bağlanma açık (ve doğrulama kodu istenmiyor).
    auto_reconnect: bool,
    /// İlk bağlantı kurulamasa da yeniden denenir (açılışta bağlanma).
    persistent: bool,
    /// Bu denemede kimlik doğrulama hatası ya da kurulu olmayan yardımcı
    /// görüldü: yeniden denemek işe yaramaz.
    fatal: bool,
    /// Ardışık yeniden bağlanma denemesi sayısı; bağlanınca sıfırlanır.
    retry: u32,
    /// Bekleme zamanlayıcısı kuruldu, deneme henüz başlamadı.
    waiting: bool,
    /// Zamanlayıcı kuşağı: iptal edilen beklemeler eski kuşakta kalır.
    timer: u64,
    /// Kullanıcının bu bağlantı için girdiği kimlik bilgisi.
    session: Option<Session>,
}

pub type Notify = Arc<dyn Fn() + Send + Sync>;

/// Yeniden bağlanırken güncel profili ve gizli bilgiyi verir. `Err`,
/// yeniden bağlanmanın durması gerektiğini ve nedenini bildirir.
pub type Resolver =
    Arc<dyn Fn(&str, Option<&Session>) -> Result<(Profile, String), String> + Send + Sync>;

pub struct Manager {
    conns: Mutex<HashMap<String, Conn>>,
    notify: Mutex<Option<Notify>>,
    names: Mutex<HashMap<String, String>>,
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
    let msg = if l.contains("hash does not match") || l.contains("integrity check failed") {
        "Ön paylaşımlı anahtar (PSK) yanlış görünüyor."
    } else if l.contains("authentication_failed")
        || (l.contains("xauth") && l.contains("failed"))
        || l.contains("eap method") && l.contains("failed")
    {
        "Kullanıcı adı ya da parola kabul edilmedi."
    } else if l.contains("no_proposal_chosen") || l.contains("no acceptable proposal") {
        "Şifreleme önerileri eşleşmedi: IKE sürümünü, DH grubunu ve PFS ayarını FortiGate'tekiyle karşılaştır."
    } else if l.contains("does not match to") || l.contains("no matching peer config") {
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
            c.info.since = Some(now());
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
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(id.to_string()).or_default();
            let kind = c.kind;
            let ever_up = c.ever_up;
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
        }
        if went_up {
            self.mark_up(id);
            self.schedule_analyze();
        } else {
            self.changed();
        }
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
    /// IPsec için "PSK\nparola". `session`: kullanıcıdan alınan kimlik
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
            None => Err("uygulama hazır değil".into()),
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
            if let Err(why) = &resolved {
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
            Err(why) => {
                self.push_log(id, &format!("[yeniden bağlan] durduruldu: {why}"));
                self.changed();
            }
        }
    }

    /// Yardımcıyı başlatır. Durum önceden `Connecting` yapılmış olmalı.
    fn start(self: &Arc<Self>, p: &Profile, secret: &str, otp: Option<&str>) -> Result<(), String> {
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(p.id.clone()).or_default();
            if c.info.state != State::Connecting {
                // Bu arada kullanıcı kesti.
                return Err("Bağlantı iptal edildi".into());
            }
            c.kind = p.kind;
            c.ever_up = false;
            c.fatal = false;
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

        // Windows: uygulamanın kendi .exe'si `--ras-tunnel` kipinde, tüneli
        // Windows'un IKEv2 istemcisiyle kurar (bkz. ras.rs).
        #[cfg(windows)]
        let (program, args, stdin_text) = {
            let _ = otp;
            match crate::ras::tunnel_command(p, secret) {
                Ok((exe, args, stdin_text)) => {
                    if !p.split_nets.is_empty() {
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
        let (program, args, stdin_text) = {
            let otp = otp.filter(|o| !o.is_empty());
            let mut args: Vec<String> = vec!["-n".into(), HELPER.into()];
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
                    let psk_only = p.psk_only && p.ike_version == 2;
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
                    args.extend([
                        "--mode".into(),
                        if p.aggressive { "aggressive" } else { "main" }.into(),
                    ]);
                    if !p.local_id.is_empty() {
                        args.extend(["--localid".into(), p.local_id.clone()]);
                    }
                    for n in &p.split_nets {
                        args.extend(["--net".into(), n.clone()]);
                    }
                    format!("{password}\n{psk}\n")
                }
                Kind::Wireguard => {
                    args.extend(["wg-up".into(), p.id.clone()]);
                    // Uzunluk ön ekli: stdin açık kalacağı için EOF'a güvenemeyiz.
                    format!("{}\n{secret}", secret.len())
                }
            };

            (std::ffi::OsString::from(SUDO), args, stdin_text)
        };

        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            // Alt süreç için konsol penceresi açılmasın (CREATE_NO_WINDOW).
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let spawned = cmd.spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                self.fail(&p.id, format!("Başlatılamadı: {e}"));
                return Err(e.to_string());
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_text.as_bytes());
            let _ = stdin.flush();
            if let Some(c) = self.conns.lock().unwrap().get_mut(&p.id) {
                c.pipe = Some(stdin);
            }
        }

        let mut readers = Vec::new();
        if let Some(out) = child.stdout.take() {
            let (me, id) = (self.clone(), p.id.clone());
            readers.push(thread::spawn(move || {
                for l in BufReader::new(out).lines().map_while(Result::ok) {
                    me.handle_line(&id, &l);
                }
            }));
        }
        if let Some(err) = child.stderr.take() {
            let (me, id) = (self.clone(), p.id.clone());
            readers.push(thread::spawn(move || {
                for l in BufReader::new(err).lines().map_while(Result::ok) {
                    me.handle_line(&id, &l);
                }
            }));
        }

        let (me, id) = (self.clone(), p.id.clone());
        thread::spawn(move || {
            let _ = child.wait();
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
        crate::ras::hangup_if_unowned(id);
        let mut retry = None;
        let mut stopped = None;
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(id.to_string()).or_default();
            c.pipe = None;
            let user_stopped = c.info.state == State::Disconnecting;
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
                c.info.state = State::Disconnecting;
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
            stop_tunnel(&id);
            if let Some(c) = me.conns.lock().unwrap().get_mut(&id) {
                c.info = ConnInfo::default();
            }
            me.changed();
            me.analyze();
        });
    }

    /// Çıkarken: hepsini kes ve bitmesini bekle. Bundan sonra düşen
    /// tüneller yeniden kurulmaz.
    pub fn disconnect_all_blocking(&self) {
        self.quitting.store(true, Ordering::SeqCst);
        for c in self.conns.lock().unwrap().values_mut() {
            c.session = None;
            if c.waiting {
                c.waiting = false;
                c.timer += 1;
                c.info = ConnInfo::default();
            }
        }
        let handles: Vec<_> = self
            .active_ids()
            .into_iter()
            .map(|id| thread::spawn(move || stop_tunnel(&id)))
            .collect();
        for h in handles {
            let _ = h.join();
        }
    }

    /// Windows: sahibi yaşayan RAS bağlantıları: kimlik -> girdi adı.
    #[cfg(windows)]
    fn helper_status() -> Option<HashMap<String, Option<String>>> {
        Some(
            crate::ras::status()
                .into_iter()
                .map(|(id, entry)| (id, Some(entry)))
                .collect(),
        )
    }

    /// Yardımcıya göre şu an açık olan tüneller: kimlik -> (wg ise arayüz).
    #[cfg(not(windows))]
    fn helper_status() -> Option<HashMap<String, Option<String>>> {
        let out = Command::new(SUDO)
            .args(["-n", HELPER, "status"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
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
        crate::ras::reap_orphans();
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
            for a in mine.iter().filter(|n| !n.is_default_like()) {
                for (liface, l) in &table.local {
                    if a.overlaps(l) {
                        warnings.push(format!("Yerel ağınla çakışıyor: {a} ↔ {l} ({liface})."));
                    }
                }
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
        }
        drop(conns);
        self.changed();
    }
}

/// Bu oturumun başlatmadığı (önceki oturumdan kalan) ya da çıkışta
/// kapatılan tüneli indirir.
fn stop_tunnel(id: &str) {
    #[cfg(windows)]
    let _ = crate::ras::hangup(id);
    #[cfg(not(windows))]
    let _ = Command::new(SUDO)
        .args(["-n", HELPER, "disconnect", id])
        .output();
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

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
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const HELPER: &str = "/usr/local/libexec/multigate-helper";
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
}

#[derive(Default)]
struct Conn {
    kind: Kind,
    info: ConnInfo,
    log: VecDeque<String>,
    ever_up: bool,
    /// Yardımcının stdin'i. Bırakılınca yardımcı tüneli indirir.
    pipe: Option<ChildStdin>,
}

pub type Notify = Arc<dyn Fn() + Send + Sync>;

pub struct Manager {
    conns: Mutex<HashMap<String, Conn>>,
    notify: Mutex<Option<Notify>>,
    names: Mutex<HashMap<String, String>>,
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
        })
    }

    pub fn set_notify(&self, f: Notify) {
        *self.notify.lock().unwrap() = Some(f);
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
        let me_up = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else { return };
            c.info.state = State::Connected;
            c.info.since = Some(now());
            c.info.error = None;
            c.ever_up = true;
            true
        };
        if me_up {
            self.changed();
        }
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
            }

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

    /// `secret`: Fortinet/OpenConnect için parola, WireGuard için yapılandırma.
    pub fn connect(
        self: &Arc<Self>,
        p: &Profile,
        secret: &str,
        otp: Option<&str>,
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
            c.kind = p.kind;
            c.info = ConnInfo {
                state: State::Connecting,
                ..Default::default()
            };
            c.ever_up = false;
            c.log.clear();
        }
        self.changed();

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
                let Some((psk, password)) = crate::profiles::split_ipsec(secret)
                    .filter(|(_, pw)| psk_only || !pw.is_empty())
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
                    args.extend(["--user".into(), p.username.clone()]);
                }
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

        let spawned = Command::new(SUDO)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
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

    /// Süreç tabanlı bir tünel bittiğinde durumu toparlar.
    fn finish(&self, id: &str) {
        {
            let mut conns = self.conns.lock().unwrap();
            let c = conns.entry(id.to_string()).or_default();
            c.pipe = None;
            let user_stopped = c.info.state == State::Disconnecting;
            let (pending, err) = (c.info.pending_cert.take(), c.info.error.take());
            let log = std::mem::take(&mut c.log);
            c.info = ConnInfo::default();
            c.log = log;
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
        self.changed();
        self.analyze();
    }

    fn fail(&self, id: &str, msg: String) {
        if let Some(c) = self.conns.lock().unwrap().get_mut(id) {
            c.info.state = State::Error;
            c.info.error = Some(msg);
        }
        self.changed();
    }

    pub fn disconnect(self: &Arc<Self>, id: &str) {
        // Kendi başlattığımız tünelde boruyu bırakmak yeter: yardımcı tüneli
        // indirir, bekleyen iş parçacığı da durumu toparlar. Önceki oturumdan
        // kalanlarda yardımcının disconnect komutunu kullanırız.
        let pipe = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else { return };
            if !matches!(c.info.state, State::Connected | State::Connecting) {
                return;
            }
            c.info.state = State::Disconnecting;
            c.pipe.take()
        };
        self.changed();
        if let Some(pipe) = pipe {
            drop(pipe);
            return;
        }
        let (me, id) = (self.clone(), id.to_string());
        thread::spawn(move || {
            let _ = Command::new(SUDO)
                .args(["-n", HELPER, "disconnect", &id])
                .output();
            if let Some(c) = me.conns.lock().unwrap().get_mut(&id) {
                c.info = ConnInfo::default();
            }
            me.changed();
            me.analyze();
        });
    }

    /// Çıkarken: hepsini kes ve bitmesini bekle.
    pub fn disconnect_all_blocking(&self) {
        let handles: Vec<_> = self
            .active_ids()
            .into_iter()
            .map(|id| {
                thread::spawn(move || {
                    let _ = Command::new(SUDO)
                        .args(["-n", HELPER, "disconnect", &id])
                        .output();
                })
            })
            .collect();
        for h in handles {
            let _ = h.join();
        }
    }

    /// Yardımcıya göre şu an açık olan tüneller: kimlik -> (wg ise arayüz).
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

/// Günlük dosyalarının klasörü: `~/Library/Logs/MultiGate VPN/`.
pub fn log_dir() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(std::path::Path::new(&home).join("Library/Logs/MultiGate VPN"))
}

/// Yerel saat, `2026-12-06 11:39:13` biçiminde.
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
    use std::os::unix::fs::OpenOptionsExt;
    let Some(dir) = log_dir() else { return };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join(format!("{id}.log"));
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1024 * 1024) {
        let _ = std::fs::rename(&path, dir.join(format!("{id}.log.1")));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
    {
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
}

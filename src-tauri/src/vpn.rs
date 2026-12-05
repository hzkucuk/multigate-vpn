//! Bağlantı yöneticisi: her profil için ayrı bir openfortivpn süreci.

use crate::profiles::Profile;
use crate::routes;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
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
}

#[derive(Default)]
struct Conn {
    info: ConnInfo,
    log: VecDeque<String>,
    ever_up: bool,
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

fn after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.find(marker).map(|i| &line[i + marker.len()..])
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
    }

    /// openfortivpn ve yardımcıdan gelen her satırı yorumlar.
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
            let i = &mut c.info;

            if line.contains("Tunnel is up and running") {
                i.state = State::Connected;
                i.since = Some(now());
                i.error = None;
                c.ever_up = true;
                went_up = true;
            } else if let Some(rest) = after(line, "Interface ") {
                if let Some(name) = rest
                    .strip_suffix(" is UP.")
                    .or_else(|| rest.strip_suffix(" is UP"))
                {
                    i.iface = Some(name.trim().to_string());
                }
            } else if let Some(rest) = after(line, "Got addresses: ") {
                let ip: String = rest
                    .trim_start_matches(['[', ' '])
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if ip.split('.').count() == 4 {
                    i.ip = Some(ip);
                }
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
                        "Sunucu sertifikası tanınmıyor. Özeti kontrol edip güvenebilirsin.".into(),
                    );
                }
            } else if line.contains("a password is required")
                || line.contains("sudo: a terminal is required")
            {
                i.error = Some("Yardımcı kurulu değil. Ayarlar'dan “Yardımcıyı kur”a bas.".into());
            } else if let Some(rest) = after(line, "MULTIGATE-ERROR: ") {
                i.error = Some(rest.trim().to_string());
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
        self.changed();
        if went_up {
            let me = self.clone();
            thread::spawn(move || {
                // pppd yolları biraz sonra ekler.
                thread::sleep(Duration::from_millis(1500));
                me.analyze();
                thread::sleep(Duration::from_secs(4));
                me.analyze();
            });
        }
    }

    pub fn connect(
        self: &Arc<Self>,
        p: &Profile,
        password: &str,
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
            c.info = ConnInfo {
                state: State::Connecting,
                ..Default::default()
            };
            c.ever_up = false;
            c.log.clear();
        }
        self.changed();

        let mut args: Vec<String> = vec![
            "-n".into(),
            HELPER.into(),
            "connect".into(),
            p.id.clone(),
            "--host".into(),
            p.host.clone(),
            "--port".into(),
            p.port.to_string(),
            "--user".into(),
            p.username.clone(),
        ];
        for c in &p.trusted_certs {
            args.push("--cert".into());
            args.push(c.clone());
        }
        if !p.realm.is_empty() {
            args.push("--realm".into());
            args.push(p.realm.clone());
        }
        if let Some(o) = otp.filter(|o| !o.is_empty()) {
            args.push("--otp".into());
            args.push(o.to_string());
        }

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
            let _ = writeln!(stdin, "{password}");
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
            {
                let mut conns = me.conns.lock().unwrap();
                let c = conns.entry(id.clone()).or_default();
                let user_stopped = c.info.state == State::Disconnecting;
                let (pending, err) = (c.info.pending_cert.take(), c.info.error.take());
                let log = std::mem::take(&mut c.log);
                c.info = ConnInfo::default();
                c.log = log;
                if !user_stopped {
                    if err.is_some() || pending.is_some() {
                        c.info.state = State::Error;
                        c.info.error = err;
                        c.info.pending_cert = pending;
                    } else if !c.ever_up {
                        c.info.state = State::Error;
                        c.info.error = Some("Bağlantı kurulamadı. Ayrıntı günlükte.".into());
                    } else {
                        c.info.state = State::Error;
                        c.info.error = Some("Bağlantı beklenmedik biçimde koptu.".into());
                    }
                }
            }
            me.changed();
            me.analyze();
        });
        Ok(())
    }

    fn fail(&self, id: &str, msg: String) {
        if let Some(c) = self.conns.lock().unwrap().get_mut(id) {
            c.info.state = State::Error;
            c.info.error = Some(msg);
        }
        self.changed();
    }

    pub fn disconnect(self: &Arc<Self>, id: &str) {
        let external = {
            let mut conns = self.conns.lock().unwrap();
            let Some(c) = conns.get_mut(id) else { return };
            if !matches!(c.info.state, State::Connected | State::Connecting) {
                return;
            }
            c.info.state = State::Disconnecting;
            c.info.external
        };
        self.changed();
        let (me, id) = (self.clone(), id.to_string());
        thread::spawn(move || {
            let _ = Command::new(SUDO)
                .args(["-n", HELPER, "disconnect", &id])
                .output();
            if external {
                if let Some(c) = me.conns.lock().unwrap().get_mut(&id) {
                    c.info = ConnInfo::default();
                }
                me.changed();
                me.analyze();
            }
        });
    }

    /// Çıkarken: hepsini kes ve bitmesini bekle.
    pub fn disconnect_all_blocking(&self) {
        let ids: Vec<String> = self.active_ids();
        let handles: Vec<_> = ids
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

    /// Uygulama açılırken, önceki oturumdan açık kalan tünelleri bul.
    pub fn reconcile(&self, known: &[String]) {
        let Ok(out) = Command::new(SUDO).args(["-n", HELPER, "status"]).output() else {
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mut conns = self.conns.lock().unwrap();
        for line in text.lines() {
            let Some(id) = line.split_whitespace().next() else {
                continue;
            };
            if !known.iter().any(|k| k == id) {
                continue;
            }
            let c = conns.entry(id.to_string()).or_default();
            c.info = ConnInfo {
                state: State::Connected,
                external: true,
                ..Default::default()
            };
            c.ever_up = true;
            c.log
                .push_back("Önceki oturumdan açık kalan tünel bulundu.".into());
        }
        drop(conns);
        self.changed();
    }

    /// Bağlı tünellerin yollarını okur, çakışmaları ve tam tüneli işaretler.
    pub fn analyze(&self) {
        let table = routes::read_table();
        let names = self.names.lock().unwrap().clone();
        let mut conns = self.conns.lock().unwrap();

        // iface'i günlükte yakalayamadıysak IP'den bul.
        let ifcfg = Command::new("/sbin/ifconfig")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        for c in conns.values_mut() {
            if c.info.state == State::Connected && c.info.iface.is_none() {
                if let Some(ip) = &c.info.ip {
                    let mut cur = String::new();
                    for l in ifcfg.lines() {
                        if !l.starts_with(['\t', ' ']) {
                            cur = l.split(':').next().unwrap_or("").to_string();
                        } else if l.trim_start().starts_with(&format!("inet {ip} ")) {
                            c.info.iface = Some(cur.clone());
                        }
                    }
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
                     müşterinin FortiGate'inde split tunnel açık olmalı."
                        .to_string(),
                );
            }
            for (other_id, other_iface) in &active {
                if other_id == id {
                    continue;
                }
                let theirs = table.by_iface.get(other_iface).cloned().unwrap_or_default();
                for a in mine.iter().filter(|n| !n.is_default_like()) {
                    for b in theirs.iter().filter(|n| !n.is_default_like()) {
                        if a.overlaps(b) {
                            let who = names
                                .get(other_id)
                                .cloned()
                                .unwrap_or_else(|| other_id.clone());
                            warnings.push(format!("{who} ile çakışan ağ: {a} ↔ {b}. Bu adreslere giden trafik yalnızca birinden geçer."));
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
            c.info.routes = mine.iter().map(|n| n.to_string()).collect();
            c.info.warnings = warnings;
        }
        drop(conns);
        self.changed();
    }
}

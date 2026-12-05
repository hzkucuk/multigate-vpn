//! Profiller: diskte JSON (gizli bilgi içermez), parolalar ve WireGuard
//! yapılandırmaları macOS Anahtar Zinciri'nde.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const KEYCHAIN_SERVICE: &str = "MultiGate VPN";
const FORTICLIENT_PLIST: &str = "/Library/Application Support/Fortinet/FortiClient/conf/vpn.plist";
pub const OC_PROTOCOLS: [&str; 7] = ["anyconnect", "gp", "pulse", "nc", "f5", "fortinet", "array"];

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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: Kind,
    /// Fortinet: ana makine. OpenConnect: sunucu adresi (port/yol içerebilir).
    /// WireGuard: yalnızca gösterim için, yapılandırmadaki Endpoint.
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
}

fn default_port() -> u16 {
    443
}

pub struct Store {
    path: PathBuf,
    pub profiles: Vec<Profile>,
    /// Anahtar Zinciri'nde gizli bilgisi olan profiller. Listeyi göstermek
    /// için Anahtar Zinciri'ni açmayalım: her okuma, uygulamanın imzası
    /// değişince macOS'ta izin sorusu açar ve beklemeye yol açar.
    /// `None`: dizin henüz yok (eski sürümden geçiş), arka planda doldurulur.
    secrets: Option<std::collections::HashSet<String>>,
}

impl Store {
    pub fn load(dir: &Path) -> Store {
        let path = dir.join("profiles.json");
        let profiles = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let secrets = fs::read_to_string(dir.join("secrets.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        Store {
            path,
            profiles,
            secrets,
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
                let _ = fs::write(self.secrets_path(), json);
            }
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&self.profiles).map_err(|e| e.to_string())?;
        fs::write(&self.path, json).map_err(|e| e.to_string())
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
        match self.profiles.iter_mut().find(|x| x.id == p.id) {
            Some(slot) => *slot = p.clone(),
            None => self.profiles.push(p.clone()),
        }
        self.save()?;
        Ok(p)
    }

    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        self.profiles.retain(|p| p.id != id);
        let _ = delete_secret(id);
        self.mark_secret(id, false);
        self.save()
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

    /// FortiClient'taki SSL VPN profillerini içeri alır. IPsec profilleri
    /// atlanır. Var olan sunucu:port çiftleri tekrar eklenmez.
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
            // IPsec profillerinde Phase1Proposals bulunur.
            if d.contains_key("Phase1Proposals") {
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
                    .any(|p| p.host == host && p.port == port)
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

/// Türe göre ilgisiz alanları temizler.
fn normalize(p: &mut Profile) {
    p.name = p.name.trim().to_string();
    p.host = p.host.trim().to_string();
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
    }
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
                    "Sunucu adresi geçersiz (ör. vpn.firma.com ya da https://vpn.firma.com/grup)"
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
    }
    if !plain(&p.username, 128) {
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

/// Parola (Fortinet, OpenConnect) ya da WireGuard yapılandırmasının tamamı.
pub fn set_secret(kind: Kind, id: &str, secret: &str) -> Result<(), String> {
    match kind {
        Kind::Wireguard => check_wireguard(secret)?,
        _ => {
            if !plain(secret, 256) {
                return Err("Parola boş olamaz; satır sonu ya da baş/son boşluk içeremez".into());
            }
        }
    }
    entry(id)?.set_password(secret).map_err(|e| e.to_string())
}

pub fn get_secret(id: &str) -> Option<String> {
    entry(id).ok()?.get_password().ok()
}

/// Anahtar Zinciri'ne gerçekten bakar (izin sorusu açabilir). Yalnızca
/// arka plan iş parçacığında, eski sürümden geçişte kullanılır.
pub fn keychain_has_secret(id: &str) -> bool {
    get_secret(id).is_some()
}

pub fn delete_secret(id: &str) -> Result<(), String> {
    entry(id)?.delete_credential().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_profiles_still_load() {
        let json = r#"[{"id":"a","name":"A","host":"1.2.3.4","port":443,"username":"u","trusted_certs":[],"realm":"","ask_otp":false}]"#;
        let v: Vec<Profile> = serde_json::from_str(json).unwrap();
        assert_eq!(v[0].kind, Kind::Fortinet);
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

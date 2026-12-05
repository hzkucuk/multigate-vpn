//! Profiller: diskte JSON (parolasız), parolalar macOS Anahtar Zinciri'nde.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const KEYCHAIN_SERVICE: &str = "MultiGate VPN";
const FORTICLIENT_PLIST: &str = "/Library/Application Support/Fortinet/FortiClient/conf/vpn.plist";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub trusted_certs: Vec<String>,
    #[serde(default)]
    pub realm: String,
    #[serde(default)]
    pub ask_otp: bool,
}

pub struct Store {
    path: PathBuf,
    pub profiles: Vec<Profile>,
}

impl Store {
    pub fn load(dir: &Path) -> Store {
        let path = dir.join("profiles.json");
        let profiles = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Store { path, profiles }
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
        let _ = delete_password(id);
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
    /// openfortivpn desteklemediği için atlanır. Var olan sunucu:port
    /// çiftleri tekrar eklenmez. Eklenen profil sayısını döner.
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
                host,
                port,
                username,
                trusted_certs: vec![],
                realm: String::new(),
                ask_otp: d.get("ShowPasscode").and_then(|x| x.as_signed_integer()) == Some(1),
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

pub fn validate(p: &Profile) -> Result<(), String> {
    let name = p.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err("Profil adı 1–64 karakter olmalı".into());
    }
    if p.host.is_empty()
        || p.host.len() > 253
        || !p
            .host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    {
        return Err("Sunucu adresi geçersiz".into());
    }
    if p.port == 0 {
        return Err("Port geçersiz".into());
    }
    if p.username.is_empty()
        || p.username.len() > 128
        || p.username.chars().any(|c| c.is_control())
        || p.username.trim() != p.username
    {
        return Err("Kullanıcı adı geçersiz".into());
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
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err("Realm geçersiz".into());
    }
    Ok(())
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

pub fn set_password(id: &str, pw: &str) -> Result<(), String> {
    if pw.is_empty() || pw.chars().any(|c| c.is_control()) || pw.trim() != pw {
        return Err("Parola boş olamaz; satır sonu ya da baş/son boşluk içeremez".into());
    }
    entry(id)?.set_password(pw).map_err(|e| e.to_string())
}

pub fn get_password(id: &str) -> Option<String> {
    entry(id).ok()?.get_password().ok()
}

pub fn has_password(id: &str) -> bool {
    get_password(id).is_some()
}

pub fn delete_password(id: &str) -> Result<(), String> {
    entry(id)?.delete_credential().map_err(|e| e.to_string())
}

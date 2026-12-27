//! Güncellemeden sonra yeniden bağlanma: kurulumdan hemen önce açık olan
//! profillerin kimlikleri yazılır, yeniden başlayan uygulama bunları bir kez
//! okuyup bağlar. Dosyada gizli bilgi yoktur.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Kurulum bundan uzun sürdüyse (ya da yarıda kalıp uygulama çok sonra elle
/// açıldıysa) kullanıcı artık o tünelleri beklemiyordur.
const MAX_AGE: u64 = 15 * 60;

#[derive(Serialize, Deserialize)]
struct Resume {
    /// Yazıldığı an (Unix saniyesi).
    at: u64,
    ids: Vec<String>,
}

fn path(dir: &Path) -> PathBuf {
    dir.join("resume.json")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Kurulumdan önce, tüneller kesilmeden çağrılır.
pub fn save(dir: &Path, ids: Vec<String>) {
    save_at(dir, ids, now());
}

fn save_at(dir: &Path, mut ids: Vec<String>, at: u64) {
    if ids.is_empty() {
        return clear(dir);
    }
    ids.sort();
    // Yazılamazsa güncelleme yine sürer; yalnız yeniden bağlanılmaz.
    if let Ok(json) = serde_json::to_vec(&Resume { at, ids }) {
        let _ = fs::write(path(dir), json);
    }
}

/// Kurulum başarısız: uygulama yeniden başlamayacak.
pub fn clear(dir: &Path) {
    let _ = fs::remove_file(path(dir));
}

/// Açılışta bir kez: listeyi okur ve siler. Silinemezse kullanılmaz; yoksa
/// sonraki açılışlarda da bağlanılırdı.
pub fn take(dir: &Path) -> Vec<String> {
    take_at(dir, now())
}

fn take_at(dir: &Path, now: u64) -> Vec<String> {
    let data = fs::read(path(dir)).ok();
    if data.is_none() || fs::remove_file(path(dir)).is_err() {
        return Vec::new();
    }
    data.and_then(|d| serde_json::from_slice::<Resume>(&d).ok())
        .filter(|r| r.at <= now && now - r.at <= MAX_AGE)
        .map(|r| r.ids)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mg-resume-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn list_is_used_once() {
        let d = dir("once");
        save(&d, vec!["ofis".into(), "depo".into()]);
        assert_eq!(take(&d), ["depo", "ofis"]);
        assert!(take(&d).is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn stale_broken_or_cleared_list_is_ignored() {
        let d = dir("stale");
        save_at(&d, vec!["ofis".into()], 1000);
        assert!(take_at(&d, 1000 + MAX_AGE + 1).is_empty());
        assert!(!path(&d).exists());
        // Saat geri alınmış.
        save_at(&d, vec!["ofis".into()], 1000);
        assert!(take_at(&d, 999).is_empty());
        save_at(&d, vec!["ofis".into()], 1000);
        assert_eq!(take_at(&d, 1000 + MAX_AGE), ["ofis"]);
        fs::write(path(&d), b"{bozuk").unwrap();
        assert!(take(&d).is_empty());
        assert!(!path(&d).exists());
        save(&d, vec!["ofis".into()]);
        clear(&d);
        assert!(take(&d).is_empty());
        // Açık tünel yokken eski liste de kalmaz.
        save(&d, vec!["ofis".into()]);
        save(&d, vec![]);
        assert!(take(&d).is_empty());
        let _ = fs::remove_dir_all(&d);
    }
}

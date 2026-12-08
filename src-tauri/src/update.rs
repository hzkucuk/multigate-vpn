//! Otomatik güncelleme: GitHub Releases'taki `latest.json`, imzası
//! uygulamaya gömülü açık anahtarla doğrulanır (tauri-plugin-updater).
//!
//! Güncelleme sessizce kurulmaz: kurulum uygulamayı yeniden başlatır, bu da
//! açık tünelleri keser. Yeni sürüm bulununca menüde görünür ve pencereye
//! haber verilir; kullanıcı onaylayınca tüneller düzgünce kapatılır, sonra
//! kurulur.

use serde::Serialize;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::UpdaterExt;

/// İlk denetim açılıştan bu kadar sonra (ağ ve tüneller otursun).
const FIRST_CHECK: Duration = Duration::from_secs(20);
/// Sonraki denetimler.
const EVERY: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: String,
    pub notes: Option<String>,
}

/// Bulunan ama henüz kurulmamış güncelleme (menü bunu gösterir).
static PENDING: Mutex<Option<UpdateInfo>> = Mutex::new(None);

pub fn pending() -> Option<UpdateInfo> {
    PENDING.lock().unwrap().clone()
}

/// GitHub'a sorar; yeni sürüm varsa döndürür ve saklar.
pub async fn check(handle: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    let found = handle
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| format!("Güncelleme denetlenemedi: {e}"))?
        .map(|u| UpdateInfo {
            version: u.version.clone(),
            notes: u.body.clone().filter(|b| !b.trim().is_empty()),
        });
    *PENDING.lock().unwrap() = found.clone();
    Ok(found)
}

/// Arka planda düzenli denetim. Yeni sürüm bulununca `on_found` çağrılır
/// (menüyü yeniler) ve pencereye `update-available` gönderilir.
pub fn spawn_checker(handle: AppHandle, on_found: impl Fn(&AppHandle) + Send + 'static) {
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_CHECK);
        loop {
            let before = pending();
            if let Ok(Some(info)) = tauri::async_runtime::block_on(check(&handle)) {
                if before.as_ref() != Some(&info) {
                    let _ = handle.emit("update-available", &info);
                    on_found(&handle);
                }
            }
            std::thread::sleep(EVERY);
        }
    });
}

/// Önce indirir ve imzayı doğrular; ancak bu başarılıysa `before_install`
/// (tünelleri kapatır) çağrılır, sonra kurulur. İndirme ya da doğrulama
/// başarısızsa tünellere dokunulmaz. Kurulum başarısızsa `on_fail` çağrılır.
/// Başarılıysa uygulama yeniden başlar ve bu işlev dönmez.
pub async fn install(
    handle: &AppHandle,
    before_install: impl FnOnce(),
    on_fail: impl FnOnce(),
) -> Result<(), String> {
    let update = handle
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| format!("Güncelleme denetlenemedi: {e}"))?
        .ok_or("Kurulacak güncelleme yok")?;
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|e| format!("Güncelleme indirilemedi: {e}"))?;
    before_install();
    if let Err(e) = update.install(bytes) {
        on_fail();
        return Err(format!(
            "Güncelleme kurulamadı: {e}. Tüneller kurulumdan önce kapatıldı; yeniden bağlan."
        ));
    }
    handle.restart()
}

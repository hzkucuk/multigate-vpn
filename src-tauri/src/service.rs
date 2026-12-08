//! Uygulama paketindeki root yardımcısının launchd servisi olarak kaydı
//! (SMAppService, macOS 13+). Bkz. docs/design/0.8.0-privileged-daemon.md.

#[cfg(target_os = "macos")]
use objc2_foundation::NSString;
#[cfg(target_os = "macos")]
use objc2_service_management::{SMAppService, SMAppServiceStatus};

/// Contents/Library/LaunchDaemons altındaki plist'in adı.
pub const PLIST: &str = "com.hzkucuk.multigatevpn.helper.plist";

/// Servisin durumu, arayüze giden adlarla.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Kayıtlı ve izinli.
    Enabled,
    /// Kayıtlı değil: "Yardımcıyı etkinleştir".
    NotRegistered,
    /// Kullanıcı Sistem Ayarları'nda izin vermeli.
    RequiresApproval,
    /// Pakette plist yok ya da desteklenmiyor.
    NotFound,
}

/// macOS 13 ya da sonrası mı?
pub fn supported() -> bool {
    os_major().is_some_and(|m| m >= 13)
}

fn os_major() -> Option<u32> {
    let mut buf = [0u8; 32];
    let mut len = buf.len();
    let name = c"kern.osproductversion";
    let r = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 {
        return None;
    }
    let s = std::str::from_utf8(&buf[..len.saturating_sub(1)]).ok()?;
    s.split('.').next()?.parse().ok()
}

/// Uygulama /Applications altındaki bir paketten mi çalışıyor? Disk
/// imajından ya da taşınmış (translocated) bir yoldan kayıt yapılmaz.
pub fn in_applications() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let p = exe.to_string_lossy();
    p.starts_with("/Applications/") && p.contains(".app/Contents/MacOS/")
}

#[cfg(target_os = "macos")]
fn svc() -> objc2::rc::Retained<SMAppService> {
    unsafe { SMAppService::daemonServiceWithPlistName(&NSString::from_str(PLIST)) }
}

#[cfg(target_os = "macos")]
pub fn status() -> Status {
    if !supported() {
        return Status::NotFound;
    }
    let s = unsafe { svc().status() };
    if s == SMAppServiceStatus::Enabled {
        Status::Enabled
    } else if s == SMAppServiceStatus::RequiresApproval {
        Status::RequiresApproval
    } else if s == SMAppServiceStatus::NotRegistered {
        Status::NotRegistered
    } else {
        Status::NotFound
    }
}

/// Servisi kaydeder. macOS ilk kayıtta izin isteyebilir: o zaman durum
/// RequiresApproval olur (hata değil).
#[cfg(target_os = "macos")]
pub fn register() -> Result<Status, String> {
    if !in_applications() {
        return Err("Önce uygulamayı Programlar (Applications) klasörüne taşı ve oradan aç".into());
    }
    let r = unsafe { svc().registerAndReturnError() };
    let st = status();
    match r {
        Ok(()) => Ok(st),
        Err(_) if st == Status::RequiresApproval => Ok(st),
        Err(e) => Err(format!(
            "Yardımcı servisi kaydedilemedi: {}",
            e.localizedDescription()
        )),
    }
}

/// Onar: kaydı silip yeniden kaydeder. Ayarlar'da izin geri verildikten
/// sonra launchd servisi yine başlatmıyorsa gerekir (spike, 2026-12-08).
#[cfg(target_os = "macos")]
pub fn repair() -> Result<Status, String> {
    let _ = unsafe { svc().unregisterAndReturnError() };
    std::thread::sleep(std::time::Duration::from_secs(1));
    register()
}

/// Sistem Ayarları → Giriş Öğeleri.
#[cfg(target_os = "macos")]
pub fn open_settings() {
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}

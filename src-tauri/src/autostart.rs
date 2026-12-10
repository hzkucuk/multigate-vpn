//! Oturum açılınca uygulamayı başlatma ("Girişte başlat").
//! macOS: SMAppService.mainApp (Sistem Ayarları → Giriş Öğeleri'nde görünür).
//! Windows: HKCU\…\CurrentVersion\Run altında kendi exe yolumuz.
//! Uygulama gizli başlar (pencere görünmez), yalnız menü çubuğu/tepsi simgesi.

use std::path::Path;

/// İlk açılışta bir kez açılır; sonra kullanıcının seçimi geçerlidir.
const MARKER: &str = "autostart-init";

/// Bu ortamda girişte başlatma ayarlanabilir mi? macOS'ta yalnız
/// /Applications altındaki paketten (disk imajı yolu kaydedilmesin).
pub fn available() -> bool {
    imp::available()
}

pub fn enabled() -> bool {
    imp::available() && imp::enabled()
}

pub fn set(on: bool) -> Result<(), String> {
    if !imp::available() {
        return Err(imp::UNAVAILABLE.into());
    }
    imp::set(on)
}

/// İlk açılış: girişte başlatmayı varsayılan olarak aç. İşaret dosyası
/// yazılınca bir daha dokunulmaz (kullanıcı kapattıysa kapalı kalır).
pub fn init_default(config_dir: &Path) {
    let marker = config_dir.join(MARKER);
    if marker.exists() || !imp::available() {
        return;
    }
    if imp::enabled() || imp::set(true).is_ok() {
        let _ = std::fs::create_dir_all(config_dir);
        let _ = std::fs::write(marker, b"1");
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use objc2_service_management::{SMAppService, SMAppServiceStatus};

    pub const UNAVAILABLE: &str =
        "Girişte başlatmak için uygulamayı Programlar (Applications) klasöründen aç";

    pub fn available() -> bool {
        crate::service::supported() && crate::service::in_applications()
    }

    fn svc() -> objc2::rc::Retained<SMAppService> {
        unsafe { SMAppService::mainAppService() }
    }

    pub fn enabled() -> bool {
        let s = unsafe { svc().status() };
        s == SMAppServiceStatus::Enabled || s == SMAppServiceStatus::RequiresApproval
    }

    pub fn set(on: bool) -> Result<(), String> {
        let r = unsafe {
            if on {
                svc().registerAndReturnError()
            } else {
                svc().unregisterAndReturnError()
            }
        };
        match r {
            Ok(()) => Ok(()),
            Err(_) if enabled() == on => Ok(()),
            Err(e) => Err(format!(
                "Girişte başlatma ayarlanamadı: {}",
                e.localizedDescription()
            )),
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
    };

    pub const UNAVAILABLE: &str = "Girişte başlatma ayarlanamadı";
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "MultiGate VPN";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Kayda yazılacak komut: tırnaklı exe yolu.
    fn command() -> Option<Vec<u16>> {
        let exe = std::env::current_exe().ok()?;
        let mut v: Vec<u16> = "\"".encode_utf16().collect();
        v.extend(exe.as_os_str().encode_wide());
        v.extend("\"".encode_utf16());
        v.push(0);
        Some(v)
    }

    pub fn available() -> bool {
        command().is_some()
    }

    fn current() -> Option<Vec<u16>> {
        let key = wide(RUN_KEY);
        let name = wide(VALUE);
        let mut size = 0u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                PCWSTR(key.as_ptr()),
                PCWSTR(name.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                None,
                Some(&mut size),
            )
        };
        if rc.is_err() || size == 0 || size > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                PCWSTR(key.as_ptr()),
                PCWSTR(name.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        if rc.is_err() {
            return None;
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        buf.truncate(n);
        buf.push(0);
        Some(buf)
    }

    /// Kayıt var ve bu exe'yi gösteriyor mu (taşınmış eski bir kopyayı değil)?
    pub fn enabled() -> bool {
        let (Some(cur), Some(want)) = (current(), command()) else {
            return false;
        };
        String::from_utf16_lossy(&cur).to_lowercase()
            == String::from_utf16_lossy(&want).to_lowercase()
    }

    pub fn set(on: bool) -> Result<(), String> {
        let key = wide(RUN_KEY);
        let name = wide(VALUE);
        let rc = if on {
            let cmd = command().ok_or(UNAVAILABLE)?;
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    PCWSTR(key.as_ptr()),
                    PCWSTR(name.as_ptr()),
                    REG_SZ.0,
                    Some(cmd.as_ptr().cast()),
                    (cmd.len() * 2) as u32,
                )
            }
        } else {
            if current().is_none() {
                return Ok(());
            }
            unsafe {
                RegDeleteKeyValueW(
                    HKEY_CURRENT_USER,
                    PCWSTR(key.as_ptr()),
                    PCWSTR(name.as_ptr()),
                )
            }
        };
        if rc.is_ok() {
            Ok(())
        } else {
            Err(format!("{UNAVAILABLE} (kod {})", rc.0))
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    pub const UNAVAILABLE: &str = "Bu sistemde girişte başlatma desteklenmiyor";
    pub fn available() -> bool {
        false
    }
    pub fn enabled() -> bool {
        false
    }
    pub fn set(_: bool) -> Result<(), String> {
        Err(UNAVAILABLE.into())
    }
}

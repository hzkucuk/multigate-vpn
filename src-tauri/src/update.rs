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
/// Denetim yapılamadıysa (ağ yok, GitHub yanıt vermiyor) yeniden deneme.
const AFTER_ERROR: Duration = Duration::from_secs(15 * 60);

fn next_check(ok: bool) -> Duration {
    if ok {
        EVERY
    } else {
        AFTER_ERROR
    }
}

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
            let result = tauri::async_runtime::block_on(check(&handle));
            let wait = next_check(result.is_ok());
            if let Ok(Some(info)) = result {
                if before.as_ref() != Some(&info) {
                    let _ = handle.emit("update-available", &info);
                    on_found(&handle);
                }
            }
            std::thread::sleep(wait);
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
    check_payload(
        payload_version(&bytes),
        &update.version,
        &handle.package_info().version,
    )?;
    before_install();
    if let Err(e) = update.install(bytes) {
        on_fail();
        return Err(format!(
            "Güncelleme kurulamadı: {e}. Tüneller kurulumdan önce kapatıldı; yeniden bağlan."
        ));
    }
    handle.restart()
}

// ---------- paketin kendi sürümü ----------
//
// İmza (minisign) indirilen dosyayı kapsar, `latest.json`'daki sürüm
// numarasını kapsamaz. `latest.json`'ı değiştirebilen biri eski ama geçerli
// imzalı bir sürümü yüksek bir numarayla sunabilirdi. Bu yüzden kurulumdan
// önce sürüm, imzalı paketin içinden okunur: bildirilen sürümle aynı ve
// kurulu sürümden yüksek olmalı. Okunamazsa kurulmaz.

/// Sürüm denetimi. Hata metni kullanıcıya gösterilir; tünellere henüz
/// dokunulmamıştır.
fn check_payload(
    inside: Option<String>,
    announced: &str,
    current: &semver::Version,
) -> Result<(), String> {
    let refuse = |why: String| Err(format!("Güncelleme kurulmadı: {why}. Tüneller açık kaldı."));
    let Some(inside) = inside else {
        return refuse("indirilen paketin sürümü okunamadı".into());
    };
    let (Ok(v), Ok(a)) = (
        semver::Version::parse(inside.trim()),
        semver::Version::parse(announced.trim()),
    ) else {
        return refuse(format!("sürüm numarası geçersiz ({inside} / {announced})"));
    };
    if v != a {
        return refuse(format!(
            "paketin içindeki sürüm ({v}) duyurulan sürümle ({a}) aynı değil"
        ));
    }
    if v <= *current {
        return refuse(format!(
            "paket ({v}) kurulu sürümden ({current}) yeni değil"
        ));
    }
    Ok(())
}

/// macOS: güncelleme `<ad>.app` klasörünün tar.gz arşivi. Sürüm,
/// `<ad>.app/Contents/Info.plist` içindeki `CFBundleShortVersionString`.
#[cfg(target_os = "macos")]
fn payload_version(bytes: &[u8]) -> Option<String> {
    use std::io::Read;
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut found = None;
    for entry in ar.entries().ok()? {
        let mut entry = entry.ok()?;
        let path = entry.path().ok()?.into_owned();
        let parts: Vec<_> = path.components().collect();
        let is_plist = parts.len() == 3
            && parts[0].as_os_str().to_string_lossy().ends_with(".app")
            && parts[1].as_os_str() == "Contents"
            && parts[2].as_os_str() == "Info.plist";
        if !is_plist {
            continue;
        }
        if found.is_some() || entry.size() > 1 << 20 {
            return None; // ikinci bir Info.plist ya da olağandışı boyut
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).ok()?;
        found = Some(plist_version(&buf)?);
    }
    found
}

#[cfg(any(target_os = "macos", test))]
fn plist_version(buf: &[u8]) -> Option<String> {
    plist::Value::from_reader(std::io::Cursor::new(buf))
        .ok()?
        .as_dictionary()?
        .get("CFBundleShortVersionString")?
        .as_string()
        .map(str::to_string)
}

/// Windows: güncelleme NSIS kurulum dosyası. Sürüm, dosyanın sürüm
/// kaynağındaki `ProductVersion` dizesi (UTF-16LE). Uygulamanın kendisi
/// kurulum dosyasında sıkıştırılmış durur; düz metinde yalnız kurulum
/// dosyasının kaynağı görünür. Birden çok değer bulunur ve farklıysa okunmuş
/// sayılmaz.
#[cfg(any(windows, test))]
fn pe_product_version(bytes: &[u8]) -> Option<String> {
    let key: Vec<u8> = "ProductVersion\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut found: Option<String> = None;
    let mut at = 0;
    while let Some(i) = bytes[at..].windows(key.len()).position(|w| w == key) {
        let start = at + i + key.len();
        at = start;
        // Anahtardan sonra 32 bitlik hizalama dolgusu (sıfırlar), sonra değer.
        let units: Vec<u16> = bytes[start..]
            .as_chunks::<2>()
            .0
            .iter()
            .take(64)
            .map(|c| u16::from_le_bytes(*c))
            .skip_while(|u| *u == 0)
            .take_while(|u| *u != 0)
            .collect();
        let v = String::from_utf16(&units).ok()?;
        if v.is_empty() || v.len() > 32 {
            continue;
        }
        match &found {
            Some(f) if *f != v => return None,
            _ => found = Some(v),
        }
    }
    found
}

#[cfg(windows)]
fn payload_version(bytes: &[u8]) -> Option<String> {
    pe_product_version(bytes)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn payload_version(_bytes: &[u8]) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    #[test]
    fn failed_check_is_retried_soon() {
        assert_eq!(next_check(true), EVERY);
        assert!(next_check(false) <= Duration::from_secs(30 * 60));
    }

    #[test]
    fn payload_must_match_and_be_newer() {
        assert!(check_payload(Some("0.9.0".into()), "0.9.0", &v("0.8.1")).is_ok());
        // Eski imzalı paket yüksek numarayla duyurulmuş.
        let e = check_payload(Some("0.7.0".into()), "0.9.0", &v("0.8.1")).unwrap_err();
        assert!(
            e.contains("0.7.0") && e.contains("Tüneller açık kaldı"),
            "{e}"
        );
        // Duyuru da paket de eski.
        assert!(check_payload(Some("0.8.0".into()), "0.8.0", &v("0.8.1")).is_err());
        assert!(check_payload(Some("0.8.1".into()), "0.8.1", &v("0.8.1")).is_err());
        assert!(check_payload(None, "0.9.0", &v("0.8.1")).is_err());
        assert!(check_payload(Some("dokuz".into()), "0.9.0", &v("0.8.1")).is_err());
        // 0.10.0 > 0.9.0: metin değil sürüm karşılaştırması.
        assert!(check_payload(Some("0.10.0".into()), "0.10.0", &v("0.9.0")).is_ok());
    }

    #[test]
    fn plist_short_version() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleShortVersionString</key><string>0.9.0</string>
<key>CFBundleVersion</key><string>0.9.0</string>
</dict></plist>"#;
        assert_eq!(plist_version(xml).as_deref(), Some("0.9.0"));
        assert_eq!(plist_version(b"<plist><dict></dict></plist>"), None);
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn pe_version_string() {
        // Gerçek bir NSIS kurulum dosyasındaki dizilim: anahtar, NUL,
        // hizalama dolgusu, değer, NUL.
        let mut b = vec![0x4d, 0x5a, 0, 0];
        b.extend(utf16("FileVersion\0\0"));
        b.extend(utf16("0.9.0\0"));
        b.extend(utf16("ProductVersion\0\0"));
        b.extend(utf16("0.9.0\0"));
        b.extend(utf16("\u{44}\0\0VarFileInfo\0"));
        assert_eq!(pe_product_version(&b).as_deref(), Some("0.9.0"));
        assert_eq!(pe_product_version(b"MZ no resources"), None);
        // İki farklı değer: güvenilmez.
        let mut c = b.clone();
        c.extend(utf16("ProductVersion\0"));
        c.extend(utf16("0.7.0\0"));
        assert_eq!(pe_product_version(&c), None);
    }
}

/// Yayımlanmış bir güncelleme dosyasıyla:
/// `MG_UPDATE_FILE=<dosya> MG_UPDATE_VERSION=<sürüm> cargo test -p multigate-vpn -- --ignored real_update_file`
#[cfg(test)]
#[test]
#[ignore]
fn real_update_file() {
    let bytes = std::fs::read(std::env::var("MG_UPDATE_FILE").unwrap()).unwrap();
    let want = std::env::var("MG_UPDATE_VERSION").unwrap();
    let got = if bytes.starts_with(b"MZ") {
        pe_product_version(&bytes)
    } else {
        #[cfg(target_os = "macos")]
        {
            payload_version(&bytes)
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    };
    assert_eq!(got.as_deref(), Some(want.as_str()));
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn tarball_version() {
    // Gerçek bir güncelleme arşivi gibi: klasör, Info.plist ve ikili.
    let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>0.9.0</string></dict></plist>"#;
    let mut tb = tar::Builder::new(Vec::new());
    let add = |tb: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tb.append_data(&mut h, path, data).unwrap();
    };
    add(&mut tb, "Example VPN.app/Contents/Info.plist", plist);
    add(&mut tb, "Example VPN.app/Contents/MacOS/app", b"bin");
    // Daha derindeki bir Info.plist (ör. gömülü bir paket) sayılmaz.
    add(
        &mut tb,
        "Example VPN.app/Contents/Frameworks/X.framework/Info.plist",
        b"<plist><dict><key>CFBundleShortVersionString</key><string>1.0</string></dict></plist>",
    );
    let tar = tb.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &tar).unwrap();
    let bytes = gz.finish().unwrap();
    assert_eq!(payload_version(&bytes).as_deref(), Some("0.9.0"));
    assert_eq!(payload_version(b"not a gzip"), None);
}

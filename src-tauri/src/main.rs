// MultiGate VPN: birden çok VPN'e aynı anda bağlanan menü çubuğu (Windows'ta bildirim alanı) uygulaması.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod badge;
#[cfg(not(windows))]
mod dnsprobe;
#[cfg(target_os = "macos")]
mod helper;
mod instance;
/// OpenVPN yapılandırma süzgeci: root yardımcısıyla aynı dosya, kaydederken
/// kullanıcıya aynı hatayı erken göstermek için.
#[path = "../../helper/src/ovpn.rs"]
mod ovpn;
mod ovpn_win;
mod profiles;
mod ras;
mod resume;
mod routes;
#[cfg(target_os = "macos")]
mod service;
mod update;
mod vpn;

use profiles::{Profile, Store};
use serde::Serialize;
#[cfg(not(windows))]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager as _, State as TState, WindowEvent};
use vpn::{ConnInfo, Manager, ResolveError, State};

const TRAY_ID: &str = "multigate-vpn";
// macOS: tek renkli şablon (menü çubuğu rengini sistem verir).
#[cfg(not(windows))]
const TRAY_IDLE: &[u8] = include_bytes!("../icons/tray.png");
#[cfg(not(windows))]
const TRAY_ON: &[u8] = include_bytes!("../icons/tray-on.png");
// Windows: renkli simge; gri = bağlantı yok, mavi = bağlı (tools/icons-win.swift).
#[cfg(windows)]
const TRAY_IDLE: &[u8] = include_bytes!("../icons/tray-win.png");
#[cfg(windows)]
const TRAY_ON: &[u8] = include_bytes!("../icons/tray-win-on.png");

struct App {
    store: Mutex<Store>,
    mgr: Arc<Manager>,
}

#[derive(Serialize)]
struct ProfileView {
    profile: Profile,
    has_password: bool,
    conn: ConnInfo,
}

#[derive(Serialize)]
struct SetupStatus {
    openfortivpn: bool,
    openconnect: bool,
    wireguard: bool,
    strongswan: bool,
    openvpn: bool,
    /// Windows'ta OpenVPN: "ok" | "missing" | "outdated" | "unauthorized";
    /// macOS'ta boş.
    ovpn: &'static str,
    helper: &'static str, // "ok" | "missing" | "outdated"
    /// "macos" | "windows": arayüz desteklenen türleri buna göre gösterir.
    platform: &'static str,
}

fn refresh_names(app: &App) {
    let (names, lan) = {
        let store = app.store.lock().unwrap();
        (
            store
                .profiles
                .iter()
                .map(|p| (p.id.clone(), p.name.clone()))
                .collect(),
            store
                .profiles
                .iter()
                .filter(|p| p.lan_overlap)
                .map(|p| p.id.clone())
                .collect(),
        )
    };
    app.mgr.set_names(names);
    app.mgr.set_lan_overlap(lan);
}

// ---------- komutlar ----------
//
// Bütün komutlar async: Tauri async olmayan komutları ana iş parçacığında
// çalıştırır. Anahtar Zinciri izin sorusu, sudo ya da yönetici parolası
// beklerken ana iş parçacığı kilitlenir ve pencere siyah kalır.

#[tauri::command]
async fn list_profiles(app: TState<'_, App>) -> Result<Vec<ProfileView>, String> {
    let store = app.store.lock().unwrap();
    Ok(store
        .profiles
        .iter()
        .map(|p| ProfileView {
            profile: p.clone(),
            has_password: store.has_secret(&p.id),
            conn: app.mgr.info(&p.id),
        })
        .collect())
}

#[tauri::command]
async fn save_profile(
    app: TState<'_, App>,
    handle: AppHandle,
    profile: Profile,
    password: Option<String>,
    psk: Option<String>,
    config: Option<String>,
) -> Result<Profile, String> {
    let mut profile = profile;
    let config = config.filter(|c| !c.trim().is_empty());
    // Önceki tür gizli bilgiyi başka biçimde saklıyorsa eski kayıt yeni türe
    // göre okunmaz (ör. IPsec'in "PSK\nparola"sı OpenVPN yapılandırması sanılmasın).
    let kind_changed = app
        .store
        .lock()
        .unwrap()
        .get(&profile.id)
        .is_some_and(|old| !profiles::same_secret_format(old.kind, profile.kind));
    if profile.kind == profiles::Kind::Openvpn {
        // Kimlik doğrulama gereksinimi ve gösterilen sunucu yapılandırmadan
        // çıkarılır; yapılandırma değişmiyorsa kayıtlı profildeki kalır.
        if let Some(conf) = config.as_deref() {
            let s = profiles::check_openvpn(conf)?;
            profile.host = s.remote;
            profile.ovpn_user_auth = s.needs_auth;
        } else if kind_changed {
            return Err(
                "Tür OpenVPN'e değişti: OpenVPN yapılandırmasını yapıştır ya da .ovpn dosyasından al"
                    .into(),
            );
        } else if let Some(old) = app.store.lock().unwrap().get(&profile.id) {
            profile.host = old.host.clone();
            profile.ovpn_user_auth = old.ovpn_user_auth;
        } else {
            profile.host = "OpenVPN".into();
            profile.ovpn_user_auth = false;
        }
    }
    // OpenVPN'de yapılandırma, plan_secret'e PSK'nın yerinde gider.
    let psk = if profile.kind == profiles::Kind::Openvpn {
        config
    } else {
        psk
    };
    if profile.kind == profiles::Kind::Wireguard {
        if let Some(conf) = password.as_deref().filter(|c| !c.trim().is_empty()) {
            // Gizli bilgiyi kaydetmeden önce denetle; listede uç noktayı göster.
            profiles::check_wireguard(conf)?;
            profile.host = profiles::wireguard_endpoint(conf).unwrap_or_else(|| "WireGuard".into());
        } else if profile.host.is_empty() {
            profile.host = "WireGuard".into();
        }
    }
    // Gizli bilgi kararı, kaydedilecek (normalize edilmiş) hâle göre ve
    // profil yazılmadan önce verilir: hata varsa hiçbir şey değişmez.
    profiles::prepare(&mut profile)?;
    let before = app.store.lock().unwrap().get(&profile.id).cloned();
    let was_prompting = before.as_ref().is_some_and(|old| old.needs_prompt());
    let id = profile.id.clone();
    let mut unreadable = None;
    let action = profiles::plan_secret(
        &profile,
        password.as_deref(),
        psk.as_deref(),
        was_prompting,
        kind_changed,
        || {
            if id.is_empty() {
                return None;
            }
            profiles::get_secret(&id).unwrap_or_else(|e| {
                unreadable = Some(e);
                None
            })
        },
    );
    // Okunamayan kayıt "yok" sayılıp üstüne yazılmaz.
    if let Some(e) = unreadable {
        return Err(e);
    }
    let action = action?;
    let saved = app.store.lock().unwrap().upsert(profile)?;
    match action {
        profiles::SecretAction::Keep => {}
        profiles::SecretAction::Store(sec) => {
            let stored = profiles::set_secret(saved.kind, &saved.id, &sec);
            let mut store = app.store.lock().unwrap();
            if let Err(e) = stored {
                // Profil gizli bilgisiz kalmasın; yeniden kaydedince ikinci
                // bir kopya da oluşmasın.
                return Err(match store.restore(&saved.id, before) {
                    Ok(()) => format!("Kaydedilmedi: {e}"),
                    Err(e2) => format!("Parola kaydedilemedi: {e}; profil geri alınamadı: {e2}"),
                });
            }
            store.mark_secret(&saved.id, true);
        }
        profiles::SecretAction::Delete => {
            let had = app.store.lock().unwrap().has_secret(&saved.id);
            if had {
                let _ = profiles::delete_secret(&saved.id);
                app.store.lock().unwrap().mark_secret(&saved.id, false);
            }
        }
    }
    refresh_names(&app);
    rebuild_tray(&handle);
    Ok(saved)
}

/// Profili kayıtlı parolası/yapılandırmasıyla kopyalar. Gizli bilgi arayüze
/// uğramaz: anahtar deposundan okunup kopyanın kaydına yazılır.
#[tauri::command]
async fn duplicate_profile(
    app: TState<'_, App>,
    handle: AppHandle,
    id: String,
) -> Result<Profile, String> {
    // Önce okunur: okunamıyorsa hiçbir şey değişmez.
    let has = app.store.lock().unwrap().has_secret(&id);
    let secret = if has {
        profiles::get_secret(&id)?
    } else {
        None
    };
    let copy = app.store.lock().unwrap().duplicate(&id)?;
    if let Some(sec) = secret {
        let stored = profiles::set_secret(copy.kind, &copy.id, &sec);
        let mut store = app.store.lock().unwrap();
        if let Err(e) = stored {
            return Err(match store.restore(&copy.id, None) {
                Ok(()) => format!("Kopyalanmadı: {e}"),
                Err(e2) => format!("Parola kopyalanamadı: {e}; kopya geri alınamadı: {e2}"),
            });
        }
        store.mark_secret(&copy.id, true);
    }
    refresh_names(&app);
    rebuild_tray(&handle);
    Ok(copy)
}

#[tauri::command]
async fn delete_profile(app: TState<'_, App>, handle: AppHandle, id: String) -> Result<(), String> {
    app.mgr.disconnect(&id);
    app.mgr.forget(&id);
    app.store.lock().unwrap().remove(&id)?;
    // Windows'taki VPN girdisi de silinir (bağlantı kesildikten sonra).
    #[cfg(windows)]
    {
        let id = id.clone();
        std::thread::spawn(move || ras::delete_entry(&id));
    }
    refresh_names(&app);
    rebuild_tray(&handle);
    Ok(())
}

/// Bağlanmak için profil ve gizli bilgi. Parola soruluyorsa `session`'daki
/// kullanıcı adı/parola kullanılır (IPsec'te PSK Anahtar Zinciri'nden);
/// sorulmuyorsa Anahtar Zinciri'ndeki kayıt.
fn resolve(
    app: &App,
    p: &Profile,
    session: Option<&vpn::Session>,
) -> Result<(Profile, String), String> {
    let mut p = p.clone();
    if !p.needs_prompt() {
        let Some(secret) = profiles::get_secret(&p.id)? else {
            app.store.lock().unwrap().mark_secret(&p.id, false);
            return Err("Bu profil için kayıtlı parola ya da yapılandırma yok".into());
        };
        check_ovpn_secret(&p, &secret)?;
        return Ok((p, secret));
    }
    let s = session.ok_or("Parola gerekli")?;
    if !profiles::valid_password(&s.password) {
        return Err("Parola boş olamaz; satır sonu ya da baş/son boşluk içeremez".into());
    }
    if p.ask_username {
        p.username = s.username.clone().unwrap_or_default();
        if p.username.is_empty() {
            return Err("Kullanıcı adı gerekli".into());
        }
        profiles::validate(&p)?;
    }
    let secret = if p.kind == profiles::Kind::Ipsec && p.gw_cert {
        profiles::cert_secret(&s.password)?
    } else if p.kind == profiles::Kind::Ipsec {
        let stored = profiles::get_secret(&p.id)?;
        let Some((psk, _)) = stored.as_deref().and_then(profiles::split_ipsec) else {
            app.store.lock().unwrap().mark_secret(&p.id, false);
            return Err("Ön paylaşımlı anahtar kayıtlı değil; ayarlardan girip kaydet".into());
        };
        profiles::ipsec_secret(psk, &s.password, false)?
    } else if p.kind == profiles::Kind::Openvpn {
        // Yapılandırma Anahtar Zinciri'nden, parola kullanıcıdan.
        let stored = profiles::get_secret(&p.id)?;
        let Some((_, conf)) = stored.as_deref().and_then(profiles::split_ovpn) else {
            app.store.lock().unwrap().mark_secret(&p.id, false);
            return Err(
                "OpenVPN yapılandırması kayıtlı değil; ayarlardan yapıştırıp kaydet".into(),
            );
        };
        profiles::ovpn_secret(&s.password, conf)?
    } else {
        s.password.clone()
    };
    check_ovpn_secret(&p, &secret)?;
    Ok((p, secret))
}

/// OpenVPN'de kayıtlı yapılandırma, yardımcıya gitmeden önce aynı süzgeçten
/// geçer: bozuk ya da başka türden kalmış bir kayıt bağlanmadan yakalanır.
/// Hata iletisi yapılandırmanın içeriğini yansıtmaz (bkz. ovpn.rs).
fn check_ovpn_secret(p: &Profile, secret: &str) -> Result<(), String> {
    if p.kind != profiles::Kind::Openvpn {
        return Ok(());
    }
    let (_, conf) = profiles::split_ovpn(secret)
        .ok_or("Kayıtlı OpenVPN bilgisi geçersiz; yapılandırmayı yeniden kaydet")?;
    profiles::check_openvpn(conf).map(|_| ())
}

#[tauri::command]
async fn connect(
    app: TState<'_, App>,
    id: String,
    otp: Option<String>,
    username: Option<String>,
    password: Option<String>,
) -> Result<(), String> {
    let p = app
        .store
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .ok_or("Profil bulunamadı")?;
    let session = p.needs_prompt().then(|| vpn::Session {
        username: username
            .map(|u| u.trim().to_string())
            .filter(|u| p.ask_username && !u.is_empty()),
        password: password.unwrap_or_default(),
    });
    let (prof, secret) = resolve(&app, &p, session.as_ref())?;
    app.mgr
        .connect(&prof, &secret, otp.as_deref(), session, false)
}

/// Windows'ta root yardımcısı yok: tüneli Windows'un IKEv2 istemcisi kurar.
#[cfg(windows)]
fn helper_state() -> &'static str {
    "ok"
}

/// Yardımcının durumu. Servis yolu (macOS 13+): "ok" | "service-off" |
/// "service-approval" | "service-broken" | "not-in-applications".
/// sudo yolu: "ok" | "missing" | "outdated".
#[cfg(not(windows))]
fn helper_state() -> &'static str {
    if helper::mode() == helper::Mode::Service {
        return service_state();
    }
    legacy_helper_state()
}

#[cfg(not(windows))]
fn service_state() -> &'static str {
    match service::status() {
        service::Status::Enabled => {
            // Kayıtlı ve izinli; launchd servisi gerçekten başlatabiliyor mu?
            match helper::output(&["version".into()]) {
                Ok((true, v)) if v.trim() == env!("HELPER_VERSION") => "ok",
                // Eski sürüm hâlâ çalışıyor (güncellemeden hemen sonra): boşta
                // kalınca çıkar, launchd yenisini başlatır.
                Ok((true, _)) => "ok",
                _ => "service-broken",
            }
        }
        service::Status::RequiresApproval => "service-approval",
        _ if !service::in_applications() => "not-in-applications",
        _ => "service-off",
    }
}

/// sudo ile kurulan yardımcının durumu: "ok" | "missing" | "outdated".
#[cfg(not(windows))]
fn legacy_helper_state() -> &'static str {
    match Command::new("/usr/bin/sudo")
        .args(["-n", vpn::HELPER, "version"])
        .output()
    {
        Ok(o) if o.status.success() => {
            // Sürüm aynı olsa da içerik farklıysa (aynı sürümle yeniden derlenmiş
            // yardımcı) güncelleme gerekir: kurulu kopyanın özeti, pakete giren
            // yardımcının derleme anında gömülen özetiyle karşılaştırılır.
            let sha = env!("HELPER_SHA256");
            let same_bits = sha.is_empty()
                || Command::new("/sbin/sha256")
                    .args(["-q", vpn::HELPER])
                    .output()
                    .is_ok_and(|h| String::from_utf8_lossy(&h.stdout).trim() == sha);
            if String::from_utf8_lossy(&o.stdout).trim() == env!("HELPER_VERSION") && same_bits {
                "ok"
            } else {
                "outdated"
            }
        }
        _ => "missing",
    }
}

/// Yeniden bağlanmadan hemen önce: profil hâlâ var ve izin veriyor mu,
/// yardımcı hazır mı, kimlik bilgisi elde mi?
fn reconnect_secret(
    app: &App,
    id: &str,
    session: Option<&vpn::Session>,
) -> Result<(Profile, String), ResolveError> {
    let stop = |why: &str| Err(ResolveError::Stop(why.into()));
    let Some(p) = app.store.lock().unwrap().get(id).cloned() else {
        return stop("profil silinmiş");
    };
    if !p.auto_reconnect {
        return stop("profilde yeniden bağlanma kapalı");
    }
    if p.ask_otp {
        return stop("doğrulama kodu gerekiyor");
    }
    match helper_state() {
        "ok" => {}
        // Kayıtlı ve izinli ama şu an yanıt vermiyor: geçici olabilir.
        "service-broken" => {
            return Err(ResolveError::Later("VPN yardımcısı yanıt vermiyor".into()))
        }
        _ => return stop("yardımcı kurulu değil ya da güncel değil"),
    }
    if p.needs_prompt() && session.is_none() {
        return stop("parola bellekte yok, yeniden girilmeli");
    }
    // Anahtar Zinciri okunamıyorsa da durulur: her denemede izin sorusu
    // açılmasın.
    resolve(app, &p, session).map_err(ResolveError::Stop)
}

/// Açılışta bağlanması istenen profilleri ve güncellemeden önce açık olanları
/// (`resumed`) bağlar. Parolası sorulan, doğrulama kodu isteyen ya da gizli
/// bilgisi kayıtlı olmayanlar atlanır; bunlardan biri güncellemeden önce
/// açıksa pencere o profilde açılır.
fn connect_on_launch(handle: &AppHandle, resumed: &[String]) {
    let app = handle.state::<App>();
    let wanted: Vec<Profile> = app
        .store
        .lock()
        .unwrap()
        .profiles
        .iter()
        .filter(|p| p.connect_on_launch || resumed.contains(&p.id))
        .cloned()
        .collect();
    if wanted.is_empty() {
        return;
    }
    let mut helper = helper_state();
    // Güncellemeden hemen sonra yardımcı servisi yeniden başlıyor olabilir.
    for _ in 0..15 {
        if resumed.is_empty() || helper != "service-broken" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        helper = helper_state();
    }
    let helper_ok = helper == "ok";
    let mut ask: Option<String> = None;
    for p in wanted {
        let was_open = resumed.contains(&p.id);
        let tag = if was_open {
            "[güncelleme sonrası bağlan]"
        } else {
            "[açılışta bağlan]"
        };
        let skip = |why: &str| app.mgr.note(&p.id, &format!("{tag} atlandı: {why}"));
        if matches!(
            app.mgr.info(&p.id).state,
            State::Connected | State::Connecting | State::Disconnecting
        ) {
            continue;
        }
        if !helper_ok {
            skip("yardımcı kurulu değil ya da güncel değil");
            continue;
        }
        if p.ask_otp {
            skip("doğrulama kodu gerekiyor");
            if was_open {
                ask.get_or_insert(p.id);
            }
            continue;
        }
        if p.needs_prompt() {
            skip("parola (ya da kullanıcı adı) her bağlantıda soruluyor");
            if was_open {
                ask.get_or_insert(p.id);
            }
            continue;
        }
        if !app.store.lock().unwrap().has_secret(&p.id) {
            skip("parola ya da yapılandırma kayıtlı değil");
            continue;
        }
        match resolve(&app, &p, None) {
            Ok((prof, secret)) => {
                app.mgr.note(&p.id, &format!("{tag} bağlanılıyor"));
                if let Err(e) = app.mgr.connect(&prof, &secret, None, None, true) {
                    app.mgr.note(&p.id, &format!("{tag} başarısız: {e}"));
                }
            }
            Err(e) => skip(&e),
        }
    }
    if let Some(id) = ask {
        // Arayüz yeni açılıyor; profili seçen olayı dinlemeye başlasın.
        std::thread::sleep(std::time::Duration::from_secs(2));
        show_window(handle, Some(&id));
    }
}

#[tauri::command]
async fn disconnect(app: TState<'_, App>, id: String) -> Result<(), String> {
    app.mgr.disconnect(&id);
    Ok(())
}

#[tauri::command]
async fn get_log(app: TState<'_, App>, id: String) -> Result<Vec<String>, String> {
    Ok(app.mgr.log(&id))
}

#[tauri::command]
async fn trust_cert(app: TState<'_, App>, id: String, digest: String) -> Result<(), String> {
    // Fortinet özetleri küçük harfe çevrilir (normalize); OpenConnect pinleri
    // base64 olduğu için olduğu gibi kalır.
    {
        let mut store = app.store.lock().unwrap();
        let mut p = store.get(&id).cloned().ok_or("Profil bulunamadı")?;
        if !p.trusted_certs.contains(&digest) {
            p.trusted_certs.push(digest);
        }
        store.upsert(p)?;
    }
    app.mgr.clear_error(&id);
    Ok(())
}

#[tauri::command]
async fn import_forticlient(app: TState<'_, App>, handle: AppHandle) -> Result<usize, String> {
    let n = app.store.lock().unwrap().import_forticlient()?;
    refresh_names(&app);
    rebuild_tray(&handle);
    Ok(n)
}

#[cfg(windows)]
#[tauri::command]
async fn setup_status() -> Result<SetupStatus, String> {
    // IPsec IKEv2 Windows'un yerleşik istemcisiyle, OpenVPN kullanıcının
    // kurduğu OpenVPN'in Interactive Service'iyle.
    let ovpn = ovpn_win::setup_state();
    Ok(SetupStatus {
        openfortivpn: false,
        openconnect: false,
        wireguard: false,
        strongswan: true,
        openvpn: matches!(ovpn, "ok" | "unauthorized"),
        ovpn,
        helper: helper_state(),
        platform: "windows",
    })
}

#[cfg(not(windows))]
#[tauri::command]
async fn setup_status() -> Result<SetupStatus, String> {
    let has = |name: &str| {
        ["/opt/homebrew/bin", "/usr/local/bin"]
            .iter()
            .any(|d| std::path::Path::new(d).join(name).is_file())
    };
    let openfortivpn = has("openfortivpn");
    let openconnect = has("openconnect");
    let wireguard = has("wg-quick") && has("wireguard-go") && has("bash");
    let strongswan = [
        "/opt/homebrew/opt/strongswan/libexec/ipsec/charon",
        "/usr/local/opt/strongswan/libexec/ipsec/charon",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).is_file());
    // Yardımcının aradığı yerler (helper/src/main.rs, OVPN_DIRS).
    let openvpn = [
        "/opt/homebrew/sbin",
        "/usr/local/sbin",
        "/opt/homebrew/opt/openvpn/sbin",
        "/usr/local/opt/openvpn/sbin",
    ]
    .iter()
    .any(|d| std::path::Path::new(d).join("openvpn").is_file());
    let helper = helper_state();
    Ok(SetupStatus {
        openfortivpn,
        openconnect,
        wireguard,
        strongswan,
        openvpn,
        ovpn: "",
        helper,
        platform: "macos",
    })
}

/// Windows: onay metni için OpenVPN yöneticileri grubunun adı ve
/// kullanıcının hesap adı (`ETKİ ALANI\ad`, okunamazsa boş).
#[cfg(windows)]
#[tauri::command]
async fn ovpn_grant_info() -> Result<(String, String), String> {
    tauri::async_runtime::spawn_blocking(ovpn_win::grant_info)
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(not(windows))]
#[tauri::command]
async fn ovpn_grant_info() -> Result<(String, String), String> {
    Err("Yalnız Windows'ta gerekir".into())
}

/// Windows: kullanıcıyı bir kerelik UAC onayıyla OpenVPN yöneticileri
/// grubuna ekler (bkz. ovpn_win::authorize). Arayüz bunu, kalıcı üyeliği
/// anlatan metin ikinci kez onaylandıktan sonra çağırır.
#[cfg(windows)]
#[tauri::command]
async fn ovpn_authorize() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(ovpn_win::authorize)
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(not(windows))]
#[tauri::command]
async fn ovpn_authorize() -> Result<(), String> {
    Err("Yalnız Windows'ta gerekir".into())
}

/// Windows: OpenVPN'in resmî indirme sayfasını tarayıcıda açar.
#[cfg(windows)]
#[tauri::command]
async fn ovpn_download() -> Result<(), String> {
    ovpn_win::download()
}

#[cfg(not(windows))]
#[tauri::command]
async fn ovpn_download() -> Result<(), String> {
    Err("Yalnız Windows'ta gerekir".into())
}

/// Windows'ta kurulacak yardımcı yok.
#[cfg(windows)]
#[tauri::command]
async fn install_helper(_handle: AppHandle) -> Result<(), String> {
    Err("Windows'ta yardımcı gerekmez".into())
}

/// Yardımcıyı /usr/local/libexec'e kopyalar ve tek bir sudoers kuralı ekler.
/// macOS yönetici parolasını bir kez sorar.
/// Servis yolunda: kaydet ya da onar. sudo yolunda: 0.7.x'teki kurulum.
#[cfg(not(windows))]
#[tauri::command]
async fn install_helper(_handle: AppHandle) -> Result<(), String> {
    if helper::mode() == helper::Mode::Service {
        let st = if service_state() == "service-broken" {
            service::repair()?
        } else {
            service::register()?
        };
        if st == service::Status::RequiresApproval {
            service::open_settings();
        }
        return Ok(());
    }
    install_legacy_helper()
}

/// Sistem Ayarları → Giriş Öğeleri (yardımcıya izin vermek için).
#[tauri::command]
fn open_helper_settings() {
    #[cfg(target_os = "macos")]
    service::open_settings();
}

#[cfg(not(windows))]
fn install_legacy_helper() -> Result<(), String> {
    // Pakette uygulamanın yanında: Contents/MacOS/multigate-helper.
    let mut src = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("multigate-helper");
    // Geliştirme sırasında (cargo tauri dev) paket yok; yalnızca debug
    // derlemede çalışma dizinindeki yardımcıya düş.
    if cfg!(debug_assertions) && !src.is_file() {
        src = std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../target/release/multigate-helper"
        ));
    }
    if !src.is_file() {
        return Err("Yardımcı dosyası paketin içinde bulunamadı".into());
    }
    let src = src.to_string_lossy().to_string();
    let user = std::env::var("USER").unwrap_or_default();
    if src.contains(['\'', '"', '\\'])
        || user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err("Beklenmeyen dosya yolu ya da kullanıcı adı".into());
    }
    // Kopyalama ile parola istemi arasında paketteki dosya değiştirilmiş
    // olabilir: root'a ait kopyayı derleme anında gömülen özetle doğrula,
    // tutmazsa sudoers kuralını hiç yazma.
    let sha = env!("HELPER_SHA256");
    let verify = if sha.is_empty() {
        String::new()
    } else {
        // /sbin/sha256 derlenmiş bir araçtır; Perl betiği olan shasum,
        // devralınan PERL5OPT gibi değişkenlerle root olarak kod yükleyebilirdi.
        format!(
            "[ \"$(/sbin/sha256 -q {h})\" = '{sha}' ] || {{ /bin/rm -f {h}; echo 'yardımcı özeti tutmuyor' >&2; exit 1; }}; ",
            h = vpn::HELPER
        )
    };
    // Ortam temizlenir, her komut tam yoluyla çağrılır. Geçici sudoers dosyası
    // kullanıcının $TMPDIR'ında değil, yalnızca root'un yazabildiği /var/root'ta
    // oluşturulur: doğrulama ile kurulum arasında değiştirilemez.
    let script = format!(
        "set -e; unset PERL5OPT PERL5LIB PERL5DB TMPDIR; \
         export PATH=/usr/bin:/bin:/usr/sbin:/sbin; umask 022; \
         /bin/mkdir -p /usr/local/libexec; \
         /usr/bin/install -o root -g wheel -m 755 '{src}' {helper}; \
         {verify}\
         T=/private/var/root/.multigate-sudoers.$$; /bin/rm -f \"$T\"; \
         (umask 077; printf '%s ALL=(root) NOPASSWD: {helper}\\n' '{user}' > \"$T\"); \
         /usr/sbin/visudo -cf \"$T\" >/dev/null; \
         /usr/bin/install -o root -g wheel -m 440 \"$T\" /etc/sudoers.d/multigate-vpn; /bin/rm -f \"$T\"",
        helper = vpn::HELPER,
        verify = verify,
    );
    let apple = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"MultiGate VPN, VPN yardımcısını kurmak istiyor.\"",
        script.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &apple])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        if err.contains("-128") {
            Err("Kurulum iptal edildi".into())
        } else {
            Err(format!("Kurulum başarısız: {}", err.trim()))
        }
    }
}

#[tauri::command]
async fn check_update(handle: AppHandle) -> Result<Option<update::UpdateInfo>, String> {
    let found = update::check(&handle).await?;
    rebuild_tray(&handle);
    Ok(found)
}

/// Pencerede gösterilen sürümler: uygulama ve (macOS'ta) kurulu yardımcı.
#[tauri::command]
async fn about() -> (String, Option<String>) {
    let app = env!("CARGO_PKG_VERSION").to_string();
    #[cfg(not(windows))]
    let helper = helper::output(&["version".into()])
        .ok()
        .filter(|(ok, _)| *ok)
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty() && v.len() <= 32);
    #[cfg(windows)]
    let helper = None;
    (app, helper)
}

/// Açılışta profil dosyasıyla ilgili bir sorun olduysa metni.
#[tauri::command]
async fn load_problem(app: TState<'_, App>) -> Result<Option<String>, String> {
    Ok(app.store.lock().unwrap().load_problem.clone())
}

/// Arka plandaki denetimin bulduğu güncelleme (ağa çıkmaz).
#[tauri::command]
fn pending_update() -> Option<update::UpdateInfo> {
    update::pending()
}

/// Tünelleri düzgünce kapatır, güncellemeyi kurar ve yeniden başlar. Açık olan
/// profillere yeniden başlayınca yine bağlanılır (bkz. resume.rs).
/// Arayüz, açık tünel varsa önce kullanıcıya sorar.
#[tauri::command]
async fn install_update(handle: AppHandle, app: TState<'_, App>) -> Result<(), String> {
    let mgr = app.mgr.clone();
    let dir = handle.path().app_config_dir().map_err(|e| e.to_string())?;
    update::install(
        &handle,
        || {
            // Kesmeden önce: sonra hiçbiri açık görünmez.
            resume::save(&dir, app.mgr.active_ids());
            app.mgr.disconnect_all_blocking();
        },
        || {
            resume::clear(&dir);
            mgr.resume();
        },
    )
    .await
}

#[tauri::command]
async fn quit(handle: AppHandle, app: TState<'_, App>) -> Result<(), String> {
    app.mgr.disconnect_all_blocking();
    handle.exit(0);
    Ok(())
}

// ---------- menü çubuğu ----------

fn show_window(handle: &AppHandle, focus_id: Option<&str>) {
    if let Some(w) = handle.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        if let Some(id) = focus_id {
            let _ = handle.emit("focus-profile", id.to_string());
        }
    }
}

fn rebuild_tray(handle: &AppHandle) {
    // Menü çubuğu ve ana döngü (menu_tracking) yalnız ana iş parçacığından
    // okunur; komutlar ve arka plan işleri buraya oradan gelir.
    if MAIN_THREAD
        .get()
        .is_some_and(|t| *t != std::thread::current().id())
    {
        let h = handle.clone();
        let _ = handle.run_on_main_thread(move || rebuild_tray(&h));
        return;
    }
    let Some(app) = handle.try_state::<App>() else {
        return;
    };
    let Some(tray) = handle.tray_by_id(TRAY_ID) else {
        return;
    };
    // Menü açıkken menü çubuğu öğesine dokunmak (simge, başlık, ipucu) açık
    // menüyü kapatır: menü kapanınca yeniden denenir.
    if menu_tracking() {
        defer_rebuild(handle);
        return;
    }
    let profiles = app.store.lock().unwrap().profiles.clone();

    let build = || -> tauri::Result<Menu<tauri::Wry>> {
        let menu = Menu::new(handle)?;
        // Başlık: uygulamanın adı ve ne işe yaradığı; tıklayınca pencere açılır.
        menu.append(&MenuItem::with_id(
            handle,
            "header",
            concat!("MultiGate VPN ", env!("CARGO_PKG_VERSION")),
            true,
            None::<&str>,
        )?)?;
        menu.append(&MenuItem::with_id(
            handle,
            "about",
            "Birden çok VPN'e aynı anda bağlanır",
            false,
            None::<&str>,
        )?)?;
        menu.append(&PredefinedMenuItem::separator(handle)?)?;
        if profiles.is_empty() {
            menu.append(&MenuItem::with_id(
                handle,
                "noop",
                "Profil yok",
                false,
                None::<&str>,
            )?)?;
        }
        for p in &profiles {
            let info = app.mgr.info(&p.id);
            let suffix = match info.state {
                State::Connected => match &info.ip {
                    Some(ip) => format!("  —  {ip}"),
                    None => "  —  bağlı".into(),
                },
                State::Connecting if info.reconnect.is_some() => "  —  yeniden bağlanıyor…".into(),
                State::Connecting => "  —  bağlanıyor…".into(),
                State::Disconnecting => "  —  kesiliyor…".into(),
                State::Error => "  —  ⚠︎ hata".into(),
                State::Disconnected => String::new(),
            };
            let warn = if info.warnings.is_empty() {
                ""
            } else {
                "  ⚠︎"
            };
            let label = format!("{}{}{}", p.name, suffix, warn);
            let enabled = info.state != State::Disconnecting;
            let checked = info.state == State::Connected;
            menu.append(&CheckMenuItem::with_id(
                handle,
                format!("toggle:{}", p.id),
                label,
                enabled,
                checked,
                None::<&str>,
            )?)?;
        }
        menu.append(&PredefinedMenuItem::separator(handle)?)?;
        let any = !app.mgr.active_ids().is_empty();
        menu.append(&MenuItem::with_id(
            handle,
            "disconnect-all",
            "Tümünü kes",
            any,
            None::<&str>,
        )?)?;
        menu.append(&MenuItem::with_id(
            handle,
            "open",
            "Profilleri yönet…",
            true,
            Some("CmdOrCtrl+,"),
        )?)?;
        menu.append(&PredefinedMenuItem::separator(handle)?)?;
        match update::pending() {
            Some(u) => menu.append(&MenuItem::with_id(
                handle,
                "update",
                format!("Güncelleme var: {}…", u.version),
                true,
                None::<&str>,
            )?)?,
            None => menu.append(&MenuItem::with_id(
                handle,
                "check-update",
                "Güncellemeleri denetle",
                true,
                None::<&str>,
            )?)?,
        }
        if autostart::available() {
            menu.append(&CheckMenuItem::with_id(
                handle,
                "autostart",
                "Girişte başlat",
                true,
                autostart::enabled(),
                None::<&str>,
            )?)?;
        }
        menu.append(&PredefinedMenuItem::separator(handle)?)?;
        menu.append(&MenuItem::with_id(
            handle,
            "quit",
            "Çık (bağlantıları keser)",
            true,
            Some("CmdOrCtrl+Q"),
        )?)?;
        Ok(menu)
    };
    if let Ok(menu) = build() {
        let _ = tray.set_menu(Some(menu));
    }

    let up: Vec<_> = profiles
        .iter()
        .map(|p| app.mgr.info(&p.id))
        .filter(|i| i.state == State::Connected)
        .collect();
    let connected = up.len();
    let warn = up.iter().any(|i| !i.warnings.is_empty());
    let connecting = any_connecting(&app);
    TRAY_COUNT.store(connected, Ordering::SeqCst);
    TRAY_WARN.store(warn, Ordering::SeqCst);
    TRAY_CONNECTING.store(connecting, Ordering::SeqCst);
    if tray_animated() {
        set_tray_frame(&tray);
        start_animation(handle);
    } else if let Ok(img) = Image::from_bytes(TRAY_IDLE) {
        // Windows'ta şablon yok: renkli simge olduğu gibi kullanılır.
        let _ = tray.set_icon_templated(Some(img));
    }
    let _ = tray.set_title(None::<&str>);
    let tip = if connecting {
        "MultiGate VPN: bağlanıyor…".to_string()
    } else if connected == 0 {
        "MultiGate VPN: bağlantı yok".to_string()
    } else {
        format!("MultiGate VPN: {connected} bağlantı")
    };
    let _ = tray.set_tooltip(Some(tip));
}

/// Simge animasyonu çalışıyor mu; şu anki kare.
static ANIMATING: AtomicBool = AtomicBool::new(false);
static TRAY_FRAME: AtomicUsize = AtomicUsize::new(0);
const FRAME_STEP: std::time::Duration = std::time::Duration::from_millis(80);

/// Simgenin gösterdiği durum; yalnız `rebuild_tray` yazar. Animasyon her karede
/// profilleri yeniden sorgulamasın diye burada tutulur.
static TRAY_COUNT: AtomicUsize = AtomicUsize::new(0);
static TRAY_WARN: AtomicBool = AtomicBool::new(false);
static TRAY_CONNECTING: AtomicBool = AtomicBool::new(false);

fn tray_animated() -> bool {
    TRAY_CONNECTING.load(Ordering::SeqCst) || TRAY_COUNT.load(Ordering::SeqCst) > 0
}

/// macOS: bir menü açık mı (ana döngü menü izleme kipinde mi).
#[cfg(target_os = "macos")]
fn menu_tracking() -> bool {
    use objc2_foundation::NSRunLoop;
    NSRunLoop::mainRunLoop()
        .currentMode()
        .is_some_and(|m| m.to_string() == "NSEventTrackingRunLoopMode")
}

#[cfg(not(target_os = "macos"))]
fn menu_tracking() -> bool {
    false
}

/// Ana iş parçacığı (Tauri `setup` orada çalışır).
static MAIN_THREAD: std::sync::OnceLock<std::thread::ThreadId> = std::sync::OnceLock::new();

static REBUILD_PENDING: AtomicBool = AtomicBool::new(false);

/// Menü kapanana dek `rebuild_tray`'i kısa aralıklarla yeniden dener (tek iş).
fn defer_rebuild(handle: &AppHandle) {
    if REBUILD_PENDING.swap(true, Ordering::AcqRel) {
        return;
    }
    let h = handle.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(250));
        REBUILD_PENDING.store(false, Ordering::Release);
        let h2 = h.clone();
        let _ = h.run_on_main_thread(move || rebuild_tray(&h2));
    });
}

/// Gerçekten bağlanmaya çalışan profil var mı. Yeniden bağlanmadan önceki
/// bekleme sayılmaz: ağ geçidi uzun süre ulaşılamazsa simge durmadan dönüp
/// öteki tünellerin sayısını ve uyarısını gizlemesin.
fn any_connecting(app: &App) -> bool {
    app.mgr.active_ids().iter().any(|id| {
        let i = app.mgr.info(id);
        i.state == State::Connecting && !i.reconnect.as_ref().is_some_and(|r| r.next_at.is_some())
    })
}

/// Simgenin o anki karesi: bağlanırken dönen yay, bağlıyken yükselen ışık.
fn set_tray_frame(tray: &tauri::tray::TrayIcon) {
    let frame = TRAY_FRAME.load(Ordering::Relaxed);
    let mac = cfg!(not(windows));
    let img = if TRAY_CONNECTING.load(Ordering::SeqCst) {
        badge::spinner(TRAY_ON, frame, mac)
    } else {
        let count = TRAY_COUNT.load(Ordering::SeqCst);
        let warn = TRAY_WARN.load(Ordering::SeqCst);
        badge::connected(TRAY_ON, count, warn, frame, mac)
    };
    if let Some(img) = img {
        let _ = tray.set_icon(Some(img));
    }
}

/// Bağlanan ya da bağlı bir profil oldukça simgeyi canlandırır. Tek iş
/// parçacığı. Menü açıkken kare atlanır (bkz. `menu_tracking`).
fn start_animation(handle: &AppHandle) {
    if ANIMATING.swap(true, Ordering::SeqCst) {
        return;
    }
    let h = handle.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(FRAME_STEP);
        if !tray_animated() {
            ANIMATING.store(false, Ordering::SeqCst);
            // Tam bu sırada yeni bir bağlantı geldiyse işi bırakma.
            if tray_animated() && !ANIMATING.swap(true, Ordering::SeqCst) {
                continue;
            }
            return;
        }
        // Bağlanma bittiyse (ya da yeniden denemeyi bekliyorsa) durumu yenile.
        if TRAY_CONNECTING.load(Ordering::SeqCst)
            && !h.try_state::<App>().is_some_and(|app| any_connecting(&app))
        {
            let h2 = h.clone();
            let _ = h.run_on_main_thread(move || rebuild_tray(&h2));
            continue;
        }
        TRAY_FRAME.fetch_add(1, Ordering::Relaxed);
        let h2 = h.clone();
        let _ = h.run_on_main_thread(move || {
            // Kare sıradayken bağlantı kapanmış olabilir: boş simgeyi ezme.
            if menu_tracking() || !tray_animated() {
                return;
            }
            if let Some(tray) = h2.tray_by_id(TRAY_ID) {
                set_tray_frame(&tray);
            }
        });
    });
}

fn on_menu(handle: &AppHandle, id: &str) {
    let Some(app) = handle.try_state::<App>() else {
        return;
    };
    match id {
        "open" | "header" => show_window(handle, None),
        // Kurulum pencereden, onayla: açık tüneller kesilecek.
        "update" => {
            show_window(handle, None);
            if let Some(info) = update::pending() {
                let _ = handle.emit("update-available", info);
            }
        }
        // Elle denetim: sonuç pencerede gösterilir (bulundu, güncel ya da hata).
        "check-update" => {
            show_window(handle, None);
            let h = handle.clone();
            tauri::async_runtime::spawn(async move {
                let result = update::check(&h).await;
                rebuild_tray(&h);
                let _ = match result {
                    Ok(Some(info)) => h.emit("update-available", info),
                    Ok(None) => h.emit("update-none", env!("CARGO_PKG_VERSION")),
                    Err(e) => h.emit("update-error", e),
                };
            });
        }
        "autostart" => {
            if let Err(e) = autostart::set(!autostart::enabled()) {
                show_window(handle, None);
                let _ = handle.emit("notice", e);
            }
            // Onay işareti tıklamayla değişir; gerçek durumu göstersin.
            rebuild_tray(handle);
        }
        "disconnect-all" => {
            for id in app.mgr.active_ids() {
                app.mgr.disconnect(&id);
            }
        }
        // Tünellerin inmesi saniyeler sürebilir: ana iş parçacığını bekletme.
        "quit" => {
            let h = handle.clone();
            std::thread::spawn(move || {
                h.state::<App>().mgr.disconnect_all_blocking();
                h.exit(0);
            });
        }
        other => {
            let Some(pid) = other.strip_prefix("toggle:") else {
                return;
            };
            let info = app.mgr.info(pid);
            match info.state {
                State::Connected | State::Connecting => app.mgr.disconnect(pid),
                State::Disconnecting => {}
                State::Error | State::Disconnected => {
                    let (p, has) = {
                        let store = app.store.lock().unwrap();
                        (store.get(pid).cloned(), store.has_secret(pid))
                    };
                    let Some(p) = p else { return };
                    // Parola yoksa ya da her seferinde soruluyorsa, OTP
                    // gerekiyorsa ya da sertifika onayı bekliyorsa pencereyi aç.
                    if p.ask_otp || p.needs_prompt() || info.pending_cert.is_some() || !has {
                        show_window(handle, Some(pid));
                    } else {
                        // Anahtar Zinciri izin sorabilir: ana iş parçacığını bekletme.
                        let h = handle.clone();
                        std::thread::spawn(move || {
                            let app = h.state::<App>();
                            let ok = resolve(&app, &p, None)
                                .map(|(p, pw)| app.mgr.connect(&p, &pw, None, None, false).is_ok())
                                .unwrap_or(false);
                            if !ok {
                                show_window(&h, Some(&p.id));
                            }
                        });
                    }
                }
            }
        }
    }
    rebuild_tray(handle);
}

fn main() {
    // Windows: tünel alt süreci (bkz. ras.rs). Arayüz hiç açılmaz.
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().map(String::as_str) == Some("--ras-tunnel") {
            std::process::exit(ras::tunnel_main(&args[1..]));
        }
        // OpenVPN tünel alt süreci (bkz. ovpn_win.rs).
        if args.first().map(String::as_str) == Some("--ovpn-tunnel") {
            std::process::exit(ovpn_win::tunnel_main(&args[1..]));
        }
    }
    // İkinci örnek açılmaz: birincinin tünellerini kendi açılışında
    // "önceki oturumdan" sayıp çıkışta keserdi; macOS'ta menü çubuğunda
    // iki simge olurdu (ör. biri DMG'den, biri Programlar'dan açılınca).
    if !instance::first_instance() {
        return;
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            instance::serve(app.handle().clone());
            let _ = MAIN_THREAD.set(std::thread::current().id());
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            let dir = app.path().app_config_dir()?;
            let mut store = Store::load(&dir);
            if !store.exists() && store.load_problem.is_none() {
                // İlk açılış: FortiClient'taki SSL profillerini içeri al.
                let _ = store.import_forticlient();
                let _ = store.save();
            }
            // Girişte başlat: ilk açılışta bir kez açılır.
            autostart::init_default(&dir);
            let mgr = Manager::new();
            let known: Vec<(String, profiles::Kind)> = store
                .profiles
                .iter()
                .map(|p| (p.id.clone(), p.kind))
                .collect();
            app.manage(App {
                store: Mutex::new(store),
                mgr: mgr.clone(),
            });
            refresh_names(&app.state::<App>());

            let h = app.handle().clone();
            mgr.set_resolver(Arc::new(move |id, session| {
                reconnect_secret(&h.state::<App>(), id, session)
            }));

            let handle = app.handle().clone();
            mgr.set_notify(Arc::new(move || {
                let h = handle.clone();
                let h2 = handle.clone();
                let _ = handle.run_on_main_thread(move || rebuild_tray(&h));
                let _ = h2.emit("vpn-changed", ());
            }));

            TrayIconBuilder::with_id(TRAY_ID)
                .icon_templated(Image::from_bytes(TRAY_IDLE)?)
                .show_menu_on_left_click(true)
                .on_menu_event(|h, e| on_menu(h, e.id().as_ref()))
                .build(app)?;
            rebuild_tray(app.handle());

            mgr.watch();
            // GitHub'da yeni sürüm var mı (açılıştan 20 sn sonra, sonra 6 saatte bir).
            update::spawn_checker(app.handle().clone(), |h| {
                let h2 = h.clone();
                let _ = h.run_on_main_thread(move || rebuild_tray(&h2));
            });
            // Eski sürümden geçiş: hangi profillerin gizli bilgisi olduğunu bir
            // kez Anahtar Zinciri'nden öğren (izin sorusu açabilir), ana iş
            // parçacığının dışında.
            if app
                .state::<App>()
                .store
                .lock()
                .unwrap()
                .needs_secret_index()
            {
                let h = app.handle().clone();
                let ids: Vec<String> = known.iter().map(|(id, _)| id.clone()).collect();
                std::thread::spawn(move || {
                    let present = ids
                        .into_iter()
                        .filter(|id| profiles::keychain_has_secret(id))
                        .collect();
                    h.state::<App>()
                        .store
                        .lock()
                        .unwrap()
                        .set_secret_index(present);
                    let _ = h.emit("vpn-changed", ());
                });
            }
            let h = app.handle().clone();
            let resumed = resume::take(&dir);
            std::thread::spawn(move || {
                mgr.reconcile(&known);
                connect_on_launch(&h, &resumed);
            });
            Ok(())
        })
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                api.prevent_close();
                let _ = w.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            check_update,
            pending_update,
            load_problem,
            about,
            open_helper_settings,
            install_update,
            list_profiles,
            save_profile,
            duplicate_profile,
            delete_profile,
            connect,
            disconnect,
            get_log,
            trust_cert,
            import_forticlient,
            setup_status,
            install_helper,
            ovpn_authorize,
            ovpn_grant_info,
            ovpn_download,
            quit
        ])
        .build(tauri::generate_context!())
        .expect("MultiGate VPN başlatılamadı")
        .run(|handle, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = &event {
                // Pencere kapanınca uygulama kapanmasın; yalnızca "Çık" ile kapanır.
                if code.is_none() {
                    api.prevent_exit();
                }
            }
            let _ = handle;
        });
}

// MultiGate VPN: birden çok FortiGate SSL VPN'ine aynı anda bağlanan menü çubuğu uygulaması.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod badge;
mod profiles;
mod routes;
mod vpn;

use profiles::{Profile, Store};
use serde::Serialize;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager as _, State as TState, WindowEvent};
use vpn::{ConnInfo, Manager, State};

const TRAY_ID: &str = "multigate-vpn";
const TRAY_IDLE: &[u8] = include_bytes!("../icons/tray.png");
const TRAY_ON: &[u8] = include_bytes!("../icons/tray-on.png");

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
    helper: &'static str, // "ok" | "missing" | "outdated"
}

fn refresh_names(app: &App) {
    let names = app
        .store
        .lock()
        .unwrap()
        .profiles
        .iter()
        .map(|p| (p.id.clone(), p.name.clone()))
        .collect();
    app.mgr.set_names(names);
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
) -> Result<Profile, String> {
    let mut profile = profile;
    let mut secret = password.filter(|p| !p.trim().is_empty());
    if profile.kind == profiles::Kind::Ipsec {
        let psk = psk.filter(|p| !p.trim().is_empty());
        if secret.is_some() || psk.is_some() {
            // Biri boş bırakıldıysa Anahtar Zinciri'ndeki değeri koru.
            let old = if profile.id.is_empty() {
                None
            } else {
                profiles::get_secret(&profile.id)
            };
            let old = old.as_deref().and_then(profiles::split_ipsec);
            let psk = psk.as_deref().or(old.map(|o| o.0));
            let psk_only = profile.psk_only && profile.ike_version == 2;
            let pw = if psk_only {
                Some("")
            } else {
                secret
                    .as_deref()
                    .or(old.map(|o| o.1))
                    .filter(|p| !p.is_empty())
            };
            let (Some(psk), Some(pw)) = (psk, pw) else {
                return Err(if psk_only {
                    "IPsec için ön paylaşımlı anahtar gerekli".into()
                } else {
                    "IPsec için ön paylaşımlı anahtar ve parola birlikte gerekli".into()
                });
            };
            secret = Some(profiles::ipsec_secret(psk, pw, psk_only)?);
        }
    }
    if profile.kind == profiles::Kind::Wireguard {
        if let Some(conf) = &secret {
            // Gizli bilgiyi kaydetmeden önce denetle; listede uç noktayı göster.
            profiles::check_wireguard(conf)?;
            profile.host = profiles::wireguard_endpoint(conf).unwrap_or_else(|| "WireGuard".into());
        } else if profile.host.is_empty() {
            profile.host = "WireGuard".into();
        }
    }
    let saved = app.store.lock().unwrap().upsert(profile)?;
    if let Some(sec) = secret {
        profiles::set_secret(saved.kind, &saved.id, &sec)?;
        app.store.lock().unwrap().mark_secret(&saved.id, true);
    }
    refresh_names(&app);
    rebuild_tray(&handle);
    Ok(saved)
}

#[tauri::command]
async fn delete_profile(app: TState<'_, App>, handle: AppHandle, id: String) -> Result<(), String> {
    app.mgr.disconnect(&id);
    app.store.lock().unwrap().remove(&id)?;
    refresh_names(&app);
    rebuild_tray(&handle);
    Ok(())
}

#[tauri::command]
async fn connect(app: TState<'_, App>, id: String, otp: Option<String>) -> Result<(), String> {
    let p = app
        .store
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .ok_or("Profil bulunamadı")?;
    let Some(pw) = profiles::get_secret(&id) else {
        app.store.lock().unwrap().mark_secret(&id, false);
        return Err("Bu profil için kayıtlı parola ya da yapılandırma yok".into());
    };
    app.mgr.connect(&p, &pw, otp.as_deref())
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
    let helper = match Command::new("/usr/bin/sudo")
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
            if String::from_utf8_lossy(&o.stdout).trim() == env!("CARGO_PKG_VERSION") && same_bits {
                "ok"
            } else {
                "outdated"
            }
        }
        _ => "missing",
    };
    Ok(SetupStatus {
        openfortivpn,
        openconnect,
        wireguard,
        strongswan,
        helper,
    })
}

/// Yardımcıyı /usr/local/libexec'e kopyalar ve tek bir sudoers kuralı ekler.
/// macOS yönetici parolasını bir kez sorar.
#[tauri::command]
async fn install_helper(handle: AppHandle) -> Result<(), String> {
    let mut src = handle
        .path()
        .resource_dir()
        .map_err(|e| e.to_string())?
        .join("multigate-helper");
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
    let Some(app) = handle.try_state::<App>() else {
        return;
    };
    let Some(tray) = handle.tray_by_id(TRAY_ID) else {
        return;
    };
    let profiles = app.store.lock().unwrap().profiles.clone();

    let build = || -> tauri::Result<Menu<tauri::Wry>> {
        let menu = Menu::new(handle)?;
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
    let colored = (connected > 0).then(|| badge::render(TRAY_ON, connected, warn));
    match colored.flatten() {
        Some(img) => {
            let _ = tray.set_icon(Some(img));
        }
        None => {
            if let Ok(img) = Image::from_bytes(TRAY_IDLE) {
                let _ = tray.set_icon_templated(Some(img));
            }
        }
    }
    let _ = tray.set_title(None::<&str>);
    let tip = if connected == 0 {
        "MultiGate VPN: bağlantı yok".to_string()
    } else {
        format!("MultiGate VPN: {connected} bağlantı")
    };
    let _ = tray.set_tooltip(Some(tip));
}

fn on_menu(handle: &AppHandle, id: &str) {
    let Some(app) = handle.try_state::<App>() else {
        return;
    };
    match id {
        "open" => show_window(handle, None),
        "disconnect-all" => {
            for id in app.mgr.active_ids() {
                app.mgr.disconnect(&id);
            }
        }
        "quit" => {
            app.mgr.disconnect_all_blocking();
            handle.exit(0);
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
                    // Parola yoksa, OTP gerekiyorsa ya da sertifika onayı bekliyorsa pencereyi aç.
                    if p.ask_otp || info.pending_cert.is_some() || !has {
                        show_window(handle, Some(pid));
                    } else {
                        // Anahtar Zinciri izin sorabilir: ana iş parçacığını bekletme.
                        let h = handle.clone();
                        std::thread::spawn(move || {
                            let app = h.state::<App>();
                            let ok = profiles::get_secret(&p.id)
                                .map(|pw| app.mgr.connect(&p, &pw, None).is_ok())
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
    tauri::Builder::default()
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            let dir = app.path().app_config_dir()?;
            let mut store = Store::load(&dir);
            if !store.exists() {
                // İlk açılış: FortiClient'taki SSL profillerini içeri al.
                let _ = store.import_forticlient();
                let _ = store.save();
            }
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
            std::thread::spawn(move || mgr.reconcile(&known));
            Ok(())
        })
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                api.prevent_close();
                let _ = w.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            list_profiles,
            save_profile,
            delete_profile,
            connect,
            disconnect,
            get_log,
            trust_cert,
            import_forticlient,
            setup_status,
            install_helper,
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

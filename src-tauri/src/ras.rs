//! Windows: tüneli Windows'un yerleşik IKEv2 istemcisi (RAS) kurar.
//!
//! macOS'taki root yardımcısının yerine uygulama, her tünel için kendi
//! .exe'sini `--ras-tunnel` kipinde alt süreç olarak başlatır. Alt süreç
//! RAS girdisini yazar, pencere açmadan bağlanır, macOS yardımcısıyla aynı
//! `MULTIGATE-` satırlarını basar ve stdin'i kapanınca bağlantıyı keser:
//! uygulama nasıl kapanırsa kapansın tünel açık kalmaz. Yönetici yetkisi
//! gerekmez; girdiler kullanıcının kendi telefon defterine yazılır.
//!
//! Sahiplik: tünel süreci profil başına adlandırılmış bir mutex tutar.
//! Mutex'i yaşamayan bir `MultiGate-<id>` bağlantısı sahipsizdir (macOS'taki
//! `id_busy` kilidinin karşılığı) ve açık tünel sayılmaz.
//!
//! Saf mantık (kimlik, telefon defteri düzenleme, hata eşleme) her
//! platformda derlenir ve test edilir; RAS çağrıları yalnız Windows'ta.

#![cfg_attr(not(windows), allow(dead_code))]

/// RAS girdilerimizin ad öneki; Windows'un VPN ayarlarında böyle görünür.
pub const PREFIX: &str = "MultiGate-";

/// Profil kimliği: yardımcıdaki `valid_id` ile aynı kural.
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn entry_name(id: &str) -> String {
    format!("{PREFIX}{id}")
}

/// Girdi adından profil kimliği; bizim olmayan girdiler `None`.
pub fn id_of(entry: &str) -> Option<&str> {
    entry.strip_prefix(PREFIX).filter(|i| valid_id(i))
}

/// Sunucu: ana makine adı ya da IPv4. Seçenek gibi görünemez.
fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}

/// EAP kullanıcı adı ve parolası: RAS alanlarına (UNLEN/PWLEN 256) sığar,
/// kontrol karakteri içermez.
fn valid_cred(s: &str) -> bool {
    !s.is_empty() && s.chars().count() < 256 && !s.chars().any(char::is_control)
}

/// Dışarıdan gelen metni (RAS hata metni) tek satıra indirir; uygulama
/// sahte bir `MULTIGATE-` satırı göremez.
fn one_line(t: &str) -> String {
    let t: String = t
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t = t.trim();
    if t.starts_with("MULTIGATE-") {
        format!("ras: {t}")
    } else {
        t.to_string()
    }
}

/// RasDial hata kodu: (kimlik doğrulama hatası mı, açıklama).
/// 645 bir FortiGate'e yanlış EAP parolasıyla denendi; ötekiler Windows'un
/// RAS/IKE hata kodları belgesinden.
pub fn dial_error(code: u32) -> (bool, Option<&'static str>) {
    match code {
        645 | 691 => (true, Some("Kullanıcı adı ya da parola kabul edilmedi.")),
        868 => (false, Some("Sunucu adı çözülemedi: adresi kontrol et.")),
        809 => (
            false,
            Some("Ağ geçidi yanıt vermiyor: adres yanlış olabilir ya da UDP 500/4500 engelleniyor."),
        ),
        13801 => (
            false,
            Some(
                "Ağ geçidinin sertifikası kabul edilmedi: güvenilir bir CA'dan olmalı ve adı sunucu adresiyle eşleşmeli.",
            ),
        ),
        13868 => (
            false,
            Some(
                "Şifreleme önerileri eşleşmedi: FortiGate'te IKEv2 için AES-GCM 128, SHA-256, DH 14 ve PFS 14 olmalı.",
            ),
        ),
        _ => (false, None),
    }
}

/// Telefon defterinde yalnızca `[entry]` bölümündeki anahtarları değiştirir
/// ya da ekler; öbür girdilere dokunmaz. Bölüm yoksa `None`.
pub fn pbk_patch(text: &str, entry: &str, kv: &[(&str, &str)]) -> Option<String> {
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let header = format!("[{entry}]");
    let mut out: Vec<String> = Vec::new();
    let mut in_sec = false;
    let mut found = false;
    let mut done = vec![false; kv.len()];
    let flush = |out: &mut Vec<String>, done: &mut Vec<bool>| {
        // Bölümün sonundaki boş satırlardan önce ekle.
        let mut tail = Vec::new();
        while out.last().is_some_and(|l| l.trim().is_empty()) {
            tail.push(out.pop().unwrap_or_default());
        }
        for (i, (k, v)) in kv.iter().enumerate() {
            if !done[i] {
                out.push(format!("{k}={v}"));
                done[i] = true;
            }
        }
        out.extend(tail.into_iter().rev());
    };
    for line in text.split(nl) {
        if line.starts_with('[') {
            if in_sec {
                flush(&mut out, &mut done);
            }
            in_sec = line.trim_end() == header;
            found |= in_sec;
        } else if in_sec {
            if let Some((k, _)) = line.split_once('=') {
                if let Some(i) = kv.iter().position(|(kk, _)| *kk == k) {
                    out.push(format!("{k}={}", kv[i].1));
                    done[i] = true;
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }
    if !found {
        return None;
    }
    if in_sec {
        flush(&mut out, &mut done);
    }
    Some(out.join(nl))
}

/// Girdiye yazılan, RAS API'sinde karşılığı olmayan ayarlar.
const PBK_SETTINGS: &[(&str, &str)] = &[
    // Ağ geçidinin traffic selector'ları rota olur (split tünel).
    ("PlumbIKEv2TSAsRoutes", "1"),
    ("DisableClassBasedDefaultRoute", "1"),
    ("IpPrioritizeRemote", "0"),
    ("Ipv6PrioritizeRemote", "0"),
    // Set-VpnConnectionIPsecConfiguration karşılığı: SHA256, GCMAES128
    // (IKE ve ESP), DH Group14, PFS2048. FORTIGATE.md'deki şablonla aynı.
    ("NumCustomPolicy", "1"),
    (
        "CustomIPSecPolicies",
        "020000000500000003000000060000000300000003000000",
    ),
];

#[cfg(windows)]
pub use win::{
    delete_entry, hangup, hangup_if_unowned, reap_orphans, single_instance, status, tunnel_command,
    tunnel_main,
};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::profiles::{Kind, Profile};
    use std::io::BufRead;
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0,
    };
    use windows::Win32::NetworkManagement::Rras::*;
    use windows::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenMutexW, ReleaseMutex, WaitForSingleObject,
        SYNCHRONIZATION_SYNCHRONIZE,
    };

    const ERROR_BUFFER_TOO_SMALL: u32 = 603;
    const ERROR_INVALID_HANDLE: u32 = 6;

    /// Kullanıcı tüneli kesiyor: kopma bildirimi "beklenmedik" sayılmaz.
    static STOPPING: AtomicBool = AtomicBool::new(false);

    macro_rules! say {
        ($($t:tt)*) => {{
            use std::io::Write;
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, $($t)*);
            let _ = o.flush();
        }};
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Metni sabit boyutlu UTF-16 alana yazar; ara kopya bırakmaz (parola).
    fn put(dst: &mut [u16], s: &str) -> Result<(), String> {
        let mut n = 0;
        for c in s.encode_utf16() {
            if n + 1 >= dst.len() {
                dst.fill(0);
                return Err("çok uzun".into());
            }
            dst[n] = c;
            n += 1;
        }
        dst[n] = 0;
        Ok(())
    }

    fn text(src: &[u16]) -> String {
        let n = src.iter().position(|&c| c == 0).unwrap_or(src.len());
        String::from_utf16_lossy(&src[..n])
    }

    fn ras_err(code: u32) -> String {
        let mut buf = [0u16; 512];
        if unsafe { RasGetErrorStringW(code, &mut buf) } == 0 {
            format!("{} ({code})", one_line(&text(&buf)))
        } else {
            format!("hata {code}")
        }
    }

    // ---- sahiplik --------------------------------------------------------

    fn owner_name(id: &str) -> Vec<u16> {
        wide(&format!("Local\\MultiGateVPN-tunnel-{id}"))
    }

    /// Profilin sahiplik mutex'ini alır; süreç bitince Windows bırakır.
    fn take_owner(id: &str) -> Result<HANDLE, String> {
        let name = owner_name(id);
        let h = unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) }
            .map_err(|e| e.to_string())?;
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err("bu profil zaten bağlı".into());
        }
        Ok(h)
    }

    /// Profilin tünel süreci yaşıyor mu?
    fn owned(id: &str) -> bool {
        let name = owner_name(id);
        match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr())) } {
            Ok(h) => {
                unsafe {
                    let _ = CloseHandle(h);
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Telefon defteri dosyasını değiştiren işler sırayla yapılır: iki tünel
    /// aynı anda başlarsa biri ötekinin yazdığını ezmesin.
    struct PbkLock(HANDLE);

    impl PbkLock {
        fn take() -> Result<PbkLock, String> {
            let name = wide("Local\\MultiGateVPN-pbk");
            let h = unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) }
                .map_err(|e| e.to_string())?;
            // WAIT_ABANDONED: önceki sahip öldü, sahiplik bize geçti.
            let w = unsafe { WaitForSingleObject(h, 10_000) };
            if w != WAIT_OBJECT_0 && w != WAIT_ABANDONED {
                unsafe {
                    let _ = CloseHandle(h);
                }
                return Err("telefon defteri meşgul".into());
            }
            Ok(PbkLock(h))
        }
    }

    impl Drop for PbkLock {
        fn drop(&mut self) {
            unsafe {
                let _ = ReleaseMutex(self.0);
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Uygulamanın Windows'ta tek örneği: ikinci örnek, birincinin
    /// tünellerini "önceki oturumdan" sanıp çıkışta kesmesin. Tutamaç süreç
    /// boyunca açık kalır. `false`: başka bir örnek çalışıyor.
    pub fn single_instance() -> bool {
        let name = wide("Local\\MultiGateVPN-app");
        match unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) } {
            Ok(h) => {
                let first = unsafe { GetLastError() } != ERROR_ALREADY_EXISTS;
                // Tutamaç bilerek kapatılmaz: süreç bitene kadar sahiplik sürer.
                let _ = h;
                first
            }
            Err(_) => false,
        }
    }

    // ---- telefon defteri -------------------------------------------------

    /// Kullanıcının kendi telefon defteri. Yol boş bırakılırsa Windows,
    /// yönetici yetkisiyle çalışan süreçte bütün kullanıcıların ortak
    /// defterini (ProgramData) kullanır; bu yüzden her çağrıda açıkça verilir.
    fn pbk_path() -> Result<std::path::PathBuf, String> {
        let app = std::env::var_os("APPDATA").ok_or("APPDATA yok")?;
        Ok(std::path::Path::new(&app).join(r"Microsoft\Network\Connections\Pbk\rasphone.pbk"))
    }

    fn pbk_wide() -> Result<Vec<u16>, String> {
        use std::os::windows::ffi::OsStrExt;
        Ok(pbk_path()?
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect())
    }

    fn pbk_set(entry: &str, kv: &[(&str, &str)]) -> Result<(), String> {
        let path = pbk_path()?;
        let raw = std::fs::read(&path).map_err(|e| format!("telefon defteri okunamadı: {e}"))?;
        let (bom, body) = match raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            Some(b) => (true, b),
            None => (false, &raw[..]),
        };
        let stamp = || std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        let before = stamp();
        let text = std::str::from_utf8(body).map_err(|_| "telefon defteri UTF-8 değil")?;
        let patched = pbk_patch(text, entry, kv).ok_or("telefon defterinde girdi bulunamadı")?;
        let mut data = Vec::new();
        if bom {
            data.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        }
        data.extend_from_slice(patched.as_bytes());
        // Geçici dosya + yeniden adlandırma: yarım yazılmış defter kalmaz.
        // Ad tahmin edilemez ve dosya yeni açılır (create_new): önceden
        // konmuş bir bağlantı ya da dosya üzerinden başka yere yazılmaz.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let tmp = path.with_extension(format!("pbk.mg-{}-{nonce}.tmp", std::process::id()));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut f| {
                use std::io::Write;
                f.write_all(&data)?;
                f.sync_all()
            });
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("telefon defteri yazılamadı: {e}"));
        }
        // Okuduktan sonra başka bir program (Windows Ayarlar) defteri
        // değiştirdiyse onun değişikliğini ezme.
        if stamp() != before {
            let _ = std::fs::remove_file(&tmp);
            return Err("telefon defteri bu sırada değişti; yeniden bağlan".into());
        }
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("telefon defteri değiştirilemedi: {e}")
        })
    }

    /// IKEv2 + EAP-MSCHAPv2 girdisini yazar (varsa üzerine).
    fn write_entry(entry: &str, server: &str) -> Result<(), String> {
        let _lock = PbkLock::take()?;
        let name = wide(entry);
        let pbk = pbk_wide()?;
        let mut e = RASENTRYW {
            dwSize: size_of::<RASENTRYW>() as u32,
            ..Default::default()
        };
        // PowerShell'in Add-VpnConnection -TunnelType Ikev2
        // -AuthenticationMethod Eap -SplitTunneling ile oluşturduğu girdiden
        // okunan değerler.
        e.dwType = RASET_Vpn;
        e.dwVpnStrategy = VS_Ikev2Only;
        e.dwfNetProtocols = RASNP_Ip | RASNP_Ipv6;
        e.dwFramingProtocol = RASFP_Ppp;
        e.dwEncryptionType = ET_Require;
        e.dwCustomAuthKey = 26; // EAP-MSCHAPv2
                                // RemoteDefaultGateway (0x10) kapalı: split. RequireEAP (0x20000) açık.
        e.dwfOptions = 0x0702_1100;
        // 0x100 (RASEO2_ReconnectIfDropped) bilerek kapalı: düşen tüneli
        // Windows değil uygulama yeniden kurar; sahipsiz bağlantı canlanmaz.
        e.dwfOptions2 = 0x8008_0004;
        debug_assert!(e.dwfOptions & RASEO_RemoteDefaultGateway == 0);
        debug_assert!(e.dwfOptions & RASEO_RequireEAP != 0);
        put(&mut e.szLocalPhoneNumber, server)?;
        put(&mut e.szDeviceType, "vpn")?;
        put(&mut e.szDeviceName, "WAN Miniport (IKEv2)")?;
        let rc = unsafe {
            RasSetEntryPropertiesW(
                PCWSTR(pbk.as_ptr()),
                PCWSTR(name.as_ptr()),
                &e,
                size_of::<RASENTRYW>() as u32,
                None,
                0,
            )
        };
        if rc != 0 {
            return Err(format!("VPN girdisi yazılamadı: {}", ras_err(rc)));
        }
        pbk_set(entry, PBK_SETTINGS)
    }

    /// Profil silinince Windows'taki girdisi de silinir.
    pub fn delete_entry(id: &str) {
        if !valid_id(id) {
            return;
        }
        let _ = hangup(id);
        let Ok(_lock) = PbkLock::take() else { return };
        let (Ok(pbk), name) = (pbk_wide(), wide(&entry_name(id))) else {
            return;
        };
        unsafe { RasDeleteEntryW(PCWSTR(pbk.as_ptr()), PCWSTR(name.as_ptr())) };
    }

    // ---- bağlantılar -----------------------------------------------------

    fn conns() -> Result<Vec<RASCONNW>, String> {
        let mut cb = size_of::<RASCONNW>() as u32;
        let mut n = 0u32;
        for _ in 0..4 {
            let count = (cb as usize / size_of::<RASCONNW>()).max(1);
            let mut v: Vec<RASCONNW> = (0..count)
                .map(|_| RASCONNW {
                    dwSize: size_of::<RASCONNW>() as u32,
                    ..Default::default()
                })
                .collect();
            match unsafe { RasEnumConnectionsW(Some(v.as_mut_ptr()), &mut cb, &mut n) } {
                0 => {
                    v.truncate(n as usize);
                    return Ok(v);
                }
                ERROR_BUFFER_TOO_SMALL => continue,
                e => return Err(ras_err(e)),
            }
        }
        Err("bağlantı listesi okunamadı".into())
    }

    /// Yalnız bu kullanıcının telefon defterinden açılmış bağlantılar.
    /// RasEnumConnections başka oturumların bağlantılarını da verebilir;
    /// aynı adlı (`MultiGate-ofis`) başka bir kullanıcının tüneline dokunulmaz.
    fn own_conns() -> Vec<RASCONNW> {
        let Ok(mine) = pbk_path() else {
            return Vec::new();
        };
        let mine = mine.to_string_lossy().to_lowercase();
        conns()
            .unwrap_or_default()
            .into_iter()
            .filter(|c| text(&c.szPhonebook).to_lowercase() == mine)
            .collect()
    }

    fn find_conn(entry: &str) -> Option<HRASCONN> {
        own_conns()
            .into_iter()
            .find(|c| text(&c.szEntryName).eq_ignore_ascii_case(entry))
            .map(|c| c.hrasconn)
    }

    fn conn_status(h: HRASCONN) -> Result<RASCONNSTATUSW, u32> {
        let mut s = RASCONNSTATUSW {
            dwSize: size_of::<RASCONNSTATUSW>() as u32,
            ..Default::default()
        };
        match unsafe { RasGetConnectStatusW(h, &mut s) } {
            0 => Ok(s),
            e => Err(e),
        }
    }

    fn connected(h: HRASCONN) -> bool {
        conn_status(h).is_ok_and(|s| s.rasconnstate == RASCS_Connected)
    }

    /// IKEv2 bağlantısının sanal IPv4 adresi.
    fn ikev2_ip(h: HRASCONN) -> Option<String> {
        // Windows yapının bildiğimizden büyük olduğunu söyleyebilir: önce
        // gereken boyut alınır, tampon (8 bayt hizalı) ona göre ayrılır.
        let mut cb = size_of::<RAS_PROJECTION_INFO>() as u32;
        let mut buf: Vec<u64> = Vec::new();
        let mut ok = false;
        for _ in 0..3 {
            let need = (cb as usize).max(size_of::<RAS_PROJECTION_INFO>());
            buf = vec![0u64; need.div_ceil(8)];
            let p = buf.as_mut_ptr() as *mut RAS_PROJECTION_INFO;
            unsafe { (*p).version = RASAPIVERSION_601 };
            cb = (buf.len() * 8) as u32;
            match unsafe { RasGetProjectionInfoEx(h, Some(p), &mut cb) } {
                0 => {
                    ok = true;
                    break;
                }
                ERROR_BUFFER_TOO_SMALL => continue,
                _ => return None,
            }
        }
        if !ok {
            return None;
        }
        let p = unsafe { &*(buf.as_ptr() as *const RAS_PROJECTION_INFO) };
        if p.r#type != PROJECTION_INFO_TYPE_IKEv2 {
            return None;
        }
        let ip = unsafe { p.Anonymous.ikev2.ipv4Address.S_un.S_addr }.to_ne_bytes();
        (ip != [0, 0, 0, 0]).then(|| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]))
    }

    fn hangup_handle(h: HRASCONN) -> Result<(), String> {
        let rc = unsafe { RasHangUpW(h) };
        if rc != 0 {
            return Err(ras_err(rc));
        }
        // Belgeye göre bağlantı tamamen kapanana kadar beklenmeli.
        let t = Instant::now();
        while !matches!(conn_status(h), Err(ERROR_INVALID_HANDLE))
            && t.elapsed() < Duration::from_secs(10)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// Profilin bağlantısını keser; açık değilse bir şey yapmaz.
    pub fn hangup(id: &str) -> Result<(), String> {
        if !valid_id(id) {
            return Err("geçersiz profil kimliği".into());
        }
        match find_conn(&entry_name(id)) {
            Some(h) => hangup_handle(h),
            None => Ok(()),
        }
    }

    /// Tünel süreci bitti: bağlantı hâlâ açık ve yeni bir süreç onu
    /// sahiplenmediyse (süreç öldürüldü) kapatılır.
    pub fn hangup_if_unowned(id: &str) {
        if valid_id(id) && !owned(id) {
            let _ = hangup(id);
        }
    }

    /// Sahibi (tünel süreci) yaşayan açık tüneller: kimlik -> girdi adı.
    pub fn status() -> Vec<(String, String)> {
        own_conns()
            .into_iter()
            .filter_map(|c| {
                let entry = text(&c.szEntryName);
                let id = id_of(&entry)?.to_string();
                (connected(c.hrasconn) && owned(&id)).then_some((id, entry))
            })
            .collect()
    }

    /// Tünel süreci olmayan (uygulama ve alt süreç birlikte öldü) bağlantıları
    /// indirir. macOS yardımcısının `reap_orphans` karşılığı.
    pub fn reap_orphans() {
        for c in own_conns() {
            let entry = text(&c.szEntryName);
            if id_of(&entry).is_some_and(|id| !owned(id)) {
                let _ = hangup_handle(c.hrasconn);
            }
        }
    }

    // ---- uygulama tarafı -------------------------------------------------

    /// Tünel alt sürecinin komutu ve stdin'i.
    pub fn tunnel_command(
        p: &Profile,
        secret: &str,
    ) -> Result<(std::path::PathBuf, Vec<String>, String), String> {
        if p.kind != Kind::Ipsec || p.ike_version != 2 || !p.gw_cert || p.psk_only {
            return Err("Windows'ta şimdilik yalnızca Fortinet IPsec IKEv2 (sertifika + EAP) profilleri destekleniyor.".into());
        }
        let password = crate::profiles::split_ipsec(secret)
            .map(|(_, pw)| pw)
            .filter(|pw| !pw.is_empty())
            .ok_or("Kayıtlı parola yok; profili düzenleyip parolayı yeniden kaydet")?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args = vec![
            "--ras-tunnel".to_string(),
            p.id.clone(),
            "--server".into(),
            p.host.clone(),
            "--user".into(),
            p.username.clone(),
        ];
        Ok((exe, args, format!("{password}\n")))
    }

    // ---- tünel alt süreci ------------------------------------------------

    /// `multigate-vpn.exe --ras-tunnel <id> --server <host> --user <user>`,
    /// parola stdin'in ilk satırında. Çıkış kodu: 0 kullanıcı kesti,
    /// 1 bağlantı koptu, 2 bağlanamadı.
    pub fn tunnel_main(args: &[String]) -> i32 {
        match run(args) {
            Ok(code) => code,
            Err(e) => {
                say!("MULTIGATE-ERROR: {}", one_line(&e));
                2
            }
        }
    }

    fn run(args: &[String]) -> Result<i32, String> {
        let (id, server, user) = match args {
            [id, s, server, u, user] if s == "--server" && u == "--user" => (id, server, user),
            _ => {
                return Err(
                    "kullanım: --ras-tunnel <id> --server <sunucu> --user <kullanıcı>".into(),
                )
            }
        };
        if !valid_id(id) {
            return Err("geçersiz profil kimliği".into());
        }
        if !valid_host(server) {
            return Err("sunucu: ana makine adı ya da IPv4 olmalı".into());
        }
        if !valid_cred(user) {
            return Err("kullanıcı adı boş ya da geçersiz".into());
        }
        let mut pw = Secret(String::new());
        std::io::stdin()
            .lock()
            .read_line(&mut pw.0)
            .map_err(|e| e.to_string())?;
        let n = pw.0.trim_end_matches(['\r', '\n']).len();
        if !valid_cred(&pw.0[..n]) {
            return Err("parola boş ya da geçersiz".into());
        }

        let _owner = take_owner(id)?;
        let entry = entry_name(id);
        // Mutex bizde: bu adla açık bir bağlantı varsa sahipsizdir.
        if let Some(h) = find_conn(&entry) {
            say!("MULTIGATE-INFO: önceki oturumdan kalan bağlantı kesiliyor");
            hangup_handle(h)?;
        }
        write_entry(&entry, server)?;

        // stdin kapanınca (uygulama çıktı, çöktü ya da "Kes"e basıldı)
        // bağlantı kesilir. Süreç burada çıkmaz: bağlanma sürüyorsa ana iş
        // parçacığı RasDial dönünce kurulan bağlantıyı kendisi kapatır.
        {
            let entry = entry.clone();
            std::thread::spawn(move || {
                let mut sink = String::new();
                while std::io::stdin()
                    .lock()
                    .read_line(&mut sink)
                    .is_ok_and(|n| n > 0)
                {
                    sink.clear();
                }
                STOPPING.store(true, Ordering::SeqCst);
                if let Some(h) = find_conn(&entry) {
                    let _ = hangup_handle(h);
                }
            });
        }
        let stopped = |h: Option<HRASCONN>| {
            if let Some(h) = h {
                let _ = hangup_handle(h);
            }
            say!("MULTIGATE-INFO: bağlantı kesildi");
            Ok(0)
        };

        say!("MULTIGATE-INFO: {server} sunucusuna bağlanılıyor (Windows IKEv2)");
        let dialed = dial(&entry, user, &pw.0[..n]);
        drop(pw);
        let h = match dialed {
            Ok(h) if STOPPING.load(Ordering::SeqCst) => return stopped(Some(h)),
            Ok(h) => h,
            Err(_) if STOPPING.load(Ordering::SeqCst) => return stopped(None),
            Err(e) => return Err(e),
        };
        let ip = ikev2_ip(h);
        say!(
            "MULTIGATE-IPSEC-UP: {} {entry}",
            ip.as_deref().unwrap_or("-")
        );

        // Windows kopunca olayı işaretler; bildirim kaçarsa diye 3 sn'de bir
        // durum da sorulur.
        let ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| e.to_string())?;
        let notified = unsafe { RasConnectionNotificationW(h, ev, RASCN_Disconnection) } == 0;
        if !notified {
            say!("MULTIGATE-INFO: kopma bildirimi alınamadı, durum yoklanacak");
        }
        let mut ticks = 0u32;
        let code = loop {
            let fired = unsafe { WaitForSingleObject(ev, 300) } == WAIT_OBJECT_0;
            if STOPPING.load(Ordering::SeqCst) {
                break stopped(Some(h));
            }
            ticks += 1;
            if fired || (ticks.is_multiple_of(10) && !connected(h)) {
                say!("MULTIGATE-INFO: IPsec bağlantısı kapandı");
                break Ok(1);
            }
        };
        unsafe {
            let _ = CloseHandle(ev);
        }
        code
    }

    /// Parola: düşerken (en iyi çabayla) sıfırlanır.
    struct Secret(String);

    impl Drop for Secret {
        fn drop(&mut self) {
            // SAFETY: sıfır baytlar geçerli UTF-8'dir.
            unsafe { self.0.as_mut_vec() }.fill(0);
        }
    }

    fn dial(entry: &str, user: &str, pw: &str) -> Result<HRASCONN, String> {
        let pbk = pbk_wide()?;
        let mut p = RASDIALPARAMSW {
            dwSize: size_of::<RASDIALPARAMSW>() as u32,
            ..Default::default()
        };
        put(&mut p.szEntryName, entry)?;
        put(&mut p.szUserName, user)?;
        put(&mut p.szPassword, pw)?;
        // Bağlanırken ve yeniden bağlanırken Windows pencere açmasın.
        let ext = RASDIALEXTENSIONS {
            dwSize: size_of::<RASDIALEXTENSIONS>() as u32,
            dwfOptions: RDEOPT_DisableConnectedUI | RDEOPT_DisableReconnectUI,
            ..Default::default()
        };
        let mut h = HRASCONN::default();
        // Bildirim işlevi verilmezse RasDial bağlanana ya da düşene kadar bekler.
        let rc = unsafe { RasDialW(Some(&ext), PCWSTR(pbk.as_ptr()), &p, 0, None, &mut h) };
        p.szPassword.fill(0);
        if rc == 0 {
            return Ok(h);
        }
        if !h.0.is_null() {
            let _ = hangup_handle(h);
        }
        let (auth, msg) = dial_error(rc);
        if auth {
            say!("MULTIGATE-AUTH-FAILED");
        }
        Err(match msg {
            Some(m) => format!("{m} (RAS {rc})"),
            None => format!("Bağlanılamadı: {}", ras_err(rc)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_names_round_trip() {
        assert_eq!(entry_name("office-ikev2"), "MultiGate-office-ikev2");
        assert_eq!(id_of("MultiGate-office-ikev2"), Some("office-ikev2"));
        assert_eq!(id_of("Office IKEv2 EAP"), None);
        assert_eq!(id_of("MultiGate-Bad Name"), None);
        assert_eq!(id_of("MultiGate-"), None);
        assert!(!valid_id(&"a".repeat(49)));
    }

    #[test]
    fn hosts_and_credentials() {
        assert!(valid_host("vpn.example.com"));
        assert!(valid_host("203.0.113.7"));
        assert!(!valid_host("-x"));
        assert!(!valid_host("a b"));
        assert!(!valid_host(""));
        assert!(valid_cred("user@example.com"));
        assert!(!valid_cred("a\nb"));
        assert!(!valid_cred(&"x".repeat(256)));
    }

    #[test]
    fn ras_text_cannot_forge_marks() {
        assert_eq!(
            one_line("bad\r\nMULTIGATE-EXIT: 0"),
            "bad  MULTIGATE-EXIT: 0"
        );
        assert!(one_line("MULTIGATE-IPSEC-UP: 1.2.3.4 x").starts_with("ras: "));
    }

    #[test]
    fn dial_errors() {
        assert!(dial_error(645).0);
        assert!(dial_error(691).0);
        assert!(!dial_error(809).0);
        assert!(dial_error(809).1.is_some());
        assert_eq!(dial_error(1), (false, None));
    }

    #[test]
    fn pbk_patch_touches_only_its_section() {
        let pbk = "[Other]\r\nPlumbIKEv2TSAsRoutes=0\r\n\r\n[MultiGate-a]\r\nMEDIA=rastapi\r\nIpPrioritizeRemote=1\r\n\r\n[Last]\r\nX=1";
        let out = pbk_patch(
            pbk,
            "MultiGate-a",
            &[("IpPrioritizeRemote", "0"), ("PlumbIKEv2TSAsRoutes", "1")],
        )
        .unwrap();
        assert_eq!(
            out,
            "[Other]\r\nPlumbIKEv2TSAsRoutes=0\r\n\r\n[MultiGate-a]\r\nMEDIA=rastapi\r\nIpPrioritizeRemote=0\r\nPlumbIKEv2TSAsRoutes=1\r\n\r\n[Last]\r\nX=1"
        );
        // Son bölüm, LF satır sonu.
        let out = pbk_patch("[MultiGate-a]\nA=1", "MultiGate-a", &[("B", "2")]).unwrap();
        assert_eq!(out, "[MultiGate-a]\nA=1\nB=2");
        assert!(pbk_patch("[Other]\nA=1", "MultiGate-a", &[("B", "2")]).is_none());
        // Önek eşleşmesi yetmez: [MultiGate-ab] ayrı bir girdi.
        assert!(pbk_patch("[MultiGate-ab]\nA=1", "MultiGate-a", &[("B", "2")]).is_none());
    }
}

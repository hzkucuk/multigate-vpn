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

// ---- tünel DNS'i (NRPT) ---------------------------------------------------
//
// Windows, bir VPN girdisinin "tetikleyici DNS yapılandırmasını" bağlantı
// açıkken NRPT kuralı olarak uygular, kapanınca kaldırır: kurala uyan adlar
// yalnız o kuralın sunucularına sorulur, öteki adlar her zamanki gibi
// çözülür. PowerShell'in Add-VpnConnectionTriggerDnsConfiguration komutu bunu
// kullanıcının telefon defterine, girdinin bölümüne yazar (yönetici yetkisi
// gerekmez):
//
//   NumNrptRules=2
//   NrptRules=<onaltılık, satır başına en çok 64 bayt>
//
// Blob, kuralların art arda dizilişidir. Her kural (küçük sonlu):
//   u32 2 (sürüm) | u32 sunucu sayısı | u32 alan uzunluğu (UTF-16 birim,
//   NUL dahil) | 3 x u32 0 | sunucu başına 20 bayt (u32 adres ailesi, 2 =
//   IPv4; 16 baytlık adres alanı, IPv4'te ilk 4 bayt) | alan, UTF-16LE, başında
//   nokta ("bu alan ve altındakiler"), NUL ile.
// Biçim Windows 11 (26200) üzerinde komutun yazdığı girdiden okundu; aynı
// biçimde yazılan girdiyi Get-VpnConnectionTrigger aynen geri okudu. Windows
// sunucu kaydındaki kullanılmayan baytlara rastgele değer bırakıyor; biz sıfır
// yazarız.

/// Bir NRPT kuralının bloğu.
fn nrpt_rule(domain: &str, servers: &[std::net::Ipv4Addr]) -> Vec<u8> {
    let name: Vec<u16> = format!(".{domain}").encode_utf16().chain(Some(0)).collect();
    let mut b = Vec::with_capacity(24 + servers.len() * 20 + name.len() * 2);
    for v in [2, servers.len() as u32, name.len() as u32, 0, 0, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for ip in servers {
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&ip.octets());
        b.extend_from_slice(&[0; 12]);
    }
    for u in name {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

/// Telefon defterine yazılacak `NrptRules=` değerleri: her alan için aynı
/// sunucularla bir kural, satır başına en çok 64 bayt (Windows'un yazdığı gibi).
pub fn nrpt_values(domains: &[String], servers: &[std::net::Ipv4Addr]) -> Vec<String> {
    let blob: Vec<u8> = domains.iter().flat_map(|d| nrpt_rule(d, servers)).collect();
    blob.chunks(64)
        .map(|c| c.iter().map(|b| format!("{b:02X}")).collect())
        .collect()
}

/// `[entry]` bölümündeki NRPT kurallarını verilenlerle değiştirir: eski
/// `NrptRules=` satırları silinir, yenileri `NumNrptRules=` satırının hemen
/// altına yazılır. Bölüm yoksa ya da kural yazılacakken `NumNrptRules=`
/// satırı yoksa `None`.
pub fn pbk_set_nrpt(text: &str, entry: &str, count: usize, values: &[String]) -> Option<String> {
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let header = format!("[{entry}]");
    let mut out: Vec<String> = Vec::new();
    let mut in_sec = false;
    let mut found = false;
    let mut placed = false;
    for line in text.split(nl) {
        if line.starts_with('[') {
            in_sec = line.trim_end() == header;
            found |= in_sec;
        } else if in_sec {
            if line.starts_with("NrptRules=") {
                continue;
            }
            if line.starts_with("NumNrptRules=") && !placed {
                out.push(format!("NumNrptRules={count}"));
                out.extend(values.iter().map(|v| format!("NrptRules={v}")));
                placed = true;
                continue;
            }
        }
        out.push(line.to_string());
    }
    (found && (placed || count == 0)).then(|| out.join(nl))
}

/// Aynı alanı başka bir açık tünel kullanıyorsa ikinci kural Windows'ta
/// hangi sunucuya sorulacağını belirsizleştirir: macOS'taki gibi alanı ilk
/// kuran tutar. `taken`: açık tünellerin (profil adı, alanlar). Dönen:
/// (kurulacak alanlar, kurulamayanlar için uyarı).
pub fn split_taken(mine: &[String], taken: &[(String, Vec<String>)]) -> (Vec<String>, Vec<String>) {
    let mut keep = Vec::new();
    let mut notes = Vec::new();
    for d in mine {
        match taken.iter().find(|(_, ds)| ds.contains(d)) {
            Some((who, _)) => notes.push(format!("{d}: başka bir profil ({who}) kullanıyor")),
            None => keep.push(d.clone()),
        }
    }
    (keep, notes)
}

/// Bağlandıktan sonra NRPT sunucularına giden yolun beklenme süresi:
/// Windows seçici rotalarını (PlumbIKEv2TSAsRoutes) bağlantı kurulurken
/// ekler; geç gelen bir rota için kısa bir süre yeniden bakılır.
pub const DNS_ROUTE_WAIT_MS: u64 = 3000;

/// Sanal IP'yi taşıyan arayüzler. `rows`: (adres, arayüz indeksi).
pub fn vip_ifaces(rows: &[(std::net::Ipv4Addr, u32)], vip: std::net::Ipv4Addr) -> Vec<u32> {
    let mut v: Vec<u32> = Vec::new();
    for (a, i) in rows {
        if *a == vip && !v.contains(i) {
            v.push(*i);
        }
    }
    v
}

/// Tünel DNS sunucularından tünelden geçmeyen ilki (macOS'ta yardımcının
/// `dns::install` denetiminin karşılığı). Sunucuya giden en iyi yolun
/// arayüzü (`best`), sanal IP'yi taşıyan tek arayüz olmalı. Sanal IP
/// bilinmiyor, birden çok arayüzde görünüyor ya da yol sorulamıyorsa
/// sunucu tünelden geçmiyor sayılır: kural, başka bir ağa sorulabilecek
/// bir sunucuya güvenmez.
pub fn dns_outside_tunnel(
    servers: &[std::net::Ipv4Addr],
    vpn_ifs: &[u32],
    best: impl Fn(std::net::Ipv4Addr) -> Option<u32>,
) -> Option<std::net::Ipv4Addr> {
    servers.iter().copied().find(|s| match vpn_ifs {
        [one] => best(*s) != Some(*one),
        _ => true,
    })
}

/// Tünelden geçmeyen DNS sunucusu yüzünden bağlantı kesilince verilen
/// hata (macOS'taki "tünel DNS'i kurulmadı" notuyla aynı anlamda).
pub fn dns_not_tunneled(ip: std::net::Ipv4Addr) -> String {
    format!(
        "Tünel DNS'i kurulmadı: DNS sunucusu {ip} tünelin ağlarında değil. \
         Adlar tünel dışına sorulmasın diye bağlantı kesildi; profildeki DNS \
         sunucusunu düzeltin ya da tünel DNS'ini kaldırın."
    )
}

/// Tünel alt sürecine verilen tünel DNS'i.
#[derive(Debug, Default, PartialEq)]
pub struct TunnelDns {
    pub servers: Vec<std::net::Ipv4Addr>,
    pub domains: Vec<String>,
}

/// Tünel alt sürecinin argümanları.
#[derive(Debug, PartialEq)]
pub struct TunnelArgs {
    pub id: String,
    pub server: String,
    pub user: String,
    pub dns: TunnelDns,
}

/// `--ras-tunnel`'dan sonraki argümanlar:
/// `<id> --server <sunucu> --user <kullanıcı> [--dns-server <ipv4>]... [--dns-domain <alan>]...`
/// Uygulama profili zaten denetledi; burada yine her değer izin listesiyle
/// denetlenir (komut satırı başka yerden de verilebilir).
pub fn parse_tunnel_args(args: &[String]) -> Result<TunnelArgs, String> {
    const USAGE: &str = "kullanım: --ras-tunnel <id> --server <sunucu> --user <kullanıcı> [--dns-server <ipv4>]... [--dns-domain <alan>]...";
    let (id, server, user, rest) = match args {
        [id, s, server, u, user, rest @ ..] if s == "--server" && u == "--user" => {
            (id, server, user, rest)
        }
        _ => return Err(USAGE.into()),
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
    let mut dns = TunnelDns::default();
    let mut it = rest.chunks(2);
    for pair in &mut it {
        match pair {
            [k, v] if k == "--dns-server" => {
                let ip: std::net::Ipv4Addr = v
                    .parse()
                    .map_err(|_| format!("geçersiz DNS sunucusu: {v}"))?;
                if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast()
                {
                    return Err(format!("geçersiz DNS sunucusu: {v}"));
                }
                if !dns.servers.contains(&ip) {
                    dns.servers.push(ip);
                }
            }
            [k, v] if k == "--dns-domain" => {
                if !crate::profiles::valid_dns_domain(v) {
                    return Err(format!("geçersiz alan adı: {v}"));
                }
                let host = server.to_ascii_lowercase();
                if host == *v || host.ends_with(&format!(".{v}")) {
                    return Err(format!("{v}, ağ geçidinin adını kapsıyor"));
                }
                if !dns.domains.contains(v) {
                    dns.domains.push(v.clone());
                }
            }
            _ => return Err(USAGE.into()),
        }
    }
    // Alan adları verilmeden sunucu (ya da tersi) olmaz; uygulama, başka
    // profilin kullandığı alanları çıkarınca hiç alan kalmayabilir: o zaman
    // sunucular da verilmez.
    if dns.servers.is_empty() != dns.domains.is_empty() {
        return Err("tünel DNS'i için hem alan adı hem DNS sunucusu gerekli".into());
    }
    if dns.servers.len() > 2 || dns.domains.len() > 8 {
        return Err("tünel DNS'i: en çok 2 sunucu ve 8 alan adı".into());
    }
    Ok(TunnelArgs {
        id: id.clone(),
        server: server.clone(),
        user: user.clone(),
        dns,
    })
}

/// Uygulamanın tünel alt sürecine verdiği argümanlar (`parse_tunnel_args`'ın
/// tersi). `domains`: başka profilin kullandıkları çıkarılmış alanlar.
pub fn tunnel_args(
    id: &str,
    server: &str,
    user: &str,
    dns_servers: &[String],
    domains: &[String],
) -> Vec<String> {
    let mut a = vec![
        "--ras-tunnel".to_string(),
        id.to_string(),
        "--server".into(),
        server.to_string(),
        "--user".into(),
        user.to_string(),
    ];
    if !domains.is_empty() {
        for s in dns_servers {
            a.extend(["--dns-server".into(), s.clone()]);
        }
        for d in domains {
            a.extend(["--dns-domain".into(), d.clone()]);
        }
    }
    a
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
    use windows::Win32::NetworkManagement::IpHelper::{
        GetBestInterfaceEx, GetIpAddrTable, MIB_IPADDRROW_XP, MIB_IPADDRTABLE,
    };
    use windows::Win32::NetworkManagement::Rras::*;
    use windows::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN};
    use windows::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenMutexW, ReleaseMutex, WaitForSingleObject,
        SYNCHRONIZATION_SYNCHRONIZE,
    };

    const ERROR_BUFFER_TOO_SMALL: u32 = 603;
    const ERROR_INVALID_HANDLE: u32 = 6;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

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

    fn pbk_set(entry: &str, edit: impl FnOnce(&str) -> Option<String>) -> Result<(), String> {
        let path = pbk_path()?;
        let raw = std::fs::read(&path).map_err(|e| format!("telefon defteri okunamadı: {e}"))?;
        let (bom, body) = match raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            Some(b) => (true, b),
            None => (false, &raw[..]),
        };
        let stamp = || std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        let before = stamp();
        let text = std::str::from_utf8(body).map_err(|_| "telefon defteri UTF-8 değil")?;
        let patched = edit(text)
            .ok_or_else(|| format!("telefon defterinde {entry} girdisi beklenen biçimde değil"))?;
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

    /// IKEv2 + EAP-MSCHAPv2 girdisini yazar (varsa üzerine). Tünel DNS'i
    /// (NRPT kuralları) her bağlanışta profilden yeniden yazılır: profilden
    /// silinen alan, önceki bağlantıdan girdide kalmaz.
    fn write_entry(entry: &str, server: &str, dns: &TunnelDns) -> Result<(), String> {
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
        let nrpt = nrpt_values(&dns.domains, &dns.servers);
        pbk_set(entry, |t| {
            let t = pbk_patch(t, entry, PBK_SETTINGS)?;
            pbk_set_nrpt(&t, entry, dns.domains.len(), &nrpt)
        })
    }

    /// Girdinin NRPT kurallarını boşaltır (`NumNrptRules=0`): sonraki bir
    /// çevirmede (Windows'un kendi yeniden bağlanması dahil) kural gelmez.
    fn clear_nrpt(entry: &str) -> Result<(), String> {
        let _lock = PbkLock::take()?;
        pbk_set(entry, |t| pbk_set_nrpt(t, entry, 0, &[]))
    }

    /// IPv4 adres tablosu: (adres, arayüz indeksi).
    fn ip_addr_rows() -> Vec<(std::net::Ipv4Addr, u32)> {
        let mut size = 0u32;
        let mut buf: Vec<u64> = Vec::new();
        for _ in 0..4 {
            let p = (!buf.is_empty()).then_some(buf.as_mut_ptr() as *mut MIB_IPADDRTABLE);
            match unsafe { GetIpAddrTable(p, &mut size, false) } {
                0 if !buf.is_empty() => {
                    let t = buf.as_ptr() as *const MIB_IPADDRTABLE;
                    let n = unsafe { (*t).dwNumEntries } as usize;
                    // Tablonun gerçekten sığdığı kadar satır okunur.
                    let room = (buf.len() * 8).saturating_sub(size_of::<u32>())
                        / size_of::<MIB_IPADDRROW_XP>();
                    // Dizinin tamamına işaretçi (tek öğelik `[T; 1]` başvurusu değil).
                    let rows = unsafe { std::ptr::addr_of!((*t).table) } as *const MIB_IPADDRROW_XP;
                    return (0..n.min(room))
                        .map(|i| {
                            let r = unsafe { *rows.add(i) };
                            (std::net::Ipv4Addr::from(r.dwAddr.to_ne_bytes()), r.dwIndex)
                        })
                        .collect();
                }
                0 | ERROR_INSUFFICIENT_BUFFER => {
                    buf = vec![
                        0u64;
                        (size as usize)
                            .max(size_of::<MIB_IPADDRTABLE>())
                            .div_ceil(8)
                    ];
                    size = (buf.len() * 8) as u32;
                }
                _ => return Vec::new(),
            }
        }
        Vec::new()
    }

    /// Bir adrese giden en iyi yolun arayüz indeksi.
    fn best_iface(ip: std::net::Ipv4Addr) -> Option<u32> {
        let sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        let mut idx = 0u32;
        let rc =
            unsafe { GetBestInterfaceEx(&sa as *const SOCKADDR_IN as *const SOCKADDR, &mut idx) };
        (rc == 0).then_some(idx)
    }

    /// Tünel DNS sunucuları tünelden geçiyor mu? Geçmeyen ilki döner.
    /// Rotası geç gelen sunucu için DNS_ROUTE_WAIT_MS boyunca yeniden bakılır.
    fn dns_route_check(
        servers: &[std::net::Ipv4Addr],
        vip: Option<&str>,
    ) -> Option<std::net::Ipv4Addr> {
        let vip: Option<std::net::Ipv4Addr> = vip.and_then(|v| v.parse().ok());
        let start = Instant::now();
        loop {
            let ifs = vip
                .map(|v| vip_ifaces(&ip_addr_rows(), v))
                .unwrap_or_default();
            let bad = dns_outside_tunnel(servers, &ifs, best_iface)?;
            if start.elapsed() >= Duration::from_millis(DNS_ROUTE_WAIT_MS)
                || STOPPING.load(Ordering::SeqCst)
            {
                return Some(bad);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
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

    /// Tünel alt sürecinin komutu ve stdin'i. `dns_domains`: profilin tünel
    /// DNS alanlarından başka bir açık tünelin kullanmadıkları.
    pub fn tunnel_command(
        p: &Profile,
        secret: &str,
        dns_domains: &[String],
    ) -> Result<(std::path::PathBuf, Vec<String>, String), String> {
        if p.kind != Kind::Ipsec || p.ike_version != 2 || !p.gw_cert || p.psk_only {
            return Err("Windows'ta şimdilik yalnızca Fortinet IPsec IKEv2 (sertifika + EAP) profilleri destekleniyor.".into());
        }
        let password = crate::profiles::split_ipsec(secret)
            .map(|(_, pw)| pw)
            .filter(|pw| !pw.is_empty())
            .ok_or("Kayıtlı parola yok; profili düzenleyip parolayı yeniden kaydet")?;
        let exe = tunnel_exe()?;
        let args = tunnel_args(&p.id, &p.host, &p.username, &p.dns_servers, dns_domains);
        Ok((exe, args, format!("{password}\n")))
    }

    /// Pakete ARM64 tünel bileşeninin kondu yer (kurulum klasörüne göre).
    pub const ARM64_TUNNEL: &str = "arm64\\multigate-vpn-arm64.exe";

    /// Tüneli kuracak program. x64 derlemesi ARM64 Windows'ta öykünmeyle
    /// çalışırken RasDial EAP kimlik doğrulaması hep 691 alıyor (aynı kod
    /// ARM64 derlemesiyle bağlanıyor; ölçüldü 2026-12-10). Bu yüzden x64
    /// paket, yanında gelen yerel ARM64 kopyayı tünel alt süreci olarak
    /// çalıştırır. Öbür durumlarda uygulamanın kendi .exe'si.
    fn tunnel_exe() -> Result<std::path::PathBuf, String> {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        if !(cfg!(target_arch = "x86_64") && native_arm64()) {
            return Ok(me);
        }
        let arm = me
            .parent()
            .map(|d| d.join(ARM64_TUNNEL))
            .filter(|p| p.is_file())
            .ok_or("Bu bilgisayar ARM işlemcili ve x64 paketin içinde ARM64 tünel bileşeni yok. MultiGate VPN'in ARM64 paketini kurun.")?;
        Ok(arm)
    }

    /// Windows'un kendisi ARM64 mü (süreç x64 öykünmesiyle çalışsa da)?
    fn native_arm64() -> bool {
        use windows::Win32::System::SystemInformation::{
            IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_ARM64,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
        let mut process = IMAGE_FILE_MACHINE::default();
        let mut native = IMAGE_FILE_MACHINE::default();
        unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, Some(&mut native)) }.is_ok()
            && native == IMAGE_FILE_MACHINE_ARM64
    }

    // ---- tünel alt süreci ------------------------------------------------

    /// `multigate-vpn.exe --ras-tunnel <id> --server <host> --user <user>
    /// [--dns-server <ipv4>]... [--dns-domain <alan>]...`, parola stdin'in ilk
    /// satırında. Çıkış kodu: 0 kullanıcı kesti,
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
        let TunnelArgs {
            id,
            server,
            user,
            dns,
        } = parse_tunnel_args(args)?;
        let (id, server, user) = (&id, &server, &user);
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
        write_entry(&entry, server, &dns)?;
        if !dns.domains.is_empty() {
            let servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();
            say!(
                "MULTIGATE-INFO: tünel DNS'i: {} -> {} (bağlantı açıkken)",
                dns.domains.join(", "),
                servers.join(", ")
            );
        }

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
        // Tünel DNS'i: NRPT kuralını Windows bağlanırken kurar; sunucu
        // tünelden geçmiyorsa adlar başka bir ağa sorulurdu. Kuralı açık
        // bağlantıdan kaldırmanın belgelenmiş bir yolu yok (telefon
        // defterini değiştirmenin etkin bağlantıya etkisi bilinmiyor):
        // girdi boşaltılır ve bağlantı "açık" bildirilmeden kesilir; kural
        // bağlantıyla birlikte kalkar.
        if !dns.domains.is_empty() {
            if let Some(bad) = dns_route_check(&dns.servers, ip.as_deref()) {
                if STOPPING.load(Ordering::SeqCst) {
                    return stopped(Some(h));
                }
                if let Err(e) = clear_nrpt(&entry) {
                    say!(
                        "MULTIGATE-INFO: tünel DNS kuralı girdiden silinemedi: {}",
                        one_line(&e)
                    );
                }
                let _ = hangup_handle(h);
                return Err(dns_not_tunneled(bad));
            }
        }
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

    /// Telefon defterindeki NRPT bloğunu (alan, sunucular) listesine çevirir.
    fn nrpt_parse(hex: &str) -> Option<Vec<(String, Vec<std::net::Ipv4Addr>)>> {
        let b: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
            .collect::<Option<_>>()?;
        let u32_at = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?));
        let mut out = Vec::new();
        let mut o = 0;
        while o < b.len() {
            if u32_at(o)? != 2 {
                return None;
            }
            let (ns, nl) = (u32_at(o + 4)? as usize, u32_at(o + 8)? as usize);
            o += 24;
            let mut servers = Vec::new();
            for _ in 0..ns {
                if u32_at(o)? != 2 {
                    return None;
                }
                let a = b.get(o + 4..o + 8)?;
                servers.push(std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]));
                o += 20;
            }
            let units: Vec<u16> = b
                .get(o..o + nl * 2)?
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            o += nl * 2;
            let name = String::from_utf16(units.strip_suffix(&[0])?).ok()?;
            out.push((name, servers));
        }
        Some(out)
    }

    #[test]
    fn nrpt_rules_match_windows_format() {
        // Windows 11'de Add-VpnConnectionTriggerDnsConfiguration'ın yazdığı
        // satırlar (sunucu kayıtlarındaki kullanılmayan baytlar rastgele).
        let windows = [
            "020000000100000015000000000000000000000000000000020000000A00000AC017D7096C00690065006E002E006F0074006800650072002E00650078006100",
            "6D0070006C0065002E006C006F00630061006C000000020000000200000014000000000000000000000000000000020000000A00000A887E7A09610074006500",
            "2D00020000000A00000B6100720061000000000000002E0063006F00720070002E006500780061006D0070006C0065002E006C006F00630061006C000000",
        ];
        let ip = |s: &str| s.parse::<std::net::Ipv4Addr>().unwrap();
        assert_eq!(
            nrpt_parse(&windows.concat()).unwrap(),
            vec![
                (".other.example.local".into(), vec![ip("10.0.0.10")]),
                (
                    ".corp.example.local".into(),
                    vec![ip("10.0.0.10"), ip("10.0.0.11")]
                ),
            ]
        );
        // Bizim yazdığımız: aynı biçim, boş baytlar sıfır. Bu satırları
        // Get-VpnConnectionTrigger Windows'ta aynen geri okudu.
        let ours = nrpt_values(
            &["corp.example.local".into(), "sirket.example.local".into()],
            &[ip("10.0.0.10"), ip("10.0.0.11")],
        );
        assert!(ours.iter().all(|l| l.len() <= 128));
        assert_eq!(
            nrpt_parse(&ours.concat()).unwrap(),
            vec![
                (
                    ".corp.example.local".into(),
                    vec![ip("10.0.0.10"), ip("10.0.0.11")]
                ),
                (
                    ".sirket.example.local".into(),
                    vec![ip("10.0.0.10"), ip("10.0.0.11")]
                ),
            ]
        );
        let one = nrpt_values(&["corp.example.local".into()], &[ip("10.0.0.10")]);
        assert_eq!(
            one,
            vec![
                "020000000100000014000000000000000000000000000000020000000A00000A0000000000000000000000002E0063006F00720070002E006500780061006D00",
                "70006C0065002E006C006F00630061006C000000",
            ]
        );
        assert!(nrpt_values(&[], &[ip("10.0.0.10")]).is_empty());
    }

    #[test]
    fn nrpt_lines_replace_old_rules() {
        let pbk = "[Other]\r\nNumNrptRules=1\r\nNrptRules=AA\r\n\r\n[MultiGate-a]\r\nNumEku=0\r\nNumNrptRules=2\r\nNrptRules=0102\r\nNrptRules=0304\r\nAutoTiggerCapable=0\r\n\r\nMEDIA=rastapi\r\n";
        let out = pbk_set_nrpt(pbk, "MultiGate-a", 1, &["BB".into(), "CC".into()]).unwrap();
        assert_eq!(
            out,
            "[Other]\r\nNumNrptRules=1\r\nNrptRules=AA\r\n\r\n[MultiGate-a]\r\nNumEku=0\r\nNumNrptRules=1\r\nNrptRules=BB\r\nNrptRules=CC\r\nAutoTiggerCapable=0\r\n\r\nMEDIA=rastapi\r\n"
        );
        // Profilden silinen tünel DNS'i girdide kalmaz.
        let out = pbk_set_nrpt(pbk, "MultiGate-a", 0, &[]).unwrap();
        assert!(out.contains("[MultiGate-a]\r\nNumEku=0\r\nNumNrptRules=0\r\nAutoTiggerCapable=0"));
        assert!(out.contains("[Other]\r\nNumNrptRules=1\r\nNrptRules=AA"));
        // NumNrptRules satırı yoksa kural yazılamaz; yazılacak kural yoksa sorun değil.
        let bare = "[MultiGate-a]\nNumEku=0\n";
        assert!(pbk_set_nrpt(bare, "MultiGate-a", 1, &["BB".into()]).is_none());
        assert_eq!(
            pbk_set_nrpt(bare, "MultiGate-a", 0, &[]).as_deref(),
            Some(bare)
        );
        assert!(pbk_set_nrpt(bare, "MultiGate-b", 0, &[]).is_none());
    }

    #[test]
    fn tunnel_dns_servers_must_route_through_the_tunnel() {
        use std::net::Ipv4Addr;
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let vip = ip("10.99.0.5");
        let rows = [
            (ip("192.0.2.10"), 7),
            (vip, 23),
            (ip("127.0.0.1"), 1),
            (vip, 23),
        ];
        assert_eq!(vip_ifaces(&rows, vip), vec![23]);
        assert!(vip_ifaces(&rows, ip("10.99.0.6")).is_empty());
        // Aynı sanal IP iki arayüzde: hangisi tünel bilinemez.
        let twice = [(vip, 23), (vip, 31)];
        assert_eq!(vip_ifaces(&twice, vip), vec![23, 31]);

        let servers = [ip("10.20.0.50"), ip("10.20.0.51")];
        // İkisi de tünel arayüzünden: kural kalır.
        assert_eq!(dns_outside_tunnel(&servers, &[23], |_| Some(23)), None);
        // Biri yerel ağın arayüzünden çıkıyor: o sunucu bildirilir.
        let split = |s: Ipv4Addr| Some(if s == ip("10.20.0.51") { 7 } else { 23 });
        assert_eq!(
            dns_outside_tunnel(&servers, &[23], split),
            Some(ip("10.20.0.51"))
        );
        // Yol sorulamadı, sanal IP bilinmiyor ya da belirsiz: güvenli taraf.
        assert_eq!(
            dns_outside_tunnel(&servers, &[23], |_| None),
            Some(ip("10.20.0.50"))
        );
        assert_eq!(
            dns_outside_tunnel(&servers, &[], |_| Some(23)),
            Some(ip("10.20.0.50"))
        );
        assert_eq!(
            dns_outside_tunnel(&servers, &[23, 31], |_| Some(23)),
            Some(ip("10.20.0.50"))
        );
        // Sunucu yoksa denetlenecek bir şey yok.
        assert_eq!(dns_outside_tunnel(&[], &[], |_| None), None);
        let msg = dns_not_tunneled(ip("10.20.0.50"));
        assert!(msg
            .starts_with("Tünel DNS'i kurulmadı: DNS sunucusu 10.20.0.50 tünelin ağlarında değil"));
        assert!(!msg.contains('\n'));
    }

    #[test]
    fn same_domain_stays_with_first_tunnel() {
        let taken = vec![("Ofis".to_string(), vec!["corp.example.local".to_string()])];
        let (keep, notes) = split_taken(
            &["corp.example.local".into(), "lab.example.local".into()],
            &taken,
        );
        assert_eq!(keep, vec!["lab.example.local"]);
        assert_eq!(
            notes,
            vec!["corp.example.local: başka bir profil (Ofis) kullanıyor"]
        );
        // Daha dar alan çakışma sayılmaz: Windows en uzun eşleşmeyi seçer.
        let (keep, notes) = split_taken(&["a.corp.example.local".into()], &taken);
        assert_eq!(keep, vec!["a.corp.example.local"]);
        assert!(notes.is_empty());
    }

    #[test]
    fn tunnel_args_round_trip() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let a = tunnel_args(
            "ofis",
            "vpn.example.com",
            "ali@example.com",
            &s(&["10.0.0.10"]),
            &s(&["corp.example.local"]),
        );
        assert_eq!(
            a,
            s(&[
                "--ras-tunnel",
                "ofis",
                "--server",
                "vpn.example.com",
                "--user",
                "ali@example.com",
                "--dns-server",
                "10.0.0.10",
                "--dns-domain",
                "corp.example.local"
            ])
        );
        let t = parse_tunnel_args(&a[1..]).unwrap();
        assert_eq!(t.id, "ofis");
        assert_eq!(
            t.dns.servers,
            vec!["10.0.0.10".parse::<std::net::Ipv4Addr>().unwrap()]
        );
        assert_eq!(t.dns.domains, vec!["corp.example.local"]);
        // Bütün alanlar başka profildeyse sunucu da verilmez.
        let a = tunnel_args("ofis", "vpn.example.com", "ali", &s(&["10.0.0.10"]), &[]);
        assert_eq!(a.len(), 6);
        assert_eq!(
            parse_tunnel_args(&a[1..]).unwrap().dns,
            TunnelDns::default()
        );

        let base = s(&["ofis", "--server", "vpn.example.com", "--user", "ali"]);
        let with = |extra: &[&str]| {
            let mut v = base.clone();
            v.extend(s(extra));
            parse_tunnel_args(&v)
        };
        for bad in [
            &["--dns-server", "10.0.0.10"][..],
            &["--dns-domain", "corp.example.local"],
            &[
                "--dns-server",
                "127.0.0.1",
                "--dns-domain",
                "corp.example.local",
            ],
            &["--dns-server", "10.0.0.10", "--dns-domain", "-x.local"],
            &["--dns-server", "10.0.0.10", "--dns-domain", "example.com"],
            &["--dns-server", "10.0.0.10", "--dns-domain"],
            &["--dns-server", "10.0.0.10", "--evil", "x"],
            &[
                "--dns-server",
                "10.0.0.10;calc",
                "--dns-domain",
                "corp.example.local",
            ],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
        assert!(with(&[
            "--dns-server",
            "10.0.0.10",
            "--dns-server",
            "10.0.0.11",
            "--dns-server",
            "10.0.0.12",
            "--dns-domain",
            "corp.example.local"
        ])
        .is_err());
        assert!(parse_tunnel_args(&s(&["ofis", "--server", "-x", "--user", "ali"])).is_err());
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

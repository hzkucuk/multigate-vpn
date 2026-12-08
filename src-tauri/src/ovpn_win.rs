//! Windows: OpenVPN tünelleri, OpenVPN'in kendi Interactive Service'iyle.
//!
//! Uygulama her tünel için kendi .exe'sini `--ovpn-tunnel` kipinde alt süreç
//! olarak başlatır (IKEv2'deki `--ras-tunnel` gibi). Alt süreç:
//! - yapılandırmayı izin listesinden geçirir (`ovpn::sanitize`, macOS
//!   yardımcısıyla aynı süzgeç) ve yalnız kullanıcıya ve SYSTEM'e açık bir
//!   klasöre yazar;
//! - openvpn'i `\\.\pipe\openvpn\service` borusundan OpenVPN Interactive
//!   Service'e başlatır. Hizmet openvpn'i kullanıcının hesabıyla çalıştırır,
//!   adres, rota ve DNS'i kendisi kurar ve openvpn çıkınca geri alır. Uygulama
//!   yönetici yetkisi almaz;
//! - openvpn'i management arayüzünden (yalnız 127.0.0.1, rastgele parola)
//!   yönetir: kullanıcı adı ve parola oradan verilir, komut satırına ya da
//!   diske yazılmaz;
//! - macOS yardımcısıyla aynı `MULTIGATE-` satırlarını basar ve stdin'i
//!   kapanınca openvpn'i indirir.
//!
//! Sahiplik: alt süreç profil başına adlandırılmış bir mutex tutar. openvpn
//! `--service <olay> 0` ile başlatılır; olay işaretlenince temiz kapanır.
//! Olayın adı klasördeki `<id>.run` dosyasında durur: alt süreç öldürülürse
//! uygulama (ya da aynı profilin sonraki tüneli) sahipsiz openvpn'i bu adla
//! indirir.
//!
//! Hizmet, `--config` yolu kendi config klasörü dışındaysa kullanıcının
//! Administrators ya da "OpenVPN Administrators" grubunda olmasını ister
//! (openvpnserv/validate.c). Uygulama bunu önceden aynı yolla denetler ve
//! gerekirse, arayüzdeki açık onaydan sonra, bir kerelik UAC onayıyla
//! kullanıcıyı gruba ekler. Yükseltilen program uygulamanın kendisi değil
//! (kullanıcının yazabildiği bir klasörde durur), System32'deki Windows
//! PowerShell'dir; betik `-EncodedCommand` ile verilir (bkz. `grant_script`).
//!
//! Saf mantık (ileti biçimleri, ayrıştırma, kaçış, adlar) her platformda
//! derlenir ve test edilir; Windows çağrıları yalnız Windows'ta.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::ras::valid_id;

/// OpenVPN Interactive Service'in borusu.
pub const SERVICE_PIPE: &str = r"\\.\pipe\openvpn\service";
/// Hizmetin adı (sunucu PID'ini doğrulamak için).
pub const SERVICE_NAME: &str = "OpenVPNServiceInteractive";
/// Kayıtta `ovpn_admin_group` yoksa hizmetin kullandığı grup.
pub const DEFAULT_ADMIN_GROUP: &str = "OpenVPN Administrators";
/// Resmî indirme sayfası; uygulama OpenVPN'i kendisi indirip kurmaz.
pub const DOWNLOAD_URL: &str = "https://openvpn.net/community-downloads/";
/// Gereken en düşük sürüm: DCO ve yeni hizmet iletileri.
pub const MIN_VERSION: (u32, u32) = (2, 7);
/// Hizmet başlatma iletisinin en büyük boyutu (UTF-16 birimi, NUL'lar dahil).
pub const STARTUP_MAX: usize = 4096;
/// Olay adlarımızın öneki. Yalnız bu önekle başlayan olaylar bizimdir.
const EVENT_PREFIX: &str = "MultiGateVPN-ovpn-";
/// Hizmetin, openvpn hatayla çıkınca gönderdiği kod (ERROR_OPENVPN_STARTUP).
pub const ERROR_OPENVPN_STARTUP: u32 = 0x2000_0000;

/// Profilin sahiplik mutex'i (IKEv2'ninkinden ayrı ad alanı).
pub fn owner_name(id: &str) -> String {
    format!("Local\\MultiGateVPN-ovpn-{id}")
}

/// Her başlatmada benzersiz olay adı: openvpn olayı kendisi de açar ve
/// işaretlenmiş bir olayla başlamaz; eski adın nesnesi bir süre yaşayabilir.
pub fn event_name(id: &str, nonce: u64) -> String {
    format!("{EVENT_PREFIX}{id}-{nonce:016x}")
}

/// Olay adından profil kimliği; bizim biçimimizde değilse `None`.
pub fn event_id(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(EVENT_PREFIX)?;
    let (id, nonce) = rest.rsplit_once('-')?;
    let hex = nonce.len() == 16
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (hex && valid_id(id)).then_some(id)
}

/// `<id>.run`: ilk satır olay adı, ikinci satır (varsa) openvpn PID'i.
pub fn run_file_text(event: &str, pid: Option<u32>) -> String {
    match pid {
        Some(p) => format!("{event}\n{p}\n"),
        None => format!("{event}\n"),
    }
}

/// `<id>.run` içeriği: olay adı bu kimliğe ait değilse `None`.
pub fn parse_run_file<'a>(id: &str, text: &'a str) -> Option<(&'a str, Option<u32>)> {
    let mut it = text.lines();
    let event = it.next()?.trim();
    if event_id(event) != Some(id) {
        return None;
    }
    let pid = it
        .next()
        .and_then(|p| p.trim().parse().ok())
        .filter(|p| *p != 0);
    Some((event, pid))
}

/// Windows komut satırı için bir argüman (CommandLineToArgvW kuralları).
/// Yalnız bizim ürettiğimiz değerler (yollar, adlar) geçer; tırnak, satır
/// sonu ya da NUL içeren değer reddedilir.
pub fn quote_arg(s: &str) -> Result<String, String> {
    if s.is_empty() || s.chars().any(|c| c == '"' || c.is_control()) {
        return Err("komut satırı değeri geçersiz".into());
    }
    if !s.contains([' ', '\t']) {
        return Ok(s.to_string());
    }
    // Kapanış tırnağından önceki ters bölüler ikilenir.
    let tail = s.len() - s.trim_end_matches('\\').len();
    Ok(format!("\"{s}{}\"", "\\".repeat(tail)))
}

/// openvpn'in seçenekleri (hizmet önüne `openvpn --msg-channel <h>` ekler).
///
/// Yalnız hizmetin yetkisiz kullanıcıya da izin verdiği seçenekler
/// (validate.c `global_white_list`): yetki yalnız config klasörü dışındaki
/// `--config` için gerekir.
///
/// Yapılandırmadan önce: sunucu `verb`/`mute` iterek günlüğü susturamaz;
/// `block-outside-dns` öbür arayüzlerdeki DNS'i keser (aynı anda açık başka
/// tünelleri bozardı); `dns` (2.6+ biçimi) `resolve-domains` olmadan
/// bütün adları bu tünele yönlendiren bir NRPT kuralı kurar (hizmet,
/// SetNrptRules: "."); `route-method` hizmetin rota kurma yolunu değiştirir.
/// Eski biçim `dhcp-option DNS` yalnız tünelin bağdaştırıcısına yazılır ve
/// geçer.
/// `--pull-filter`'da ilk eşleşen kazanır.
///
/// Yapılandırmadan sonra (onu geçersiz kılar): --auth-retry none yanlış
/// parolada yeniden sormadan çıkar; --script-security 1 betik çalıştırmaz.
pub fn openvpn_options(config: &str, log: &str, event: &str, port: u16) -> Result<String, String> {
    if event_id(event).is_none() {
        return Err("olay adı geçersiz".into());
    }
    let mut v: Vec<String> = Vec::new();
    for f in ["verb", "mute", "block-outside-dns", "dns", "route-method"] {
        v.extend(["--pull-filter".into(), "ignore".into(), f.into()]);
    }
    v.extend(["--config".into(), quote_arg(config)?]);
    v.extend(["--log".into(), quote_arg(log)?]);
    v.extend(["--service".into(), event.into(), "0".into()]);
    v.extend(["--auth-retry".into(), "none".into()]);
    v.extend(["--script-security".into(), "1".into()]);
    v.extend(["--verb".into(), "3".into()]);
    v.extend([
        "--management".into(),
        "127.0.0.1".into(),
        port.to_string(),
        "stdin".into(),
    ]);
    v.extend([
        "--management-query-passwords".into(),
        "--management-hold".into(),
    ]);
    Ok(v.join(" "))
}

/// openvpn'e verilecek yapılandırma: süzülmüş metin, sonunda istemci kipi ve
/// gerekiyorsa kullanıcı adı/parola sorgusu (yanıtı management'tan verilir).
/// Sonraki satır öncekini geçersiz kılar.
pub fn config_text(sanitized: &str, with_auth: bool) -> String {
    let mut t = String::with_capacity(sanitized.len() + 40);
    t.push_str(sanitized);
    if !t.is_empty() && !t.ends_with('\n') {
        t.push('\n');
    }
    t.push_str("client\ndev tun\n");
    if with_auth {
        t.push_str("auth-user-pass\n");
    }
    t
}

/// Hizmetin başlatma iletisi: `workdir\0options\0stdin\0`, UTF-16LE.
pub fn startup_message(workdir: &str, options: &str, stdin: &str) -> Result<Vec<u16>, String> {
    if [workdir, options, stdin].iter().any(|p| p.contains('\0')) {
        return Err("başlatma iletisinde NUL olamaz".into());
    }
    // Hizmet, seçeneklerin bir seçenekle başlamasını ister.
    if !options.starts_with("--") {
        return Err("seçenekler bir seçenekle başlamalı".into());
    }
    let mut m: Vec<u16> = Vec::new();
    for part in [workdir, options, stdin] {
        m.extend(part.encode_utf16());
        m.push(0);
    }
    if m.len() > STARTUP_MAX {
        return Err(format!(
            "OpenVPN başlatma iletisi çok uzun ({} > {STARTUP_MAX})",
            m.len()
        ));
    }
    Ok(m)
}

/// Hizmetin yanıtı: `0x<kod>\n<satır 2>\n<satır 3>`.
#[derive(Debug, PartialEq, Eq)]
pub enum ServiceReply {
    /// Kod 0, ikinci satır openvpn'in PID'i.
    Started(u32),
    /// Hata kodu ve açıklama (ikinci ve üçüncü satır birleşik).
    Error(u32, String),
}

pub fn parse_service_reply(s: &str) -> Option<ServiceReply> {
    let mut it = s.split('\n').map(|l| l.trim_end_matches(['\r', '\0']));
    let hex = |t: &str| u32::from_str_radix(t.trim().strip_prefix("0x")?, 16).ok();
    let code = hex(it.next()?)?;
    let second = it.next().unwrap_or("");
    if code == 0 {
        let pid = hex(second).filter(|p| *p != 0)?;
        return Some(ServiceReply::Started(pid));
    }
    let rest: Vec<&str> = std::iter::once(second)
        .chain(it)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    Some(ServiceReply::Error(code, one_line(&rest.join(": "))))
}

/// Hizmet hata kodundan kullanıcıya açıklama.
pub fn service_error(code: u32, text: &str) -> String {
    match code {
        ERROR_OPENVPN_STARTUP => format!("OpenVPN başlarken kapandı ({text})."),
        // ERROR_STARTUP_DATA: seçenek ya da yetki reddi; hizmetin metni neden söyler.
        0x2000_0001 if text.contains("admin approval") => {
            "OpenVPN hizmeti yetki istedi: pencerenin üstündeki “OpenVPN için yetki ver”e bas."
                .into()
        }
        _ => format!("OpenVPN hizmeti başlatmayı reddetti (0x{code:08x}: {text})."),
    }
}

/// management komutunda tırnaklı değer (management-notes: `\` ve `"`
/// kaçışlı). Kontrol karakteri (yeni komut ekleyebilirdi) ve openvpn'in
/// parametre arabelleğine (256 bayt) sığmayan değer reddedilir; çok uzun
/// parametreyi openvpn günlüğe yazardı.
pub fn mgmt_quote(s: &str) -> Option<String> {
    if s.chars().any(char::is_control) || s.len() >= 256 {
        return None;
    }
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        if c == '\\' || c == '"' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('"');
    Some(o)
}

/// `username "Auth" "<u>"` ve `password "Auth" "<p>"`.
pub fn auth_commands(user: &str, password: &str) -> Option<(String, String)> {
    Some((
        format!("username \"Auth\" {}", mgmt_quote(user)?),
        format!("password \"Auth\" {}", mgmt_quote(password)?),
    ))
}

/// management arayüzünden gelen bir satır.
#[derive(Debug, PartialEq, Eq)]
pub enum Mgmt<'a> {
    /// `>STATE:t,DURUM,ayrıntı,yerel ip,uzak ip,...`
    State {
        state: &'a str,
        detail: &'a str,
        ip: &'a str,
    },
    /// `>LOG:t,bayraklar,ileti`
    Log(&'a str),
    /// `>HOLD:...`: `hold release` bekliyor.
    Hold,
    /// `>PASSWORD:Need 'Auth' username/password`
    NeedAuth,
    /// Başka bir parola isteği (ör. parolalı özel anahtar): tür adı.
    NeedOther(&'a str),
    /// `>PASSWORD:Verification Failed: 'Auth'`
    AuthFailed,
    /// `>FATAL:ileti`
    Fatal(&'a str),
    /// Komut yanıtı.
    Success(&'a str),
    Error(&'a str),
    Other,
}

/// openvpn 2.7.10 manage.c biçimleri: `>STATE:` (log_entry_print),
/// `>PASSWORD:Need '%s' %s`, `>PASSWORD:Verification Failed: '%s'`,
/// "SUCCESS: …", "ERROR: …". Parola istemi ("ENTER PASSWORD:") satır sonu
/// olmadan gelir; ilk satırın başında kalırsa atılır.
pub fn parse_mgmt(line: &str) -> Mgmt<'_> {
    let line = line.trim_end_matches(['\r', '\n']);
    let line = line.strip_prefix("ENTER PASSWORD:").unwrap_or(line);
    if let Some(r) = line.strip_prefix("SUCCESS:") {
        return Mgmt::Success(r.trim());
    }
    if let Some(r) = line.strip_prefix("ERROR:") {
        return Mgmt::Error(r.trim());
    }
    if let Some(r) = line.strip_prefix(">STATE:") {
        let f: Vec<&str> = r.splitn(9, ',').collect();
        if f.len() >= 2 {
            return Mgmt::State {
                state: f[1],
                detail: f.get(2).copied().unwrap_or(""),
                ip: f.get(3).copied().unwrap_or(""),
            };
        }
        return Mgmt::Other;
    }
    if let Some(r) = line.strip_prefix(">LOG:") {
        // Zaman ve bayraklar virgülsüz; ileti virgül içerebilir.
        let mut it = r.splitn(3, ',');
        let (_, _, msg) = (it.next(), it.next(), it.next());
        return msg.map(Mgmt::Log).unwrap_or(Mgmt::Other);
    }
    if line.starts_with(">HOLD:") {
        return Mgmt::Hold;
    }
    if let Some(r) = line.strip_prefix(">FATAL:") {
        return Mgmt::Fatal(r);
    }
    if let Some(r) = line.strip_prefix(">PASSWORD:") {
        if let Some(t) = r.strip_prefix("Verification Failed: ") {
            return if t.starts_with("'Auth'") {
                Mgmt::AuthFailed
            } else {
                Mgmt::NeedOther(t.split('\'').nth(1).unwrap_or(""))
            };
        }
        if let Some(t) = r.strip_prefix("Need '") {
            let (kind, rest) = t.split_once('\'').unwrap_or((t, ""));
            return if kind == "Auth" && rest.trim_start().starts_with("username/password") {
                Mgmt::NeedAuth
            } else {
                Mgmt::NeedOther(kind)
            };
        }
        return Mgmt::Other;
    }
    Mgmt::Other
}

/// "ovpn-dco device [OpenVPN Data Channel Offload #2] opened" -> adaptör adı
/// (init.c: "%s device [%s] opened").
pub fn opened_adapter(msg: &str) -> Option<&str> {
    let rest = msg.strip_suffix("] opened")?;
    let (driver, name) = rest.split_once(" device [")?;
    let known = matches!(driver, "ovpn-dco" | "tap-windows6" | "wintun");
    (known && !name.is_empty() && name.len() <= 128 && !name.contains(['[', ']'])).then_some(name)
}

/// Dışarıdan gelen metni (openvpn ve sunucu iletileri) tek satıra indirir;
/// uygulama sahte bir `MULTIGATE-` satırı görmez.
pub fn one_line(t: &str) -> String {
    let t: String = t
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(1000)
        .collect();
    let t = t.trim();
    if t.starts_with("MULTIGATE-") {
        format!("openvpn: {t}")
    } else {
        t.to_string()
    }
}

/// OpenVPN yöneticileri grubunun adı (kayıttan okunur): komut satırına ve
/// API'lere gitmeden önce dar bir biçimle denetlenir.
pub fn valid_group(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 64
        && name.trim() == name
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
}

/// Gruba eklenecek kullanıcının SID'i: yerel/etki alanı kullanıcısı
/// (S-1-5-21-…) ya da Entra ID kullanıcısı (S-1-12-1-…). İyi bilinen
/// gruplar (Everyone, Users, …) bu biçime uymaz; yerleşik Administrator
/// (RID 500) ve Guest (RID 501) hesapları reddedilir.
pub fn valid_user_sid(s: &str) -> bool {
    let rest = s
        .strip_prefix("S-1-5-21-")
        .or_else(|| s.strip_prefix("S-1-12-1-"));
    let Some(rest) = rest else { return false };
    let parts: Vec<&str> = rest.split('-').collect();
    s.len() <= 184
        && parts.len() >= 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 10
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().is_ok()
        })
        && !matches!(parts.last(), Some(&("500" | "501")))
}

/// Windows'un yerleşik (BUILTIN) gruplarından biri mi: Administrators,
/// Users, Remote Desktop Users… Uygulama bunlara kimseyi eklemez.
pub fn builtin_sid(s: &str) -> bool {
    s.get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("S-1-5-32-"))
}

/// PowerShell'de tek tırnaklı dizge. PowerShell U+2018…U+201B'yi de tek
/// tırnak sayar; tırnak ya da kontrol karakteri içeren değer reddedilir
/// (kaçış yerine).
pub fn ps_quote(s: &str) -> Option<String> {
    let bad = |c: char| {
        matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') || c.is_control()
    };
    (!s.is_empty() && !s.chars().any(bad)).then(|| format!("'{s}'"))
}

/// Yükseltilmiş PowerShell'in betiği. Çıkış kodları: 0 tamam, 2 SID
/// geçersiz, 3 grup oluşturulamadı ya da yerleşik grup, 4 üye eklenemedi,
/// 5 LocalAccounts modülü yüklenemedi.
///
/// Kullanıcının yazabildiği yerden hiçbir şey yüklenmez: `-NoProfile`,
/// `PSModulePath` yalnız System32'deki modül klasörü, LocalAccounts modülü
/// tam yolundan yüklenir ve komutları modül adıyla çağrılır; Utility
/// modülünün komutları (New-Object, Out-Null) kullanılmaz.
const GRANT_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$m = @MODULES@
$env:PSModulePath = $m
try { Import-Module -Name ($m + '\Microsoft.PowerShell.LocalAccounts') } catch { exit 5 }
$g = @GROUP@
try { $u = [System.Security.Principal.SecurityIdentifier]::new(@SID@) } catch { exit 2 }
$grp = $null
try { $grp = Microsoft.PowerShell.LocalAccounts\Get-LocalGroup -Name $g } catch { $grp = $null }
if ($null -eq $grp) {
  try { $grp = Microsoft.PowerShell.LocalAccounts\New-LocalGroup -Name $g -Description 'OpenVPN Interactive Service yetkisi' } catch { exit 3 }
}
if ($grp.SID.Value.StartsWith('S-1-5-32-')) { exit 3 }
try {
  Microsoft.PowerShell.LocalAccounts\Add-LocalGroupMember -SID $grp.SID -Member $u.Value
} catch {
  if ($_.FullyQualifiedErrorId -like 'MemberExists*') { exit 0 }
  exit 4
}
exit 0
"#;

/// Betiği değerlerle doldurur. Değerler zaten izin listesinden geçmiş
/// olmalı; yine de yalnız tek tırnaklı dizge olarak girer.
pub fn grant_script(system32: &str, group: &str, sid: &str) -> Result<String, String> {
    if !valid_group(group) {
        return Err("grup adı geçersiz".into());
    }
    if !valid_user_sid(sid) {
        return Err("kullanıcı SID'i geçersiz".into());
    }
    let b = system32.as_bytes();
    let absolute = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    if !absolute || system32.ends_with('\\') {
        return Err("sistem klasörü beklenmeyen biçimde".into());
    }
    let modules = ps_quote(&format!(r"{system32}\WindowsPowerShell\v1.0\Modules"))
        .ok_or("sistem klasörü beklenmeyen biçimde")?;
    let group = ps_quote(group).ok_or("grup adı geçersiz")?;
    let sid = ps_quote(sid).ok_or("kullanıcı SID'i geçersiz")?;
    // Sıra önemli: önce '@' içeremeyen değerler, yol en son (yeniden
    // taranmaz).
    Ok(GRANT_SCRIPT
        .replace("@SID@", &sid)
        .replace("@GROUP@", &group)
        .replace("@MODULES@", &modules))
}

/// Standart base64 (RFC 4648, dolgulu).
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                o.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

/// powershell.exe'nin argümanları: betik UTF-16LE + base64 olarak
/// (`-EncodedCommand`); komut satırında tırnak ya da kaçış gerekmez.
pub fn powershell_params(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
        base64(&bytes)
    )
}

/// UAC sonrası PowerShell'in çıkış kodu için açıklama (0: `None`).
pub fn grant_exit_message(code: u32) -> Option<String> {
    Some(match code {
        0 => return None,
        // STILL_ACTIVE: süreç beklenen sürede bitmedi.
        259 => "Yönetici onayı ya da grup işlemi zaman aşımına uğradı. Onay penceresi açıksa onaylayıp bu düğmeye yeniden bas.".into(),
        2 => "Kullanıcı hesabı (SID) çözümlenemedi; gruba eklenmedi.".into(),
        3 => "OpenVPN grubu oluşturulamadı ya da kayıttaki grup beklenmeyen bir grup; gruba eklenmedi.".into(),
        4 => "Kullanıcı OpenVPN grubuna eklenemedi.".into(),
        5 => "Windows PowerShell'in LocalAccounts modülü yüklenemedi; kullanıcıyı gruba elle ekle.".into(),
        n => format!("Kullanıcı OpenVPN grubuna eklenemedi (PowerShell çıkış kodu {n})."),
    })
}

/// Dosya sürümünün yüksek sözcüğünden (VS_FIXEDFILEINFO.dwFileVersionMS)
/// (ana, alt).
pub fn version_of(ms: u32) -> (u32, u32) {
    (ms >> 16, ms & 0xffff)
}

/// Kullanıcı adı: management'a tırnaklı gider; kontrol karakteri yok.
pub fn valid_user(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.trim() == s && mgmt_quote(s).is_some()
}

/// Tünelin durumu (`--ovpn-tunnel` alt sürecinin satırları için).
pub const MARK_UP: &str = "MULTIGATE-OVPN-UP: ";
pub const MARK_RECONNECTING: &str = "MULTIGATE-OVPN-RECONNECTING";

#[cfg(windows)]
pub use win::{
    authorize, download, grant_info, owned_status, reap_orphans, setup_state, stop, tunnel_command,
    tunnel_main,
};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::profiles::{Kind, Profile};
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, GENERIC_READ,
        GENERIC_WRITE, HANDLE, HLOCAL, WAIT_OBJECT_0,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    use windows::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, IsValidSid, LookupAccountNameW,
        LookupAccountSidW, SetFileSecurityW, SidTypeAlias, TokenGroups, TokenUser,
        WinBuiltinAdministratorsSid, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
        SID_NAME_USE, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING,
        VS_FIXEDFILEINFO,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::System::Pipes::{
        GetNamedPipeServerProcessId, SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE,
    };
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows::Win32::System::Threading::{
        CreateEventW, CreateMutexW, GetCurrentProcess, GetExitCodeProcess, OpenEventW, OpenMutexW,
        OpenProcess, OpenProcessToken, SetEvent, TerminateProcess, WaitForSingleObject,
        EVENT_MODIFY_STATE, INFINITE, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        SYNCHRONIZATION_SYNCHRONIZE,
    };
    use windows::Win32::UI::Shell::{
        FOLDERID_LocalAppData, SHGetKnownFolderPath, ShellExecuteExW, ShellExecuteW,
        KNOWN_FOLDER_FLAG, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
    use zeroize::Zeroizing;

    /// Kullanıcı tüneli kesiyor: openvpn'in çıkışı "beklenmedik" sayılmaz.
    static STOPPING: AtomicBool = AtomicBool::new(false);

    macro_rules! say {
        ($($t:tt)*) => {{
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, $($t)*);
            let _ = o.flush();
        }};
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn from_wide(src: &[u16]) -> String {
        let n = src.iter().position(|&c| c == 0).unwrap_or(src.len());
        String::from_utf16_lossy(&src[..n])
    }

    /// Süreç sonunda kapanan tutamaç.
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    // ---- kurulum ve yetki -------------------------------------------------

    fn reg_string(value: Option<&str>) -> Option<String> {
        let key = wide(r"SOFTWARE\OpenVPN");
        let name = value.map(wide);
        let pname = name.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
        let flags = RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY;
        let mut size = 0u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                pname,
                flags,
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
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                pname,
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        rc.is_ok()
            .then(|| from_wide(&buf))
            .filter(|s| !s.is_empty())
    }

    /// Hizmetin çalıştırdığı openvpn.exe (kayıttaki `exe_path`, yoksa
    /// kurulum klasörü\bin\openvpn.exe; hizmetin kendi kuralı).
    fn exe_path() -> Option<PathBuf> {
        if let Some(p) = reg_string(Some("exe_path")) {
            return Some(PathBuf::from(p));
        }
        let base = reg_string(None)?;
        Some(Path::new(&base).join("bin").join("openvpn.exe"))
    }

    fn file_version(path: &Path) -> Option<(u32, u32)> {
        let p = wide_path(path);
        let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(p.as_ptr()), None) };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        unsafe { GetFileVersionInfoW(PCWSTR(p.as_ptr()), None, size, buf.as_mut_ptr().cast()) }
            .ok()?;
        let mut info: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let root = wide("\\");
        let ok = unsafe {
            VerQueryValueW(
                buf.as_ptr().cast(),
                PCWSTR(root.as_ptr()),
                &mut info,
                &mut len,
            )
        };
        if !ok.as_bool() || info.is_null() || (len as usize) < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let fi = unsafe { &*(info as *const VS_FIXEDFILEINFO) };
        Some(version_of(fi.dwFileVersionMS))
    }

    /// Kayıttaki grup adı; biçimi uymuyorsa `None` (hiçbir yere geçirilmez).
    fn admin_group() -> Option<String> {
        let g = reg_string(Some("ovpn_admin_group")).unwrap_or_else(|| DEFAULT_ADMIN_GROUP.into());
        valid_group(&g).then_some(g)
    }

    fn token_info(class: windows::Win32::Security::TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
        let mut tok = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) }.ok()?;
        let tok = Handle(tok);
        let mut need = 0u32;
        let _ = unsafe { GetTokenInformation(tok.0, class, None, 0, &mut need) };
        if need == 0 {
            return None;
        }
        // 8 bayt hizalı tampon: yapılar işaretçi içerir.
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        unsafe {
            GetTokenInformation(
                tok.0,
                class,
                Some(buf.as_mut_ptr().cast()),
                (buf.len() * 8) as u32,
                &mut need,
            )
        }
        .ok()?;
        Some(buf)
    }

    fn sid_bytes(sid: PSID) -> Option<Vec<u8>> {
        if sid.0.is_null() || !unsafe { IsValidSid(sid) }.as_bool() {
            return None;
        }
        let n = unsafe { windows::Win32::Security::GetLengthSid(sid) } as usize;
        Some(unsafe { std::slice::from_raw_parts(sid.0 as *const u8, n) }.to_vec())
    }

    fn psid(b: &[u8]) -> PSID {
        PSID(b.as_ptr() as *mut _)
    }

    fn user_sid() -> Option<Vec<u8>> {
        let buf = token_info(TokenUser)?;
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        sid_bytes(tu.User.Sid)
    }

    fn sid_string(sid: &[u8]) -> Option<String> {
        let mut s = PWSTR::null();
        unsafe { ConvertSidToStringSidW(psid(sid), &mut s) }.ok()?;
        let out = unsafe { s.to_string() }.ok();
        unsafe {
            let _ = LocalFree(Some(HLOCAL(s.0.cast())));
        }
        out
    }

    fn lookup_name(name: &str) -> Option<(Vec<u8>, SID_NAME_USE)> {
        let n = wide(name);
        let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut cb = sid.len() as u32;
        let mut dom = vec![0u16; 256];
        let mut cd = dom.len() as u32;
        let mut use_ = SID_NAME_USE::default();
        unsafe {
            LookupAccountNameW(
                PCWSTR::null(),
                PCWSTR(n.as_ptr()),
                Some(PSID(sid.as_mut_ptr().cast())),
                &mut cb,
                Some(PWSTR(dom.as_mut_ptr())),
                &mut cd,
                &mut use_,
            )
        }
        .ok()?;
        sid.truncate(cb as usize);
        Some((sid, use_))
    }

    fn lookup_sid(sid: &[u8]) -> Option<(String, SID_NAME_USE)> {
        let mut name = vec![0u16; 256];
        let mut cn = name.len() as u32;
        let mut dom = vec![0u16; 256];
        let mut cd = dom.len() as u32;
        let mut use_ = SID_NAME_USE::default();
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                psid(sid),
                Some(PWSTR(name.as_mut_ptr())),
                &mut cn,
                Some(PWSTR(dom.as_mut_ptr())),
                &mut cd,
                &mut use_,
            )
        }
        .ok()?;
        Some((from_wide(&name), use_))
    }

    fn admins_sid() -> Option<Vec<u8>> {
        let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut cb = sid.len() as u32;
        unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                None,
                Some(PSID(sid.as_mut_ptr().cast())),
                &mut cb,
            )
        }
        .ok()?;
        sid.truncate(cb as usize);
        Some(sid)
    }

    /// Belirteçteki gruplarda mı, ya da yerel grubun doğrudan üyesi mi?
    /// (validate.c `IsUserInGroup` ile aynı iki adım; ikincisi oturum
    /// açıldıktan sonra yapılan üyelik değişikliğini de görür.)
    fn in_group(user: &[u8], group_sid: &[u8], group_name: &str) -> bool {
        if let Some(buf) = token_info(TokenGroups) {
            let tg = unsafe { &*(buf.as_ptr() as *const TOKEN_GROUPS) };
            let groups =
                unsafe { std::slice::from_raw_parts(tg.Groups.as_ptr(), tg.GroupCount as usize) };
            if groups
                .iter()
                .any(|g| unsafe { EqualSid(g.Sid, psid(group_sid)) }.is_ok())
            {
                return true;
            }
        }
        let name = wide(group_name);
        let mut resume = 0usize;
        for _ in 0..100 {
            let mut buf: *mut u8 = std::ptr::null_mut();
            let (mut read, mut total) = (0u32, 0u32);
            let rc = unsafe {
                NetLocalGroupGetMembers(
                    PCWSTR::null(),
                    PCWSTR(name.as_ptr()),
                    0,
                    &mut buf,
                    MAX_PREFERRED_LENGTH,
                    &mut read,
                    &mut total,
                    Some(&mut resume),
                )
            };
            if rc != 0 && rc != 234 {
                return false;
            }
            let found = !buf.is_null()
                && unsafe {
                    std::slice::from_raw_parts(
                        buf as *const LOCALGROUP_MEMBERS_INFO_0,
                        read as usize,
                    )
                }
                .iter()
                .any(|m| unsafe { EqualSid(m.lgrmi0_sid, psid(user)) }.is_ok());
            if !buf.is_null() {
                unsafe { NetApiBufferFree(Some(buf as *const _)) };
            }
            if found {
                return true;
            }
            if rc != 234 {
                return false;
            }
        }
        false
    }

    /// Hizmet bu kullanıcıya kendi config klasörü dışındaki bir
    /// yapılandırmayı açtırır mı? (validate.c `IsAuthorizedUser`.)
    pub fn authorized() -> bool {
        let Some(user) = user_sid() else { return false };
        if let Some(a) = admins_sid() {
            if let Some((name, _)) = lookup_sid(&a) {
                if in_group(&user, &a, &name) {
                    return true;
                }
            }
        }
        let Some(g) = admin_group() else { return false };
        match lookup_name(&g) {
            Some((sid, _)) => in_group(&user, &sid, &g),
            None => false,
        }
    }

    /// "ok" | "missing" | "outdated" | "unauthorized".
    pub fn setup_state() -> &'static str {
        let Some(exe) = exe_path().filter(|p| p.is_file()) else {
            return "missing";
        };
        match file_version(&exe) {
            Some(v) if v >= MIN_VERSION => {}
            _ => return "outdated",
        }
        if authorized() {
            "ok"
        } else {
            "unauthorized"
        }
    }

    /// Kurulu ve yeterince yeni openvpn.exe; değilse kullanıcıya açıklama.
    fn installed() -> Result<PathBuf, String> {
        let exe = exe_path().filter(|p| p.is_file()).ok_or(
            "OpenVPN kurulu değil: openvpn.net/community-downloads adresinden OpenVPN 2.7 ya da sonrasını kur.",
        )?;
        match file_version(&exe) {
            Some(v) if v >= MIN_VERSION => Ok(exe),
            Some((a, b)) => Err(format!(
                "OpenVPN {a}.{b} kurulu; 2.7 ya da sonrası gerekli (openvpn.net/community-downloads)."
            )),
            None => Err("OpenVPN sürümü okunamadı; 2.7 ya da sonrası gerekli.".into()),
        }
    }

    const NEED_GRANT: &str =
        "OpenVPN için yetki gerekli: pencerenin üstündeki “OpenVPN için yetki ver”e bas (bir kez yönetici onayı istenir).";

    /// `C:\Windows\system32`: çekirdekten (ortam değişkeninden değil).
    fn system_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 300];
        let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
        (n > 0 && n < buf.len()).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
    }

    /// `ETKİ ALANI\ad` (geri alma komutunda gösterilir).
    fn account_name(sid: &[u8]) -> Option<String> {
        let mut name = vec![0u16; 256];
        let mut cn = name.len() as u32;
        let mut dom = vec![0u16; 256];
        let mut cd = dom.len() as u32;
        let mut use_ = SID_NAME_USE::default();
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                psid(sid),
                Some(PWSTR(name.as_mut_ptr())),
                &mut cn,
                Some(PWSTR(dom.as_mut_ptr())),
                &mut cd,
                &mut use_,
            )
        }
        .ok()?;
        let (n, d) = (from_wide(&name), from_wide(&dom));
        Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
    }

    /// Kayıttaki grup: adı izin listesinden geçmiş; varsa yerel bir grup ve
    /// Windows'un yerleşik gruplarından biri değil.
    fn grant_group() -> Result<String, String> {
        let group = admin_group().ok_or(
            "Kayıttaki OpenVPN grup adı beklenmeyen biçimde; kullanıcıyı gruba elle ekle.",
        )?;
        if let Some((sid, use_)) = lookup_name(&group) {
            if use_ != SidTypeAlias {
                return Err(format!(
                    "“{group}” yerel bir grup değil; kullanıcıyı gruba elle ekle."
                ));
            }
            let s = sid_string(&sid).ok_or("OpenVPN grubunun SID'i okunamadı")?;
            if builtin_sid(&s) {
                return Err(format!(
                    "Kayıttaki OpenVPN grubu (“{group}”) Windows'un yerleşik bir grubu; uygulama bu gruba kimseyi eklemez."
                ));
            }
        }
        Ok(group)
    }

    /// Arayüzün onay metni için: (grup adı, `ETKİ ALANI\kullanıcı`; okunamazsa boş).
    pub fn grant_info() -> Result<(String, String), String> {
        let group = grant_group()?;
        let user = user_sid()
            .and_then(|s| account_name(&s))
            .unwrap_or_default();
        Ok((group, user))
    }

    /// UAC onayıyla kullanıcıyı OpenVPN yöneticileri grubuna ekler. Arayüz
    /// bunu ancak kullanıcı kalıcı üyeliği ayrıca onayladıktan sonra çağırır.
    ///
    /// Yükseltilen program bu uygulama değil: uygulama kullanıcının
    /// yazabildiği bir klasörde durur, yanına bırakılan bir DLL ya da
    /// değiştirilmiş bir exe yönetici olarak çalışırdı. Bunun yerine
    /// System32'deki Windows PowerShell, sabit bir betikle (`grant_script`)
    /// yükseltilir; betiğe yalnız izin listesinden geçmiş grup adı ve bu
    /// oturumun belirtecinden okunan kullanıcı SID'i girer (standart
    /// kullanıcı başka bir yöneticinin parolasıyla onaylasa da doğru hesap
    /// eklenir). SID bu süreçte belirteçten okunur, dışarıdan gelmez.
    pub fn authorize() -> Result<(), String> {
        if authorized() {
            return Ok(());
        }
        let group = grant_group()?;
        let sid = user_sid()
            .and_then(|s| sid_string(&s))
            .ok_or("Kullanıcı hesabı okunamadı")?;
        if !valid_user_sid(&sid) {
            return Err(
                "Bu hesap (yerleşik Administrator/Guest ya da beklenmeyen tür) gruba eklenmez."
                    .into(),
            );
        }
        let sys = system_dir().ok_or("Sistem klasörü bulunamadı")?;
        let ps = sys
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if !ps.is_file() {
            return Err("Windows PowerShell bulunamadı; kullanıcıyı gruba elle ekle.".into());
        }
        let script = grant_script(&sys.to_string_lossy(), &group, &sid)?;
        let file = wide_path(&ps);
        let dir = wide_path(&sys);
        let verb = wide("runas");
        let params = wide(&powershell_params(&script));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            lpDirectory: PCWSTR(dir.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };
        if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
            if e.code() == ERROR_CANCELLED.to_hresult() {
                return Err("Yönetici onayı verilmedi.".into());
            }
            return Err(format!("Yönetici onayı istenemedi: {e}"));
        }
        let proc = Handle(info.hProcess);
        if proc.0.is_invalid() || proc.0 .0.is_null() {
            return Err("Yetki verme işlemi başlatılamadı".into());
        }
        // Onay penceresi ve grup işlemi için cömert süre; bitmezse çıkış kodu
        // 259 (STILL_ACTIVE) kalır ve zaman aşımı diye bildirilir.
        unsafe { WaitForSingleObject(proc.0, 5 * 60 * 1000) };
        let mut code = 259u32;
        let _ = unsafe { GetExitCodeProcess(proc.0, &mut code) };
        if let Some(msg) = grant_exit_message(code) {
            return Err(msg);
        }
        if authorized() {
            Ok(())
        } else {
            Err("Kullanıcı gruba eklendi ama yetki görünmüyor; oturumu kapatıp aç.".into())
        }
    }

    /// Resmî indirme sayfasını varsayılan tarayıcıda açar (sabit adres).
    pub fn download() -> Result<(), String> {
        let verb = wide("open");
        let url = wide(DOWNLOAD_URL);
        let r = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(url.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        // 32'den büyük değer başarı demek.
        if r.0 as isize > 32 {
            Ok(())
        } else {
            Err("Tarayıcı açılamadı".into())
        }
    }

    // ---- klasör ve dosyalar ----------------------------------------------

    /// Kullanıcının yerel uygulama verisi klasörü (Known Folder; ortam
    /// değişkeni değil).
    fn local_app_data() -> Option<PathBuf> {
        let p = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, KNOWN_FOLDER_FLAG(0), None) }
            .ok()?;
        let out = unsafe { p.to_string() }.ok();
        unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
        out.filter(|s| !s.is_empty()).map(PathBuf::from)
    }

    fn is_reparse(meta: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }

    /// `<LocalAppData>\MultiGate VPN\ovpn`. Her iki bileşen de gerçek bir
    /// klasör olmalı: bağlantı (junction, sembolik bağ ya da başka bir
    /// yeniden ayrıştırma noktası) izlenmez. `create`: eksik bileşeni
    /// oluşturur.
    fn ovpn_dir(create: bool) -> Result<PathBuf, String> {
        let mut dir = local_app_data().ok_or("Yerel uygulama verisi klasörü bulunamadı")?;
        for part in ["MultiGate VPN", "ovpn"] {
            dir.push(part);
            if create {
                match std::fs::create_dir(&dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(format!("klasör oluşturulamadı: {e}")),
                }
            }
            let meta = std::fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() || is_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "{} bir bağlantı ya da dosya; kullanılmadı",
                    dir.display()
                ));
            }
        }
        Ok(dir)
    }

    /// OpenVPN klasörü, yalnız kullanıcıya ve SYSTEM'e açık.
    fn private_dir() -> Result<PathBuf, String> {
        let dir = ovpn_dir(true)?;
        protect(&dir, true)?;
        Ok(dir)
    }

    /// Korumalı DACL: kalıtım kapalı, yalnız SYSTEM ve kullanıcı.
    fn protect(path: &Path, dir: bool) -> Result<(), String> {
        let sid = user_sid()
            .and_then(|s| sid_string(&s))
            .ok_or("kullanıcı SID'i okunamadı")?;
        let inh = if dir { "OICI" } else { "" };
        let sddl = wide(&format!("D:P(A;{inh};FA;;;SY)(A;{inh};FA;;;{sid})"));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| format!("güvenlik tanımı kurulamadı: {e}"))?;
        let p = wide_path(path);
        let ok = unsafe {
            SetFileSecurityW(
                PCWSTR(p.as_ptr()),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            )
        };
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        if ok.as_bool() {
            Ok(())
        } else {
            Err(format!(
                "erişim izinleri ayarlanamadı: {}",
                windows::core::Error::from_thread()
            ))
        }
    }

    /// Yeni dosya (önceden varsa hata), korumalı DACL ile, sonra içerik.
    fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("dosya oluşturulamadı: {e}"))?;
        protect(path, false)?;
        f.write_all(data)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("dosya yazılamadı: {e}"))
    }

    /// Profilin dosyaları; tünel süreci bitince silinir. openvpn'in çıktığı
    /// görülemediyse `.run` kalır: sonraki temizlik (`reap_orphans` ya da
    /// aynı profilin sonraki tüneli) onu indirmeyi yeniden dener.
    struct Files {
        conf: PathBuf,
        log: PathBuf,
        run: PathBuf,
        keep_run: std::cell::Cell<bool>,
    }

    impl Files {
        fn new(dir: &Path, id: &str) -> Files {
            Files {
                conf: dir.join(format!("{id}.ovpn")),
                log: dir.join(format!("{id}.log")),
                run: dir.join(format!("{id}.run")),
                keep_run: std::cell::Cell::new(false),
            }
        }
        fn remove(&self) {
            for p in [&self.conf, &self.log] {
                let _ = std::fs::remove_file(p);
            }
            if !self.keep_run.get() {
                let _ = std::fs::remove_file(&self.run);
            }
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            self.remove();
        }
    }

    // ---- sahiplik --------------------------------------------------------

    fn take_owner(id: &str) -> Result<Handle, String> {
        let name = wide(&owner_name(id));
        let h = unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) }
            .map_err(|e| e.to_string())?;
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err("bu profil zaten bağlı".into());
        }
        Ok(Handle(h))
    }

    fn owned(id: &str) -> bool {
        let name = wide(&owner_name(id));
        match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr())) } {
            Ok(h) => {
                drop(Handle(h));
                true
            }
            Err(_) => false,
        }
    }

    /// openvpn'in tutamacı: yalnız bekleme ve sonlandırma. Hizmet süreç
    /// DACL'ında kullanıcıya QUERY_LIMITED vermez, QUERY_INFORMATION ve
    /// VM_READ de yüksek bütünlük düzeyindeki openvpn'e orta düzeyden
    /// okunamaz (no-read-up); SYNCHRONIZE ve TERMINATE geçer. Bu yüzden
    /// görüntü yolu doğrulanamaz: PID'ler yalnız hizmetin yanıtından ve
    /// olayı hâlâ yaşayan `.run` kayıtlarından gelir (bkz. `bring_down`).
    fn open_openvpn(pid: u32) -> Result<Handle, String> {
        unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, false, pid) }
            .or_else(|_| unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) })
            .map(Handle)
            .map_err(|e| format!("openvpn süreci açılamadı: {e}"))
    }

    fn event_alive(name: &[u16]) -> bool {
        match unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(name.as_ptr())) } {
            Ok(h) => {
                drop(Handle(h));
                true
            }
            Err(_) => false,
        }
    }

    /// Olayı işaretler (openvpn temiz kapanır), en çok `wait` bekler; süreç
    /// hâlâ yaşıyorsa sonlandırır. Olay açılamıyorsa openvpn zaten yoktur
    /// ve PID'ye dokunulmaz: olay yaşıyorsa onu tutan openvpn de yaşıyordur,
    /// PID başka bir sürece geçmiş olamaz. openvpn'in gittiği görüldüyse
    /// `true`. PID yoksa ya da süreç açılamadıysa olayın kaybolması beklenir
    /// (olayı tutan başka süreç kalmadığında openvpn'in çıktığını gösterir).
    fn bring_down(event: &str, pid: Option<u32>, wait: Duration) -> bool {
        let name = wide(event);
        let Ok(ev) = (unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(name.as_ptr())) })
        else {
            return true;
        };
        let ev = Handle(ev);
        let proc = pid.and_then(|p| open_openvpn(p).ok());
        unsafe {
            let _ = SetEvent(ev.0);
        }
        drop(ev);
        match proc {
            Some(h) => {
                if unsafe { WaitForSingleObject(h.0, wait.as_millis() as u32) } == WAIT_OBJECT_0 {
                    return true;
                }
                unsafe {
                    let _ = TerminateProcess(h.0, 1);
                }
                let r = unsafe { WaitForSingleObject(h.0, 2000) };
                r == WAIT_OBJECT_0
            }
            None => {
                let t = Instant::now();
                while event_alive(&name) {
                    if t.elapsed() >= wait {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                true
            }
        }
    }

    /// `<id>.run`'daki tünel sahipsizse indirir ve dosyalarını siler;
    /// openvpn'in gittiği görülemezse `.run` kalır.
    fn reap_id(dir: &Path, id: &str, wait: Duration) {
        let f = Files::new(dir, id);
        if let Ok(text) = std::fs::read_to_string(&f.run) {
            if let Some((event, pid)) = parse_run_file(id, &text) {
                if !bring_down(event, pid, wait) {
                    f.keep_run.set(true);
                }
            }
        }
        drop(f);
    }

    /// Kimliği sahiplik dosyalarından çıkarır: `<id>.run|.ovpn|.log`.
    fn ids_in(dir: &Path) -> Vec<String> {
        let mut ids: Vec<String> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let (stem, ext) = name.rsplit_once('.')?;
                (matches!(ext, "run" | "ovpn" | "log") && valid_id(stem)).then(|| stem.to_string())
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Tünel süreci olmayan (uygulama ve alt süreç birlikte öldü) openvpn'leri
    /// indirir, kalan dosyaları siler. macOS yardımcısının `reap_orphans`
    /// karşılığı.
    pub fn reap_orphans() {
        let Ok(dir) = ovpn_dir(false) else {
            return;
        };
        for id in ids_in(&dir) {
            if !owned(&id) {
                reap_id(&dir, &id, Duration::from_secs(5));
            }
        }
    }

    /// Sahibi yaşayan OpenVPN tünelleri.
    pub fn owned_status() -> Vec<String> {
        let Ok(dir) = ovpn_dir(false) else {
            return Vec::new();
        };
        ids_in(&dir)
            .into_iter()
            .filter(|id| dir.join(format!("{id}.run")).is_file() && owned(id))
            .collect()
    }

    /// Bu oturumun başlatmadığı (ya da çıkışta kapatılan) tüneli indirir:
    /// openvpn kapanınca tünel süreci de çıkar. En çok 10 sn bekler.
    pub fn stop(id: &str) {
        if !valid_id(id) {
            return;
        }
        let Ok(dir) = ovpn_dir(false) else {
            return;
        };
        let run = dir.join(format!("{id}.run"));
        let Ok(text) = std::fs::read_to_string(&run) else {
            return;
        };
        let Some((event, pid)) = parse_run_file(id, &text) else {
            return;
        };
        let _ = bring_down(event, pid, Duration::from_secs(8));
        let t = Instant::now();
        while owned(id) && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // ---- hizmet ----------------------------------------------------------

    fn service_pid() -> Result<u32, String> {
        let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|e| format!("hizmet yöneticisi açılamadı: {e}"))?;
        let name = wide(SERVICE_NAME);
        let svc = unsafe { OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS) };
        let out = svc
            .map_err(|_| "OpenVPN Interactive Service kurulu değil".to_string())
            .and_then(|svc| {
                let mut st = SERVICE_STATUS_PROCESS::default();
                let mut need = 0u32;
                let buf = unsafe {
                    std::slice::from_raw_parts_mut(
                        &mut st as *mut _ as *mut u8,
                        size_of::<SERVICE_STATUS_PROCESS>(),
                    )
                };
                let r = unsafe {
                    QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut need)
                };
                unsafe {
                    let _ = CloseServiceHandle(svc);
                }
                r.map_err(|e| e.to_string())?;
                if st.dwCurrentState != SERVICE_RUNNING || st.dwProcessId == 0 {
                    return Err(
                        "OpenVPN Interactive Service çalışmıyor; Hizmetler'den başlat.".into(),
                    );
                }
                Ok(st.dwProcessId)
            });
        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        out
    }

    /// Hizmetin borusuna bağlanır. Borunun sunucusu hizmetin kendisi değilse
    /// (başka bir süreç aynı adla boru açmış) hiçbir şey yazılmadan kesilir:
    /// hizmet bizi taklit edebilmek için önce iletimizi okumalıdır.
    fn connect_service() -> Result<std::fs::File, String> {
        let want = service_pid()?;
        let name = wide(SERVICE_PIPE);
        let mut h = None;
        for _ in 0..10 {
            match unsafe {
                CreateFileW(
                    PCWSTR(name.as_ptr()),
                    (GENERIC_READ | GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                )
            } {
                Ok(x) => {
                    h = Some(x);
                    break;
                }
                Err(_) => unsafe {
                    let _ = WaitNamedPipeW(PCWSTR(name.as_ptr()), 1000);
                },
            }
        }
        let h = Handle(h.ok_or("OpenVPN hizmetine bağlanılamadı (boru açılamadı)")?);
        let mut server = 0u32;
        unsafe { GetNamedPipeServerProcessId(h.0, &mut server) }.map_err(|e| e.to_string())?;
        if server != want {
            return Err("OpenVPN hizmet borusunun sahibi hizmet değil; bağlanılmadı".into());
        }
        let mode = PIPE_READMODE_MESSAGE;
        unsafe { SetNamedPipeHandleState(h.0, Some(&mode), None, None) }
            .map_err(|e| e.to_string())?;
        let raw = h.0 .0;
        std::mem::forget(h);
        Ok(unsafe { std::fs::File::from_raw_handle(raw) })
    }

    fn read_message(pipe: &mut std::fs::File) -> Option<String> {
        let mut buf = vec![0u8; 8192];
        let n = pipe.read(&mut buf).ok().filter(|n| *n > 0)?;
        let units: Vec<u16> = buf[..n]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    // ---- management -------------------------------------------------------

    fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
        let mut b = [0u8; N];
        let st = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if st.is_ok() {
            Ok(b)
        } else {
            Err("rastgele sayı üretilemedi".into())
        }
    }

    fn free_port() -> Result<u16, String> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        Ok(l.local_addr().map_err(|e| e.to_string())?.port())
    }

    /// Bağlantının karşı ucundaki sürecin PID'i (yerel uç bizim soketimiz).
    fn peer_pid(ours: std::net::SocketAddr, theirs: std::net::SocketAddr) -> Option<u32> {
        let mut size = 0u32;
        let _ =
            unsafe { GetExtendedTcpTable(None, &mut size, false, 2, TCP_TABLE_OWNER_PID_ALL, 0) };
        for _ in 0..4 {
            let mut buf = vec![0u32; (size as usize).div_ceil(4) + 64];
            size = (buf.len() * 4) as u32;
            let rc = unsafe {
                GetExtendedTcpTable(
                    Some(buf.as_mut_ptr().cast()),
                    &mut size,
                    false,
                    2,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc == 122 {
                continue; // ERROR_INSUFFICIENT_BUFFER
            }
            if rc != 0 {
                return None;
            }
            let n = buf[0] as usize;
            let rows = unsafe {
                std::slice::from_raw_parts(buf.as_ptr().add(1) as *const MIB_TCPROW_OWNER_PID, n)
            };
            let port = |p: u32| u16::from_be(p as u16);
            let addr = |a: u32| std::net::Ipv4Addr::from(u32::from_be(a));
            return rows
                .iter()
                .find(|r| {
                    std::net::SocketAddr::from((addr(r.dwLocalAddr), port(r.dwLocalPort))) == theirs
                        && std::net::SocketAddr::from((addr(r.dwRemoteAddr), port(r.dwRemotePort)))
                            == ours
                })
                .map(|r| r.dwOwningPid);
        }
        None
    }

    enum Ev {
        Stop,
        Exited,
        Line(String),
        MgmtClosed,
        Service(String),
    }

    /// Kimlik bilgileri ve management parolası: düşerken sıfırlanır.
    type Secret = Zeroizing<String>;

    // ---- uygulama tarafı -------------------------------------------------

    /// Tünel alt sürecinin komutu ve stdin'i (macOS yardımcısının
    /// `ovpn-up` çerçevesiyle aynı).
    pub fn tunnel_command(
        p: &Profile,
        secret: &str,
    ) -> Result<(PathBuf, Vec<String>, String), String> {
        if p.kind != Kind::Openvpn {
            return Err("OpenVPN profili değil".into());
        }
        let Some((password, conf)) = crate::profiles::split_ovpn(secret)
            .filter(|(pw, _)| !p.has_user_auth() || !pw.is_empty())
        else {
            return Err(
                "Kayıtlı OpenVPN bilgisi eksik; yapılandırmayı (ve parolayı) yeniden kaydet".into(),
            );
        };
        installed()?;
        if !authorized() {
            return Err(NEED_GRANT.into());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut args = vec!["--ovpn-tunnel".to_string(), p.id.clone()];
        let password = if p.has_user_auth() {
            args.extend(["--user".into(), p.username.clone()]);
            password
        } else {
            ""
        };
        Ok((exe, args, format!("{password}\n{}\n{conf}", conf.len())))
    }

    // ---- tünel alt süreci ------------------------------------------------

    /// `multigate-vpn.exe --ovpn-tunnel <id> [--user <kullanıcı>]`; stdin'de
    /// parola, yapılandırma uzunluğu ve yapılandırma. Çıkış kodu: 0 kullanıcı
    /// kesti, 1 bağlantı koptu, 2 bağlanamadı.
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
        let (id, user) = match args {
            [id] => (id, None),
            [id, f, u] if f == "--user" => (id, Some(u.as_str())),
            _ => return Err("kullanım: --ovpn-tunnel <id> [--user <kullanıcı>]".into()),
        };
        if !valid_id(id) {
            return Err("geçersiz profil kimliği".into());
        }
        if user.is_some_and(|u| !valid_user(u)) {
            return Err("kullanıcı adı boş ya da geçersiz".into());
        }
        let (password, raw) =
            crate::ovpn::read_input(&mut std::io::stdin().lock(), user.is_some())?;
        let (password, raw): (Secret, Secret) = (password.into(), raw.into());
        let creds = match user {
            Some(u) => Some(
                auth_commands(u, &password)
                    .map(|(a, b)| (Secret::new(a), Secret::new(b)))
                    .ok_or("kullanıcı adı ya da parola çok uzun (en çok 255 bayt)")?,
            ),
            None => None,
        };
        drop(password);
        let conf = crate::ovpn::sanitize(&raw)?;
        drop(raw);
        let conf_text: Secret = config_text(&conf.text, user.is_some()).into();
        let needs_auth = conf.needs_auth;
        drop(Secret::new(conf.text));
        if user.is_none() && needs_auth {
            return Err("bu yapılandırma kullanıcı adı ve parola istiyor".into());
        }

        installed()?;
        if !authorized() {
            return Err(NEED_GRANT.into());
        }
        let _owner = take_owner(id)?;
        let dir = private_dir()?;
        // Mutex bizde: bu kimlikle kalan dosyalar ve openvpn sahipsizdir.
        if dir.join(format!("{id}.run")).exists() {
            say!("MULTIGATE-INFO: önceki oturumdan kalan OpenVPN kapatılıyor");
        }
        reap_id(&dir, id, Duration::from_secs(5));
        if dir.join(format!("{id}.run")).exists() {
            return Err(
                "Önceki oturumdan kalan OpenVPN kapatılamadı; biraz sonra yeniden dene.".into(),
            );
        }
        for other in ids_in(&dir) {
            if other != *id && !owned(&other) {
                reap_id(&dir, &other, Duration::from_secs(5));
            }
        }
        let files = Files::new(&dir, id);

        let nonce = u64::from_le_bytes(random_bytes::<8>()?);
        let event = event_name(id, nonce);
        let ev_name = wide(&event);
        let ev = Handle(
            unsafe { CreateEventW(None, true, false, PCWSTR(ev_name.as_ptr())) }
                .map_err(|e| e.to_string())?,
        );
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Err("çıkış olayı zaten var".into());
        }
        // Önce olayın adı: alt süreç bundan sonra ölse de openvpn indirilebilir.
        write_private(&files.run, run_file_text(&event, None).as_bytes())?;
        write_private(&files.conf, conf_text.as_bytes())?;
        drop(conf_text);

        let mpw: Secret = random_bytes::<16>()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into();
        let port = free_port()?;
        let options = openvpn_options(
            &files.conf.to_string_lossy(),
            &files.log.to_string_lossy(),
            &event,
            port,
        )?;
        let stdin_text: Secret = format!("{}\n", mpw.as_str()).into();
        let msg = Zeroizing::new(startup_message(
            &dir.to_string_lossy(),
            &options,
            &stdin_text,
        )?);
        drop(stdin_text);
        let mut bytes: Zeroizing<Vec<u8>> =
            Zeroizing::new(msg.iter().flat_map(|u| u.to_le_bytes()).collect());
        drop(msg);

        say!("MULTIGATE-INFO: OpenVPN hizmetiyle başlatılıyor");
        let mut pipe = connect_service()?;
        pipe.write_all(&bytes)
            .map_err(|e| format!("OpenVPN hizmetine yazılamadı: {e}"))?;
        bytes.iter_mut().for_each(|b| *b = 0);
        drop(bytes);
        let reply = read_message(&mut pipe).ok_or("OpenVPN hizmeti yanıt vermedi")?;
        let pid = match parse_service_reply(&reply) {
            Some(ServiceReply::Started(pid)) => pid,
            Some(ServiceReply::Error(code, text)) => return Err(service_error(code, &text)),
            None => {
                return Err(format!(
                    "OpenVPN hizmetinin yanıtı anlaşılamadı: {}",
                    one_line(&reply)
                ))
            }
        };
        let proc = match open_openvpn(pid) {
            Ok(h) => h,
            Err(e) => {
                // Tutamaç yoksa izlenemez: hemen indir. Çıkışı görülemez;
                // `.run` kalır, sonraki temizlik olayın kaybolmasını bekler.
                unsafe {
                    let _ = SetEvent(ev.0);
                }
                std::thread::sleep(Duration::from_secs(3));
                files.keep_run.set(true);
                return Err(e);
            }
        };
        let _ = std::fs::remove_file(&files.run);
        if let Err(e) = write_private(&files.run, run_file_text(&event, Some(pid)).as_bytes()) {
            // Kayıt olmadan bırakılırsa sonraki temizlik bulamaz: şimdi indir.
            unsafe {
                let _ = SetEvent(ev.0);
            }
            if unsafe { WaitForSingleObject(proc.0, 5000) } != WAIT_OBJECT_0 {
                unsafe {
                    let _ = TerminateProcess(proc.0, 1);
                }
            }
            return Err(e);
        }

        let (tx, rx) = mpsc::channel::<Ev>();
        {
            let tx = tx.clone();
            std::thread::spawn(move || {
                while let Some(m) = read_message(&mut pipe) {
                    let _ = tx.send(Ev::Service(m));
                }
            });
        }
        {
            let tx = tx.clone();
            let raw = proc.0 .0 as isize;
            std::thread::spawn(move || {
                let h = HANDLE(raw as *mut _);
                unsafe { WaitForSingleObject(h, INFINITE) };
                // Çıkış kodu okunamaz (sorgu hakkı yok); hizmet hatalı çıkışı
                // borudan bildirir.
                let _ = tx.send(Ev::Exited);
            });
        }
        {
            let tx = tx.clone();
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
                let _ = tx.send(Ev::Stop);
            });
        }

        let mut s = Session {
            files: &files,
            ev: &ev,
            proc: &proc,
            pid,
            out: None,
            queue: VecDeque::new(),
            inflight: false,
            held: false,
            up: false,
            auth_failed: false,
            mgmt_ok: false,
            adapter: None,
            creds,
            exited: false,
        };
        let code = s.drive(&rx, port, &mpw, &tx);
        drop(mpw);
        Ok(code)
    }

    struct Session<'a> {
        files: &'a Files,
        ev: &'a Handle,
        proc: &'a Handle,
        pid: u32,
        out: Option<std::net::TcpStream>,
        queue: VecDeque<Secret>,
        inflight: bool,
        held: bool,
        up: bool,
        auth_failed: bool,
        mgmt_ok: bool,
        adapter: Option<String>,
        creds: Option<(Secret, Secret)>,
        exited: bool,
    }

    impl Session<'_> {
        /// management'a bağlanır, sonra olayları openvpn çıkana kadar işler.
        fn drive(
            &mut self,
            rx: &mpsc::Receiver<Ev>,
            port: u16,
            mpw: &Secret,
            tx: &mpsc::Sender<Ev>,
        ) -> i32 {
            match self.connect_mgmt(rx, port, mpw, tx) {
                Ok(true) => {}
                Ok(false) => return self.finish(rx),
                Err(e) => {
                    say!("MULTIGATE-ERROR: {}", one_line(&e));
                    self.shutdown();
                    self.ensure_exit(rx, Duration::from_secs(6));
                    self.relay_log();
                    return 2;
                }
            }
            loop {
                match rx.recv() {
                    Ok(Ev::Line(l)) => self.on_line(&l),
                    Ok(Ev::Stop) => {
                        say!("MULTIGATE-INFO: bağlantı kesiliyor");
                        self.shutdown();
                        return self.finish(rx);
                    }
                    Ok(Ev::Exited) => {
                        self.exited = true;
                        return self.finish(rx);
                    }
                    Ok(Ev::Service(m)) => self.on_service(&m),
                    Ok(Ev::MgmtClosed) => {}
                    Err(_) => return self.finish(rx),
                }
            }
        }

        /// `Ok(false)`: bağlanmadan durduruldu ya da openvpn çıktı.
        fn connect_mgmt(
            &mut self,
            rx: &mpsc::Receiver<Ev>,
            port: u16,
            mpw: &Secret,
            tx: &mpsc::Sender<Ev>,
        ) -> Result<bool, String> {
            let target = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let t = Instant::now();
            let stream = loop {
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        Ev::Stop => {
                            self.shutdown();
                            return Ok(false);
                        }
                        Ev::Exited => {
                            self.exited = true;
                            return Ok(false);
                        }
                        Ev::Service(m) => self.on_service(&m),
                        _ => {}
                    }
                }
                if let Ok(s) =
                    std::net::TcpStream::connect_timeout(&target, Duration::from_millis(500))
                {
                    break s;
                }
                if t.elapsed() > Duration::from_secs(20) {
                    return Err("OpenVPN'in yönetim arayüzüne bağlanılamadı".into());
                }
                std::thread::sleep(Duration::from_millis(200));
            };
            // Karşı uç openvpn değilse (başka bir süreç portu kapmış) hiçbir
            // şey gönderilmez.
            let ours = stream.local_addr().map_err(|e| e.to_string())?;
            let pid = self.pid;
            if peer_pid(ours, target) != Some(pid) {
                return Err(
                    "yönetim portunu openvpn dışında bir süreç dinliyor; bağlanılmadı".into(),
                );
            }
            let reader = stream.try_clone().map_err(|e| e.to_string())?;
            {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(reader);
                    let mut buf = Vec::new();
                    loop {
                        buf.clear();
                        match r.by_ref().take(64 * 1024).read_until(b'\n', &mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let l = String::from_utf8_lossy(&buf).to_string();
                                if tx.send(Ev::Line(l)).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = tx.send(Ev::MgmtClosed);
                });
            }
            self.out = Some(stream);
            // İlk "komut" management parolası; yanıtı SUCCESS/ERROR.
            let first: Secret = format!("{}\n", mpw.as_str()).into();
            self.write_raw(&first);
            self.inflight = true;
            Ok(true)
        }

        fn write_raw(&mut self, s: &str) {
            if let Some(o) = self.out.as_mut() {
                let _ = o.write_all(s.as_bytes());
                let _ = o.flush();
            }
        }

        /// Komutlar tek tek gider: openvpn aynı TCP parçasındaki ikinci
        /// komutu düşürebiliyor; her biri yanıtını bekler.
        fn send(&mut self, cmd: Secret) {
            self.queue.push_back(cmd);
            self.pump();
        }

        fn pump(&mut self) {
            if self.inflight {
                return;
            }
            if let Some(mut c) = self.queue.pop_front() {
                c.push('\n');
                self.write_raw(&c);
                self.inflight = true;
            }
        }

        fn on_service(&mut self, m: &str) {
            if let Some(ServiceReply::Error(code, text)) = parse_service_reply(m) {
                if code == ERROR_OPENVPN_STARTUP {
                    say!("MULTIGATE-INFO: {}", one_line(&text));
                } else {
                    say!(
                        "MULTIGATE-INFO: OpenVPN hizmeti: {}",
                        service_error(code, &text)
                    );
                }
            }
        }

        fn on_line(&mut self, raw: &str) {
            match parse_mgmt(raw) {
                Mgmt::Success(_) => {
                    if !self.mgmt_ok {
                        self.mgmt_ok = true;
                        self.inflight = false;
                        self.send(Secret::new("state on".into()));
                        self.send(Secret::new("log on".into()));
                        return;
                    }
                    self.inflight = false;
                    self.pump();
                }
                Mgmt::Error(e) => {
                    self.inflight = false;
                    if !self.mgmt_ok {
                        say!("MULTIGATE-ERROR: OpenVPN yönetim arayüzü parolayı kabul etmedi");
                        self.shutdown();
                        return;
                    }
                    say!("MULTIGATE-INFO: openvpn: {}", one_line(e));
                    self.pump();
                }
                Mgmt::Hold => {
                    if !self.held {
                        // Yapılandırma okundu: özel anahtar diskte durmasın.
                        self.held = true;
                        let _ = std::fs::remove_file(&self.files.conf);
                    }
                    self.send(Secret::new("hold release".into()));
                }
                Mgmt::NeedAuth => match &self.creds {
                    Some((u, p)) => {
                        let (u, p) = (u.clone(), p.clone());
                        self.send(u);
                        self.send(p);
                    }
                    None => {
                        say!("MULTIGATE-ERROR: bu yapılandırma kullanıcı adı ve parola istiyor");
                        self.shutdown();
                    }
                },
                Mgmt::NeedOther(kind) => {
                    let msg = if kind == "Private Key" {
                        "Özel anahtar parolalı; parolalı anahtarlar henüz desteklenmiyor."
                            .to_string()
                    } else {
                        format!(
                            "OpenVPN desteklenmeyen bir bilgi istedi ({})",
                            one_line(kind)
                        )
                    };
                    say!("MULTIGATE-ERROR: {msg}");
                    self.shutdown();
                }
                Mgmt::AuthFailed => {
                    self.auth_failed = true;
                    say!("MULTIGATE-AUTH-FAILED");
                    say!("MULTIGATE-ERROR: Kullanıcı adı ya da parola kabul edilmedi.");
                }
                Mgmt::State { state, detail, ip } => match state {
                    "CONNECTED" => {
                        self.up = true;
                        let ip = ip
                            .parse::<std::net::Ipv4Addr>()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|_| "-".into());
                        let ad = self.adapter.clone().unwrap_or_else(|| "-".into());
                        if detail != "SUCCESS" {
                            say!(
                                "MULTIGATE-INFO: tünel hatalarla kuruldu ({})",
                                one_line(detail)
                            );
                        }
                        say!("{MARK_UP}{ip} {ad}");
                    }
                    "RECONNECTING" => {
                        say!("{MARK_RECONNECTING}");
                        say!(
                            "MULTIGATE-INFO: OpenVPN yeniden bağlanıyor ({})",
                            one_line(detail)
                        );
                    }
                    "EXITING" => say!("MULTIGATE-INFO: OpenVPN kapanıyor ({})", one_line(detail)),
                    _ => {}
                },
                Mgmt::Log(msg) => {
                    if let Some(a) = opened_adapter(msg) {
                        self.adapter = Some(one_line(a));
                    }
                    // "MANAGEMENT: CMD '…'" ve ">STATE" yankıları: bizim
                    // komutlarımız ve zaten işlenen durumlar, günlüğü kalabalıklaştırır.
                    let l = one_line(msg);
                    if !l.is_empty() && !l.starts_with("MANAGEMENT: ") {
                        say!("{l}");
                    }
                }
                Mgmt::Fatal(msg) => say!("{}", one_line(msg)),
                Mgmt::Other => {}
            }
        }

        /// openvpn'i temiz kapatır (çıkış olayı); çıkışı `finish` bekler.
        fn shutdown(&mut self) {
            STOPPING.store(true, Ordering::SeqCst);
            unsafe {
                let _ = SetEvent(self.ev.0);
            }
        }

        fn wait_exit(&mut self, rx: &mpsc::Receiver<Ev>, max: Duration) -> bool {
            if self.exited {
                return true;
            }
            let t = Instant::now();
            while t.elapsed() < max {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(Ev::Exited) => {
                        self.exited = true;
                        break;
                    }
                    Ok(Ev::Line(l)) => self.on_line(&l),
                    Ok(Ev::Service(m)) => self.on_service(&m),
                    _ => {}
                }
            }
            self.exited
        }

        /// openvpn çıktı ya da çıkıyor: kalan satırları işle, gerekirse
        /// sonlandır, tünel sürecinin çıkış kodunu ver.
        /// openvpn'in çıkmasını bekler, gerekirse sonlandırır. Çıkışı yine
        /// görülemezse `.run` silinmez (sonraki temizlik yeniden dener).
        fn ensure_exit(&mut self, rx: &mpsc::Receiver<Ev>, wait: Duration) {
            if self.wait_exit(rx, wait) {
                return;
            }
            unsafe {
                let _ = TerminateProcess(self.proc.0, 1);
            }
            if !self.wait_exit(rx, Duration::from_secs(2)) {
                self.files.keep_run.set(true);
                say!("MULTIGATE-INFO: OpenVPN'in kapandığı görülemedi; sonraki temizlikte yeniden denenecek");
            }
        }

        fn finish(&mut self, rx: &mpsc::Receiver<Ev>) -> i32 {
            self.ensure_exit(rx, Duration::from_secs(5));
            // Son management satırları (AUTH_FAILED gibi) çıkıştan sonra gelebilir.
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(1) {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(Ev::Line(l)) => self.on_line(&l),
                    Ok(Ev::Service(m)) => self.on_service(&m),
                    Ok(Ev::MgmtClosed) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    _ => {}
                }
            }
            if !self.mgmt_ok {
                self.relay_log();
            }
            self.files.remove();
            if self.auth_failed {
                return 2;
            }
            if STOPPING.load(Ordering::SeqCst) {
                say!("MULTIGATE-INFO: bağlantı kesildi");
                return 0;
            }
            say!("MULTIGATE-INFO: OpenVPN kapandı");
            if self.up {
                1
            } else {
                2
            }
        }

        /// management'a bağlanılamadıysa openvpn'in günlük dosyası tek bilgi
        /// kaynağıdır (ör. yapılandırma hatası): son satırlar iletilir.
        fn relay_log(&self) {
            let Ok(text) = std::fs::read(&self.files.log) else {
                return;
            };
            let text = String::from_utf8_lossy(&text);
            let lines: Vec<&str> = text.lines().collect();
            for l in &lines[lines.len().saturating_sub(40)..] {
                // "2026-01-01 12:00:00 ileti": zaman damgası uygulamada atılır.
                let l = one_line(l);
                if !l.is_empty() {
                    say!("{l}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        assert_eq!(owner_name("office"), "Local\\MultiGateVPN-ovpn-office");
        let e = event_name("home-vpn", 0x0123_4567_89ab_cdef);
        assert_eq!(e, "MultiGateVPN-ovpn-home-vpn-0123456789abcdef");
        assert_eq!(event_id(&e), Some("home-vpn"));
        assert_eq!(event_id("MultiGateVPN-ovpn-x-1"), None);
        assert_eq!(event_id("MultiGateVPN-ovpn-x-0123456789ABCDEF"), None);
        assert_eq!(event_id("Other-x-0123456789abcdef"), None);
        assert_eq!(event_id("MultiGateVPN-ovpn-Bad Id-0123456789abcdef"), None);
        assert_eq!(event_id("MultiGateVPN-ovpn--0123456789abcdef"), None);
    }

    #[test]
    fn run_file() {
        let e = event_name("a", 7);
        let t = run_file_text(&e, Some(4242));
        assert_eq!(parse_run_file("a", &t), Some((e.as_str(), Some(4242))));
        let t = run_file_text(&e, None);
        assert_eq!(parse_run_file("a", &t), Some((e.as_str(), None)));
        // Başka profilin olayı ya da yabancı ad kabul edilmez.
        assert_eq!(parse_run_file("b", &t), None);
        assert_eq!(parse_run_file("a", "Global\\Something\n12\n"), None);
        assert_eq!(parse_run_file("a", ""), None);
    }

    #[test]
    fn command_line_quoting() {
        assert_eq!(quote_arg("C:\\x\\a.ovpn").unwrap(), "C:\\x\\a.ovpn");
        assert_eq!(
            quote_arg("C:\\Users\\u\\AppData\\Local\\MultiGate VPN\\ovpn\\a.ovpn").unwrap(),
            "\"C:\\Users\\u\\AppData\\Local\\MultiGate VPN\\ovpn\\a.ovpn\""
        );
        assert_eq!(quote_arg("C:\\a b\\").unwrap(), "\"C:\\a b\\\\\"");
        assert!(quote_arg("a\"b").is_err());
        assert!(quote_arg("a\nb").is_err());
        assert!(quote_arg("").is_err());
    }

    #[test]
    fn options_use_only_whitelisted_flags() {
        let ev = event_name("a", 1);
        let o = openvpn_options(
            "C:\\Users\\u\\AppData\\Local\\MultiGate VPN\\ovpn\\a.ovpn",
            "C:\\Users\\u\\AppData\\Local\\MultiGate VPN\\ovpn\\a.log",
            &ev,
            40123,
        )
        .unwrap();
        assert!(o.starts_with("--pull-filter ignore verb --pull-filter ignore mute "));
        assert!(o.contains("--pull-filter ignore block-outside-dns"));
        assert!(o.contains("--pull-filter ignore route-method"));
        assert!(o.contains("--pull-filter ignore dns "));
        assert!(o.contains(&format!("--service {ev} 0")));
        assert!(o.contains("--management 127.0.0.1 40123 stdin"));
        assert!(o.ends_with("--management-query-passwords --management-hold"));
        // validate.c global_white_list (+ config, yetki ister).
        let allowed = [
            "auth-retry",
            "config",
            "log",
            "management",
            "management-hold",
            "management-query-passwords",
            "service",
            "verb",
            "pull-filter",
            "script-security",
        ];
        for w in o.split(' ').filter(|w| w.starts_with("--")) {
            assert!(allowed.contains(&&w[2..]), "{w}");
        }
        // Pull-filter'lar yapılandırmadan önce gelir (ilk eşleşen kazanır).
        assert!(o.find("--pull-filter").unwrap() < o.find("--config").unwrap());
        assert!(o.rfind("--pull-filter").unwrap() < o.find("--config").unwrap());
        assert!(o.find("--auth-retry").unwrap() > o.find("--config").unwrap());
        assert!(openvpn_options("a", "b", "x", 1).is_err());
    }

    #[test]
    fn config_gets_client_and_auth() {
        assert_eq!(
            config_text("remote vpn.example.com 1194\n", false),
            "remote vpn.example.com 1194\nclient\ndev tun\n"
        );
        assert!(config_text("remote vpn.example.com", true).ends_with("dev tun\nauth-user-pass\n"));
    }

    #[test]
    fn startup_message_encoding_and_limit() {
        let m = startup_message("C:\\d", "--config x", "pw\n").unwrap();
        let expect: Vec<u16> = "C:\\d\0--config x\0pw\n\0".encode_utf16().collect();
        assert_eq!(m, expect);
        // UTF-16 birimleriyle sayılır: "ş" tek birim, "𝄞" iki.
        let m = startup_message("ş", "--a 𝄞", "").unwrap();
        // "ş" NUL "--a " (4) + 2 NUL "" NUL = 1 + 1 + 6 + 1 + 1
        assert_eq!(m.len(), 10);
        // Tam sınır geçer, bir fazlası geçmez.
        let fill = |n: usize| format!("--{}", "x".repeat(n - 2));
        assert!(startup_message("d", &fill(STARTUP_MAX - 4), "").is_ok());
        assert!(startup_message("d", &fill(STARTUP_MAX - 3), "").is_err());
        assert!(startup_message("d", "config x", "").is_err());
        assert!(startup_message("d", "--a\0b", "").is_err());
    }

    #[test]
    fn service_replies() {
        assert_eq!(
            parse_service_reply("0x00000000\n0x00001a2b\nProcess ID"),
            Some(ServiceReply::Started(0x1a2b))
        );
        match parse_service_reply(
            "0x20000001\nYou have specified a config file location (x relative to y) that requires admin approval.\nGetStartupData",
        ) {
            Some(ServiceReply::Error(c, t)) => {
                assert_eq!(c, 0x2000_0001);
                assert!(t.contains("admin approval"));
                assert!(service_error(c, &t).contains("yetki ver"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_service_reply("0x20000000\nOpenVPN exited with error: exit code = 1\n"),
            Some(ServiceReply::Error(
                ERROR_OPENVPN_STARTUP,
                "OpenVPN exited with error: exit code = 1".into()
            ))
        );
        // Hizmet metni uygulama işaretini taklit edemez.
        match parse_service_reply("0x00000005\nMULTIGATE-OVPN-UP: 1.2.3.4 x\n") {
            Some(ServiceReply::Error(5, t)) => assert!(t.starts_with("openvpn: ")),
            other => panic!("{other:?}"),
        }
        assert_eq!(parse_service_reply("0x00000000\n0x0\nProcess ID"), None);
        assert_eq!(parse_service_reply("hello"), None);
        assert_eq!(parse_service_reply(""), None);
    }

    #[test]
    fn management_quoting() {
        assert_eq!(mgmt_quote("user").unwrap(), "\"user\"");
        assert_eq!(mgmt_quote("a\"b\\c d").unwrap(), "\"a\\\"b\\\\c d\"");
        assert!(mgmt_quote("a\nsignal SIGTERM").is_none());
        assert!(mgmt_quote("a\rb").is_none());
        assert!(mgmt_quote(&"x".repeat(255)).is_some());
        assert!(mgmt_quote(&"x".repeat(256)).is_none());
        // Bayt sayılır: "ş" iki bayt.
        assert!(mgmt_quote(&"ş".repeat(128)).is_none());
        let (u, p) = auth_commands("ali@example.com", "p\"w\\").unwrap();
        assert_eq!(u, "username \"Auth\" \"ali@example.com\"");
        assert_eq!(p, "password \"Auth\" \"p\\\"w\\\\\"");
        assert!(auth_commands("u", "a\nb").is_none());
        assert!(valid_user("ali"));
        assert!(!valid_user(" ali"));
        assert!(!valid_user(""));
        assert!(!valid_user("a\tb"));
    }

    #[test]
    fn management_lines() {
        assert_eq!(
            parse_mgmt(">STATE:1733650000,CONNECTED,SUCCESS,10.8.0.6,203.0.113.5,1194,,\r\n"),
            Mgmt::State {
                state: "CONNECTED",
                detail: "SUCCESS",
                ip: "10.8.0.6"
            }
        );
        assert_eq!(
            parse_mgmt(">STATE:1733650001,RECONNECTING,ping-restart,,,,,"),
            Mgmt::State {
                state: "RECONNECTING",
                detail: "ping-restart",
                ip: ""
            }
        );
        assert_eq!(
            parse_mgmt(">LOG:1733650000,I,TCP/UDP: Preserving recently used remote address: [AF_INET]203.0.113.5:1194"),
            Mgmt::Log("TCP/UDP: Preserving recently used remote address: [AF_INET]203.0.113.5:1194")
        );
        assert_eq!(
            parse_mgmt(">LOG:1733650000,,ovpn-dco device [OpenVPN Data Channel Offload #2] opened"),
            Mgmt::Log("ovpn-dco device [OpenVPN Data Channel Offload #2] opened")
        );
        assert_eq!(parse_mgmt(">HOLD:Waiting for hold release:0"), Mgmt::Hold);
        assert_eq!(
            parse_mgmt(">PASSWORD:Need 'Auth' username/password"),
            Mgmt::NeedAuth
        );
        assert_eq!(
            parse_mgmt(">PASSWORD:Need 'Private Key' password"),
            Mgmt::NeedOther("Private Key")
        );
        assert_eq!(
            parse_mgmt(">PASSWORD:Verification Failed: 'Auth'"),
            Mgmt::AuthFailed
        );
        assert_eq!(
            parse_mgmt(">PASSWORD:Verification Failed: 'Auth' ['bad user']"),
            Mgmt::AuthFailed
        );
        assert_eq!(
            parse_mgmt(">FATAL:Cannot open TUN/TAP dev"),
            Mgmt::Fatal("Cannot open TUN/TAP dev")
        );
        assert_eq!(
            parse_mgmt("ENTER PASSWORD:SUCCESS: password is correct"),
            Mgmt::Success("password is correct")
        );
        assert_eq!(
            parse_mgmt("ERROR: bad password"),
            Mgmt::Error("bad password")
        );
        assert_eq!(
            parse_mgmt("SUCCESS: 'Auth' username entered, but not yet verified"),
            Mgmt::Success("'Auth' username entered, but not yet verified")
        );
        assert_eq!(
            parse_mgmt(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info"),
            Mgmt::Other
        );
        assert_eq!(parse_mgmt(">PASSWORD:Auth-Token:abc"), Mgmt::Other);
        // Satır ortasındaki işaret durum sayılmaz.
        assert_eq!(
            parse_mgmt("x >STATE:1,CONNECTED,SUCCESS,1.2.3.4"),
            Mgmt::Other
        );
    }

    #[test]
    fn adapters_from_log() {
        assert_eq!(
            opened_adapter("ovpn-dco device [OpenVPN Data Channel Offload #2] opened"),
            Some("OpenVPN Data Channel Offload #2")
        );
        assert_eq!(
            opened_adapter("tap-windows6 device [OpenVPN TAP-Windows6] opened"),
            Some("OpenVPN TAP-Windows6")
        );
        assert_eq!(opened_adapter("evil device [x] opened"), None);
        assert_eq!(opened_adapter("ovpn-dco device [] opened"), None);
        assert_eq!(opened_adapter("PUSH: ovpn-dco device [x] opened!"), None);
    }

    #[test]
    fn text_cannot_forge_marks() {
        assert_eq!(one_line("a\r\nMULTIGATE-EXIT: 0"), "a  MULTIGATE-EXIT: 0");
        assert!(one_line("MULTIGATE-OVPN-UP: 1.2.3.4 x").starts_with("openvpn: "));
        assert_eq!(one_line(&"x".repeat(5000)).len(), 1000);
    }

    #[test]
    fn group_and_sid_validation() {
        assert!(valid_group("OpenVPN Administrators"));
        assert!(valid_group("OpenVPN Yöneticileri"));
        for bad in [
            "",
            " OpenVPN",
            "a\"b",
            "a&b",
            "a/b",
            "a\\b",
            "a%b",
            "x\ny",
            &"a".repeat(65),
        ] {
            assert!(!valid_group(bad), "{bad}");
        }
        assert!(valid_user_sid(
            "S-1-5-21-1004336348-1177238915-682003330-1001"
        ));
        assert!(valid_user_sid(
            "S-1-12-1-1234567890-1234567890-1234567890-1234567890"
        ));
        for bad in [
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-21-1-2",
            "S-1-5-21-1-2-x",
            "S-1-5-21-1-2-3-",
            "S-1-5-21-1-2-3-4 /add",
            "S-1-5-21-99999999999-1-2-3",
            // Yerleşik Administrator ve Guest.
            "S-1-5-21-1004336348-1177238915-682003330-500",
            "S-1-5-21-1004336348-1177238915-682003330-501",
        ] {
            assert!(!valid_user_sid(bad), "{bad}");
        }
        assert!(valid_user_sid(
            "S-1-5-21-1004336348-1177238915-682003330-5001"
        ));
        assert!(builtin_sid("S-1-5-32-544"));
        assert!(builtin_sid("s-1-5-32-555"));
        assert!(!builtin_sid("S-1-5-21-1-2-3-1010"));
        assert!(!builtin_sid("S-1-5-3"));
        assert!(!builtin_sid(""));
    }

    #[test]
    fn powershell_quoting() {
        assert_eq!(
            ps_quote("OpenVPN Administrators").unwrap(),
            "'OpenVPN Administrators'"
        );
        for bad in [
            "",
            "a'b",
            "a\u{2018}b",
            "a\u{2019}b",
            "a\u{201A}b",
            "a\u{201B}b",
            "a\nb",
        ] {
            assert!(ps_quote(bad).is_none(), "{bad:?}");
        }
        // PowerShell'de çift tırnak, $ ve ters tırnak tek tırnak içinde düz metindir.
        assert_eq!(ps_quote("a\"$`b").unwrap(), "'a\"$`b'");
    }

    #[test]
    fn grant_script_contains_only_quoted_values() {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let s = grant_script(r"C:\Windows\system32", "OpenVPN Administrators", sid).unwrap();
        assert!(s.contains("$m = 'C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\Modules'\n"));
        assert!(s.contains("$g = 'OpenVPN Administrators'\n"));
        assert!(s.contains(&format!("SecurityIdentifier]::new('{sid}')")));
        assert!(!s.contains('@'));
        // Komutlar modül adıyla çağrılır; Utility modülü kullanılmaz.
        for c in ["Get-LocalGroup", "New-LocalGroup", "Add-LocalGroupMember"] {
            assert!(
                s.contains(&format!("Microsoft.PowerShell.LocalAccounts\\{c} ")),
                "{c}"
            );
        }
        assert!(!s.contains("New-Object") && !s.contains("Out-Null"));
        assert!(s.contains("StartsWith('S-1-5-32-')"));

        assert!(grant_script(r"C:\Windows\system32", "a'b", sid).is_err());
        assert!(grant_script(r"C:\Windows\system32", "Administrators'; x", sid).is_err());
        assert!(grant_script(
            r"C:\Windows\system32",
            "OpenVPN Administrators",
            "S-1-5-32-544"
        )
        .is_err());
        assert!(grant_script(
            r"C:\Windows\system32",
            "OpenVPN Administrators",
            &format!("{sid}'")
        )
        .is_err());
        assert!(grant_script(r"C:\Win'dows\system32", "OpenVPN Administrators", sid).is_err());
        assert!(grant_script(r"Windows\system32", "OpenVPN Administrators", sid).is_err());
        assert!(grant_script(r"C:\Windows\system32\", "OpenVPN Administrators", sid).is_err());
    }

    #[test]
    fn encoded_command() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
        // UTF-16LE: "a" -> 61 00, "ş" -> 5f 01.
        assert_eq!(
            powershell_params("aş"),
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand YQBfAQ=="
        );
    }

    #[test]
    fn grant_exit_codes() {
        assert_eq!(grant_exit_message(0), None);
        assert!(grant_exit_message(259).unwrap().contains("zaman aşımı"));
        assert!(grant_exit_message(3).unwrap().contains("grup"));
        assert!(grant_exit_message(77).unwrap().contains("77"));
    }

    #[test]
    fn versions() {
        assert_eq!(version_of(0x0002_0007), (2, 7));
        assert!(version_of(0x0002_0007) >= MIN_VERSION);
        assert!(version_of(0x0002_0006) < MIN_VERSION);
        assert!(version_of(0x0003_0000) >= MIN_VERSION);
    }
}

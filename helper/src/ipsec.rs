//! Fortinet IPsec: strongSwan'ın charon servisi, vici soketi üzerinden.
//!
//! Bütün IPsec profilleri tek bir charon'u paylaşır (UDP 500/4500'ü tek süreç
//! dinleyebilir). charon ilk IPsec bağlantısında başlatılır, son bağlantı
//! kapanınca durdurulur. Ayarlarını Homebrew'un kullanıcıya yazılabilir
//! dizininden değil, root'a ait kendi dosyamızdan okur. Bağlantılar ve
//! gizli bilgiler vici ile, yapılandırılmış mesaj olarak yüklenir: diske
//! yazılmaz, metin dosyasına kullanıcı girdisi karışmaz.
//!
//! charon tek olduğu için gizli bilgiler bağlantıya değil kimliklere bağlıdır.
//! Bir profilin PSK'sı ve parolası başka bir sunucuya sunulamasın diye:
//! sahipleri yalnızca ağ geçidinin IP'sidir, karşı tarafın kimliği o IP'ye
//! sabitlenir ve aynı ağ geçidine ikinci bir bağlantı yüklenmez.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    catch_signals, id_busy, input_done, lock_id, parse_flags, read_line, run_dir, signalled,
    take_id, valid_host, valid_value, watch_stdin, R, RUN_DIR, SAFE_PATH,
};

const CHARON: [&str; 2] = [
    "/opt/homebrew/opt/strongswan/libexec/ipsec/charon",
    "/usr/local/opt/strongswan/libexec/ipsec/charon",
];
const DH_GROUPS: [(&str, &str); 8] = [
    ("2", "modp1024"),
    ("5", "modp1536"),
    ("14", "modp2048"),
    ("15", "modp3072"),
    ("16", "modp4096"),
    ("19", "ecp256"),
    ("20", "ecp384"),
    ("21", "ecp521"),
];

/// charon'un dosyaları ayrı bir dizinde: profil dosyalarıyla (`<id>.pid`,
/// `<id>.lock`) aynı ad alanını paylaşmasınlar.
fn dir() -> String {
    format!("{RUN_DIR}/ipsec")
}

fn make_dir() -> R<()> {
    use std::os::unix::fs::PermissionsExt;
    run_dir()?;
    let d = dir();
    fs::create_dir_all(&d).map_err(|e| format!("{d} oluşturulamadı: {e}"))?;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn socket_path() -> String {
    format!("{}/charon.vici", dir())
}

fn conf_path() -> String {
    format!("{}/strongswan.conf", dir())
}

fn charon_pid_path() -> String {
    format!("{}/charon.pid", dir())
}

/// charon'un ayarları. Yalnızca PSK + XAuth/EAP-MSCHAPv2 ve ağ geçidi
/// sertifikasının doğrulanması için gerekenler yüklenir. x509, pubkey, pkcs1
/// ve constraints yalnız sertifika ayrıştırır ve zinciri denetler; pem,
/// vici'nin sertifika verisini (PEM ya da DER) çözmesi için gerekir ve
/// kendiliğinden dosya okumaz. Güven kökleri yardımcının içine gömülü Let's
/// Encrypt kökleridir (CA_CERTS). updown (kabuk betiği çalıştırır), osx-attr
/// (bütün sistemin DNS'ini değiştirir), revocation/curl (ağdan dosya çeker),
/// pkcs8 (özel anahtar okur) ve parolayı düz metin gönderen EAP yöntemleri
/// bilerek yüklenmez.
///
/// `install_routes = no`: rotaları charon değil yardımcı kurar (bkz.
/// "rotalar" bölümü). kernel-pfkey bu ayarı her çıkış politikasında okur.
fn charon_conf() -> String {
    format!(
        "charon {{\n\
         \x20 load_modular = no\n\
         \x20 load = nonce openssl kdf kernel-pfkey kernel-pfroute socket-default vici \
         xauth-generic unity eap-identity eap-mschapv2 x509 pubkey pkcs1 pem constraints\n\
         \x20 cisco_unity = yes\n\
         \x20 install_virtual_ip = yes\n\
         \x20 install_routes = no\n\
         \x20 retransmit_tries = 3\n\
         \x20 plugins {{\n\
         \x20   vici {{\n\
         \x20     socket = unix://{}\n\
         \x20   }}\n\
         \x20 }}\n\
         \x20 syslog {{\n\
         \x20   identifier = multigate-charon\n\
         \x20 }}\n\
         }}\n",
        socket_path()
    )
}

// ---------- vici ----------
//
// Paket: 4 bayt uzunluk (big endian), 1 bayt tür, adlı türlerde 1 bayt ad
// uzunluğu ve ad, ardından mesaj. Mesaj öğeleri: bölüm başı/sonu, anahtar =
// değer (2 bayt uzunluk), liste başı/öğesi/sonu.

const CMD_REQUEST: u8 = 0;
const CMD_RESPONSE: u8 = 1;
const CMD_UNKNOWN: u8 = 2;
const EVENT_REGISTER: u8 = 3;
const EVENT_CONFIRM: u8 = 5;
const EVENT_UNKNOWN: u8 = 6;
const EVENT: u8 = 7;

const SECTION_START: u8 = 1;
const SECTION_END: u8 = 2;
const KEY_VALUE: u8 = 3;
const LIST_START: u8 = 4;
const LIST_ITEM: u8 = 5;
const LIST_END: u8 = 6;

const MAX_PACKET: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum V {
    S(Vec<u8>),
    L(Vec<Vec<u8>>),
    M(Msg),
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Msg(pub Vec<(String, V)>);

impl Msg {
    pub fn kv(mut self, k: &str, v: impl AsRef<[u8]>) -> Self {
        self.0.push((k.into(), V::S(v.as_ref().to_vec())));
        self
    }

    pub fn list(mut self, k: &str, items: &[String]) -> Self {
        let items = items.iter().map(|s| s.as_bytes().to_vec()).collect();
        self.0.push((k.into(), V::L(items)));
        self
    }

    pub fn sec(mut self, k: &str, m: Msg) -> Self {
        self.0.push((k.into(), V::M(m)));
        self
    }

    pub fn get(&self, k: &str) -> Option<&V> {
        self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v)
    }

    pub fn str(&self, k: &str) -> Option<String> {
        match self.get(k)? {
            V::S(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }

    pub fn strs(&self, k: &str) -> Vec<String> {
        match self.get(k) {
            Some(V::L(items)) => items
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> R<()> {
        fn name(out: &mut Vec<u8>, n: &str) -> R<()> {
            let len = u8::try_from(n.len()).map_err(|_| "vici: ad çok uzun")?;
            out.push(len);
            out.extend_from_slice(n.as_bytes());
            Ok(())
        }
        fn value(out: &mut Vec<u8>, v: &[u8]) -> R<()> {
            let len = u16::try_from(v.len()).map_err(|_| "vici: değer çok uzun")?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(v);
            Ok(())
        }
        for (k, v) in &self.0 {
            match v {
                V::S(s) => {
                    out.push(KEY_VALUE);
                    name(out, k)?;
                    value(out, s)?;
                }
                V::L(items) => {
                    out.push(LIST_START);
                    name(out, k)?;
                    for i in items {
                        out.push(LIST_ITEM);
                        value(out, i)?;
                    }
                    out.push(LIST_END);
                }
                V::M(m) => {
                    out.push(SECTION_START);
                    name(out, k)?;
                    m.encode(out)?;
                    out.push(SECTION_END);
                }
            }
        }
        Ok(())
    }

    pub fn decode(b: &[u8]) -> R<Msg> {
        let bad = || "vici: bozuk mesaj".to_string();
        let mut stack: Vec<(String, Msg)> = vec![(String::new(), Msg::default())];
        let mut list: Option<(String, Vec<Vec<u8>>)> = None;
        let mut i = 0;
        let take_name = |i: &mut usize| -> R<String> {
            let len = *b.get(*i).ok_or_else(bad)? as usize;
            let s = b.get(*i + 1..*i + 1 + len).ok_or_else(bad)?;
            *i += 1 + len;
            Ok(String::from_utf8_lossy(s).into_owned())
        };
        let take_value = |i: &mut usize| -> R<Vec<u8>> {
            let hi = *b.get(*i).ok_or_else(bad)? as usize;
            let lo = *b.get(*i + 1).ok_or_else(bad)? as usize;
            let len = hi << 8 | lo;
            let v = b.get(*i + 2..*i + 2 + len).ok_or_else(bad)?;
            *i += 2 + len;
            Ok(v.to_vec())
        };
        while i < b.len() {
            let t = b[i];
            i += 1;
            match t {
                SECTION_START => {
                    if stack.len() > 32 {
                        return Err(bad());
                    }
                    let n = take_name(&mut i)?;
                    stack.push((n, Msg::default()));
                }
                SECTION_END => {
                    if stack.len() < 2 {
                        return Err(bad());
                    }
                    let (n, m) = stack.pop().ok_or_else(bad)?;
                    stack.last_mut().ok_or_else(bad)?.1 .0.push((n, V::M(m)));
                }
                KEY_VALUE => {
                    let n = take_name(&mut i)?;
                    let v = take_value(&mut i)?;
                    stack.last_mut().ok_or_else(bad)?.1 .0.push((n, V::S(v)));
                }
                LIST_START => list = Some((take_name(&mut i)?, Vec::new())),
                LIST_ITEM => {
                    let v = take_value(&mut i)?;
                    list.as_mut().ok_or_else(bad)?.1.push(v);
                }
                LIST_END => {
                    let (n, items) = list.take().ok_or_else(bad)?;
                    stack
                        .last_mut()
                        .ok_or_else(bad)?
                        .1
                         .0
                        .push((n, V::L(items)));
                }
                _ => return Err(bad()),
            }
        }
        if stack.len() != 1 || list.is_some() {
            return Err(bad());
        }
        Ok(stack.pop().ok_or_else(bad)?.1)
    }
}

pub struct Vici(UnixStream);

impl Vici {
    fn open() -> R<Vici> {
        let s = UnixStream::connect(socket_path())
            .map_err(|e| format!("charon'a bağlanılamadı: {e}"))?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        Ok(Vici(s))
    }

    fn send(&mut self, ty: u8, name: &str, msg: Option<&Msg>) -> R<()> {
        let mut body = vec![ty];
        body.push(u8::try_from(name.len()).map_err(|_| "vici: ad çok uzun")?);
        body.extend_from_slice(name.as_bytes());
        if let Some(m) = msg {
            m.encode(&mut body)?;
        }
        let mut pkt = (body.len() as u32).to_be_bytes().to_vec();
        pkt.extend_from_slice(&body);
        self.0.write_all(&pkt).map_err(|e| format!("vici: {e}"))
    }

    fn recv(&mut self) -> R<(u8, Vec<u8>)> {
        let mut len = [0u8; 4];
        self.0
            .read_exact(&mut len)
            .map_err(|e| format!("vici: {e}"))?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_PACKET {
            return Err("vici: geçersiz paket boyu".into());
        }
        let mut buf = vec![0u8; len];
        self.0
            .read_exact(&mut buf)
            .map_err(|e| format!("vici: {e}"))?;
        let ty = buf.remove(0);
        Ok((ty, buf))
    }

    fn register(&mut self, event: &str) -> R<()> {
        self.send(EVENT_REGISTER, event, None)?;
        match self.recv()?.0 {
            EVENT_CONFIRM => Ok(()),
            EVENT_UNKNOWN => Err(format!("vici: bilinmeyen olay {event}")),
            _ => Err("vici: beklenmeyen yanıt".into()),
        }
    }

    /// Komutu gönderir; yanıt gelene kadar gelen olayları `on_event`e verir.
    fn call(&mut self, cmd: &str, msg: Msg, on_event: &mut dyn FnMut(&str, &Msg)) -> R<Msg> {
        self.send(CMD_REQUEST, cmd, Some(&msg))?;
        loop {
            let (ty, rest) = self.recv()?;
            match ty {
                CMD_RESPONSE => return Msg::decode(&rest),
                CMD_UNKNOWN => return Err(format!("vici: bilinmeyen komut {cmd}")),
                EVENT => {
                    let len = *rest.first().ok_or("vici: bozuk olay")? as usize;
                    let name = rest.get(1..1 + len).ok_or("vici: bozuk olay")?;
                    let name = String::from_utf8_lossy(name).into_owned();
                    if let Ok(m) = Msg::decode(&rest[1 + len..]) {
                        on_event(&name, &m);
                    }
                }
                _ => {}
            }
        }
    }

    fn simple(&mut self, cmd: &str, msg: Msg) -> R<Msg> {
        self.call(cmd, msg, &mut |_, _| {})
    }
}

fn ok(m: R<Msg>) -> R<Msg> {
    let m = m?;
    if m.str("success").as_deref() == Some("yes") {
        Ok(m)
    } else {
        Err(m
            .str("errmsg")
            .unwrap_or_else(|| "charon isteği reddetti".into()))
    }
}

// ---------- charon ----------

fn charon_bin() -> R<&'static str> {
    CHARON
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| "strongSwan bulunamadı (Homebrew ile kur: brew install strongswan)".into())
}

/// Bütün IPsec işlemleri için tek kilit: charon'u başlatma, yükleme ve
/// durdurma birbirine karışmasın. Bekleyerek alınır.
fn global_lock() -> R<File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(format!("{}/ipsec.lock", dir()))
        .map_err(|e| format!("kilit dosyası açılamadı: {e}"))?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err("IPsec kilidi alınamadı".into());
    }
    Ok(f)
}

/// pid, bizim başlattığımız root charon mu? (Eski pid başka bir sürece
/// geçmişse ona sinyal gönderilmesin.)
fn is_charon(pid: i32) -> bool {
    crate::alive(pid)
        && Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "uid=,comm="])
            .output()
            .map(|o| {
                let out = String::from_utf8_lossy(&o.stdout).to_string();
                let mut it = out.split_whitespace();
                it.next() == Some("0") && it.next().is_some_and(|c| CHARON.contains(&c))
            })
            .unwrap_or(false)
}

fn forget_charon() {
    let _ = fs::remove_file(charon_pid_path());
    let _ = fs::remove_file(conf_path());
}

fn ensure_charon() -> R<()> {
    if Vici::open().is_ok() {
        return Ok(());
    }
    let bin = charon_bin()?;
    let conf = conf_path();
    let _ = fs::remove_file(&conf);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&conf)
        .and_then(|mut f| f.write_all(charon_conf().as_bytes()))
        .map_err(|e| format!("strongSwan ayarı yazılamadı: {e}"))?;
    let _ = fs::remove_file(socket_path());

    let mut child = Command::new(bin)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("STRONGSWAN_CONF", &conf)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Kendi süreç grubunda: yardımcıya gelen sinyaller charon'a gitmesin.
        .process_group(0)
        .spawn()
        .map_err(|e| format!("charon başlatılamadı: {e}"))?;
    let _ = fs::write(charon_pid_path(), format!("{}\n", child.id()));

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if Vici::open().is_ok() {
            return Ok(());
        }
        if let Ok(Some(_)) = child.try_wait() {
            forget_charon();
            return Err(
                "charon hemen kapandı. Başka bir IPsec istemcisi (ör. FortiClient IPsec \
                        ya da elle başlatılmış strongSwan) çalışıyor olabilir."
                    .into(),
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    forget_charon();
    Err("charon zamanında hazır olmadı".into())
}

/// Bekçisi kalmamış (yardımcısı sinyalle ölmüş) bağlantıları siler. Her
/// bekçi, bağlantı boyunca kendi profil kilidini tutar.
fn reap_orphans(v: &mut Vici, except: &str) {
    let Ok(m) = v.simple("get-conns", Msg::default()) else {
        return;
    };
    for name in m.strs("conns") {
        if name != except && crate::valid_id(&name) && !id_busy(&name) {
            unload(v, &name);
        }
    }
    reap_excl(except);
    crate::dns::reap(except);
}

/// Sertifika kipinde sunucu adı: noktalı etiketler, sonda nokta yok, son
/// etikette en az bir harf (IP ya da sayıya çözülen yazımlar olmaz).
fn is_dns_name(h: &str) -> bool {
    !h.ends_with('.')
        && h.split('.').all(|l| !l.is_empty())
        && h.rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Karşılaştırma için kimlik: "fqdn:" öneki atılır, küçük harfe çevrilir
/// (charon list-conns'ta kimlikleri öneksiz yazar). Sertifika kipindeki
/// "CN=..." kimliği '=' içerdiğinden hiçbir kullanıcı adına ya da yerel
/// kimliğe eşit olamaz.
fn ident_key(s: &str) -> String {
    s.strip_prefix("fqdn:").unwrap_or(s).to_ascii_lowercase()
}

/// Bağlantının yerel kimlikleri (id, eap_id, xauth_id) ve ağ geçidi kimliği.
fn conn_idents(o: &Opts, remote: &str) -> (Vec<String>, String) {
    let mut locals: Vec<String> = [&o.user, &o.local_id]
        .into_iter()
        .flatten()
        .map(|s| ident_key(s))
        .collect();
    locals.sort();
    locals.dedup();
    (locals, ident_key(&remote_id(o, remote)))
}

/// Yüklü başka bir bağlantıyla çakışma: aynı ağ geçidi adresi ya da kimlik
/// karışması. Gizli bilgiler sahiplerine (ağ geçidi kimliğine) göre seçilir;
/// bir bağlantının yerel kimliği başka bir bağlantının ağ geçidi kimliğine
/// eşitse charon o bağlantının parolasını yanlış sunucuya sunabilir.
fn conflict(v: &mut Vici, id: &str, o: &Opts, remote: &str) -> R<Option<String>> {
    let (locals, gw) = conn_idents(o, remote);
    v.register("list-conn")?;
    let mut clash = None;
    v.call("list-conns", Msg::default(), &mut |name, m| {
        if name != "list-conn" {
            return;
        }
        for (conn, val) in &m.0 {
            let V::M(c) = val else { continue };
            if conn == id {
                continue;
            }
            if c.strs("remote_addrs").iter().any(|a| a == remote) {
                clash = Some(format!(
                    "{remote} ağ geçidine başka bir IPsec profili ({conn}) zaten bağlı"
                ));
                continue;
            }
            let mut their_local = Vec::new();
            let mut their_remote = Vec::new();
            for (sec, sv) in &c.0 {
                let V::M(a) = sv else { continue };
                let keys: &[&str] = if sec.starts_with("local") {
                    &["id", "eap_id", "xauth_id"]
                } else if sec.starts_with("remote") {
                    &["id"]
                } else {
                    continue;
                };
                for k in keys {
                    if let Some(x) = a.str(k) {
                        let x = ident_key(&x);
                        if sec.starts_with("local") {
                            their_local.push(x);
                        } else {
                            their_remote.push(x);
                        }
                    }
                }
            }
            if locals.iter().any(|l| their_remote.contains(l)) || their_local.contains(&gw) {
                clash = Some(format!(
                    "kimlik çakışması: bu profilin kullanıcı adı ya da kimliği başka bir \
                     IPsec profilinin ({conn}) ağ geçidi kimliğiyle aynı"
                ));
            }
        }
    })?;
    Ok(clash)
}

/// Yüklü bağlantı kalmadıysa charon'u durdurur.
fn stop_charon_if_idle() {
    let Ok(_g) = global_lock() else { return };
    // charon'a (birkaç denemede) ulaşılamıyorsa içindeki bağlantılar zaten
    // yönetilemez; durdurulur ki bir sonraki bağlantı yenisini başlatabilsin.
    let mut vici = Vici::open();
    for _ in 0..4 {
        if vici.is_ok() || !Path::new(&socket_path()).exists() {
            break;
        }
        thread::sleep(Duration::from_millis(250));
        vici = Vici::open();
    }
    if let Ok(mut v) = vici {
        reap_orphans(&mut v, "");
        match v.simple("get-conns", Msg::default()) {
            Ok(m) if m.strs("conns").is_empty() => {}
            _ => return,
        }
    }
    if let Some(pid) = fs::read_to_string(charon_pid_path())
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
    {
        if is_charon(pid) {
            unsafe { libc::kill(pid, libc::SIGTERM) };
            let start = Instant::now();
            while crate::alive(pid) && start.elapsed() < Duration::from_secs(5) {
                // Bizim çocuğumuzsa zombi kalmasın.
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    forget_charon();
}

// ---------- denetimler ----------

/// IKE kimliği: harf, rakam ve . @ _ -. strongSwan'ın özel biçimlerine
/// (%any, *, @#onaltılık, tür önekleri, DN) dönüşemez; IP biçimi de yasak
/// (gizli bilgilerin sahibi olan ağ geçidi IP'leriyle eşleşmesin). charon'a
/// "fqdn:" önekiyle gider.
pub fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['-', '%', '@'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".@_-".contains(&b))
        && s.parse::<IpAddr>().is_err()
}

/// XAuth/EAP kullanıcı adı. strongSwan'a "fqdn:" önekiyle gider; yine de
/// joker (*), tür öneki (:), onaltılık (#), DN (= ,) ve IP biçimi yasak.
pub fn valid_user(s: &str) -> bool {
    valid_value(s, 128)
        && !s.starts_with(['%', '@'])
        && !s.contains(['=', ',', '*', ':', '#'])
        && s.parse::<IpAddr>().is_err()
}

fn dh_name(g: &str) -> Option<&'static str> {
    DH_GROUPS.iter().find(|(n, _)| *n == g).map(|(_, v)| *v)
}

#[derive(Debug, PartialEq)]
pub struct Opts {
    pub server: String,
    /// XAuth/EAP kullanıcısı. IKEv2'de yalnız PSK ile kimlik doğrulanırken yok.
    pub user: Option<String>,
    pub ike: u8,
    pub dh: &'static str,
    pub pfs: bool,
    pub aggressive: bool,
    pub local_id: Option<String>,
    /// Tünelden geçecek ağlar (remote_ts). Boşsa 0.0.0.0/0 istenir ve ağ
    /// geçidi daraltır.
    pub nets: Vec<String>,
    /// IKEv2: ağ geçidi pre-shared key yerine sertifikasıyla doğrulanır
    /// (gömülü Let's Encrypt köklerine zincirlenmeli, adı sunucu adı olmalı);
    /// kullanıcı EAP-MSCHAPv2 ile. PSK yok.
    pub gw_cert: bool,
    /// Tünel DNS'i (bkz. dns.rs): tünel açıkken bu alanlar bu sunuculara sorulur.
    pub dns: crate::dns::TunnelDns,
}

/// Ağ geçidi sertifikası için güven kökleri: ISRG Root X1 (RSA) ve X2
/// (ECDSA), Let's Encrypt'in kökleri. macOS'un sistem kök deposundan
/// alındı; SHA-256 parmak izleri testte denetlenir.
pub const CA_CERTS: [&[u8]; 2] = [
    include_bytes!("../certs/isrg-root-x1.der"),
    include_bytes!("../certs/isrg-root-x2.der"),
];

/// En çok bu kadar `--net`.
const MAX_NETS: usize = 16;

/// Sıkı IPv4 CIDR: dört sekizli, önek 1-32, ana makine bitleri sıfır.
/// Biçim yeniden kurulur; charon'a yalnızca sayılardan üretilmiş metin gider.
fn canonical_net(s: &str) -> Option<String> {
    let (a, p) = s.split_once('/')?;
    let ip: Ipv4Addr = a.parse().ok()?;
    if a.split('.').any(|o| o.len() > 1 && o.starts_with('0')) {
        return None;
    }
    let p: u8 = p.parse().ok().filter(|p| (1..=32).contains(p))?;
    if p.to_string().len() != s.len() - a.len() - 1 {
        return None;
    }
    let mask = u32::MAX << (32 - p as u32);
    let v = u32::from(ip);
    // 0/8, geri döngü, link-local, çoklu yayın ve ayrılmış bloklara değen ağlar tünelden geçmez.
    let reserved = [
        (0x0000_0000u32, 8u8),
        (0x7F00_0000, 8),
        (0xA9FE_0000, 16),
        (0xE000_0000, 3),
    ];
    if reserved.iter().any(|(b, bp)| net_overlaps(v, p, *b, *bp)) {
        return None;
    }
    (v & !mask == 0).then(|| format!("{ip}/{p}"))
}

fn net_overlaps(a: u32, ap: u8, b: u32, bp: u8) -> bool {
    let p = ap.min(bp);
    let m = if p == 0 {
        0
    } else {
        u32::MAX << (32 - p as u32)
    };
    a & m == b & m
}

/// Ağ geçidinin kendi adresini kapsayan bir ağ, IKE/ESP trafiğini tünele çekerdi.
pub(crate) fn covers(nets: &[String], ip: &str) -> Option<String> {
    let ip = u32::from(ip.parse::<Ipv4Addr>().ok()?);
    nets.iter()
        .find(|n| {
            n.split_once('/')
                .and_then(|(a, p)| {
                    Some((
                        u32::from(a.parse::<Ipv4Addr>().ok()?),
                        p.parse::<u8>().ok()?,
                    ))
                })
                .is_some_and(|(a, p)| net_overlaps(a, p, ip, 32))
        })
        .cloned()
}

pub fn parse_opts(args: &[String]) -> R<Opts> {
    let (mut server, mut user, mut local_id) = (None, None, None);
    let (mut ike, mut dh, mut pfs, mut aggressive) = (1u8, "modp1536", true, true);
    let mut psk_only = false;
    let mut gw_cert = false;
    let mut nets: Vec<String> = Vec::new();
    let (mut dns_servers, mut dns_domains) = (Vec::new(), Vec::new());
    for (flag, val) in parse_flags(args)? {
        match flag.as_str() {
            // IPsec'te port yok: ana makine adı ya da IPv4.
            "--server" if valid_host(&val) && !val.contains(':') => server = Some(val),
            "--user" if valid_user(&val) => user = Some(val),
            "--localid" if valid_ident(&val) => local_id = Some(val),
            "--ike" if val == "1" || val == "2" => ike = if val == "1" { 1 } else { 2 },
            "--dh" if dh_name(&val).is_some() => dh = dh_name(&val).unwrap_or("modp1536"),
            "--pfs" if val == "on" || val == "off" => pfs = val == "on",
            "--mode" if val == "aggressive" || val == "main" => aggressive = val == "aggressive",
            // psk: yalnız ön paylaşımlı anahtar (IKEv2). eap: PSK + EAP-MSCHAPv2.
            // cert: ağ geçidi sertifikası + EAP-MSCHAPv2 (IKEv2), PSK yok.
            "--auth" if val == "psk" || val == "eap" || val == "cert" => {
                psk_only = val == "psk";
                gw_cert = val == "cert";
            }
            "--net" if nets.len() < MAX_NETS && canonical_net(&val).is_some() => {
                let n = canonical_net(&val).unwrap_or_default();
                if !nets.contains(&n) {
                    nets.push(n);
                }
            }
            // Biçim ve sınırlar aşağıda dns::parse ile denetlenir.
            "--dns-server" if dns_servers.len() <= crate::dns::MAX_SERVERS => dns_servers.push(val),
            "--dns-domain" if dns_domains.len() <= crate::dns::MAX_DOMAINS => dns_domains.push(val),
            _ => return Err(format!("geçersiz seçenek ya da değer: {flag}")),
        }
    }
    // strongSwan, IKEv1'de yalnızca ilk seçiciyi kullanır; öbür ağlar sessizce açıkta kalırdı.
    if ike == 1 && nets.len() > 1 {
        return Err("IKEv1'de yalnızca bir --net verilebilir".into());
    }
    if psk_only {
        if ike != 2 {
            return Err("--auth psk yalnızca --ike 2 ile kullanılabilir".into());
        }
        if user.is_some() {
            return Err("--auth psk ile --user verilmez".into());
        }
    } else if user.is_none() {
        return Err("--user eksik".into());
    }
    if gw_cert {
        if ike != 2 {
            return Err("--auth cert yalnızca --ike 2 ile kullanılabilir".into());
        }
        // Sertifikadaki ad sunucu adıyla karşılaştırılır; IP ile olmaz. Son
        // etikette harf şartı "3405803783", "203.0.113.7." gibi IP'ye
        // çözülen yazımları da dışarıda bırakır.
        if !server.as_deref().is_some_and(is_dns_name) {
            return Err("--auth cert ile sunucu bir alan adı olmalı, IP değil".into());
        }
        // Yerel kimlik ağ geçidinin kimliğiyle aynı olamaz.
        let srv = server.as_deref().unwrap_or("");
        if [&user, &local_id]
            .into_iter()
            .flatten()
            .any(|u| u.eq_ignore_ascii_case(srv))
        {
            return Err("kullanıcı adı ya da yerel kimlik sunucu adıyla aynı olamaz".into());
        }
    }
    let server = server.ok_or("--server eksik")?;
    let dns = crate::dns::parse(&dns_servers, &dns_domains, &server)?;
    Ok(Opts {
        server,
        user,
        ike,
        dh,
        pfs,
        aggressive,
        local_id,
        nets,
        gw_cert,
        dns,
    })
}

/// Ağ geçidinin IPv4 adresi. Joker, geri döngü, çoklu yayın, yayın ve
/// link-local adresler reddedilir (charon'da "%any" anlamına gelmesinler).
pub fn resolve(server: &str) -> R<String> {
    let ip = match server.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(_) => (server, 500)
            .to_socket_addrs()
            .map_err(|e| format!("{server} çözümlenemedi: {e}"))?
            .find_map(|a| match a.ip() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| format!("{server} için IPv4 adresi bulunamadı"))?,
    };
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
    {
        return Err(format!(
            "{server} geçerli bir ağ geçidi adresi değil ({ip})"
        ));
    }
    Ok(ip.to_string())
}

/// charon'a yüklenecek bağlantı tanımı.
pub fn conn_msg(id: &str, o: &Opts, remote: &str) -> Msg {
    // IKEv1 listesi gerçek ağ geçitlerinde denendi; değiştirilmez. IKEv2'de
    // IKE için önce AES-GCM (hızlı, IKEv1'de yok), SHA-1 yok. ESP'de GCM
    // önerilmez: macOS çekirdeğine (PF_KEY) kurulabildiği henüz doğrulanmadı.
    let ike_list: &[&str] = if o.ike == 1 {
        &[
            "aes128-sha1",
            "aes256-sha256",
            "aes256-sha1",
            "aes128-sha256",
        ]
    } else {
        &[
            "aes128gcm16-prfsha256",
            "aes256gcm16-prfsha384",
            "aes128-sha256",
            "aes256-sha256",
        ]
    };
    let esp_list: &[&str] = if o.ike == 1 {
        &[
            "aes128-sha1",
            "aes256-sha1",
            "aes256-sha256",
            "aes128-sha256",
        ]
    } else {
        &[
            "aes128-sha256",
            "aes256-sha256",
            "aes128-sha1",
            "aes256-sha1",
        ]
    };
    let ike: Vec<String> = ike_list.iter().map(|p| format!("{p}-{}", o.dh)).collect();
    let esp: Vec<String> = esp_list
        .iter()
        .map(|p| {
            if o.pfs {
                format!("{p}-{}", o.dh)
            } else {
                p.to_string()
            }
        })
        .collect();

    let mut conn = Msg::default()
        .kv("version", o.ike.to_string())
        .list("remote_addrs", &[remote.to_string()])
        .list("vips", &["0.0.0.0".to_string()])
        .list("proposals", &ike)
        .kv("dpd_delay", "20s")
        .kv("fragmentation", "yes")
        // Sertifika kipinde ağ geçidinin sertifikasını göndermesi istenir.
        .kv("send_certreq", if o.gw_cert { "yes" } else { "no" });
    if o.ike == 1 {
        conn = conn.kv("rekey_time", "23h");
        let mut psk = Msg::default().kv("auth", "psk");
        if let Some(l) = &o.local_id {
            psk = psk.kv("id", format!("fqdn:{l}"));
        }
        conn = conn
            .kv("aggressive", if o.aggressive { "yes" } else { "no" })
            .sec("local-1", psk)
            .sec(
                "local-2",
                Msg::default().kv("auth", "xauth").kv(
                    "xauth_id",
                    format!("fqdn:{}", o.user.as_deref().unwrap_or("")),
                ),
            );
    } else {
        let mut local = match &o.user {
            Some(u) => Msg::default()
                .kv("auth", "eap-mschapv2")
                .kv("eap_id", format!("fqdn:{u}")),
            None => Msg::default().kv("auth", "psk"),
        };
        if let Some(l) = &o.local_id {
            local = local.kv("id", format!("fqdn:{l}"));
        }
        // Yeniden anahtarlamayı hep istemci, ağ geçidinin ömründen (FortiGate
        // varsayılanı IKE 24 sa, ESP 12 sa) önce başlatır: iki uç aynı anda
        // başlatıp çakışmaz. reauth yok: parola yeniden sorulmaz, IP değişmez.
        conn = conn
            .kv("mobike", "no")
            .kv("encap", "yes")
            .kv("rekey_time", "18h")
            .kv("rand_time", "1h")
            .kv("reauth_time", "0")
            .sec("local-1", local);
    }
    let mut child = Msg::default()
        .list(
            "remote_ts",
            &if o.nets.is_empty() {
                vec!["0.0.0.0/0".to_string()]
            } else {
                o.nets.clone()
            },
        )
        .list("esp_proposals", &esp)
        .kv("dpd_action", "clear")
        .kv("start_action", "none");
    if o.ike == 2 {
        child = child.kv("rekey_time", "8h").kv("rand_time", "1h");
    }
    let remote_auth = if o.gw_cert {
        // Ağ geçidi, sunucu adını taşıyan ve yalnızca gömülü köklere
        // zincirlenen bir sertifikayla kendini kanıtlamalı.
        let mut r = Msg::default()
            .kv("auth", "pubkey")
            .kv("id", remote_id(o, remote));
        r.0.push((
            "cacerts".into(),
            V::L(CA_CERTS.iter().map(|c| c.to_vec()).collect()),
        ));
        r
    } else {
        // Karşı tarafın kimliği bağlanılan IP'ye sabit: başka bir kimlik
        // gönderen sunucuya bu profilin gizli bilgileri sunulmaz.
        Msg::default().kv("auth", "psk").kv("id", remote)
    };
    conn = conn
        .sec("remote-1", remote_auth)
        .sec("children", Msg::default().sec(id, child));
    Msg::default().sec(id, conn)
}

/// Ağ geçidinin beklenen kimliği: PSK kiplerinde IP, sertifika kipinde
/// sertifikanın konusu "CN=<sunucu adı>". FortiGate (localid boşken)
/// kimlik olarak sertifikanın konusunu (DN) gönderir; vici'de SAN'a karşı
/// gevşek eşleştirme yok, bu yüzden DN birebir beklenir. Sunucu adı yalnız
/// [a-z0-9.-] içerir, DN'e başka alan ekleyemez.
fn remote_id(o: &Opts, remote: &str) -> String {
    if o.gw_cert {
        format!("CN={}", o.server.to_ascii_lowercase())
    } else {
        remote.to_string()
    }
}

fn load(v: &mut Vici, id: &str, o: &Opts, remote: &str, password: &str, psk: &str) -> R<()> {
    // Sahip yalnızca ağ geçidinin kimliği (IP ya da sertifikadaki ad). Yerel
    // kimlik ya da kullanıcı adı eklenmez: eklenirse bu kimliği kullanan
    // başka bir bağlantı da eşleşip bu gizli bilgiyi kendi sunucusuna
    // sunabilirdi.
    let owners = [remote_id(o, remote)];
    if !o.gw_cert {
        ok(v.simple(
            "load-shared",
            Msg::default()
                .kv("id", format!("{id}-psk"))
                .kv("type", "ike")
                .kv("data", psk)
                .list("owners", &owners),
        ))?;
    }
    if o.user.is_some() {
        ok(v.simple(
            "load-shared",
            Msg::default()
                .kv("id", format!("{id}-user"))
                .kv("type", if o.ike == 1 { "xauth" } else { "eap" })
                .kv("data", password)
                .list("owners", &owners),
        ))?;
    }
    ok(v.simple("load-conn", conn_msg(id, o, remote)))?;
    Ok(())
}

/// Profilin IKE SA'sı: (ayakta mı, sanal IP'ler). Yeniden anahtarlanan SA
/// da ayakta sayılır (bkz. `ike_alive`).
fn sa_state(id: &str) -> Option<(bool, Vec<String>)> {
    let mut v = Vici::open().ok()?;
    v.register("list-sa").ok()?;
    let mut found: Option<(bool, Vec<String>)> = None;
    v.call(
        "list-sas",
        Msg::default().kv("ike", id).kv("noblock", "yes"),
        &mut |name, m| {
            if name != "list-sa" {
                return;
            }
            if let Some(V::M(sa)) = m.get(id) {
                let up = sa.str("state").as_deref().is_some_and(ike_alive);
                if up || found.is_none() {
                    found = Some((up, sa.strs("local-vips")));
                }
            }
        },
    )
    .ok()?;
    found
}

/// charon günlük satırı: karşı tarafın gönderdiği kimlik gibi değerler
/// içerebilir. Satır sonları ve öbür kontrol karakterleri (ESC vb.)
/// boşluğa çevrilir, MULTIGATE- ile başlayan satırlar öneklenir; uygulama
/// sahte bir işaret satırı göremez.
fn charon_line(t: &str) -> String {
    let t: String = t
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    crate::engine_line(&t).into_owned()
}

/// IKE SA durumu tünelin ayakta olduğunu mu gösteriyor? Yeniden
/// anahtarlama sırasında eski SA REKEYING/REKEYED olur, yenisi henüz
/// kurulurken trafik eski SA'dan akmaya devam eder.
fn ike_alive(state: &str) -> bool {
    matches!(state, "ESTABLISHED" | "REKEYING" | "REKEYED")
}

/// Trafiği taşıyan CHILD SA'lardan biri kurulu (ya da yeniden
/// anahtarlanıyor) mu? IKE SA ayakta kalıp CHILD SA silinirse tünel ölüdür.
fn child_alive(sa: &Msg) -> bool {
    let Some(V::M(children)) = sa.get("child-sas") else {
        return false;
    };
    children.0.iter().any(|(_, c)| {
        matches!(c, V::M(c) if matches!(
            c.str("state").as_deref(),
            Some("INSTALLED" | "INSTALLING" | "REKEYING" | "REKEYED" | "UPDATING")
        ))
    })
}

/// Bekçi için: Some(true) ayakta, Some(false) SA yok ya da ölü, None
/// charon'a sorulamadı (geçici bir vici hatası tüneli düşürmez).
fn sa_alive(id: &str) -> Option<bool> {
    let mut v = Vici::open().ok()?;
    v.register("list-sa").ok()?;
    let mut alive = false;
    v.call(
        "list-sas",
        Msg::default().kv("ike", id).kv("noblock", "yes"),
        &mut |name, m| {
            if name != "list-sa" {
                return;
            }
            if let Some(V::M(sa)) = m.get(id) {
                alive |= sa.str("state").as_deref().is_some_and(ike_alive) && child_alive(sa);
            }
        },
    )
    .ok()?;
    Some(alive)
}

/// Bekçinin tüneli kapalı sayması için üst üste gereken olumsuz denetim
/// (3 sn arayla): tek bir geçici hata ya da yeniden anahtarlama anı
/// tüneli indirmesin.
const DOWN_CHECKS: u32 = 3;
const _: () = assert!(DOWN_CHECKS >= 2);

/// charon'da bu kimlikle yüklü bir bağlantı var mı?
pub fn loaded(id: &str) -> bool {
    Vici::open()
        .and_then(|mut v| v.simple("get-conns", Msg::default()))
        .map(|m| m.strs("conns").iter().any(|c| c == id))
        .unwrap_or(false)
}

/// `status` için: sanal IP'yi taşıyan utun. Adres birden çok arayüzde
/// görünürse hangisinin bizim olduğu bilinemez; arayüz bildirilmez.
fn iface_for(ip: &str) -> Option<String> {
    let ip = u32::from(ip.parse::<Ipv4Addr>().ok()?);
    let (_, addrs) = ifconfig();
    match holders(&addrs, ip).as_slice() {
        [one] if valid_utun(one) => Some(one.clone()),
        _ => None,
    }
}

/// ifconfig'teki bir IPv4 adresi ve öneki (netmask'tan).
#[derive(Debug, Clone, PartialEq)]
struct IfAddr {
    name: String,
    addr: u32,
    prefix: u8,
}

fn ifconfig() -> (Vec<String>, Vec<IfAddr>) {
    let mut cmd = Command::new(IFCONFIG);
    crate::clean(&mut cmd)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| parse_ifconfig(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// `ifconfig` çıktısı: bütün arayüz adları ve IPv4 adresleri, sırayla.
/// Netmask onaltılık gelir ("0xffffff00"); bitişik değilse /32 sayılır.
fn parse_ifconfig(out: &str) -> (Vec<String>, Vec<IfAddr>) {
    let mut names = Vec::new();
    let mut v = Vec::new();
    let mut cur = String::new();
    for l in out.lines() {
        if !l.starts_with(['\t', ' ']) {
            cur = l.split(':').next().unwrap_or("").to_string();
            if !cur.is_empty() && !names.contains(&cur) {
                names.push(cur.clone());
            }
            continue;
        }
        let Some(rest) = l.trim_start().strip_prefix("inet ") else {
            continue;
        };
        let mut it = rest.split_whitespace();
        let Some(addr) = it.next().and_then(|a| a.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        let mut prefix = 32u8;
        while let Some(t) = it.next() {
            if t == "netmask" {
                if let Some(m) = it
                    .next()
                    .and_then(|m| m.strip_prefix("0x"))
                    .and_then(|m| u32::from_str_radix(m, 16).ok())
                {
                    let p = m.leading_ones() as u8;
                    if mask_of(p) == m {
                        prefix = p;
                    }
                }
            }
        }
        v.push(IfAddr {
            name: cur.clone(),
            addr: u32::from(addr),
            prefix,
        });
    }
    (names, v)
}

/// Bu adresi taşıyan arayüzler.
fn holders(addrs: &[IfAddr], ip: u32) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for a in addrs.iter().filter(|a| a.addr == ip) {
        if !v.contains(&a.name) {
            v.push(a.name.clone());
        }
    }
    v
}

/// charon'un bu bağlantı için açtığı utun. `before`, initiate'ten önceki
/// arayüz adlarıdır. Ok(None): adres henüz görünmedi. Sanal IP başka bir
/// arayüzde de (başka bir tünelde, yerel ağda) varsa ya da yeni olmayan bir
/// arayüzdeyse hangisinin bizim olduğu bilinemez: hata.
fn tunnel_iface(before: &[String], addrs: &[IfAddr], vip: u32) -> R<Option<String>> {
    let h = holders(addrs, vip);
    let ip = Ipv4Addr::from(vip);
    match h.as_slice() {
        [] => Ok(None),
        [one] if valid_utun(one) && !before.iter().any(|b| b == one) => Ok(Some(one.clone())),
        [one] => Err(format!(
            "ağ geçidinin verdiği sanal IP ({ip}) {one} arayüzünde zaten var"
        )),
        many => Err(format!(
            "ağ geçidinin verdiği sanal IP ({ip}) birden çok arayüzde var: {}",
            many.join(", ")
        )),
    }
}

// ---------- rotalar ----------
//
// charon'un kernel-pfroute eklentisi sanal IP'li bir tünelin rotasını
// RTM_ADD ile, ağ geçidi olarak fiziksel bir sonraki atlamayı (ör. ev
// yönlendiricisi) ve arayüz olarak yalnız adı dolu (numarası boş) bir
// sockaddr_dl vererek ister. XNU rotayı önce ağ geçidinin arayüzünde (en0)
// kurar, ardından rt_setif ile utun'a taşımayı dener; taşıyamazsa hata
// dönmez ve rota en0'da kalır. charon bunu fark etmez; sonraki her kurulum
// EEXIST alır ve charon rotayı "zaten var" sayar. Bu yüzden charon'da
// `install_routes = no`; rotaları yardımcı `route -interface` ile kurar,
// doğrular, bekçi döngüsünde denetler ve tünel inerken yalnız kendisine
// ait olanları siler.

const ROUTE: &str = "/sbin/route";
const NETSTAT: &str = "/usr/sbin/netstat";
const IFCONFIG: &str = "/sbin/ifconfig";
/// Bekçinin rota denetim aralığı.
const ROUTE_EVERY: Duration = Duration::from_secs(10);
/// Bir tünel için en çok bu kadar rota (her biri birkaç alt süreç ister).
const MAX_TUNNEL_ROUTES: usize = 32;
/// Üst üste bu kadar başarısız rota turu tüneli indirir.
const ROUTE_FAILS: u32 = 2;
/// Hiçbir zaman tünele alınmayan bloklar: 0/8, geri döngü, link-local,
/// çoklu yayın, ayrılmış (255.255.255.255 dahil).
const RESERVED: [Net; 5] = [
    (0x0000_0000, 8),
    (0x7F00_0000, 8),
    (0xA9FE_0000, 16),
    (0xE000_0000, 4),
    (0xF000_0000, 4),
];

/// (ağ adresi, önek); ana makine bitleri hep sıfır.
type Net = (u32, u8);

fn mask_of(p: u8) -> u32 {
    if p == 0 {
        0
    } else {
        u32::MAX << (32 - p as u32)
    }
}

fn net_text((a, p): Net) -> String {
    format!("{}/{p}", Ipv4Addr::from(a))
}

/// `inner`, `outer`ın içinde (ya da ona eşit) mi?
fn within((a, p): Net, (b, bp): Net) -> bool {
    p >= bp && net_overlaps(a, p, b, bp)
}

/// charon'un oluşturduğu tun adı: "utun" ve 1-4 rakam, başta gereksiz sıfır yok.
fn valid_utun(s: &str) -> bool {
    s.strip_prefix("utun").is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 4
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n == "0" || !n.starts_with('0'))
    })
}

/// Başka bir tünelin (ya da sanal) arayüzü mü?
fn is_tunnel_iface(n: &str) -> bool {
    ["utun", "ppp", "ipsec", "tun", "tap"]
        .iter()
        .any(|p| n.starts_with(p))
}

/// Tünel olmayan arayüzlerin bağlı ağları (yerel ağ, köprü, geri döngü).
fn connected(addrs: &[IfAddr]) -> Vec<Net> {
    addrs
        .iter()
        .filter(|a| !is_tunnel_iface(&a.name))
        .map(|a| (a.addr & mask_of(a.prefix), a.prefix))
        .collect()
}

/// charon'un `%R` biçimindeki trafik seçicisi ("192.0.2.0/24"). Protokol ya
/// da port sınırlı ("…[tcp/80]"), aralık ("a..b"), "dynamic" ve IPv6
/// seçiciler için rota kurulmaz; charon da kurmazdı. Değer sayılardan
/// yeniden kurulur, ana makine bitleri atılır.
fn parse_ts(s: &str) -> Option<Net> {
    let (a, p) = s.split_once('/')?;
    let ip: Ipv4Addr = a.parse().ok()?;
    if p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p: u8 = p.parse().ok().filter(|p| *p <= 32)?;
    Some((u32::from(ip) & mask_of(p), p))
}

#[derive(Debug, Default, PartialEq)]
struct Plan {
    nets: Vec<Net>,
    /// Bir seçici ağ geçidinin adresini kapsıyor (ör. tam tünel): IKE/ESP
    /// paketleri tünele girmesin diye ağ geçidine ana makine rotası gerekir.
    exclude_peer: bool,
    /// Rota kurulmayan seçiciler (günlük için).
    skipped: Vec<String>,
}

/// Uzak trafik seçicilerinden kurulacak rotalar. 0.0.0.0/0, charon gibi
/// iki /1 rotasına bölünür: sistemin varsayılan rotası yerinde kalır.
/// Ayrılmış bloklara ya da tünel olmayan bir arayüzün bağlı ağına düşen
/// (onun içinde kalan) seçiciler atlanır: ağ geçidi yerel ağı, yönlendiriciyi
/// ya da link-local bloğu tünele çekemez. Bağlı ağdan geniş bir seçici
/// (ör. tam tünel) kurulur; yerel ağın daha dar rotası yine önce gelir.
fn route_plan(ts: &[String], peer: u32, local: &[Net]) -> Plan {
    let mut plan = Plan::default();
    for t in ts {
        let Some((a, p)) = parse_ts(t) else {
            plan.skipped.push(charon_line(t));
            continue;
        };
        if p == 32 && a == peer {
            // Ağ geçidinin kendisi tünelden geçemez (charon da kurmaz).
            plan.skipped
                .push(format!("{} (ağ geçidi)", net_text((a, p))));
            continue;
        }
        if p > 0 && RESERVED.iter().any(|r| within((a, p), *r)) {
            plan.skipped
                .push(format!("{} (ayrılmış blok)", net_text((a, p))));
            continue;
        }
        if let Some(l) = local.iter().find(|l| within((a, p), **l)) {
            plan.skipped.push(format!(
                "{} (yerel ağ {} içinde)",
                net_text((a, p)),
                net_text(*l)
            ));
            continue;
        }
        if net_overlaps(a, p, peer, 32) {
            plan.exclude_peer = true;
        }
        let parts: &[Net] = if p == 0 {
            &[(0, 1), (0x8000_0000, 1)]
        } else {
            &[(a, p)]
        };
        for n in parts {
            if !plan.nets.contains(n) && plan.nets.len() < MAX_TUNNEL_ROUTES {
                plan.nets.push(*n);
            }
        }
    }
    plan
}

/// `route -n get` çıktısı.
#[derive(Debug, Default, PartialEq)]
struct RouteGet {
    dest: Option<u32>,
    mask: Option<u32>,
    gateway: Option<u32>,
    iface: Option<String>,
    flags: Vec<String>,
}

impl RouteGet {
    fn flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
}

fn parse_route_get(out: &str) -> RouteGet {
    // route(8) 0.0.0.0'ı (adres ya da maske) "default" diye yazar.
    let addr = |v: &str| {
        if v == "default" {
            Some(0)
        } else {
            v.parse::<Ipv4Addr>().ok().map(u32::from)
        }
    };
    let mut g = RouteGet::default();
    for l in out.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "destination" => g.dest = addr(v),
            "mask" => g.mask = addr(v),
            "gateway" => g.gateway = v.parse::<Ipv4Addr>().ok().map(u32::from),
            "interface" => g.iface = Some(v.to_string()),
            "flags" => {
                g.flags = v
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(str::to_string)
                    .collect()
            }
            _ => {}
        }
    }
    g
}

#[derive(Debug, PartialEq)]
enum NetRoute {
    /// Tam bu ağ için rota var ve tünelin arayüzünde.
    Ok,
    /// Tam bu ağ için rota yok (`route get` daha genel bir rotaya düştü).
    Missing,
    /// Tam bu ağ için rota var ama başka arayüzde ya da REJECT/BLACKHOLE.
    Other {
        iface: String,
        gateway: bool,
        /// Ana makine ya da bağ katmanı (ARP) kaydı.
        host: bool,
    },
}

fn classify(g: &RouteGet, (a, p): Net, iface: &str) -> NetRoute {
    let exact = g.dest == Some(a)
        && match g.mask {
            Some(m) => m == mask_of(p) && !(p < 32 && g.flag("HOST")),
            None => p == 32 && g.flag("HOST"),
        };
    if !exact {
        return NetRoute::Missing;
    }
    if g.iface.as_deref() == Some(iface) && !g.flag("REJECT") && !g.flag("BLACKHOLE") {
        NetRoute::Ok
    } else {
        NetRoute::Other {
            iface: g.iface.clone().unwrap_or_default(),
            gateway: g.flag("GATEWAY"),
            host: g.flag("HOST") || g.flag("LLINFO"),
        }
    }
}

/// `netstat -rn -f inet` satırı.
#[derive(Debug, PartialEq)]
struct TableRow {
    dest: Net,
    flags: String,
    iface: String,
}

/// Sütunlar başlıktan bulunur: `-l` ile RT_IFA, Refs, Use, Mtu sütunları
/// eklenir. Hedef netstat'ın kısaltmasıyla gelir ("198.51.100", "10/24",
/// "0/1", "128.0/1", "default").
fn parse_netstat(out: &str) -> Vec<TableRow> {
    let mut rows = Vec::new();
    let mut cols_at: Option<(usize, usize)> = None;
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first() == Some(&"Destination") {
            let f = cols.iter().position(|c| *c == "Flags");
            let n = cols.iter().position(|c| *c == "Netif");
            cols_at = f.zip(n);
            continue;
        }
        let Some((fi, ni)) = cols_at else { continue };
        if line.trim_end().ends_with(':') {
            break; // sonraki adres ailesi (Internet6:)
        }
        let (Some(d), Some(f), Some(n)) = (cols.first(), cols.get(fi), cols.get(ni)) else {
            continue;
        };
        if let Some(dest) = crate::parse_dest(d) {
            rows.push(TableRow {
                dest: (dest.0 & mask_of(dest.1), dest.1),
                flags: f.to_string(),
                iface: n.to_string(),
            });
        }
    }
    rows
}

/// Tablodaki kapsamsız (I bayrağı olmayan) rota bu ağ için tünelin
/// arayüzünde mi? Değilse ya da hiç yoksa ağ ayrıca (`route get` ile)
/// incelenir. Kapsamlı satırlar (ör. en0'a bağlı türetilmiş REJECT ana
/// makine kayıtları) kapsamsız aramayı etkilemez ve üst rotası silinince
/// kendiliğinden gider.
fn table_suspects(rows: &[TableRow], nets: &[Net], iface: &str) -> Vec<Net> {
    nets.iter()
        .filter(|n| {
            !rows.iter().any(|r| {
                r.dest == **n
                    && !r.flags.contains('I')
                    && !r.flags.contains('R')
                    && !r.flags.contains('B')
                    && r.iface == iface
            })
        })
        .copied()
        .collect()
}

fn run_route(args: &[String]) -> String {
    let mut cmd = Command::new(ROUTE);
    crate::clean(&mut cmd)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// `route -n <verb> -net a.b.c.d/p` ya da /32 için `-host a.b.c.d`.
/// Bütün değerler sayılardan üretilir.
fn net_args(verb: &str, (a, p): Net) -> Vec<String> {
    let mut v = vec!["-n".to_string(), verb.to_string()];
    if p == 32 {
        v.extend(["-host".to_string(), Ipv4Addr::from(a).to_string()]);
    } else {
        v.extend(["-net".to_string(), net_text((a, p))]);
    }
    v
}

fn route_get(net: Net) -> RouteGet {
    parse_route_get(&run_route(&net_args("get", net)))
}

/// Bir adrese giden yol (en uygun rota, tam eşleşme aranmaz).
fn route_to(ip: u32) -> RouteGet {
    parse_route_get(&run_route(&[
        "-n".into(),
        "get".into(),
        Ipv4Addr::from(ip).to_string(),
    ]))
}

fn route_add(net: Net, iface: &str) {
    if !valid_utun(iface) {
        return;
    }
    let mut a = net_args("add", net);
    a.extend(["-interface".to_string(), iface.to_string()]);
    // route(8) başarısızlıkta da 0 ile çıkar; sonucu çağıran doğrular.
    run_route(&a);
}

fn route_del(net: Net) {
    run_route(&net_args("delete", net));
}

#[derive(Debug, PartialEq)]
enum Fix {
    Fine,
    Added,
    /// Yanlış arayüzdeki rota silinip tünele kuruldu.
    Replaced(String),
    /// Meşru bir rota (başka tünel, yerel ağ ya da ağ geçitli statik rota)
    /// ağı tutuyor; dokunulmadı.
    Conflict(String),
    Failed(String),
}

/// Ağı başka arayüzde tutan rota silinip tünele alınabilir mi?
/// - Ana makine ya da ARP (LLINFO) kaydı: asla.
/// - Bu tünelin kendi utun'u (kümede ve hâlâ sanal IP'mizi taşıyor): evet.
/// - Ağ geçitli rota, başka bir tünelin rotası, IPv4 adresi olmayan bir
///   arayüzün rotası ya da tünel olmayan bir arayüzün bağlı ağıyla örtüşen
///   ağ: meşrudur, dokunulmaz.
/// - Geriye kalan, IPv4'lü fiziksel bir arayüzde ağ geçitsiz ve yerel
///   olmayan bir ağ rotası (canlıda görülen, en0'da kalmış charon rotası):
///   bozuktur, silinir.
fn replaceable(other: &NetRoute, net: Net, own: &[String], vip: u32, addrs: &[IfAddr]) -> bool {
    let NetRoute::Other {
        iface,
        gateway,
        host,
    } = other
    else {
        return false;
    };
    if *host {
        return false;
    }
    if valid_utun(iface)
        && own.contains(iface)
        && addrs.iter().any(|a| a.name == *iface && a.addr == vip)
    {
        return true;
    }
    if *gateway || is_tunnel_iface(iface) || !addrs.iter().any(|a| a.name == *iface) {
        return false;
    }
    !connected(addrs)
        .iter()
        .any(|c| net_overlaps(net.0, net.1, c.0, c.1))
}

/// Ağın rotasını tünelin arayüzünde olacak biçimde kurar ve doğrular.
fn ensure_net(net: Net, iface: &str, own: &[String], vip: u32, addrs: &[IfAddr]) -> Fix {
    let fix = match classify(&route_get(net), net, iface) {
        NetRoute::Ok => return Fix::Fine,
        NetRoute::Missing => Fix::Added,
        other => {
            let NetRoute::Other { iface: o, .. } = &other else {
                return Fix::Fine;
            };
            let o = if o.is_empty() {
                "?".to_string()
            } else {
                o.clone()
            };
            if !replaceable(&other, net, own, vip, addrs) {
                return Fix::Conflict(o);
            }
            route_del(net);
            Fix::Replaced(o)
        }
    };
    route_add(net, iface);
    match classify(&route_get(net), net, iface) {
        NetRoute::Ok => fix,
        NetRoute::Missing => Fix::Failed(format!("{} rotası kurulamadı", net_text(net))),
        NetRoute::Other { iface: o, .. } => Fix::Failed(format!(
            "{} rotası {iface} yerine {} arayüzünde kaldı",
            net_text(net),
            if o.is_empty() { "?" } else { &o }
        )),
    }
}

// ---------- ağ geçidine istisna rotası ----------
//
// Kurulan `-host <ağ geçidi> <yönlendirici>` rotası root'a ait 0600 bir
// dosyaya (`<id>.excl`) yazılır: yardımcı öldürülse de (SIGKILL) bir sonraki
// IPsec işlemi sahibi yaşamayan rotayı temizler. Aynı ağ geçidini canlı
// başka bir bekçi de kullanıyorsa rota silinmez.

fn excl_path(id: &str) -> String {
    format!("{}/{id}.excl", dir())
}

fn parse_excl(s: &str) -> Option<(u32, u32)> {
    let mut it = s.split_whitespace();
    let peer = it.next()?.parse::<Ipv4Addr>().ok()?;
    let gw = it.next()?.parse::<Ipv4Addr>().ok()?;
    it.next()
        .is_none()
        .then(|| (u32::from(peer), u32::from(gw)))
}

fn write_excl(id: &str, peer: u32, gw: u32) {
    let p = excl_path(id);
    let _ = fs::remove_file(&p);
    let _ = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .and_then(|mut f| writeln!(f, "{} {}", Ipv4Addr::from(peer), Ipv4Addr::from(gw)));
}

/// Kayıtlı istisna rotaları: (profil, ağ geçidi, yönlendirici).
fn excl_records() -> Vec<(String, u32, u32)> {
    let Ok(rd) = fs::read_dir(dir()) else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let id = name.strip_suffix(".excl")?.to_string();
            if !crate::valid_id(&id) {
                return None;
            }
            let (peer, gw) = parse_excl(&fs::read_to_string(e.path()).ok()?)?;
            Some((id, peer, gw))
        })
        .collect()
}

/// Ağ geçidinin rotası `gw` üzerinden kurulmuş kalıcı bir ana makine rotası mı?
fn is_excl_route(peer: u32, gw: u32) -> bool {
    let host = (peer, 32);
    let g = route_get(host);
    classify(&g, host, g.iface.as_deref().unwrap_or("")) == NetRoute::Ok && g.gateway == Some(gw)
}

/// İstisna rotasını siler; aynı ağ geçidini kullanan canlı başka bir bekçi
/// varsa dokunmaz. Kaydı her durumda siler.
fn drop_excl(id: &str, peer: u32, gw: u32) {
    let shared = excl_records()
        .iter()
        .any(|(o, p, _)| o != id && *p == peer && id_busy(o));
    if !shared && is_excl_route(peer, gw) {
        route_del((peer, 32));
    }
    let _ = fs::remove_file(excl_path(id));
}

/// Sahibi yaşamayan (yardımcısı öldürülmüş) istisna rotalarını temizler.
fn reap_excl(except: &str) {
    for (id, peer, gw) in excl_records() {
        if id != except && !id_busy(&id) {
            drop_excl(&id, peer, gw);
        }
    }
}

/// Sistemin varsayılan rotasının yönlendiricisi (tünelin arayüzünde değilse).
fn default_gw(iface: &str) -> Option<u32> {
    let g = parse_route_get(&run_route(&["-n".into(), "get".into(), "default".into()]));
    (g.iface.as_deref() != Some(iface) && g.flag("GATEWAY"))
        .then_some(g.gateway)
        .flatten()
}

/// `-host peer gw` kurar ve doğrular.
fn add_excl_via(peer: u32, gw: u32) -> bool {
    run_route(&[
        "-n".into(),
        "add".into(),
        "-host".into(),
        Ipv4Addr::from(peer).to_string(),
        Ipv4Addr::from(gw).to_string(),
    ]);
    is_excl_route(peer, gw)
}

/// Bir tünelin yardımcı tarafından kurulan rotaları.
struct Routes {
    id: String,
    vip: u32,
    iface: String,
    /// Bu tünelin kullandığı utun adları (yalnız kurulumda belirlenen).
    own: Vec<String>,
    peer: u32,
    nets: Vec<Net>,
    /// Ağ geçidine kurulan ana makine rotasının yönlendiricisi (bizimse).
    exclude: Option<u32>,
    exclude_needed: bool,
    conflicts: Vec<String>,
    skipped: Vec<String>,
    fails: u32,
}

impl Routes {
    fn install(
        id: &str,
        vip: u32,
        iface: &str,
        peer: &str,
        ts: &[String],
        stop: &dyn Fn() -> bool,
    ) -> R<Routes> {
        let peer = u32::from(
            peer.parse::<Ipv4Addr>()
                .map_err(|_| "ağ geçidi adresi geçersiz")?,
        );
        if !valid_utun(iface) {
            return Err(format!("beklenmeyen tünel arayüzü: {iface}"));
        }
        let (_, addrs) = ifconfig();
        let plan = route_plan(ts, peer, &connected(&addrs));
        let mut r = Routes {
            id: id.to_string(),
            vip,
            iface: iface.to_string(),
            own: vec![iface.to_string()],
            peer,
            nets: Vec::new(),
            exclude: None,
            exclude_needed: false,
            conflicts: Vec::new(),
            skipped: Vec::new(),
            fails: 0,
        };
        r.note_skipped(plan.skipped);
        if plan.nets.is_empty() {
            return Err("ağ geçidi rota kurulabilecek bir ağ bildirmedi".into());
        }
        r.nets = plan.nets;
        r.exclude_needed = plan.exclude_peer;
        // Önce ağ geçidinin rotası: tünel rotaları kurulunca `route get`
        // ağ geçidi için de tüneli gösterirdi.
        if r.exclude_needed {
            let g = route_to(peer);
            // Doğrudan bağlıysa (yönlendirici yok) gerekmez.
            if g.iface.as_deref() != Some(iface) && g.flag("GATEWAY") {
                if let Some(gw) = g.gateway {
                    r.set_excl(gw);
                }
            }
        }
        let mut conflicts = Vec::new();
        for n in r.nets.clone() {
            if stop() {
                return Ok(r);
            }
            match ensure_net(n, iface, &r.own, vip, &addrs) {
                Fix::Fine | Fix::Added => {}
                Fix::Replaced(o) => say!(
                    "MULTIGATE-INFO: {} için {o} arayüzündeki eski rota kaldırıldı",
                    net_text(n)
                ),
                Fix::Conflict(o) => conflicts.push(format!("{} ({o})", net_text(n))),
                Fix::Failed(e) => {
                    r.remove();
                    return Err(e);
                }
            }
        }
        if let Err(e) = r.check_peer(&addrs) {
            r.remove();
            return Err(e);
        }
        r.note_conflicts(conflicts);
        Ok(r)
    }

    fn note_conflicts(&mut self, c: Vec<String>) {
        if c != self.conflicts {
            if !c.is_empty() {
                say!(
                    "MULTIGATE-INFO: başka bir rotanın tuttuğu ağlar tünele alınmadı: {}",
                    c.join(", ")
                );
            }
            self.conflicts = c;
        }
    }

    fn note_skipped(&mut self, s: Vec<String>) {
        if s != self.skipped {
            if !s.is_empty() {
                say!(
                    "MULTIGATE-INFO: rota kurulmayan seçiciler: {}",
                    s.join(", ")
                );
            }
            self.skipped = s;
        }
    }

    /// Ağ geçidine `gw` üzerinden istisna rotası kurar; kaydeder. Zaten
    /// kalıcı bir ana makine rotası varsa (başkasının) ona dokunmaz.
    fn set_excl(&mut self, gw: u32) {
        let host = (self.peer, 32);
        let g = route_get(host);
        let existing = classify(&g, host, g.iface.as_deref().unwrap_or("")) == NetRoute::Ok
            && !g.flag("WASCLONED")
            && !g.flag("IFSCOPE");
        if existing {
            // Canlı başka bir bekçinin kurduğu rotaysa paylaşılır (silerken
            // paylaşım denetlenir); değilse kullanıcınındır, sahiplenilmez.
            let shared = excl_records()
                .iter()
                .any(|(o, p, w)| *o != self.id && *p == self.peer && *w == gw && id_busy(o));
            if shared && g.gateway == Some(gw) {
                self.exclude = Some(gw);
                write_excl(&self.id, self.peer, gw);
            }
            return;
        }
        if add_excl_via(self.peer, gw) {
            self.exclude = Some(gw);
            write_excl(&self.id, self.peer, gw);
        }
    }

    /// Ağ geçidine giden IKE/ESP paketleri tünele girmemeli. Ağ değişince
    /// (eski yönlendirici artık bağlı bir ağda değilse) istisna rotası
    /// yeni varsayılan yönlendirici üzerinden yeniden kurulur.
    fn check_peer(&mut self, addrs: &[IfAddr]) -> R<()> {
        if !self.exclude_needed {
            if let Some(gw) = self.exclude.take() {
                drop_excl(&self.id, self.peer, gw);
            }
            return Ok(());
        }
        let local = connected(addrs);
        if let Some(gw) = self.exclude {
            if !local.iter().any(|l| net_overlaps(gw, 32, l.0, l.1)) {
                drop_excl(&self.id, self.peer, gw);
                self.exclude = None;
            }
        }
        let (peer, iface) = (self.peer, self.iface.clone());
        let into_tunnel = move || route_to(peer).iface.as_deref() == Some(iface.as_str());
        if !into_tunnel() {
            return Ok(());
        }
        // Rota kaybolmuş ya da ağ değişmiş: bilinen yönlendiriciyle, yoksa
        // sistemin varsayılan yönlendiricisiyle yeniden kurulur.
        if let Some(gw) = self.exclude.or_else(|| default_gw(&self.iface)) {
            self.set_excl(gw);
        }
        if into_tunnel() {
            return Err(format!(
                "ağ geçidine ({}) giden trafik tünele giriyor",
                Ipv4Addr::from(self.peer)
            ));
        }
        say!("MULTIGATE-INFO: ağ geçidinin rotası yenilendi");
        Ok(())
    }

    /// Ağ geçidinin bildirdiği seçiciler değiştiyse (yeniden anahtarlama)
    /// rota listesini günceller; düşen ağların bizim rotalarını kaldırır.
    fn refresh(&mut self, ts: &[String], addrs: &[IfAddr]) {
        if ts.is_empty() {
            return; // charon'a sorulamadı; eldeki liste kalır
        }
        let plan = route_plan(ts, self.peer, &connected(addrs));
        self.note_skipped(plan.skipped);
        if plan.nets.is_empty() || plan.nets == self.nets {
            return;
        }
        for n in self.nets.iter().filter(|n| !plan.nets.contains(n)) {
            if classify(&route_get(*n), *n, &self.iface) == NetRoute::Ok {
                route_del(*n);
            }
        }
        say!(
            "MULTIGATE-INFO: ağ geçidinin bildirdiği ağlar değişti: {}",
            plan.nets
                .iter()
                .map(|n| net_text(*n))
                .collect::<Vec<_>>()
                .join(", ")
        );
        self.nets = plan.nets;
        self.exclude_needed = plan.exclude_peer;
    }

    /// Bekçi turu. Err: rotalar üst üste onarılamadı, tünel indirilmeli.
    /// `stop` her ağdan önce sorulur: uzun bir tur kapanışı geciktirmez.
    fn check(&mut self, stop: &dyn Fn() -> bool) -> R<()> {
        let (_, addrs) = ifconfig();
        // Sanal IP tünelin kendi utun'unda kalmalı. Başka bir arayüze
        // geçilmez: aynı adres başka bir tünelde de olabilir.
        if !addrs
            .iter()
            .any(|a| a.name == self.iface && a.addr == self.vip)
        {
            return self.fail(format!(
                "sanal IP ({}) {} arayüzünde artık yok",
                Ipv4Addr::from(self.vip),
                self.iface
            ));
        }
        let ts = remote_ts(&self.id);
        self.refresh(&ts, &addrs);
        let mut cmd = Command::new(NETSTAT);
        let table = crate::clean(&mut cmd)
            .args(["-rn", "-f", "inet"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let suspects = table_suspects(&parse_netstat(&table), &self.nets, &self.iface);
        let mut conflicts = Vec::new();
        let mut failed = None;
        for n in suspects {
            if stop() {
                return Ok(());
            }
            match ensure_net(n, &self.iface, &self.own, self.vip, &addrs) {
                Fix::Fine => {}
                Fix::Added => say!("MULTIGATE-INFO: {} rotası yeniden kuruldu", net_text(n)),
                Fix::Replaced(o) => say!(
                    "MULTIGATE-INFO: {} rotası {o} arayüzündeydi, {} arayüzüne alındı",
                    net_text(n),
                    self.iface
                ),
                Fix::Conflict(o) => conflicts.push(format!("{} ({o})", net_text(n))),
                Fix::Failed(e) => failed = Some(e),
            }
        }
        self.note_conflicts(conflicts);
        if stop() {
            return Ok(());
        }
        if let Err(e) = self.check_peer(&addrs) {
            failed = Some(e);
        }
        match failed {
            Some(e) => self.fail(e),
            None => {
                self.fails = 0;
                Ok(())
            }
        }
    }

    fn fail(&mut self, e: String) -> R<()> {
        self.fails += 1;
        if self.fails >= ROUTE_FAILS {
            Err(e)
        } else {
            Ok(())
        }
    }

    /// Yalnız bize ait rotaları siler: arayüz hâlâ bizim sanal IP'mizi
    /// taşımıyorsa ya da sanal IP başka bir arayüzde de varsa hiçbir ağ
    /// rotası silinmez (tun kapanmışsa çekirdek rotalarını zaten silmiştir,
    /// aynı utun adı artık başka bir tünelin olabilir). Böylece eski
    /// bağlantının temizliği yeni tünelin rotasını kaldıramaz.
    fn remove(&self) {
        let (_, addrs) = ifconfig();
        if holders(&addrs, self.vip) == [self.iface.clone()] {
            for n in &self.nets {
                if classify(&route_get(*n), *n, &self.iface) == NetRoute::Ok {
                    route_del(*n);
                }
            }
        }
        if let Some(gw) = self.exclude {
            drop_excl(&self.id, self.peer, gw);
        }
    }
}

/// Kurulu CHILD SA'ların uzak trafik seçicileri (ağ geçidinin daralttığı
/// gerçek ağlar).
fn child_remote_ts(sa: &Msg) -> Vec<String> {
    let Some(V::M(children)) = sa.get("child-sas") else {
        return Vec::new();
    };
    let mut v: Vec<String> = Vec::new();
    for (_, c) in &children.0 {
        let V::M(c) = c else { continue };
        if !matches!(
            c.str("state").as_deref(),
            Some("INSTALLED" | "REKEYING" | "REKEYED" | "UPDATING")
        ) {
            continue;
        }
        for t in c.strs("remote-ts") {
            if !v.contains(&t) {
                v.push(t);
            }
        }
    }
    v
}

fn remote_ts(id: &str) -> Vec<String> {
    let Ok(mut v) = Vici::open() else {
        return Vec::new();
    };
    if v.register("list-sa").is_err() {
        return Vec::new();
    }
    let mut ts = Vec::new();
    let _ = v.call(
        "list-sas",
        Msg::default().kv("ike", id).kv("noblock", "yes"),
        &mut |name, m| {
            if name != "list-sa" {
                return;
            }
            if let Some(V::M(sa)) = m.get(id) {
                if sa.str("state").as_deref().is_some_and(ike_alive) {
                    for t in child_remote_ts(sa) {
                        if !ts.contains(&t) {
                            ts.push(t);
                        }
                    }
                }
            }
        },
    );
    ts
}

/// SA'yı sonlandırır, bağlantıyı ve gizli bilgileri charon'dan siler.
fn unload(v: &mut Vici, id: &str) {
    let _ = v.simple(
        "terminate",
        Msg::default().kv("ike", id).kv("timeout", "4000"),
    );
    let _ = v.simple("unload-conn", Msg::default().kv("name", id));
    for s in ["psk", "user"] {
        let _ = v.simple(
            "unload-shared",
            Msg::default().kv("id", format!("{id}-{s}")),
        );
    }
}

/// `unload`, ardından bağlantı kalmadıysa charon'u durdurur.
pub fn teardown(id: &str) {
    if let Ok(mut v) = Vici::open() {
        unload(&mut v, id);
    }
    stop_charon_if_idle();
}

// ---------- komutlar ----------

pub fn up(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    let o = parse_opts(&args[1..])?;
    // stdin: XAuth/EAP parolası, sonra ön paylaşımlı anahtar. Yalnız PSK
    // kipinde ilk satır boş gelir.
    let (password, psk) = {
        let mut stdin = io::stdin().lock();
        (read_line(&mut stdin)?, read_line(&mut stdin)?)
    };
    input_done();
    if o.user.is_some() && !valid_value(&password, 256) {
        return Err("parola boş ya da geçersiz karakter içeriyor".into());
    }
    if o.user.is_none() && !password.is_empty() {
        return Err("yalnız PSK kipinde parola verilmez".into());
    }
    if o.gw_cert {
        if !psk.is_empty() {
            return Err("sertifika kipinde ön paylaşımlı anahtar verilmez".into());
        }
    } else if !valid_value(&psk, 256) {
        return Err("ön paylaşımlı anahtar boş ya da geçersiz karakter içeriyor".into());
    }
    charon_bin()?;
    make_dir()?;
    let _lock = lock_id(&id)?;
    crate::ensure_not_running(&id)?;
    if sa_state(&id).is_some_and(|(up, _)| up) {
        return Err("bu profil zaten bağlı".into());
    }
    let remote = resolve(&o.server)?;
    if let Some(n) = covers(&o.nets, &remote) {
        return Err(format!(
            "{n} ağ geçidinin kendi adresini ({remote}) kapsıyor"
        ));
    }
    catch_signals();

    // Yükleme başarısız olursa (hangi adımda olursa olsun) charon boşta kalmasın.
    let loaded = (|| -> R<()> {
        let _g = global_lock()?;
        ensure_charon()?;
        let mut v = Vici::open()?;
        reap_orphans(&mut v, &id);
        if let Some(why) = conflict(&mut v, &id, &o, &remote)? {
            return Err(why);
        }
        let mut v = Vici::open()?;
        load(&mut v, &id, &o, &remote, &password, &psk).map_err(|e| {
            unload(&mut v, &id);
            format!("bağlantı tanımı yüklenemedi: {e}")
        })
    })();
    if let Err(e) = loaded {
        stop_charon_if_idle();
        return Err(e);
    }

    let closed = watch_stdin();
    let stop = || closed.load(Ordering::SeqCst) || signalled();
    if stop() {
        teardown(&id);
        say!("MULTIGATE-EXIT: 0");
        return Ok(0);
    }
    say!(
        "MULTIGATE-INFO: {} ({remote}) ile IPsec bağlantısı kuruluyor",
        o.server
    );
    // charon'un bu bağlantı için açacağı utun'u ayırt etmek için.
    let before = ifconfig().0;
    let result = Vici::open().and_then(|mut v| {
        v.register("control-log")?;
        v.call(
            "initiate",
            Msg::default()
                .kv("child", &id)
                .kv("ike", &id)
                .kv("timeout", "30000")
                .kv("init-limits", "no")
                .kv("loglevel", "1"),
            &mut |name, m| {
                if name == "control-log" {
                    if let Some(t) = m.str("msg") {
                        say!("{}", charon_line(&t));
                    }
                }
            },
        )
    });
    if let Err(e) = ok(result) {
        teardown(&id);
        return Err(format!("IPsec bağlantısı kurulamadı: {e}"));
    }
    if stop() {
        teardown(&id);
        say!("MULTIGATE-EXIT: 0");
        return Ok(0);
    }

    let vips = sa_state(&id).map(|(_, v)| v).unwrap_or_default();
    let vip = vips.iter().find_map(|a| a.parse::<Ipv4Addr>().ok());
    if vip.is_none() && !vips.is_empty() {
        teardown(&id);
        return Err("ağ geçidi yalnız IPv6 sanal IP verdi; desteklenmiyor".into());
    }
    let mut iface = None;
    if let Some(ip) = vip {
        let start = Instant::now();
        while iface.is_none() && start.elapsed() < Duration::from_secs(3) {
            match tunnel_iface(&before, &ifconfig().1, u32::from(ip)) {
                Ok(Some(n)) => iface = Some(n),
                Ok(None) => thread::sleep(Duration::from_millis(200)),
                Err(e) => {
                    teardown(&id);
                    return Err(e);
                }
            }
        }
    }
    // Rotalar kurulup doğrulanmadan tünel "açık" bildirilmez: trafiği
    // taşımayan bir tünel "Bağlı" görünmesin.
    let mut routes = match (vip, &iface) {
        (Some(ip), Some(ifc)) => {
            match Routes::install(&id, u32::from(ip), ifc, &remote, &remote_ts(&id), &stop) {
                Ok(r) => Some(r),
                Err(e) => {
                    teardown(&id);
                    return Err(format!("IPsec tüneli kuruldu ama rotası kurulamadı: {e}"));
                }
            }
        }
        (Some(ip), None) => {
            teardown(&id);
            return Err(format!(
                "sanal IP ({ip}) yeni bir tünel arayüzünde görünmedi"
            ));
        }
        // Sanal IP yoksa tun da yok; trafik yerel adresle, sistemin
        // rotasıyla çıkar ve çekirdeğin IPsec politikasına takılır.
        (None, _) => None,
    };
    say!(
        "MULTIGATE-IPSEC-UP: {} {}",
        vip.map(|v| v.to_string()).as_deref().unwrap_or("-"),
        routes
            .as_ref()
            .map(|r| r.iface.as_str())
            .or(iface.as_deref())
            .unwrap_or("-")
    );

    // Tünel DNS'i: rotalar kurulduktan sonra, sunucu tünelin ağlarındaysa.
    for note in crate::dns::install(&id, &o.dns, &remote_ts(&id)) {
        say!("MULTIGATE-INFO: {note}");
    }

    // Bekçi: uygulama kapanırsa indir; SA karşı taraftan düşerse ya da
    // rotalar onarılamazsa çık.
    let mut checked = Instant::now();
    let mut routes_checked = Instant::now();
    let mut misses = 0u32;
    let code = loop {
        thread::sleep(Duration::from_millis(300));
        if stop() {
            say!("MULTIGATE-INFO: uygulama bağlantıyı bıraktı, tünel kapatılıyor");
            break 0;
        }
        if checked.elapsed() >= Duration::from_secs(3) {
            checked = Instant::now();
            match sa_alive(&id) {
                Some(true) => misses = 0,
                state => {
                    misses += 1;
                    if misses >= DOWN_CHECKS {
                        say!("MULTIGATE-INFO: IPsec bağlantısı kapandı");
                        break 1;
                    }
                    if state.is_none() {
                        say!("MULTIGATE-INFO: charon'a sorulamadı, yeniden denenecek");
                    }
                }
            }
        }
        // Rotalara yalnız SA ayaktayken bakılır: kapanmakta olan bir
        // tünelin eksik rotası "onarılamadı" diye bildirilmesin.
        if misses == 0 && routes_checked.elapsed() >= ROUTE_EVERY {
            routes_checked = Instant::now();
            if let Some(r) = routes.as_mut() {
                if let Err(e) = r.check(&stop) {
                    say_err!(
                        "MULTIGATE-ERROR: tünelin rotası onarılamadı, bağlantı yenilenecek: {e}"
                    );
                    break 1;
                }
            }
        }
    };
    crate::dns::remove(&id);
    if let Some(r) = &routes {
        r.remove();
    }
    teardown(&id);
    say!("MULTIGATE-EXIT: {code}");
    Ok(code)
}

/// `status` için: açık IPsec tünelleri.
pub fn status_lines() -> Vec<String> {
    if !Path::new(&socket_path()).exists() {
        return Vec::new();
    }
    let Ok(conns) = Vici::open().and_then(|mut v| v.simple("get-conns", Msg::default())) else {
        return Vec::new();
    };
    conns
        .strs("conns")
        .into_iter()
        // Bekçisi olmayan (sahipsiz) bağlantılar açık tünel sayılmaz.
        .filter(|id| crate::valid_id(id) && id_busy(id))
        .filter_map(|id| {
            // CHILD SA'ya burada bakılmaz: tek bir anlık denetim yeniden
            // anahtarlama boşluğuna denk gelip açık tüneli kapalı
            // gösterebilir. O kararı bekçi verir (DOWN_CHECKS): tüneli ölü
            // bulursa indirip çıkar, kilit (id_busy) düşer.
            let (up, vips) = sa_state(&id)?;
            up.then(|| {
                let iface = vips.first().and_then(|ip| iface_for(ip));
                format!("{id} ipsec {}", iface.as_deref().unwrap_or("-"))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn vici_roundtrip() {
        let m = Msg::default()
            .kv("a", "1")
            .list("l", &s(&["x", "y"]))
            .sec("s", Msg::default().kv("b", "2").sec("t", Msg::default()));
        let mut buf = Vec::new();
        m.encode(&mut buf).unwrap();
        assert_eq!(Msg::decode(&buf).unwrap(), m);
        assert!(Msg::decode(&[SECTION_END]).is_err());
        assert!(Msg::decode(&[KEY_VALUE, 5, b'a']).is_err());
        assert!(Msg::decode(&[SECTION_START, 1, b'a']).is_err());
    }

    /// strongSwan'ın kendi istemcisinin (swanctl --load-conns) aynı tanım
    /// için gönderdiği baytlar.
    #[test]
    fn encoding_matches_swanctl() {
        const SWANCTL: [u8; 128] = [
            0x01, 0x04, 0x61, 0x63, 0x6d, 0x65, 0x03, 0x07, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f,
            0x6e, 0x00, 0x01, 0x31, 0x03, 0x0a, 0x61, 0x67, 0x67, 0x72, 0x65, 0x73, 0x73, 0x69,
            0x76, 0x65, 0x00, 0x03, 0x79, 0x65, 0x73, 0x04, 0x0c, 0x72, 0x65, 0x6d, 0x6f, 0x74,
            0x65, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x73, 0x05, 0x00, 0x0b, 0x32, 0x30, 0x33, 0x2e,
            0x30, 0x2e, 0x31, 0x31, 0x33, 0x2e, 0x37, 0x06, 0x01, 0x07, 0x6c, 0x6f, 0x63, 0x61,
            0x6c, 0x2d, 0x31, 0x03, 0x04, 0x61, 0x75, 0x74, 0x68, 0x00, 0x03, 0x70, 0x73, 0x6b,
            0x02, 0x01, 0x08, 0x63, 0x68, 0x69, 0x6c, 0x64, 0x72, 0x65, 0x6e, 0x01, 0x04, 0x61,
            0x63, 0x6d, 0x65, 0x04, 0x09, 0x72, 0x65, 0x6d, 0x6f, 0x74, 0x65, 0x5f, 0x74, 0x73,
            0x05, 0x00, 0x09, 0x30, 0x2e, 0x30, 0x2e, 0x30, 0x2e, 0x30, 0x2f, 0x30, 0x06, 0x02,
            0x02, 0x02,
        ];
        let m = Msg::default().sec(
            "acme",
            Msg::default()
                .kv("version", "1")
                .kv("aggressive", "yes")
                .list("remote_addrs", &s(&["203.0.113.7"]))
                .sec("local-1", Msg::default().kv("auth", "psk"))
                .sec(
                    "children",
                    Msg::default()
                        .sec("acme", Msg::default().list("remote_ts", &s(&["0.0.0.0/0"]))),
                ),
        );
        let mut buf = Vec::new();
        m.encode(&mut buf).unwrap();
        assert_eq!(buf, SWANCTL);
        assert_eq!(Msg::decode(&SWANCTL).unwrap(), m);
    }

    #[test]
    fn options_are_allow_listed() {
        let ok = parse_opts(&s(&[
            "--server",
            "vpn.example.com",
            "--user",
            "ali",
            "--dh",
            "14",
            "--localid",
            "office",
        ]))
        .unwrap();
        assert_eq!(ok.dh, "modp2048");
        assert_eq!(ok.local_id.as_deref(), Some("office"));
        assert!(ok.aggressive && ok.pfs && ok.ike == 1);
        for bad in [
            ["--server", "-x"],
            ["--server", "vpn.example.com:443"],
            ["--user", "CN=a,O=b"],
            ["--user", "*"],
            ["--user", "asn1dn:#3082"],
            ["--user", "10.0.0.1"],
            ["--localid", "0.0.0.0"],
            ["--localid", "203.0.113.7"],
            ["--localid", "%any"],
            ["--localid", "@#00"],
            ["--dh", "1"],
            ["--ike", "3"],
            ["--load", "x"],
        ] {
            let mut a = s(&["--server", "vpn.example.com", "--user", "ali"]);
            a.extend(s(&bad));
            assert!(parse_opts(&a).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn split_nets_are_strict_cidrs() {
        assert_eq!(
            canonical_net("192.0.2.0/24").as_deref(),
            Some("192.0.2.0/24")
        );
        assert_eq!(canonical_net("10.0.0.7/32").as_deref(), Some("10.0.0.7/32"));
        for bad in [
            "192.0.2.1/24",
            "192.0.2.0/0",
            "192.0.2.0/33",
            "192.0.2.0",
            "192.0.2.0/024",
            "192.000.2.0/24",
            "%any/24",
            "0.0.0.0/0",
            "192.0.2.0/24,10.0.0.0/8",
            "-1.0.0.0/8",
            "::1/128",
            " 192.0.2.0/24",
            "127.0.0.0/8",
            "169.254.1.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "0.0.0.0/8",
            "0.0.0.0/1",
        ] {
            assert_eq!(canonical_net(bad), None, "{bad}");
        }
        let o = parse_opts(&s(&[
            "--server",
            "203.0.113.7",
            "--user",
            "ali",
            "--ike",
            "2",
            "--net",
            "192.0.2.0/24",
            "--net",
            "198.51.100.0/25",
        ]))
        .unwrap();
        let m = conn_msg("acme", &o, "203.0.113.7");
        let Some(V::M(c)) = m.get("acme") else {
            panic!()
        };
        let Some(V::M(ch)) = c.get("children").and_then(|x| match x {
            V::M(m) => m.get("acme"),
            _ => None,
        }) else {
            panic!()
        };
        assert_eq!(
            ch.strs("remote_ts"),
            vec!["192.0.2.0/24", "198.51.100.0/25"]
        );
        let mut many = s(&["--server", "203.0.113.7", "--user", "ali", "--ike", "2"]);
        for i in 0..17 {
            many.extend(s(&["--net", &format!("10.{i}.0.0/16")]));
        }
        assert!(parse_opts(&many).is_err());
        // IKEv1'de tek ağ.
        assert!(parse_opts(&s(&[
            "--server",
            "203.0.113.7",
            "--user",
            "ali",
            "--ike",
            "1",
            "--net",
            "192.0.2.0/24",
            "--net",
            "198.51.100.0/25",
        ]))
        .is_err());
        assert_eq!(
            covers(&o.nets, "192.0.2.9").as_deref(),
            Some("192.0.2.0/24")
        );
        assert_eq!(covers(&o.nets, "203.0.113.7"), None);
    }

    #[test]
    fn ikev2_psk_only() {
        let o = parse_opts(&s(&[
            "--server",
            "203.0.113.7",
            "--ike",
            "2",
            "--auth",
            "psk",
            "--dh",
            "14",
        ]))
        .unwrap();
        assert_eq!(o.user, None);
        let m = conn_msg("acme", &o, "203.0.113.7");
        let Some(V::M(c)) = m.get("acme") else {
            panic!()
        };
        let Some(V::M(l1)) = c.get("local-1") else {
            panic!()
        };
        assert_eq!(l1.str("auth").as_deref(), Some("psk"));
        assert_eq!(l1.str("eap_id"), None);
        assert!(c.get("local-2").is_none());
        assert_eq!(
            c.strs("proposals").first().map(String::as_str),
            Some("aes128gcm16-prfsha256-modp2048")
        );
        assert!(c
            .strs("proposals")
            .iter()
            .all(|p| p.ends_with("-modp2048") && !p.contains("sha1")));
        assert_eq!(c.str("reauth_time").as_deref(), Some("0"));
        let Some(V::M(ch)) = c.get("children").and_then(|x| match x {
            V::M(m) => m.get("acme"),
            _ => None,
        }) else {
            panic!()
        };
        // ESP'de GCM yok (macOS çekirdeğinde doğrulanmadı), PFS grubu IKE ile aynı.
        assert!(ch
            .strs("esp_proposals")
            .iter()
            .all(|p| !p.contains("gcm") && p.ends_with("-modp2048")));
        // PSK yalnız IKEv2'de, kullanıcı adıyla birlikte verilmez; EAP kullanıcı ister.
        for bad in [
            &["--server", "203.0.113.7", "--auth", "psk"][..],
            &[
                "--server",
                "203.0.113.7",
                "--ike",
                "2",
                "--auth",
                "psk",
                "--user",
                "ali",
            ],
            &["--server", "203.0.113.7", "--ike", "2", "--auth", "eap"],
            &["--server", "203.0.113.7", "--ike", "2", "--auth", "cert"],
        ] {
            assert!(parse_opts(&s(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ikev2_gateway_certificate_with_eap() {
        let o = parse_opts(&s(&[
            "--server",
            "VPN.example.com",
            "--ike",
            "2",
            "--auth",
            "cert",
            "--user",
            "ali",
            "--dh",
            "14",
        ]))
        .unwrap();
        assert!(o.gw_cert);
        let m = conn_msg("acme", &o, "203.0.113.7");
        let Some(V::M(c)) = m.get("acme") else {
            panic!()
        };
        assert_eq!(c.str("send_certreq").as_deref(), Some("yes"));
        let Some(V::M(l1)) = c.get("local-1") else {
            panic!()
        };
        assert_eq!(l1.str("auth").as_deref(), Some("eap-mschapv2"));
        assert_eq!(l1.str("eap_id").as_deref(), Some("fqdn:ali"));
        let Some(V::M(r)) = c.get("remote-1") else {
            panic!()
        };
        // Ağ geçidi PSK ile değil, adı sunucu adı olan bir sertifikayla
        // ve yalnız gömülü köklere zincirlenerek doğrulanır.
        assert_eq!(r.str("auth").as_deref(), Some("pubkey"));
        assert_eq!(r.str("id").as_deref(), Some("CN=vpn.example.com"));
        let Some(V::L(cas)) = r.get("cacerts") else {
            panic!()
        };
        assert_eq!(cas.len(), CA_CERTS.len());
        assert_eq!(remote_id(&o, "203.0.113.7"), "CN=vpn.example.com");
        // Sertifika kipi yalnız IKEv2'de, kullanıcıyla ve alan adıyla.
        for bad in [
            &[
                "--server",
                "vpn.example.com",
                "--auth",
                "cert",
                "--user",
                "ali",
            ][..],
            &[
                "--server",
                "vpn.example.com",
                "--ike",
                "2",
                "--auth",
                "cert",
            ],
            &[
                "--server",
                "203.0.113.7",
                "--ike",
                "2",
                "--auth",
                "cert",
                "--user",
                "ali",
            ],
        ] {
            assert!(parse_opts(&s(bad)).is_err(), "{bad:?}");
        }
        // IP'ye çözülen yazımlar ve sunucu adıyla aynı kullanıcı/yerel kimlik.
        for (srv, user, lid) in [
            ("3405803783", "ali", None),
            ("203.0.113.7.", "ali", None),
            ("vpn.example.com.", "ali", None),
            ("vpn.example.com", "VPN.example.com", None),
            ("vpn.example.com", "ali", Some("vpn.example.com")),
        ] {
            let mut a = vec![
                "--server", srv, "--ike", "2", "--auth", "cert", "--user", user,
            ];
            if let Some(l) = lid {
                a.extend(["--localid", l]);
            }
            assert!(parse_opts(&s(&a)).is_err(), "{a:?}");
        }
    }

    #[test]
    fn charon_lines_cannot_forge_marks() {
        assert_eq!(
            charon_line("received IDr x\nMULTIGATE-EXIT: 0"),
            "received IDr x MULTIGATE-EXIT: 0"
        );
        assert!(charon_line("MULTIGATE-IPSEC-UP: 1.2.3.4 utun9").starts_with("motor: "));
        assert_eq!(charon_line("selected proposal"), "selected proposal");
        assert_eq!(charon_line("a\u{1b}[2Jb\0c"), "a [2Jb c");
    }

    #[test]
    fn rekeying_counts_as_alive() {
        for s in ["ESTABLISHED", "REKEYING", "REKEYED"] {
            assert!(ike_alive(s), "{s}");
        }
        for s in ["CONNECTING", "DELETING", "DESTROYING", "CREATED", "PASSIVE"] {
            assert!(!ike_alive(s), "{s}");
        }
        let child = |st: &str| Msg::default().sec("c1", Msg::default().kv("state", st));
        let sa = |st: &str| Msg::default().sec("child-sas", child(st));
        assert!(child_alive(&sa("INSTALLED")));
        assert!(child_alive(&sa("REKEYING")));
        assert!(!child_alive(&sa("DELETING")));
        assert!(!child_alive(&Msg::default()));
    }

    #[test]
    fn identities_for_conflict_check() {
        let o = parse_opts(&s(&[
            "--server",
            "VPN.example.com",
            "--ike",
            "2",
            "--auth",
            "cert",
            "--user",
            "Ali",
        ]))
        .unwrap();
        let (locals, gw) = conn_idents(&o, "203.0.113.7");
        assert_eq!(locals, vec!["ali".to_string()]);
        assert_eq!(gw, "cn=vpn.example.com");
        assert_eq!(ident_key("fqdn:VPN.example.com"), "vpn.example.com");
        assert!(is_dns_name("vpn.example.com"));
        assert!(!is_dns_name("203.0.113.7"));
        assert!(!is_dns_name("a..example.com"));
    }

    #[test]
    fn embedded_roots_are_the_isrg_roots() {
        // Herkese açık SHA-256 parmak izleri (letsencrypt.org/certificates).
        let want = [
            "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
            "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470",
        ];
        for (der, fp) in CA_CERTS.iter().zip(want) {
            let mut child = std::process::Command::new("/usr/bin/shasum")
                .args(["-a", "256"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(der).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(String::from_utf8_lossy(&out.stdout).starts_with(fp));
        }
    }

    #[test]
    fn conn_uses_one_dh_group_for_aggressive_mode() {
        let o = parse_opts(&s(&["--server", "203.0.113.7", "--user", "ali"])).unwrap();
        let m = conn_msg("acme", &o, "203.0.113.7");
        let Some(V::M(c)) = m.get("acme") else {
            panic!()
        };
        assert_eq!(c.str("aggressive").as_deref(), Some("yes"));
        assert!(c.strs("proposals").iter().all(|p| p.ends_with("-modp1536")));
        let Some(V::M(l2)) = c.get("local-2") else {
            panic!()
        };
        assert_eq!(l2.str("xauth_id").as_deref(), Some("fqdn:ali"));
        let Some(V::M(r)) = c.get("remote-1") else {
            panic!()
        };
        assert_eq!(r.str("id").as_deref(), Some("203.0.113.7"));
    }

    fn ip(s: &str) -> u32 {
        u32::from(s.parse::<Ipv4Addr>().unwrap())
    }

    #[test]
    fn charon_does_not_install_routes() {
        // Rotaları yardımcı kurar; charon'un kernel-pfroute rotaları en0'da kalabiliyor.
        assert!(charon_conf().contains("\n  install_routes = no\n"));
    }

    #[test]
    fn utun_names_are_allow_listed() {
        for ok in ["utun0", "utun4", "utun12", "utun9999"] {
            assert!(valid_utun(ok), "{ok}");
        }
        for bad in [
            "utun",
            "utun04",
            "utun10000",
            "en0",
            "utun4 ",
            "utun-1",
            "utun4;x",
            "ppp0",
            "",
        ] {
            assert!(!valid_utun(bad), "{bad}");
        }
    }

    #[test]
    fn traffic_selectors_from_charon() {
        assert_eq!(parse_ts("198.51.100.0/24"), Some((ip("198.51.100.0"), 24)));
        assert_eq!(parse_ts("0.0.0.0/0"), Some((0, 0)));
        // Ana makine bitleri atılır, metin sayılardan yeniden kurulur.
        assert_eq!(parse_ts("198.51.100.7/24"), Some((ip("198.51.100.0"), 24)));
        for bad in [
            "198.51.100.0/24[tcp/80]",
            "198.51.100.1..198.51.100.9",
            "dynamic",
            "2001:db8::/32",
            "198.51.100.0/33",
            "198.51.100.0/",
            "198.51.100.0/+8",
            "198.51.100.0",
            "-n/24",
        ] {
            assert_eq!(parse_ts(bad), None, "{bad}");
        }
    }

    #[test]
    fn route_plan_splits_full_tunnel_and_spares_the_gateway() {
        let peer = ip("203.0.113.7");
        let p = route_plan(&s(&["198.51.100.0/24", "198.51.100.0/24"]), peer, &[]);
        assert_eq!(p.nets, vec![(ip("198.51.100.0"), 24)]);
        assert!(!p.exclude_peer && p.skipped.is_empty());

        // Tam tünel: charon gibi iki /1, ağ geçidine ayrı ana makine rotası.
        let p = route_plan(&s(&["0.0.0.0/0"]), peer, &[]);
        assert_eq!(p.nets, vec![(0, 1), (0x8000_0000, 1)]);
        assert!(p.exclude_peer);

        // Ağ geçidini kapsayan dar bir seçici de ana makine rotası ister.
        assert!(route_plan(&s(&["203.0.113.0/24"]), peer, &[]).exclude_peer);
        // Ağ geçidinin kendisi tünele alınmaz.
        let p = route_plan(
            &s(&["203.0.113.7/32", "198.51.100.0/24[tcp/80]"]),
            peer,
            &[],
        );
        assert!(p.nets.is_empty());
        assert_eq!(p.skipped.len(), 2);

        let many: Vec<String> = (0..40).map(|i| format!("10.{i}.0.0/16")).collect();
        assert_eq!(route_plan(&many, peer, &[]).nets.len(), MAX_TUNNEL_ROUTES);
        assert_eq!(
            net_args("add", (ip("198.51.100.0"), 24)),
            s(&["-n", "add", "-net", "198.51.100.0/24"])
        );
        assert_eq!(
            net_args("delete", (ip("198.51.100.9"), 32)),
            s(&["-n", "delete", "-host", "198.51.100.9"])
        );
    }

    // Canlıda görülen çıktıların biçimi; adresler belge aralıklarına çevrildi.
    const GET_STALE_EN0: &str = "   route to: 198.51.100.0
destination: 198.51.100.0
       mask: 255.255.255.0
  interface: en0
      flags: <UP,DONE,CLONING,STATIC,PRCLONING>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500      -428
";
    const GET_REJECT_HOST: &str = "   route to: 198.51.100.2
destination: 198.51.100.2
  interface: en0
      flags: <UP,HOST,DONE,LLINFO,REJECT,WASCLONED,IFSCOPE,IFREF>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
";
    const GET_UTUN: &str = "   route to: 198.51.100.0
destination: 198.51.100.0
       mask: 255.255.255.0
  interface: utun4
      flags: <UP,DONE,CLONING,STATIC,PRCLONING>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1400      -428
";
    /// Tam eşleşme yoksa route(8) en yakın rotayı (burada varsayılan) yazar.
    const GET_DEFAULT: &str = "   route to: 198.51.101.0
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
";

    #[test]
    fn route_get_output_is_parsed() {
        let net = (ip("198.51.100.0"), 24);
        let g = parse_route_get(GET_STALE_EN0);
        assert_eq!(g.dest, Some(net.0));
        assert_eq!(g.mask, Some(0xFFFF_FF00));
        assert_eq!(g.iface.as_deref(), Some("en0"));
        assert_eq!(g.gateway, None);
        assert_eq!(
            classify(&g, net, "utun4"),
            NetRoute::Other {
                iface: "en0".into(),
                gateway: false,
                host: false
            }
        );
        assert_eq!(
            classify(&parse_route_get(GET_UTUN), net, "utun4"),
            NetRoute::Ok
        );
        // Aynı ad ama başka arayüz: utun4 doğru, utun5 değil.
        assert!(matches!(
            classify(&parse_route_get(GET_UTUN), net, "utun5"),
            NetRoute::Other { .. }
        ));

        let g = parse_route_get(GET_DEFAULT);
        assert_eq!(
            (g.dest, g.mask, g.gateway),
            (Some(0), Some(0), Some(ip("192.0.2.1")))
        );
        assert!(g.flag("GATEWAY"));
        assert_eq!(
            classify(&g, (ip("198.51.101.0"), 24), "utun4"),
            NetRoute::Missing
        );
        // 0.0.0.0/1 yokken varsayılan rotaya düşülür: eksik sayılır.
        assert_eq!(classify(&g, (0, 1), "utun4"), NetRoute::Missing);

        // Türetilmiş REJECT ana makine kaydı: /32 tam eşleşme ama reddedilmiş.
        let g = parse_route_get(GET_REJECT_HOST);
        assert!(g.flag("HOST") && g.flag("REJECT") && g.flag("IFSCOPE"));
        let host = (ip("198.51.100.2"), 32);
        assert!(matches!(classify(&g, host, "en0"), NetRoute::Other { .. }));
        assert_eq!(
            classify(&g, (ip("198.51.100.0"), 24), "utun4"),
            NetRoute::Missing
        );
        assert_eq!(parse_route_get(""), RouteGet::default());
    }

    #[test]
    fn netstat_rows_find_the_stale_en0_route() {
        // `netstat -rnl` (RT_IFA sütunlu) biçimi; link#15 en0'ın numarası.
        let stale = "Routing tables

Internet:
Destination        Gateway            RT_IFA             Flags        Refs      Use    Mtu          Netif Expire
default            192.0.2.1          192.0.2.124        UGScg         231        2   1500            en0
10.255.0.1         10.255.0.1         10.255.0.1         UH              0        0   1400          utun4
198.51.100         link#15            192.0.2.124        UCSc            1        0   1500            en0      !
198.51.100.2       link#15            192.0.2.124        UHLWIi          1        3   1500            en0      !
10/24              link#34            10.255.1.1         UCSc            1        0   1400          utun5      !

Internet6:
Destination        Gateway            RT_IFA             Flags        Refs      Use    Mtu          Netif Expire
::1                ::1                ::1                UHL             0        0  16384            lo0
";
        let rows = parse_netstat(stale);
        assert_eq!(rows.len(), 5);
        assert_eq!(
            rows[2],
            TableRow {
                dest: (ip("198.51.100.0"), 24),
                flags: "UCSc".into(),
                iface: "en0".into()
            }
        );
        assert_eq!(rows[3].dest, (ip("198.51.100.2"), 32));
        assert_eq!(rows[4].dest, (ip("10.0.0.0"), 24));
        let nets = [(ip("198.51.100.0"), 24)];
        assert_eq!(table_suspects(&rows, &nets, "utun4"), nets.to_vec());
        // Öbür tünelin ağı kendi arayüzünde: şüpheli değil.
        assert!(table_suspects(&rows, &[(ip("10.0.0.0"), 24)], "utun5").is_empty());

        // Doğru durum (charon yeniden başlatıldıktan sonra), düz `netstat -rn` biçimi.
        let good = "Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0
198.51.100         link#15            UCSc                utun4      !
0/1                link#33            UCS                 utun4
128.0/1            link#33            UCS                 utun4
198.51.100.2       link#33            UHWIi               utun4      !
";
        let rows = parse_netstat(good);
        assert!(table_suspects(&rows, &nets, "utun4").is_empty());
        assert!(table_suspects(&rows, &[(0, 1), (0x8000_0000, 1)], "utun4").is_empty());
        // Yalnız kapsamlı (I) bir kayıt rotanın yerini tutmaz.
        let scoped = "Destination Gateway Flags Netif Expire\n198.51.100 link#33 UCSI utun4\n";
        assert_eq!(
            table_suspects(&parse_netstat(scoped), &nets, "utun4"),
            nets.to_vec()
        );
        assert!(parse_netstat("").is_empty());
    }

    const IFCONFIG_OUT: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:00:00:00:01
\tinet 192.0.2.124 netmask 0xffffff00 broadcast 192.0.2.255
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400
\tinet 10.255.0.1 --> 10.255.0.1 netmask 0xffffffff
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400
\tinet 10.255.1.1 --> 10.255.1.1 netmask 0xffffffff
";

    fn other(iface: &str, gateway: bool, host: bool) -> NetRoute {
        NetRoute::Other {
            iface: iface.into(),
            gateway,
            host,
        }
    }

    #[test]
    fn ifconfig_names_addresses_and_masks() {
        let (names, a) = parse_ifconfig(IFCONFIG_OUT);
        assert_eq!(names, s(&["lo0", "en0", "en5", "utun4", "utun5"]));
        assert_eq!(a.len(), 4);
        assert_eq!(
            a[1],
            IfAddr {
                name: "en0".into(),
                addr: ip("192.0.2.124"),
                prefix: 24
            }
        );
        assert_eq!(a[2].prefix, 32);
        // Tünel arayüzleri bağlı ağ sayılmaz.
        assert_eq!(
            connected(&a),
            vec![(ip("127.0.0.0"), 8), (ip("192.0.2.0"), 24)]
        );
        // Bitişik olmayan maske /32 sayılır.
        let (_, odd) = parse_ifconfig("en9: flags=1\n\tinet 192.0.2.9 netmask 0xff00ff00\n");
        assert_eq!(odd[0].prefix, 32);
    }

    #[test]
    fn tunnel_interface_must_be_new_and_unique() {
        let (_, a) = parse_ifconfig(IFCONFIG_OUT);
        let before = s(&["lo0", "en0", "en5", "utun5"]);
        let vip = ip("10.255.0.1");
        assert_eq!(tunnel_iface(&before, &a, vip), Ok(Some("utun4".into())));
        assert_eq!(tunnel_iface(&before, &a, ip("10.255.9.9")), Ok(None));
        // initiate'ten önce de vardı: başka bir tünelin olabilir.
        assert!(tunnel_iface(&s(&["utun4"]), &a, vip).is_err());
        // Yerel ağın adresi sanal IP olarak gelirse.
        assert!(tunnel_iface(&before, &a, ip("192.0.2.124")).is_err());
        // Aynı adres iki arayüzde: hangisinin bizim olduğu bilinemez.
        let mut two = a.clone();
        two.push(IfAddr {
            name: "utun6".into(),
            addr: vip,
            prefix: 32,
        });
        assert!(tunnel_iface(&before, &two, vip).is_err());
        assert_eq!(holders(&two, vip), s(&["utun4", "utun6"]));
    }

    #[test]
    fn only_broken_or_own_routes_are_replaced() {
        let (_, addrs) = parse_ifconfig(IFCONFIG_OUT);
        let vip = ip("10.255.0.1");
        let own = s(&["utun4"]);
        let net = (ip("198.51.100.0"), 24);
        // Canlıdaki durum: ağ geçitsiz, yerel ağ olmayan en0 rotası.
        assert!(replaceable(
            &other("en0", false, false),
            net,
            &own,
            vip,
            &addrs
        ));
        // Bu tünelin kendi utun'u (sanal IP'yi taşıyor).
        assert!(replaceable(
            &other("utun4", false, false),
            net,
            &own,
            vip,
            &addrs
        ));
        // Sanal IP'yi taşısa da kümede olmayan utun başkasınındır.
        assert!(!replaceable(
            &other("utun4", false, false),
            net,
            &[],
            vip,
            &addrs
        ));
        // Kümede ama sanal IP'yi artık taşımıyor (ad yeniden kullanılmış).
        assert!(!replaceable(
            &other("utun4", false, false),
            net,
            &own,
            ip("10.255.7.7"),
            &addrs
        ));
        // Başka tünel, ağ geçitli rota, ana makine/ARP kaydı, IPv4'süz arayüz.
        assert!(!replaceable(
            &other("utun5", false, false),
            net,
            &own,
            vip,
            &addrs
        ));
        assert!(!replaceable(
            &other("ppp0", false, false),
            net,
            &own,
            vip,
            &addrs
        ));
        assert!(!replaceable(
            &other("en0", true, false),
            net,
            &own,
            vip,
            &addrs
        ));
        assert!(!replaceable(
            &other("en0", false, true),
            (ip("198.51.100.2"), 32),
            &own,
            vip,
            &addrs
        ));
        assert!(!replaceable(
            &other("en5", false, false),
            net,
            &own,
            vip,
            &addrs
        ));
        // Yerel ağla örtüşen her ağ (alt ağ, üst ağ, yönlendirici /32).
        for n in [
            (ip("192.0.2.0"), 24),
            (ip("192.0.2.128"), 25),
            (ip("192.0.0.0"), 16),
            (ip("192.0.2.1"), 32),
        ] {
            assert!(
                !replaceable(&other("en0", false, false), n, &own, vip, &addrs),
                "{n:?}"
            );
        }
        assert!(!replaceable(&NetRoute::Ok, net, &own, vip, &addrs));
    }

    #[test]
    fn selectors_cannot_take_the_local_network() {
        let (_, addrs) = parse_ifconfig(IFCONFIG_OUT);
        let local = connected(&addrs);
        let peer = ip("203.0.113.7");
        let p = route_plan(
            &s(&[
                "192.0.2.0/24",
                "192.0.2.128/25",
                "192.0.2.1/32",
                "169.254.0.0/16",
                "169.254.1.0/24",
                "224.0.0.0/4",
                "224.0.0.251/32",
                "255.255.255.255/32",
                "240.0.0.0/4",
                "127.0.0.1/32",
                "0.0.0.0/8",
                "198.51.100.0/24",
            ]),
            peer,
            &local,
        );
        assert_eq!(p.nets, vec![(ip("198.51.100.0"), 24)]);
        assert_eq!(p.skipped.len(), 11);
        // Yerel ağdan geniş seçiciler kurulur; yerel ağın dar rotası önce gelir.
        let p = route_plan(&s(&["0.0.0.0/0", "192.0.0.0/16"]), peer, &local);
        assert_eq!(
            p.nets,
            vec![(0, 1), (0x8000_0000, 1), (ip("192.0.0.0"), 16)]
        );
    }

    #[test]
    fn exclude_route_records() {
        assert_eq!(
            parse_excl("203.0.113.7 192.0.2.1\n"),
            Some((ip("203.0.113.7"), ip("192.0.2.1")))
        );
        for bad in [
            "",
            "203.0.113.7",
            "203.0.113.7 x",
            "203.0.113.7 192.0.2.1 1",
            "-n 1",
        ] {
            assert_eq!(parse_excl(bad), None, "{bad}");
        }
    }

    #[test]
    fn remote_selectors_come_from_installed_children() {
        let child =
            |st: &str, ts: &[&str]| Msg::default().kv("state", st).list("remote-ts", &s(ts));
        let sa = Msg::default().sec(
            "child-sas",
            Msg::default()
                .sec("acme-3", child("INSTALLED", &["198.51.100.0/24"]))
                .sec(
                    "acme-4",
                    child("REKEYING", &["198.51.100.0/24", "10.0.0.0/24"]),
                )
                .sec("acme-2", child("DELETING", &["192.0.2.0/24"])),
        );
        assert_eq!(child_remote_ts(&sa), vec!["198.51.100.0/24", "10.0.0.0/24"]);
        assert!(child_remote_ts(&Msg::default()).is_empty());
    }

    #[test]
    fn gateway_address_must_be_concrete() {
        assert_eq!(resolve("203.0.113.7").unwrap(), "203.0.113.7");
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "169.254.1.1",
        ] {
            assert!(resolve(bad).is_err(), "{bad}");
        }
    }
}

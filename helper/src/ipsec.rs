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
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    id_busy, input_done, lock_id, parse_flags, read_line, run_dir, take_id, valid_host,
    valid_value, watch_stdin, R, RUN_DIR, SAFE_PATH,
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

/// charon'un ayarları. Yalnızca PSK + XAuth/EAP-MSCHAPv2 için gerekenler
/// yüklenir. updown (kabuk betiği çalıştırır), osx-attr (bütün sistemin
/// DNS'ini değiştirir), sertifika ayrıştırıcıları ve parolayı düz metin
/// gönderen EAP yöntemleri bilerek yüklenmez.
fn charon_conf() -> String {
    format!(
        "charon {{\n\
         \x20 load_modular = no\n\
         \x20 load = nonce openssl kdf kernel-pfkey kernel-pfroute socket-default vici \
         xauth-generic unity eap-identity eap-mschapv2\n\
         \x20 cisco_unity = yes\n\
         \x20 install_virtual_ip = yes\n\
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
}

/// Aynı ağ geçidine (aynı uzak adres) yüklü başka bir bağlantı.
fn same_gateway(v: &mut Vici, id: &str, remote: &str) -> R<Option<String>> {
    v.register("list-conn")?;
    let mut clash = None;
    v.call("list-conns", Msg::default(), &mut |name, m| {
        if name != "list-conn" {
            return;
        }
        for (conn, val) in &m.0 {
            if let V::M(c) = val {
                if conn != id && c.strs("remote_addrs").iter().any(|a| a == remote) {
                    clash = Some(conn.clone());
                }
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
    pub user: String,
    pub ike: u8,
    pub dh: &'static str,
    pub pfs: bool,
    pub aggressive: bool,
    pub local_id: Option<String>,
}

pub fn parse_opts(args: &[String]) -> R<Opts> {
    let (mut server, mut user, mut local_id) = (None, None, None);
    let (mut ike, mut dh, mut pfs, mut aggressive) = (1u8, "modp1536", true, true);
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
            _ => return Err(format!("geçersiz seçenek ya da değer: {flag}")),
        }
    }
    Ok(Opts {
        server: server.ok_or("--server eksik")?,
        user: user.ok_or("--user eksik")?,
        ike,
        dh,
        pfs,
        aggressive,
        local_id,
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
    let ike: Vec<String> = [
        "aes128-sha1",
        "aes256-sha256",
        "aes256-sha1",
        "aes128-sha256",
    ]
    .iter()
    .map(|p| format!("{p}-{}", o.dh))
    .collect();
    let esp: Vec<String> = [
        "aes128-sha1",
        "aes256-sha1",
        "aes256-sha256",
        "aes128-sha256",
    ]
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
        .kv("rekey_time", "23h")
        .kv("fragmentation", "yes")
        .kv("send_certreq", "no");
    if o.ike == 1 {
        let mut psk = Msg::default().kv("auth", "psk");
        if let Some(l) = &o.local_id {
            psk = psk.kv("id", format!("fqdn:{l}"));
        }
        conn = conn
            .kv("aggressive", if o.aggressive { "yes" } else { "no" })
            .sec("local-1", psk)
            .sec(
                "local-2",
                Msg::default()
                    .kv("auth", "xauth")
                    .kv("xauth_id", format!("fqdn:{}", o.user)),
            );
    } else {
        let mut eap = Msg::default()
            .kv("auth", "eap-mschapv2")
            .kv("eap_id", format!("fqdn:{}", o.user));
        if let Some(l) = &o.local_id {
            eap = eap.kv("id", format!("fqdn:{l}"));
        }
        conn = conn.kv("mobike", "no").sec("local-1", eap);
    }
    let child = Msg::default()
        .list("remote_ts", &["0.0.0.0/0".to_string()])
        .list("esp_proposals", &esp)
        .kv("dpd_action", "clear")
        .kv("start_action", "none");
    conn = conn
        // Karşı tarafın kimliği bağlanılan IP'ye sabit: başka bir kimlik
        // gönderen sunucuya bu profilin gizli bilgileri sunulmaz.
        .sec(
            "remote-1",
            Msg::default().kv("auth", "psk").kv("id", remote),
        )
        .sec("children", Msg::default().sec(id, child));
    Msg::default().sec(id, conn)
}

fn load(v: &mut Vici, id: &str, o: &Opts, remote: &str, password: &str, psk: &str) -> R<()> {
    // Sahip yalnızca ağ geçidinin kimliği (IP). Yerel kimlik ya da kullanıcı
    // adı eklenmez: eklenirse bu kimliği kullanan başka bir bağlantı da
    // eşleşip bu gizli bilgiyi kendi sunucusuna sunabilirdi.
    let owners = [remote.to_string()];
    ok(v.simple(
        "load-shared",
        Msg::default()
            .kv("id", format!("{id}-psk"))
            .kv("type", "ike")
            .kv("data", psk)
            .list("owners", &owners),
    ))?;
    ok(v.simple(
        "load-shared",
        Msg::default()
            .kv("id", format!("{id}-user"))
            .kv("type", if o.ike == 1 { "xauth" } else { "eap" })
            .kv("data", password)
            .list("owners", &owners),
    ))?;
    ok(v.simple("load-conn", conn_msg(id, o, remote)))?;
    Ok(())
}

/// Profilin IKE SA'sı: (kurulu mu, sanal IP'ler).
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
                let up = sa.str("state").as_deref() == Some("ESTABLISHED");
                if up || found.is_none() {
                    found = Some((up, sa.strs("local-vips")));
                }
            }
        },
    )
    .ok()?;
    found
}

/// charon'da bu kimlikle yüklü bir bağlantı var mı?
pub fn loaded(id: &str) -> bool {
    Vici::open()
        .and_then(|mut v| v.simple("get-conns", Msg::default()))
        .map(|m| m.strs("conns").iter().any(|c| c == id))
        .unwrap_or(false)
}

fn iface_for(ip: &str) -> Option<String> {
    let out = Command::new("/sbin/ifconfig").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut cur = "";
    for l in text.lines() {
        if !l.starts_with(['\t', ' ']) {
            cur = l.split(':').next().unwrap_or("");
        } else if let Some(rest) = l.trim_start().strip_prefix("inet ") {
            if rest.split_whitespace().next() == Some(ip) {
                return Some(cur.to_string());
            }
        }
    }
    None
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

/// SIGTERM/SIGHUP/SIGINT gelince yardımcı ölmesin, tüneli indirip çıksın.
static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALLED.store(true, Ordering::SeqCst);
}

fn catch_signals() {
    let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        unsafe { libc::signal(sig, h) };
    }
}

// ---------- komutlar ----------

pub fn up(args: &[String]) -> R<u8> {
    let id = take_id(args)?;
    let o = parse_opts(&args[1..])?;
    // stdin: XAuth/EAP parolası, sonra ön paylaşımlı anahtar.
    let (password, psk) = {
        let mut stdin = io::stdin().lock();
        (read_line(&mut stdin)?, read_line(&mut stdin)?)
    };
    input_done();
    if !valid_value(&password, 256) {
        return Err("parola boş ya da geçersiz karakter içeriyor".into());
    }
    if !valid_value(&psk, 256) {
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
    catch_signals();

    // Yükleme başarısız olursa (hangi adımda olursa olsun) charon boşta kalmasın.
    let loaded = (|| -> R<()> {
        let _g = global_lock()?;
        ensure_charon()?;
        let mut v = Vici::open()?;
        reap_orphans(&mut v, &id);
        if let Some(other) = same_gateway(&mut v, &id, &remote)? {
            return Err(format!(
                "{remote} ağ geçidine başka bir IPsec profili ({other}) zaten bağlı"
            ));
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
    let stop = || closed.load(Ordering::SeqCst) || SIGNALLED.load(Ordering::SeqCst);
    if stop() {
        teardown(&id);
        say!("MULTIGATE-EXIT: 0");
        return Ok(0);
    }
    say!(
        "MULTIGATE-INFO: {} ({remote}) ile IPsec bağlantısı kuruluyor",
        o.server
    );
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
                        say!("{t}");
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

    let vip = sa_state(&id).and_then(|(_, v)| v.into_iter().next());
    let mut iface = None;
    if let Some(ip) = &vip {
        let start = Instant::now();
        while iface.is_none() && start.elapsed() < Duration::from_secs(3) {
            iface = iface_for(ip);
            if iface.is_none() {
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
    say!(
        "MULTIGATE-IPSEC-UP: {} {}",
        vip.as_deref().unwrap_or("-"),
        iface.as_deref().unwrap_or("-")
    );

    // Bekçi: uygulama kapanırsa indir; SA karşı taraftan düşerse çık.
    let mut checked = Instant::now();
    let code = loop {
        thread::sleep(Duration::from_millis(300));
        if stop() {
            say!("MULTIGATE-INFO: uygulama bağlantıyı bıraktı, tünel kapatılıyor");
            break 0;
        }
        if checked.elapsed() >= Duration::from_secs(3) {
            checked = Instant::now();
            if !sa_state(&id).is_some_and(|(up, _)| up) {
                say!("MULTIGATE-INFO: IPsec bağlantısı kapandı");
                break 1;
            }
        }
    };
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

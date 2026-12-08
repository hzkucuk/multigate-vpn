//! Başka tünellerin ağ geçidi adresleri. Bir IPsec ağ geçidinin bildirdiği
//! seçiciler bunları kapsarsa öbür tünelin paketleri bu tünele girer, o
//! tünel kopar ya da trafiği bu ağ geçidine kaçardı. Bu yüzden toplanır
//! (bkz. `ipsec::route_plan`): adresin kendisi (/32) olan seçici reddedilir,
//! kapsayan daha geniş seçici kurulur ve adrese varsayılan yönlendirici
//! üzerinden istisna rotası eklenir (bkz. `ipsec::Routes::place_foreign`).
//!
//! Kaynaklar: süreç tabanlı motorların (openfortivpn, openconnect, openvpn)
//! bağlı soketleri (`lsof`), openvpn'in "link remote" satırından tutulan
//! kayıt (UDP soketini connect() etmediği için `lsof` uzak adresi
//! göstermez) ve WireGuard uç noktaları (wireguard-go'nun UAPI soketleri,
//! hiçbir ikili çalıştırılmadan). charon'daki öbür IPsec bağlantıları
//! `ipsec` modülünde vici ile toplanır.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::{LineHook, RUN_DIR};

const LSOF: &str = "/usr/sbin/lsof";
/// `lsof` bu süreyi aşarsa öldürülür; bekçi turu takılmasın.
const LSOF_TIMEOUT: Duration = Duration::from_secs(2);
/// `lsof` çıktısından en çok bu kadarı okunur.
const LSOF_MAX: u64 = 64 * 1024;
/// wireguard-go'nun UAPI soket dizini (`ipc/uapi_unix.go`, "%s/%s.sock").
const WG_SOCK_DIR: &str = "/var/run/wireguard";
/// UAPI yanıtı için okuma/yazma zaman aşımı ve boyut sınırı.
const WG_TIMEOUT: Duration = Duration::from_secs(1);
const WG_REPLY_MAX: usize = 256 * 1024;
/// En çok bu kadar WireGuard soketi yoklanır.
const WG_MAX_SOCKETS: usize = 32;
/// Bir openvpn sürecinden en çok bu kadar uzak adres tutulur.
const MAX_LINK_REMOTES: usize = 8;

/// Ağ geçidi olamayacak adresler (0/8, geri döngü) atılır.
fn usable(ip: Ipv4Addr) -> Option<u32> {
    (ip.octets()[0] != 0 && !ip.is_loopback()).then(|| u32::from(ip))
}

fn push(v: &mut Vec<u32>, ip: u32) {
    if !v.contains(&ip) {
        v.push(ip);
    }
}

/// `lsof -nP -a -i4 -p <pid> -Fn` çıktısı: bağlı soketlerin uzak adresleri.
/// Ad alanı "n" ile başlar: bağlı sokette "yerel:port->uzak:port",
/// bağlanmamış (UDP) sokette yalnız "yerel:port" ya da "*:port" gelir.
pub(crate) fn parse_lsof(out: &str) -> Vec<u32> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Some(name) = line.strip_prefix('n') else {
            continue;
        };
        let Some((_, remote)) = name.split_once("->") else {
            continue;
        };
        let remote = remote.split_whitespace().next().unwrap_or("");
        if let Some(ip) = remote
            .rsplit_once(':')
            .and_then(|(a, _)| a.parse::<Ipv4Addr>().ok())
            .and_then(usable)
        {
            push(&mut v, ip);
        }
    }
    v
}

/// UAPI `get=1` yanıtı (wireguard-go: "endpoint=%s", "errno=%d"): satır
/// başına "anahtar=değer", boş satırla biter. Uç nokta "a.b.c.d:port" ya
/// da IPv6 için "[…]:port"; IPv6 atlanır, IPv4'e eşlenmiş IPv6
/// ("[::ffff:a.b.c.d]:port") IPv4 sayılır.
pub(crate) fn parse_uapi_endpoints(reply: &str) -> Vec<u32> {
    let mut v = Vec::new();
    for line in reply.lines() {
        if line.is_empty() {
            break;
        }
        let Some(ep) = line.strip_prefix("endpoint=") else {
            continue;
        };
        let Some((host, port)) = ep.rsplit_once(':') else {
            continue;
        };
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let ip = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(h6) => h6.parse::<Ipv6Addr>().ok().and_then(|a| a.to_ipv4_mapped()),
            None => host.parse::<Ipv4Addr>().ok(),
        };
        if let Some(ip) = ip.and_then(usable) {
            push(&mut v, ip);
        }
    }
    v
}

/// openvpn'in bağlantı satırı (`--suppress-timestamps` ile satır başında):
/// "UDPv4 link remote: [AF_INET]203.0.113.5:1194". Önek, openvpn'in
/// protokol adlarından biri olmalı; yalnız IPv4 alınır.
pub(crate) fn parse_link_remote(line: &str) -> Option<u32> {
    let (proto, rest) = line.split_once(" link remote: ")?;
    if !matches!(
        proto,
        "UDP" | "UDPv4" | "TCP" | "TCPv4" | "TCP_CLIENT" | "TCPv4_CLIENT"
    ) {
        return None;
    }
    let (a, port) = rest.strip_prefix("[AF_INET]")?.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    usable(a.parse::<Ipv4Addr>().ok()?)
}

fn record_path(id: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{id}.peer"))
}

/// `<id>.peer` kaydı: satır başına bir IPv4 adresi.
fn parse_record(text: &str) -> Vec<u32> {
    let mut v = Vec::new();
    for l in text.lines().take(MAX_LINK_REMOTES) {
        if let Some(ip) = l.trim().parse::<Ipv4Addr>().ok().and_then(usable) {
            push(&mut v, ip);
        }
    }
    v
}

/// openvpn için satır kancası: görülen her uzak adres root'a ait 0600
/// `<id>.peer` kaydına eklenir. Adresler yalnız eklenir, silinmez: sonradan
/// gelen (ör. sunucunun metniyle sahtelenmiş) bir satır gerçek adresi
/// kayıttan düşüremez.
pub(crate) fn link_remote_hook(id: &str) -> LineHook {
    let path = record_path(id);
    let _ = fs::remove_file(&path);
    let seen: Mutex<Vec<u32>> = Mutex::new(Vec::new());
    Arc::new(move |line: &str| {
        let Some(ip) = parse_link_remote(line) else {
            return;
        };
        let Ok(mut seen) = seen.lock() else { return };
        if seen.contains(&ip) || seen.len() >= MAX_LINK_REMOTES {
            return;
        }
        seen.push(ip);
        let text: String = seen
            .iter()
            .map(|a| format!("{}\n", Ipv4Addr::from(*a)))
            .collect();
        // Önce geçici dosyaya, sonra yerine: okuyan (`engine_peers`) yarım
        // ya da silinmiş bir kayıt görmez.
        let tmp = tmp_path(&path);
        let _ = fs::remove_file(&tmp);
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        if written.is_ok() {
            let _ = fs::rename(&tmp, &path);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    })
}

fn tmp_path(record: &Path) -> PathBuf {
    let mut s = record.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Tünel kapanınca kaydı (ve yarım kalmış yazımı) siler.
pub(crate) fn forget(id: &str) {
    let path = record_path(id);
    let _ = fs::remove_file(tmp_path(&path));
    let _ = fs::remove_file(path);
}

/// `lsof`u zaman aşımıyla çalıştırır. `-b`: çekirdekte takılabilecek
/// çağrılardan (stat, readlink) kaçınır; asılı bir ağ dosya sistemi bekçiyi
/// durdurmasın. `-O`: lsof bu çağrıları ayrıca çatallanmış alt süreçlerde
/// yapmasın (`-b` onları zaten yapmaz; her yoklamada fazladan süreç
/// açılmasın); takılma ihtimaline karşı süre sınırı bizde. Süre aşılırsa
/// süreç öldürülür, eldeki çıktı kullanılmaz.
fn lsof_remotes(pid: i32) -> Vec<u32> {
    let mut cmd = Command::new(LSOF);
    let Ok(mut child) = crate::clean(&mut cmd)
        .args([
            "-b",
            "-O",
            "-nP",
            "-w",
            "-a",
            "-i4",
            "-p",
            &pid.to_string(),
            "-Fn",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    // Çıktı ayrı bir iş parçacığında okunur: boru dolup lsof beklerken
    // zaman aşımı yanlışlıkla dolmasın.
    let reader = child.stdout.take().map(|out| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.take(LSOF_MAX).read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + LSOF_TIMEOUT;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    if !ok {
        // Okuyucu beklenmez: çekirdekte takılmış (öldürülemeyen) bir lsof
        // boruyu açık tutabilir; iş parçacığı boru kapanınca kendiliğinden
        // biter, bekçi turu onu beklemez.
        drop(reader);
        return Vec::new();
    }
    // Süreç bitti: boru kapanır, okuyucu döner.
    let out = reader.and_then(|r| r.join().ok()).unwrap_or_default();
    parse_lsof(&String::from_utf8_lossy(&out))
}

/// Canlı motor süreçlerinin (pid dosyası olan, `is_tunnel`) ağ geçitleri;
/// `except` profili hariç.
pub(crate) fn engine_peers(except: &str) -> Vec<u32> {
    let mut v = Vec::new();
    let Ok(entries) = fs::read_dir(RUN_DIR) else {
        return v;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name
            .strip_suffix(".pid")
            .filter(|id| crate::valid_id(id) && *id != except)
        else {
            continue;
        };
        let Some(pid) = crate::read_pid(id).filter(|p| crate::is_tunnel(*p)) else {
            continue;
        };
        for ip in lsof_remotes(pid) {
            push(&mut v, ip);
        }
        if let Ok(t) = fs::read_to_string(record_path(id)) {
            for ip in parse_record(&t) {
                push(&mut v, ip);
            }
        }
    }
    v
}

/// Root'a ait, başkasının yazamadığı, sembolik bağ olmayan bir dizin mi?
fn root_dir(md: &fs::Metadata) -> bool {
    md.file_type().is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0
}

/// Root'a ait bir Unix soketi mi (sembolik bağ değil)?
fn root_socket(md: &fs::Metadata) -> bool {
    md.file_type().is_socket() && md.uid() == 0
}

/// Bir UAPI soketine `get=1` sorar; yanıtı boş satıra (yanıt sonu) dek,
/// zaman aşımı ve boyut sınırıyla okur.
fn uapi_get(path: &Path) -> Option<String> {
    let mut s = UnixStream::connect(path).ok()?;
    s.set_read_timeout(Some(WG_TIMEOUT)).ok()?;
    s.set_write_timeout(Some(WG_TIMEOUT)).ok()?;
    s.write_all(b"get=1\n\n").ok()?;
    let deadline = Instant::now() + WG_TIMEOUT;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    // wireguard-go yanıttan sonra bağlantıyı açık tutar (yeni istek bekler):
    // EOF'u değil, yanıtın sonundaki boş satırı bekle.
    while !buf.ends_with(b"\n\n") {
        if buf.len() >= WG_REPLY_MAX || Instant::now() > deadline {
            return None;
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
    String::from_utf8(buf).ok()
}

/// Açık WireGuard arayüzlerinin uç noktaları (hangi uygulamanın açtığından
/// bağımsız): wireguard-go'nun root'a ait UAPI soketlerinden okunur, ikili
/// çalıştırılmaz. Dizin ya da soket beklenen sahip ve türde değilse
/// yoklanmaz.
pub(crate) fn wg_peers() -> Vec<u32> {
    let mut v = Vec::new();
    let dir = Path::new(WG_SOCK_DIR);
    if !fs::symlink_metadata(dir).is_ok_and(|m| root_dir(&m)) {
        return v;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return v;
    };
    let mut asked = 0;
    // Dizinde wg-quick'in "<etiket>.name" dosyaları da durur.
    for e in entries.flatten().take(WG_MAX_SOCKETS * 4) {
        if asked >= WG_MAX_SOCKETS {
            break;
        }
        let name = e.file_name();
        let Some(iface) = name.to_str().and_then(|n| n.strip_suffix(".sock")) else {
            continue;
        };
        if !iface.starts_with("utun") {
            continue;
        }
        let path = e.path();
        if !fs::symlink_metadata(&path).is_ok_and(|m| root_socket(&m)) {
            continue;
        }
        asked += 1;
        if let Some(reply) = uapi_get(&path) {
            for ip in parse_uapi_endpoints(&reply) {
                push(&mut v, ip);
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> u32 {
        u32::from(s.parse::<Ipv4Addr>().unwrap())
    }

    #[test]
    fn lsof_fields_give_connected_remotes() {
        // `lsof -nP -a -i4 -p <pid> -Fn` biçimi: p, f ve n alanları.
        let out = "p4242\nf7\nn192.0.2.124:50312->203.0.113.5:443\nf9\nn*:61000\n\
                   f10\nn192.0.2.124:61001->203.0.113.5:443\nf11\nn127.0.0.1:5000->127.0.0.1:6000\n\
                   f12\nn192.0.2.124:51820->198.51.100.9:4443\nf13\nn10.0.0.2:1->bozuk\n";
        assert_eq!(parse_lsof(out), vec![ip("203.0.113.5"), ip("198.51.100.9")]);
        // Bağlanmamış UDP soketi (openvpn): uzak adres yok.
        assert!(parse_lsof("p1\nf5\nn*:1194\nf6\nn192.0.2.124:52000\n").is_empty());
        assert!(parse_lsof("").is_empty());
    }

    #[test]
    fn uapi_get_reply() {
        // wireguard-go 0.0.20250522 `get=1` yanıtı (anahtarlar kısaltıldı).
        let reply = "private_key=00aa\nlisten_port=51820\n\
                     public_key=11bb\nprotocol_version=1\nendpoint=203.0.113.20:51820\n\
                     last_handshake_time_sec=0\ntx_bytes=0\nrx_bytes=0\nallowed_ip=10.0.0.0/24\n\
                     public_key=22cc\nendpoint=[2001:db8::1]:51820\n\
                     public_key=33dd\nendpoint=198.51.100.4:51820\n\
                     public_key=44ee\nendpoint=[::ffff:192.0.2.7]:4500\n\
                     public_key=55ff\nendpoint=203.0.113.20:51821\n\
                     endpoint=127.0.0.1:51820\nendpoint=198.51.100.9\nendpoint=bozuk:1\n\
                     errno=0\n\nendpoint=192.0.2.200:1\n";
        assert_eq!(
            parse_uapi_endpoints(reply),
            vec![ip("203.0.113.20"), ip("198.51.100.4"), ip("192.0.2.7")]
        );
        // Uç noktası olmayan arayüz ve hata yanıtı.
        assert!(parse_uapi_endpoints("private_key=00aa\nerrno=0\n\n").is_empty());
        assert!(parse_uapi_endpoints("errno=1\n\n").is_empty());
        assert!(parse_uapi_endpoints("").is_empty());
    }

    #[test]
    fn peer_record_tmp_path() {
        assert_eq!(
            tmp_path(Path::new("/var/run/multigate-vpn/ofis.peer")),
            PathBuf::from("/var/run/multigate-vpn/ofis.peer.tmp")
        );
    }

    #[test]
    fn openvpn_link_remote_lines() {
        for (line, want) in [
            (
                "UDPv4 link remote: [AF_INET]203.0.113.5:1194",
                "203.0.113.5",
            ),
            (
                "UDP link remote: [AF_INET]198.51.100.3:1194",
                "198.51.100.3",
            ),
            (
                "TCPv4_CLIENT link remote: [AF_INET]192.0.2.9:443",
                "192.0.2.9",
            ),
            (
                "TCP_CLIENT link remote: [AF_INET]192.0.2.10:443",
                "192.0.2.10",
            ),
        ] {
            assert_eq!(parse_link_remote(line), Some(ip(want)), "{line}");
        }
        for bad in [
            "UDPv6 link remote: [AF_INET6]2001:db8::1:1194",
            "UDPv4 link remote: [AF_INET][undef]:0",
            "UDPv4 link local: (not bound)",
            "PUSH: x UDPv4 link remote: [AF_INET]203.0.113.5:1194",
            " UDPv4 link remote: [AF_INET]203.0.113.5:1194",
            "UDPv4 link remote: [AF_INET]203.0.113.5",
            "UDPv4 link remote: [AF_INET]127.0.0.1:1194",
            "UDPv4 link remote: 203.0.113.5:1194",
        ] {
            assert_eq!(parse_link_remote(bad), None, "{bad}");
        }
    }

    #[test]
    fn peer_records() {
        assert_eq!(
            parse_record("203.0.113.5\n198.51.100.3\nbozuk\n203.0.113.5\n0.0.0.0\n"),
            vec![ip("203.0.113.5"), ip("198.51.100.3")]
        );
        assert!(parse_record("").is_empty());
    }
}

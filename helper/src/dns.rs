//! Tünel DNS'i (split DNS): tünel açıkken belirli alanların adları tünelin
//! içindeki bir DNS sunucusuna sorulur.
//!
//! macOS'un /etc/resolver/<alan> dosyaları kullanılır: yalnız o alanla biten
//! adları etkiler, öteki adlar sistemin DNS'iyle çözülür. Dosyaların ilk
//! satırı bir işarettir (`# multigate-vpn <profil>`); yardımcı yalnız kendi
//! işaretini taşıyan dosyaları değiştirir ve siler. Kurulan alanlar
//! RUN_DIR/<profil>.dns'e yazılır; tünel kapanınca, ya da yardımcının
//! sahipsiz kalmış kaydı bulunca (çökme, SIGKILL) dosyalar kaldırılır.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::R;

const RESOLVER_DIR: &str = "/etc/resolver";
/// En çok alan ve sunucu sayısı.
pub const MAX_DOMAINS: usize = 8;
pub const MAX_SERVERS: usize = 2;

/// Profilin tünel DNS ayarı (doğrulanmış).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TunnelDns {
    pub servers: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
}

impl TunnelDns {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }
}

/// Alan adı: küçük harf, rakam ve tire; en az iki etiket; son etikette harf
/// var; .arpa ve tek başına "local" yok. Kök ya da sondaki nokta yok.
pub fn valid_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || d.starts_with('.') || d.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = labels[labels.len() - 1];
    labels.iter().all(label_ok) && last.bytes().any(|b| b.is_ascii_lowercase()) && last != "arpa"
}

/// `name` alanın kendisi ya da altında mı? (`vpn.example.com`, `example.com`)
pub fn under(name: &str, domain: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name == domain || name.ends_with(&format!(".{domain}"))
}

/// `--dns-server` ve `--dns-domain` değerlerini doğrular. `gateway`,
/// profilin ağ geçidi adı: hiçbir alan onu kapsayamaz (tünel düşünce
/// yeniden bağlanmak için ad, yalnız tünelden ulaşılan bir sunucuya
/// sorulurdu).
pub fn parse(servers: &[String], domains: &[String], gateway: &str) -> R<TunnelDns> {
    if domains.is_empty() && servers.is_empty() {
        return Ok(TunnelDns::default());
    }
    if domains.is_empty() || servers.is_empty() {
        return Err("tünel DNS'i için hem alan hem sunucu gerekli".into());
    }
    if domains.len() > MAX_DOMAINS || servers.len() > MAX_SERVERS {
        return Err(format!(
            "tünel DNS'i: en çok {MAX_DOMAINS} alan ve {MAX_SERVERS} sunucu"
        ));
    }
    let mut out = TunnelDns::default();
    for s in servers {
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| format!("tünel DNS sunucusu IPv4 adresi değil: {s:.40}"))?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            return Err(format!("tünel DNS sunucusu kullanılamaz: {ip}"));
        }
        if !out.servers.contains(&ip) {
            out.servers.push(ip);
        }
    }
    for d in domains {
        if !valid_domain(d) {
            return Err(format!("tünel DNS alanı geçersiz: {d:.64}"));
        }
        if under(gateway, d) {
            return Err(format!(
                "tünel DNS alanı ({d}) ağ geçidinin kendi adını kapsıyor; yeniden bağlanılamazdı"
            ));
        }
        if !out.domains.contains(d) {
            out.domains.push(d.clone());
        }
    }
    Ok(out)
}

fn marker(id: &str) -> String {
    format!("# multigate-vpn {id}")
}

fn resolver_file(domain: &str) -> PathBuf {
    Path::new(RESOLVER_DIR).join(domain)
}

fn record_file(id: &str) -> PathBuf {
    Path::new(crate::RUN_DIR).join(format!("{id}.dns"))
}

/// Dosya bu profilin işaretini taşıyan, bağlantı olmayan düzenli bir dosya mı?
fn ours(path: &Path, id: &str) -> bool {
    let Ok(m) = fs::symlink_metadata(path) else {
        return false;
    };
    if !m.file_type().is_file() || m.len() > 4096 {
        return false;
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|t| t.lines().next().map(|l| l == marker(id)))
        .unwrap_or(false)
}

/// Dosya içeriği: işaret ve nameserver satırları.
pub(crate) fn content(id: &str, servers: &[Ipv4Addr]) -> String {
    let mut s = marker(id);
    s.push('\n');
    for ip in servers {
        s.push_str(&format!("nameserver {ip}\n"));
    }
    s
}

fn flush_cache() {
    for (cmd, args) in [
        ("/usr/bin/dscacheutil", &["-flushcache"][..]),
        ("/usr/bin/killall", &["-HUP", "mDNSResponder"][..]),
    ] {
        let _ = Command::new(cmd)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Tünel açıldıktan sonra: sunucular tünelin ağlarında mı, sonra dosyaları
/// yaz. Kurulamayan alanlar için uyarı satırı döner (tünel yine açık kalır).
pub fn install(id: &str, dns: &TunnelDns, tunnel_nets: &[String]) -> Vec<String> {
    let mut notes = Vec::new();
    if dns.is_empty() {
        return notes;
    }
    if let Some(ip) = dns
        .servers
        .iter()
        .find(|ip| crate::ipsec::covers(tunnel_nets, &ip.to_string()).is_none())
    {
        notes.push(format!(
            "tünel DNS'i kurulmadı: {ip} tünelin ağlarında değil ({})",
            tunnel_nets.join(", ")
        ));
        return notes;
    }
    if let Err(e) = fs::create_dir_all(RESOLVER_DIR) {
        notes.push(format!("tünel DNS'i kurulmadı: {RESOLVER_DIR}: {e}"));
        return notes;
    }
    // Kayıt dosyalardan önce: arada süreç ölürse bile temizlik onları bilir.
    if let Err(e) = fs::write(record_file(id), dns.domains.join("\n") + "\n") {
        notes.push(format!("tünel DNS'i kurulmadı: kayıt yazılamadı: {e}"));
        return notes;
    }
    let mut done = Vec::new();
    for d in &dns.domains {
        let path = resolver_file(d);
        if fs::symlink_metadata(&path).is_ok() {
            if !ours(&path, id) {
                notes.push(match marker_id(&path) {
                    Some(o) => format!("{d}: başka bir profil ({o}) kullanıyor; kurulmadı"),
                    None => format!(
                        "{d}: {} zaten var ve MultiGate'in değil; dokunulmadı",
                        path.display()
                    ),
                });
                continue;
            }
            let _ = fs::remove_file(&path);
        }
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .and_then(|mut f| f.write_all(content(id, &dns.servers).as_bytes()));
        match written {
            Ok(()) => done.push(d.clone()),
            Err(e) => notes.push(format!("{d}: yazılamadı: {e}")),
        }
    }
    if !done.is_empty() {
        flush_cache();
    }
    notes
}

/// Bu profilin kurduğu dosyaları kaldırır (yalnız işaretlileri).
pub fn remove(id: &str) {
    let rec = record_file(id);
    let Ok(text) = fs::read_to_string(&rec) else {
        return;
    };
    let mut any = false;
    let mut left = false;
    for d in text.lines().filter(|d| valid_domain(d)) {
        let path = resolver_file(d);
        if ours(&path, id) {
            match fs::remove_file(&path) {
                Ok(()) => any = true,
                Err(_) => left = true,
            }
        }
    }
    // Silinemeyen dosya kaldıysa kayıt da kalır: sonraki temizlik yeniden dener.
    if !left {
        let _ = fs::remove_file(rec);
    }
    if any {
        flush_cache();
    }
}

/// /etc/resolver'daki dosyanın işaretindeki profil (bizimse).
fn marker_id(path: &Path) -> Option<String> {
    let m = fs::symlink_metadata(path).ok()?;
    if !m.file_type().is_file() || m.len() > 4096 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let id = text.lines().next()?.strip_prefix("# multigate-vpn ")?;
    crate::valid_id(id).then(|| id.to_string())
}

/// Sahipsiz dosyalar: tüneli artık çalışmayan profillerin. Kayıtlar
/// (RUN_DIR açılışta silinir) yalnız ipucudur; asıl kaynak /etc/resolver'daki
/// işaretli dosyalardır (çökme, elektrik kesintisi).
pub fn reap(except: &str) {
    if let Ok(entries) = fs::read_dir(crate::RUN_DIR) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(id) = name.strip_suffix(".dns") else {
                continue;
            };
            if id != except && crate::valid_id(id) && !crate::id_busy(id) {
                remove(id);
            }
        }
    }
    let Ok(entries) = fs::read_dir(RESOLVER_DIR) else {
        return;
    };
    let mut any = false;
    for e in entries.flatten() {
        let path = e.path();
        let Some(id) = marker_id(&path) else {
            continue;
        };
        if id != except
            && !crate::id_busy(&id)
            && ours(&path, &id)
            && fs::remove_file(&path).is_ok()
        {
            any = true;
        }
    }
    if any {
        flush_cache();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("corp.example.local"));
        assert!(valid_domain("a-b.example.com"));
        assert!(!valid_domain("com"));
        assert!(!valid_domain("local"));
        assert!(!valid_domain(""));
        assert!(!valid_domain(".example.com"));
        assert!(!valid_domain("example.com."));
        assert!(!valid_domain("Example.com"));
        assert!(!valid_domain("*.example.com"));
        assert!(!valid_domain("ex ample.com"));
        assert!(!valid_domain("-a.example.com"));
        assert!(!valid_domain("10.in-addr.arpa"));
        assert!(!valid_domain("example.123"));
        assert!(!valid_domain("../etc/passwd"));
        assert!(!valid_domain("a/b.com"));
    }

    #[test]
    fn gateway_name_is_never_covered() {
        assert!(under("vpn.example.com", "example.com"));
        assert!(under("example.com", "example.com"));
        assert!(under("vpn.example.com.", "example.com"));
        assert!(!under("vpn.example.com", "corp.example.com"));
        assert!(!under("badexample.com", "example.com"));
        let e = parse(
            &["10.0.0.10".into()],
            &["example.com".into()],
            "VPN.example.com",
        )
        .unwrap_err();
        assert!(e.contains("ağ geçidi"));
        let ok = parse(
            &["10.0.0.10".into()],
            &["example.local".into(), "corp.example.net".into()],
            "vpn.example.com",
        )
        .unwrap();
        assert_eq!(ok.servers, vec![Ipv4Addr::new(10, 0, 0, 10)]);
        assert_eq!(ok.domains.len(), 2);
    }

    #[test]
    fn both_parts_required_and_limits() {
        assert!(parse(&[], &[], "vpn.example.com").unwrap().is_empty());
        assert!(parse(&["10.0.0.10".into()], &[], "vpn.example.com").is_err());
        assert!(parse(&[], &["example.local".into()], "vpn.example.com").is_err());
        assert!(parse(&["::1".into()], &["example.local".into()], "x.example.com").is_err());
        assert!(parse(
            &["127.0.0.1".into()],
            &["example.local".into()],
            "x.example.com"
        )
        .is_err());
        let three: Vec<String> = (1..=3).map(|i| format!("10.0.0.{i}")).collect();
        assert!(parse(&three, &["example.local".into()], "x.example.com").is_err());
    }

    #[test]
    fn file_content_starts_with_marker() {
        let c = content(
            "abc",
            &[Ipv4Addr::new(10, 0, 0, 10), Ipv4Addr::new(10, 0, 0, 11)],
        );
        assert_eq!(
            c,
            "# multigate-vpn abc\nnameserver 10.0.0.10\nnameserver 10.0.0.11\n"
        );
    }
}

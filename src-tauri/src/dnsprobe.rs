//! Tünel DNS sunucusu gerçekten yanıt veriyor mu? Tünel kurulunca profilde
//! yazılı her sunucuya tünelden küçük bir DNS sorusu (alanın SOA kaydı)
//! gönderilir. Yanıtın içeriğine bakılmaz: herhangi bir yanıt (NXDOMAIN
//! dahil) sunucunun orada olduğunu gösterir. Yanıt gelmezse kullanıcı uyarılır;
//! en sık sebep yanlış adres (ör. web sunucusunun adresi) yazılmasıdır.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// SOA sorusu: 12 bayt başlık (RD açık, tek soru) ve alan adı.
pub(crate) fn query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 6, 0, 1]); // QTYPE SOA, QCLASS IN
    Some(q)
}

/// `route -n get` çıktısındaki arayüz.
pub(crate) fn route_iface(route_get: &str) -> Option<&str> {
    route_get
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(str::trim)
}

/// Sunucuya giden yol bu arayüzden mi geçiyor? Geçmiyorsa soru tünel dışına,
/// açık metin gider: denenmez.
pub fn via(server: Ipv4Addr, iface: &str) -> bool {
    std::process::Command::new("/sbin/route")
        .args(["-n", "get", &server.to_string()])
        .output()
        .ok()
        .is_some_and(|o| route_iface(&String::from_utf8_lossy(&o.stdout)) == Some(iface))
}

/// Bu sorunun yanıtı mı: aynı kimlik ve QR biti açık.
pub(crate) fn is_answer(id: u16, buf: &[u8]) -> bool {
    buf.len() >= 12 && buf[..2] == id.to_be_bytes() && buf[2] & 0x80 != 0
}

/// Sunucu `name` için soruya `timeout` içinde yanıt verdi mi (iki deneme).
pub fn answers(server: Ipv4Addr, name: &str, timeout: Duration) -> bool {
    let mut rnd = [0u8; 2];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rnd))
        .is_err()
    {
        return false;
    }
    let id = u16::from_ne_bytes(rnd);
    let Some(q) = query(id, name) else {
        return false;
    };
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return false;
    };
    if sock.set_read_timeout(Some(timeout)).is_err()
        || sock.connect(SocketAddr::from((server, 53))).is_err()
    {
        return false;
    }
    let mut buf = [0u8; 512];
    for _ in 0..2 {
        if sock.send(&q).is_err() {
            return false;
        }
        // Başka bir eski yanıt gelirse onu atla, süre içinde bekle.
        while let Ok(n) = sock.recv(&mut buf) {
            if is_answer(id, &buf[..n]) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soa_query_layout() {
        let q = query(0x1234, "corp.example.local").unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &q[12..],
            b"\x04corp\x07example\x05local\x00\x00\x06\x00\x01"
        );
        assert_eq!(
            query(1, "example.com.").unwrap(),
            query(1, "example.com").unwrap()
        );
        assert!(query(1, "a..b").is_none());
    }

    #[test]
    fn route_get_interface() {
        let out = "   route to: 10.0.0.10\ndestination: 10.0.0.0\n       mask: 255.255.255.0\n  interface: utun5\n      flags: <UP,DONE,STATIC>\n";
        assert_eq!(route_iface(out), Some("utun5"));
        assert_eq!(
            route_iface("route: writing to routing socket: not in table"),
            None
        );
    }

    #[test]
    fn only_matching_responses_count() {
        let mut r = vec![0x12, 0x34, 0x81, 0x83];
        r.extend_from_slice(&[0; 8]);
        assert!(is_answer(0x1234, &r)); // NXDOMAIN de yanıttır
        assert!(!is_answer(0x1235, &r));
        r[2] = 0x01; // QR kapalı: soru, yanıt değil
        assert!(!is_answer(0x1234, &r));
        assert!(!is_answer(0x1234, &r[..8]));
    }
}

/// Gerçek sunucularla: `MG_DNS_OK=<ip> MG_DNS_BAD=<ip> MG_DNS_NAME=<alan>
/// cargo test -p multigate-vpn -- --ignored live_probe`
#[cfg(test)]
#[test]
#[ignore]
fn live_probe() {
    let name = std::env::var("MG_DNS_NAME").unwrap();
    let ok: Ipv4Addr = std::env::var("MG_DNS_OK").unwrap().parse().unwrap();
    let bad: Ipv4Addr = std::env::var("MG_DNS_BAD").unwrap().parse().unwrap();
    assert!(answers(ok, &name, Duration::from_secs(2)));
    assert!(!answers(bad, &name, Duration::from_secs(2)));
}

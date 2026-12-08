//! Yönlendirme tablosunu okur ve tüneller arası ağ çakışmalarını bulur.

use std::collections::HashMap;
#[cfg(not(windows))]
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: u32,
    pub prefix: u8,
}

impl Net {
    fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        }
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        let p = self.prefix.min(other.prefix);
        let m = if p == 0 {
            0
        } else {
            u32::MAX << (32 - p as u32)
        };
        self.addr & m == other.addr & m
    }

    pub fn is_default_like(&self) -> bool {
        self.prefix <= 1
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let a = self.addr & self.mask();
        write!(
            f,
            "{}.{}.{}.{}/{}",
            a >> 24,
            (a >> 16) & 255,
            (a >> 8) & 255,
            a & 255,
            self.prefix
        )
    }
}

/// BSD netstat biçimi: "default", "10.1/16", "192.168.1" (=/24), "10.0.0.1" (=/32).
#[cfg_attr(windows, allow(dead_code))]
fn parse_dest(s: &str) -> Option<Net> {
    if s == "default" {
        return Some(Net { addr: 0, prefix: 0 });
    }
    let (addr_part, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let octets: Vec<u8> = addr_part
        .split('.')
        .map(|o| o.parse().ok())
        .collect::<Option<_>>()?;
    if octets.is_empty() || octets.len() > 4 {
        return None;
    }
    let mut addr = 0u32;
    for i in 0..4 {
        addr = (addr << 8) | *octets.get(i).unwrap_or(&0) as u32;
    }
    let prefix = prefix.unwrap_or((octets.len() * 8) as u8);
    (prefix <= 32).then_some(Net { addr, prefix })
}

#[derive(Default)]
pub struct Table {
    /// arayüz -> o arayüzden giden ağlar (ağ geçidinin kendi yolu hariç)
    pub by_iface: HashMap<String, Vec<Net>>,
    /// doğrudan bağlı yerel ağlar (en0 vb.)
    pub local: Vec<(String, Net)>,
}

/// Windows: rota tablosu henüz okunmuyor (ileride GetIpForwardTable2).
/// Unix yolları Windows'ta `C:\usr\sbin\…` gibi, herhangi bir kullanıcının
/// dosya bırakabileceği yerlere çözülür: asla çalıştırılmaz.
#[cfg(windows)]
pub fn read_table() -> Table {
    Table::default()
}

#[cfg(not(windows))]
pub fn read_table() -> Table {
    let out = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    parse_table(&out)
}

/// `netstat -rn -f inet` çıktısını ayrıştırır.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_table(out: &str) -> Table {
    let mut by_iface: HashMap<String, Vec<Net>> = HashMap::new();
    let mut local = Vec::new();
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
        let (dest, gw, flags, iface) = (cols[0], cols[1], cols[2], cols[3]);
        let Some(net) = parse_dest(dest) else {
            continue;
        };
        // H: karşı uç gibi ana makine yolları. I: macOS'un her arayüze kendiliğinden
        // eklediği, yalnızca o arayüze bağlı (scoped) yollar; trafiği tünele
        // çekmezler, tam tünel sanılmamalı.
        if flags.contains('H') || flags.contains('I') {
            continue;
        }
        // çok noktaya yayın ve link-local gürültü
        let first = net.addr >> 24;
        if first >= 224 || first == 127 || (net.addr >> 16) == 0xA9FE {
            continue;
        }
        if iface.starts_with("ppp") || iface.starts_with("utun") {
            let v = by_iface.entry(iface.to_string()).or_default();
            if !v.contains(&net) {
                v.push(net);
            }
        } else if net.prefix < 32
            && !flags.contains('G')
            && !gw.is_empty()
            && (iface.starts_with("en") || iface.starts_with("bridge"))
        {
            local.push((iface.to_string(), net));
        }
    }
    Table { by_iface, local }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Net {
        parse_dest(s).unwrap()
    }

    #[test]
    fn bsd_formats() {
        assert_eq!(n("default").to_string(), "0.0.0.0/0");
        assert_eq!(n("192.168.1").to_string(), "192.168.1.0/24");
        assert_eq!(n("10.1/16").to_string(), "10.1.0.0/16");
        assert_eq!(n("10/8").to_string(), "10.0.0.0/8");
        assert_eq!(n("172.16.5.0/23").to_string(), "172.16.4.0/23");
        assert_eq!(n("10.0.0.1").prefix, 32);
        assert!(parse_dest("fe80::1%lo0").is_none());
    }

    #[test]
    fn split_tunnel_is_not_full_tunnel() {
        // Gerçek bir FortiGate split tunnel tablosundan (adresler değiştirildi).
        let out = "Routing tables\n\nInternet:\n\
            Destination        Gateway            Flags               Netif Expire\n\
            default            192.168.1.1        UGScg                 en0\n\
            default            link#32            UCSIg                ppp0\n\
            169.254.2.1        10.212.134.200     UH                   ppp0\n\
            192.168.1          link#14            UCS                   en0      !\n\
            203.0.113.1/32     link#32            USc                  ppp0\n\
            203.0.113.7/32     link#32            USc                  ppp0\n\
            224.0.0/4          link#32            UmCSI                ppp0\n\
            255.255.255.255/32 link#32            UCSI                 ppp0\n";
        let t = parse_table(out);
        let ppp: Vec<String> = t.by_iface["ppp0"].iter().map(|n| n.to_string()).collect();
        assert_eq!(ppp, ["203.0.113.1/32", "203.0.113.7/32"]);
        assert!(!t.by_iface["ppp0"].iter().any(|n| n.is_default_like()));
        assert_eq!(t.local.len(), 1);
        assert_eq!(t.local[0].1.to_string(), "192.168.1.0/24");
    }

    #[test]
    fn real_full_tunnel_is_detected() {
        let out = "Destination Gateway Flags Netif Expire\n\
            0/1 10.8.0.1 UGSc utun5\n\
            128.0/1 10.8.0.1 UGSc utun5\n";
        let t = parse_table(out);
        assert!(t.by_iface["utun5"].iter().all(|n| n.is_default_like()));
    }

    #[test]
    fn overlap() {
        assert!(n("10/8").overlaps(&n("10.20.30/24")));
        assert!(n("192.168.1").overlaps(&n("192.168.1.0/25")));
        assert!(!n("192.168.1").overlaps(&n("192.168.2")));
        assert!(!n("10.10/16").overlaps(&n("10.11/16")));
        assert!(n("0.0.0.0/1").is_default_like());
    }
}

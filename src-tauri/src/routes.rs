//! Yönlendirme tablosunu okur ve tüneller arası ağ çakışmalarını bulur.

use std::collections::HashMap;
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

pub struct Table {
    /// arayüz -> o arayüzden giden ağlar (ana makine yolları hariç)
    pub by_iface: HashMap<String, Vec<Net>>,
    /// doğrudan bağlı yerel ağlar (en0 vb.)
    pub local: Vec<(String, Net)>,
}

pub fn read_table() -> Table {
    let out = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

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
        if flags.contains('H') || net.prefix == 32 {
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
        } else if !flags.contains('G')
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
    fn overlap() {
        assert!(n("10/8").overlaps(&n("10.20.30/24")));
        assert!(n("192.168.1").overlaps(&n("192.168.1.0/25")));
        assert!(!n("192.168.1").overlaps(&n("192.168.2")));
        assert!(!n("10.10/16").overlaps(&n("10.11/16")));
        assert!(n("0.0.0.0/1").is_default_like());
    }
}

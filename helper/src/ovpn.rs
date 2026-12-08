//! OpenVPN istemci yapılandırmasının izin listesi süzgeci.
//!
//! Root yardımcısı openvpn'e yalnızca bu süzgeçten geçmiş yapılandırmayı
//! verir. Uygulama da aynı dosyayı derler (`#[path]` ile) ve profil
//! kaydedilirken kullanıcıya erken, aynı hatayı gösterir. Bu yüzden dosya
//! yalnızca std kullanır ve yardımcının başka bölümlerine bağlı değildir.
//!
//! Kurallar:
//! - Yalnız istemcinin ihtiyaç duyduğu yönergeler geçer (izin listesi);
//!   bilinmeyen yönerge reddedilir.
//! - Dosya yolu alan ya da komut çalıştıran hiçbir yönerge yok (ca dosya.crt,
//!   config, up, log, management, plugin, providers, setenv, ...; üretilmiş
//!   yapılandırmalardaki birkaç zararsız setenv biçimi kabul edilip atılır).
//!   Sertifika ve anahtarlar
//!   yalnızca satır içi bloklarla verilir (`<ca>` … `</ca>`).
//! - Her değer kendi dar biçimiyle denetlenir ve çıktı yeniden yazılır:
//!   openvpn tırnak içinde ters bölü, yorum karakteri ya da beklenmeyen bir
//!   karakter görmez. Boşluk içerebilen iki değer (verify-x509-name,
//!   pull-filter) çift tırnakla yazılır; içlerinde tırnak ve ters bölü olamaz.
//! - Bloklarda yalnızca PEM bölümleri (BEGIN/END arası, base64/onaltılık
//!   satırlar) aktarılır; `openssl x509 -text` dökümü gibi açıklamalar atılır.
//!   Satırlarda `<` olamayacağı için blok erken kapatılamaz.
//! - openvpn yapılandırma satırını 256 baytlık bir arabellekle okur; daha uzun
//!   bir satırın kalanı yeni bir satır sayılır. Yeniden yazılan her satır bu
//!   sınırın altında tutulur, uzun satır reddedilir.
//! - Hata iletileri kullanıcının yapıştırdığı metni yansıtmaz (yanlışlıkla
//!   yapıştırılmış bir parola günlüğe düşmesin); yalnız biçimi dar bir ad olan
//!   yönerge ve blok adları yazılır.

/// Yapılandırmanın en büyük boyutu (satır içi sertifikalarla birlikte).
pub const MAX_LEN: usize = 64 * 1024;

/// Yeniden yazılan bir satırın en büyük uzunluğu (satır sonu hariç).
/// openvpn'in satır arabelleği 256 bayt (OPTION_LINE_SIZE): satır sonu ve
/// sondaki NUL ile birlikte sığmalı.
pub const MAX_LINE: usize = 254;

/// Süzülmüş yapılandırma. Yardımcı `text`'i, uygulama `remote`'u kullanır.
#[allow(dead_code)]
pub struct Sanitized {
    /// openvpn'e verilecek metin.
    pub text: String,
    /// Yapılandırmada `auth-user-pass` vardı: kullanıcı adı ve parola gerekir.
    /// Yönerge çıktıya yazılmaz; yardımcı kendi dosyasıyla komut satırından verir.
    pub needs_auth: bool,
    /// İlk `remote`: listede göstermek için ("ana makine" ya da "ana makine:port").
    pub remote: String,
}

/// Yalnız satır içi blok olarak kabul edilen sertifika/anahtar yönergeleri.
const BLOCKS: [&str; 7] = [
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
];

/// Dosya yolu alan, komut çalıştıran, kitaplık yükleyen ya da süreci başka
/// bir şeye çeviren yönergeler. İzin listesinde zaten yoklar; yalnızca daha
/// açık bir hata iletisi için ayrıca tanınırlar. (setenv, ignore-unknown-option,
/// user ve group'un yaygın, zararsız birkaç biçimi `directive_ok`'ta ayrıca
/// kabul edilip atılır.)
const DANGEROUS: &[&str] = &[
    "config",
    "cd",
    "chroot",
    "daemon",
    "log",
    "log-append",
    "status",
    "writepid",
    "management",
    "management-client-auth",
    "plugin",
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "learn-address",
    "client-connect",
    "client-disconnect",
    "auth-user-pass-verify",
    "script-security",
    "setenv",
    "setenv-safe",
    "dev-node",
    "askpass",
    "pkcs12",
    "secret",
    "crl-verify",
    "capath",
    "dh",
    "http-proxy",
    "socks-proxy",
    "user",
    "group",
    "iproute",
    "dns-updown",
    "ignore-unknown-option",
    "tmp-dir",
    "replay-persist",
    "ifconfig",
    "route-noexec",
    "ifconfig-noexec",
    "auth-gen-token-secret",
    // OpenSSL sağlayıcısı, motor ya da PKCS#11 modülü: dylib yükler.
    "providers",
    "engine",
    "pkcs11-providers",
    "pkcs11-id",
    "pkcs11-id-management",
    "pkcs11-protected-authentication",
    "pkcs11-private-mode",
    "pkcs11-cert-private",
    "pkcs11-pin-cache",
    "pkcs11-id-type",
    "cryptoapicert",
    "management-external-key",
    "management-external-cert",
    "tls-export-cert",
];

const PROTOS: [&str; 9] = [
    "udp",
    "udp4",
    "udp6",
    "tcp",
    "tcp4",
    "tcp6",
    "tcp-client",
    "tcp4-client",
    "tcp6-client",
];

const REDIRECT_FLAGS: [&str; 8] = [
    "def1",
    "local",
    "autolocal",
    "bypass-dhcp",
    "bypass-dns",
    "block-local",
    "ipv6",
    "!ipv4",
];

const TLS_VERSIONS: [&str; 4] = ["1.0", "1.1", "1.2", "1.3"];

/// Satırı sözcüklere ayırır. Tırnaklı tek bir değer boşluk içerebilir;
/// tırnak içinde ters bölü ya da öbür tırnak olamaz. `#` ya da `;` ile
/// başlayan sözcük yorumu başlatır.
fn tokens(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut it = line.chars().peekable();
    loop {
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        let Some(&c) = it.peek() else { break };
        if c == '#' || c == ';' {
            break;
        }
        let mut tok = String::new();
        if c == '"' || c == '\'' {
            it.next();
            let mut closed = false;
            for d in it.by_ref() {
                if d == c {
                    closed = true;
                    break;
                }
                if d == '\\' || d == '"' || d == '\'' {
                    return Err("tırnak içinde ters bölü ya da tırnak desteklenmiyor".into());
                }
                tok.push(d);
            }
            if !closed {
                return Err("kapanmamış tırnak".into());
            }
            if it.peek().is_some_and(|d| !d.is_whitespace()) {
                return Err("tırnaktan sonra boşluk bekleniyordu".into());
            }
        } else {
            while let Some(&d) = it.peek() {
                if d.is_whitespace() {
                    break;
                }
                if d == '\\' || d == '"' || d == '\'' {
                    return Err("ters bölü ve sözcük içinde tırnak desteklenmiyor".into());
                }
                tok.push(d);
                it.next();
            }
        }
        out.push(tok);
    }
    Ok(out)
}

/// Desteklenmeyen ama adı bilinen openvpn yönergeleri ve blokları. Hata
/// iletisine yalnız bunların adı yazılır; bilinmeyen bir sözcük (ör.
/// yanlışlıkla yapıştırılmış parola) asla yazılmaz.
const KNOWN_UNSUPPORTED: &[&str] = &[
    "auth-token",
    "auth-token-user",
    "bind",
    "comp-noadapt",
    "connection",
    "dev-type",
    "dhcp-option",
    "dns",
    "http-proxy",
    "http-proxy-option",
    "http-proxy-user-pass",
    "ifconfig",
    "ifconfig-ipv6",
    "inactive",
    "key-method",
    "link-mtu",
    "lladdr",
    "local",
    "lport",
    "max-routes",
    "mode",
    "mtu-test",
    "multihome",
    "ns-cert-type",
    "pkcs12",
    "port",
    "push",
    "register-dns",
    "replay-window",
    "route-gateway",
    "route-ipv6-gateway",
    "rport",
    "secret",
    "server",
    "session-timeout",
    "shaper",
    "socks-proxy",
    "static-challenge",
    "tls-remote",
    "tls-server",
    "tun-ipv6",
    "txqueuelen",
    "x509-username-field",
];

fn printable_name(s: &str) -> bool {
    KNOWN_UNSUPPORTED.contains(&s)
}

/// Şifrelemeyi ya da doğrulamayı kapatan değer.
fn is_none(s: &str) -> bool {
    s.eq_ignore_ascii_case("none")
}

/// Yaygın üretilmiş yapılandırmalardaki zararsız setenv satırları
/// (OpenVPN Access Server, openvpn-install). Kabul edilir, çıktıya yazılmaz.
fn harmless_setenv(a: &[String]) -> bool {
    match a.first().map(String::as_str) {
        // "setenv opt X": X'i bilmeyen istemci yok sayar; değer ne olursa olsun atılır.
        Some("opt") => a.len() >= 2,
        Some("FORWARD_COMPATIBLE") => a.len() == 2 && a[1] == "1",
        Some("PUSH_PEER_INFO") => a.len() == 1,
        Some("CLIENT_CERT") => a.len() == 2 && a[1] == "0",
        _ => false,
    }
}

fn num(s: &str, min: u32, max: u32) -> bool {
    !s.is_empty()
        && s.len() <= 9
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|n| (min..=max).contains(&n))
}

fn nums(args: &[String], min_n: usize, max_n: usize) -> bool {
    (min_n..=max_n).contains(&args.len()) && args.iter().all(|a| num(a, 0, 1_000_000))
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_host(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok() || is_hostname(s)
}

fn is_port(s: &str) -> bool {
    num(s, 1, 65535)
}

/// Şifre, özet ya da eğri adı: AES-256-GCM, SHA256, secp384r1...
fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// OpenSSL şifre dizgesi: "TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:@SECLEVEL=0".
fn is_cipher_string(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:+!@=.".contains(&b))
}

/// verify-x509-name değeri: "vpn.example.com" ya da "C=US, O=Example, CN=vpn".
fn is_x509_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.trim() == s
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._,=@/:+-".contains(&b))
}

/// pull-filter metni: "route-gateway", "dhcp-option DNS".
fn is_filter_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.trim() == s
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._:/=-".contains(&b))
}

/// SHA-256 parmak izi: iki noktayla ayrılmış 32 onaltılık bayt.
fn is_fingerprint(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 32
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_ipv6_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((a, p)) => a.parse::<std::net::Ipv6Addr>().is_ok() && num(p, 0, 128),
        None => s.parse::<std::net::Ipv6Addr>().is_ok(),
    }
}

/// `route ağ [maske [ağ geçidi [metrik]]]`, yalnız IPv4.
fn route_ok(a: &[String]) -> bool {
    (1..=4).contains(&a.len())
        && is_ipv4(&a[0])
        && a.get(1).is_none_or(|m| is_ipv4(m))
        && a.get(2).is_none_or(|g| {
            is_ipv4(g) || matches!(g.as_str(), "vpn_gateway" | "net_gateway" | "remote_host")
        })
        && a.get(3).is_none_or(|m| num(m, 0, 65535))
}

/// `route-ipv6 ağ/önek [ağ geçidi [metrik]]`.
fn route6_ok(a: &[String]) -> bool {
    (1..=3).contains(&a.len())
        && is_ipv6_cidr(&a[0])
        && a.get(1)
            .is_none_or(|g| g.parse::<std::net::Ipv6Addr>().is_ok())
        && a.get(2).is_none_or(|m| num(m, 0, 65535))
}

/// Bir yönerge satırının denetimi. `Ok(true)`: çıktıya yazılır; `Ok(false)`:
/// kabul edilir ama yazılmaz (yardımcı kendi değerini komut satırından verir).
fn directive_ok(d: &str, a: &[String], needs_auth: &mut bool) -> Result<bool, String> {
    let n = a.len();
    let arg = |i: usize| a.get(i).map(String::as_str).unwrap_or("");
    let ok = match d {
        "client"
        | "pull"
        | "tls-client"
        | "nobind"
        | "persist-key"
        | "persist-tun"
        | "remote-random"
        | "float"
        | "mute-replay-warnings"
        | "route-nopull"
        | "block-ipv6"
        | "push-peer-info"
        | "fast-io" => n == 0,
        "auth-user-pass" => {
            if n != 0 {
                return Err(
                    "auth-user-pass dosya yolu alamaz; kullanıcı adı ve parolayı profil ayarlarına gir"
                        .into(),
                );
            }
            *needs_auth = true;
            return Ok(false);
        }
        // Yardımcı bunları komut satırından kendisi verir.
        "auth-nocache" => {
            if n != 0 {
                return Err("auth-nocache değer almaz".into());
            }
            return Ok(false);
        }
        "auth-retry" => {
            // Komut satırı her zaman --auth-retry none verir.
            if !(n == 1 && matches!(arg(0), "none" | "nointeract" | "interact")) {
                return Err("auth-retry yalnızca none, nointeract ya da interact olabilir".into());
            }
            return Ok(false);
        }
        // Üretilmiş yapılandırmalardaki zararsız satırlar: kabul edilir, atılır.
        "setenv" if harmless_setenv(a) => return Ok(false),
        "ignore-unknown-option" if n == 1 && arg(0) == "block-outside-dns" => return Ok(false),
        // Yalnız Windows'ta anlamlı; macOS'ta yok sayılır.
        "block-outside-dns" if n == 0 => return Ok(false),
        // Yetki bırakma uygulanmaz (tünel kapanırken rotaları silmek için root gerekir).
        "user" if n == 1 && arg(0) == "nobody" => return Ok(false),
        "group" if n == 1 && matches!(arg(0), "nobody" | "nogroup") => return Ok(false),
        "dev" | "dev-type" => n == 1 && arg(0) == "tun",
        "proto" => n == 1 && PROTOS.contains(&arg(0)),
        "remote" => {
            (1..=3).contains(&n)
                && is_host(arg(0))
                && (n < 2 || is_port(arg(1)))
                && (n < 3 || PROTOS.contains(&arg(2)))
        }
        "resolv-retry" => n == 1 && (arg(0) == "infinite" || num(arg(0), 0, 1_000_000)),
        "remote-cert-tls" => n == 1 && arg(0) == "server",
        "verify-x509-name" => {
            (1..=2).contains(&n)
                && is_x509_name(arg(0))
                && (n < 2 || matches!(arg(1), "subject" | "name" | "name-prefix"))
        }
        "peer-fingerprint" => n == 1 && is_fingerprint(arg(0)),
        "cipher" | "data-ciphers-fallback" | "auth" => {
            if n == 1 && is_none(arg(0)) {
                return Err(format!(
                    "{d} none kabul edilmez: tünel şifrelemesiz ya da doğrulamasız kalır"
                ));
            }
            n == 1 && is_name(arg(0))
        }
        "data-ciphers" => {
            if n == 1 && arg(0).split(':').any(is_none) {
                return Err(
                    "data-ciphers içinde none kabul edilmez: tünel şifrelemesiz kalır".into(),
                );
            }
            n == 1 && arg(0).split(':').count() <= 16 && arg(0).split(':').all(is_name)
        }
        "tls-version-min" => {
            (1..=2).contains(&n)
                && TLS_VERSIONS.contains(&arg(0))
                && (n < 2 || arg(1) == "or-highest")
        }
        "tls-version-max" => n == 1 && TLS_VERSIONS.contains(&arg(0)),
        "tls-cipher" | "tls-ciphersuites" | "tls-groups" | "ecdh-curve" => {
            n == 1 && is_cipher_string(arg(0))
        }
        "tls-cert-profile" => n == 1 && matches!(arg(0), "legacy" | "preferred" | "suiteb"),
        "key-direction" => n == 1 && matches!(arg(0), "0" | "1"),
        // Sıkıştırma (VORACLE) açılmaz: yalnız çerçeveyi koruyan "stub" biçimleri.
        "compress" => n == 0 || (n == 1 && matches!(arg(0), "stub" | "stub-v2")),
        "comp-lzo" => n == 1 && arg(0) == "no",
        "allow-compression" => n == 1 && arg(0) == "no",
        "keepalive" => nums(a, 2, 2),
        "ping"
        | "ping-restart"
        | "connect-retry-max"
        | "server-poll-timeout"
        | "connect-timeout"
        | "hand-window"
        | "tls-timeout"
        | "sndbuf"
        | "rcvbuf"
        | "route-metric"
        | "mute" => nums(a, 1, 1),
        "connect-retry" | "reneg-sec" | "route-delay" => nums(a, 1, 2),
        "explicit-exit-notify" => nums(a, 0, 1),
        "verb" => n == 1 && num(arg(0), 0, 11),
        "tun-mtu" => n == 1 && num(arg(0), 576, 65535),
        "mssfix" => {
            n <= 2
                && (n == 0 || num(arg(0), 0, 65535))
                && (n < 2 || matches!(arg(1), "mtu" | "fixed"))
        }
        "fragment" => (1..=2).contains(&n) && num(arg(0), 0, 65535) && (n < 2 || arg(1) == "mtu"),
        "topology" => n == 1 && matches!(arg(0), "subnet" | "net30" | "p2p"),
        "route" => route_ok(a),
        "route-ipv6" => route6_ok(a),
        "redirect-gateway" => {
            n <= REDIRECT_FLAGS.len() && a.iter().all(|f| REDIRECT_FLAGS.contains(&f.as_str()))
        }
        "pull-filter" => {
            n == 2 && matches!(arg(0), "accept" | "ignore" | "reject") && is_filter_text(arg(1))
        }
        _ if BLOCKS.contains(&d) => {
            return Err(format!(
                "{d} dosya yolu alamaz; içeriği satır içi blok olarak ver (<{d}> … </{d}>)"
            ))
        }
        _ if DANGEROUS.contains(&d) => {
            return Err(format!(
                "{d} güvenlik nedeniyle kabul edilmez (dosya yolu alır, komut çalıştırır ya da kitaplık yükler)"
            ))
        }
        _ if printable_name(d) => return Err(format!("desteklenmeyen yönerge: {d}")),
        _ => return Err("desteklenmeyen yönerge".into()),
    };
    if ok {
        Ok(true)
    } else {
        Err(format!("{d}: geçersiz değer"))
    }
}

/// Satır içi bloğun gövdesi: yalnızca PEM bölümleri döner.
fn block_body(tag: &str, body: &[&str]) -> Result<String, String> {
    let encrypted = || {
        format!(
            "<{tag}> bloğundaki anahtar parolayla şifreli; parolalı özel anahtarlar henüz desteklenmiyor \
             (parolasız anahtarla yeni bir yapılandırma al)"
        )
    };
    let mut out = String::new();
    let mut inside: Option<String> = None;
    let mut sections = 0;
    for raw in body {
        let l = raw.trim();
        if let Some(label) = l
            .strip_prefix("-----BEGIN ")
            .and_then(|r| r.strip_suffix("-----"))
        {
            if inside.is_some() || !pem_label_ok(label) {
                return Err(format!("<{tag}> bloğu bozuk"));
            }
            if label.contains("ENCRYPTED") {
                return Err(encrypted());
            }
            inside = Some(label.to_string());
            out.push_str(l);
            out.push('\n');
        } else if let Some(label) = l
            .strip_prefix("-----END ")
            .and_then(|r| r.strip_suffix("-----"))
        {
            if inside.as_deref() != Some(label) {
                return Err(format!("<{tag}> bloğu bozuk"));
            }
            inside = None;
            sections += 1;
            out.push_str(l);
            out.push('\n');
        } else if inside.is_some() {
            if l.contains("ENCRYPTED") {
                return Err(encrypted());
            }
            if l.is_empty() {
                continue;
            }
            if l.len() > 128
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
            {
                return Err(format!("<{tag}> bloğunda geçersiz satır"));
            }
            out.push_str(l);
            out.push('\n');
        }
        // PEM dışındaki satırlar (sertifika dökümü, yorum) atılır.
    }
    if inside.is_some() || sections == 0 {
        return Err(format!("<{tag}> bloğunda geçerli bir PEM bölümü yok"));
    }
    Ok(out)
}

fn pem_label_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-')
}

/// Değer boşluk içeriyorsa çift tırnakla yazılır (denetimler tırnak ve
/// ters bölüyü zaten dışarıda bırakır).
fn quote(s: &str) -> String {
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

/// stdin'den bir satır (en çok 1024 bayt), satır sonu atılır.
// Uygulama bunları yalnız Windows'ta kullanır (macOS'ta yardımcı okur).
#[allow(dead_code)]
fn input_line(r: &mut impl std::io::BufRead) -> Result<String, String> {
    use std::io::{BufRead, Read};
    let mut s = String::new();
    r.take(1024).read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

/// Parola: boş değil, en çok 256 bayt, kontrol karakteri ve baş/son boşluk yok.
// Uygulama bunları yalnız Windows'ta kullanır (macOS'ta yardımcı okur).
#[allow(dead_code)]
fn password_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control()) && s.trim() == s
}

/// Tünel sürecinin stdin'i: parola satırı (kullanıcı yoksa boş), yapılandırma
/// uzunluğu satırı, sonra o kadar bayt yapılandırma. stdin tünel boyunca açık
/// kaldığı için EOF'a güvenilmez; sonrasındaki baytlara dokunulmaz.
/// macOS yardımcısı (`ovpn-up`) ve Windows tünel süreci (`--ovpn-tunnel`)
/// aynı biçimi okur.
#[allow(dead_code)]
pub fn read_input(
    r: &mut impl std::io::BufRead,
    has_user: bool,
) -> Result<(String, String), String> {
    let password = input_line(r)?;
    let len: usize = input_line(r)?
        .trim()
        .parse()
        .map_err(|_| "yapılandırma uzunluğu okunamadı")?;
    if len == 0 || len > MAX_LEN {
        return Err("OpenVPN yapılandırması boş ya da çok büyük".into());
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .map_err(|_| "yapılandırma eksik geldi")?;
    let raw = String::from_utf8(buf).map_err(|_| "yapılandırma UTF-8 değil")?;
    if has_user {
        if !password_ok(&password) {
            return Err("parola boş ya da geçersiz karakter içeriyor".into());
        }
    } else if !password.is_empty() {
        return Err("kullanıcı adı olmadan parola verilemez".into());
    }
    Ok((password, raw))
}

/// OpenVPN istemci yapılandırmasını izin listesinden geçirir.
pub fn sanitize(conf: &str) -> Result<Sanitized, String> {
    if conf.len() > MAX_LEN {
        return Err("OpenVPN yapılandırması çok büyük".into());
    }
    let lines: Vec<&str> = conf.lines().collect();
    let mut out = String::new();
    let mut needs_auth = false;
    let mut remote = None;
    let (mut remotes, mut routes) = (0usize, 0usize);
    let mut i = 0;
    while i < lines.len() {
        let no = i + 1;
        let line = lines[i].trim_end_matches('\r').trim();
        i += 1;
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("satır {no}: geçersiz karakter"));
        }
        if let Some(rest) = line.strip_prefix('<') {
            let tag = rest
                .strip_suffix('>')
                .filter(|t| !t.starts_with('/'))
                .ok_or_else(|| format!("satır {no}: beklenmeyen satır"))?;
            if tag == "auth-user-pass" {
                return Err(
                    "satır içi kullanıcı adı/parola (<auth-user-pass>) desteklenmiyor; profil ayarlarına gir"
                        .into(),
                );
            }
            if !BLOCKS.contains(&tag) {
                return Err(if printable_name(tag) {
                    format!("satır {no}: desteklenmeyen satır içi blok <{tag}>")
                } else {
                    format!("satır {no}: desteklenmeyen satır içi blok")
                });
            }
            let close = format!("</{tag}>");
            let start = i;
            while i < lines.len() && lines[i].trim() != close {
                i += 1;
            }
            if i >= lines.len() {
                return Err(format!("satır {no}: <{tag}> bloğu kapanmamış"));
            }
            let body = block_body(tag, &lines[start..i])?;
            i += 1;
            out.push_str(&format!("<{tag}>\n{body}</{tag}>\n"));
            continue;
        }
        let mut t = tokens(line).map_err(|e| format!("satır {no}: {e}"))?;
        if t.is_empty() {
            continue;
        }
        let d = t.remove(0);
        // openvpn yapılandırma dosyasında baştaki "--" isteğe bağlıdır.
        let d = d.strip_prefix("--").unwrap_or(&d).to_string();
        if !directive_ok(&d, &t, &mut needs_auth).map_err(|e| format!("satır {no}: {e}"))? {
            continue;
        }
        if d == "remote" {
            remotes += 1;
            if remote.is_none() {
                remote = Some(match t.get(1) {
                    Some(p) if t[0].contains(':') => format!("[{}]:{p}", t[0]),
                    Some(p) => format!("{}:{p}", t[0]),
                    None => t[0].clone(),
                });
            }
        }
        if d == "route" || d == "route-ipv6" {
            routes += 1;
        }
        let mut row = d.clone();
        for a in &t {
            row.push(' ');
            row.push_str(&quote(a));
        }
        if row.len() > MAX_LINE {
            return Err(format!(
                "satır {no}: satır çok uzun ({} bayt; openvpn en fazla {MAX_LINE} bayt okur)",
                row.len()
            ));
        }
        out.push_str(&row);
        out.push('\n');
    }
    if remotes > 32 || routes > 512 {
        return Err("yapılandırmada çok fazla remote ya da route satırı var".into());
    }
    let remote = remote.ok_or("yapılandırmada sunucu (remote) satırı yok")?;
    Ok(Sanitized {
        text: out,
        needs_auth,
        remote,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Gerçek bir anahtar değil: yalnızca biçimi taklit eden base64 satırları.
    const PEM_CERT: &str = "-----BEGIN CERTIFICATE-----\nTUlJQmtUQ0NBVGVnQXdJQkFnSVVBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUF3\nQ2dZSUtvWkl6ajBFQXdJd0VqRVFNQTRHQTFVRUF3d0hkR1Z6ZEMxallUQWVGdzB5\n-----END CERTIFICATE-----";
    const PEM_KEY: &str = "-----BEGIN PRIVATE KEY-----\nTUlHSEFnRUFNQk1HQnlxR1NNNDlBZ0VHQ0NxR1NNNDlBd0VIQkcwd2F3SUJBUVFn\n-----END PRIVATE KEY-----";
    const STATIC_KEY: &str = "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef0123456789abcdef\nfedcba9876543210fedcba9876543210\n-----END OpenVPN Static key V1-----";

    fn sample() -> String {
        format!(
            "# örnek istemci\nclient\ndev tun\nproto udp\nremote vpn.example.com 1194\n\
             remote 203.0.113.10 443 tcp\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n\
             remote-cert-tls server\nverify-x509-name 'C=US, O=Example, CN=vpn.example.com' subject\n\
             data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\ncipher AES-256-GCM\nauth SHA256\n\
             tls-version-min 1.2\nkey-direction 1\nverb 3\n; eski yorum\nauth-user-pass\n\
             route 203.0.113.0 255.255.255.0 vpn_gateway\npull-filter ignore \"dhcp-option DNS\"\n\
             compress stub-v2\n\
             <ca>\nCertificate:\n    Data:\n        Subject: CN=\"Example CA\" <x>\n{PEM_CERT}\n</ca>\n\
             <cert>\n{PEM_CERT}\n</cert>\n<key>\n{PEM_KEY}\n</key>\n<tls-auth>\n{STATIC_KEY}\n</tls-auth>\n"
        )
    }

    /// Hata iletisi (Sanitized özel anahtar taşıdığı için Debug değil).
    fn err(conf: &str) -> String {
        sanitize(conf).err().expect("reddedilmeliydi")
    }

    #[test]
    fn accepts_typical_client_config() {
        let s = sanitize(&sample()).unwrap();
        assert!(s.needs_auth);
        assert_eq!(s.remote, "vpn.example.com:1194");
        // auth-user-pass yardımcının kendi seçeneğiyle verilir; çıktıda yok.
        assert!(!s.text.contains("auth-user-pass"));
        assert!(s
            .text
            .contains("verify-x509-name \"C=US, O=Example, CN=vpn.example.com\" subject\n"));
        assert!(s.text.contains("pull-filter ignore \"dhcp-option DNS\"\n"));
        // Yorumlar ve sertifika dökümü atılır.
        assert!(
            !s.text.contains("örnek")
                && !s.text.contains("Subject")
                && !s.text.contains("2048 bit")
        );
        assert!(s
            .text
            .contains("<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n"));
        assert!(!s.text.contains('\''));
    }

    #[test]
    fn without_auth_user_pass_no_credentials() {
        let conf = sample().replace("auth-user-pass\n", "");
        assert!(!sanitize(&conf).unwrap().needs_auth);
    }

    #[test]
    fn rejects_paths_scripts_and_unknown() {
        for bad in [
            "ca ca.crt",
            "cert /etc/x.crt",
            "key client.key",
            "tls-auth ta.key 1",
            "config /tmp/other.conf",
            "cd /tmp",
            "log /tmp/x",
            "status /tmp/s",
            "writepid /tmp/p",
            "management 127.0.0.1 7505",
            "plugin /tmp/x.so",
            "up /tmp/x.sh",
            "down /tmp/x.sh",
            "route-up /tmp/x.sh",
            "ipchange /tmp/x.sh",
            "tls-verify /tmp/x.sh",
            "learn-address /tmp/x.sh",
            "auth-user-pass-verify /tmp/x.sh via-env",
            "script-security 2",
            "setenv LD_PRELOAD /tmp/x.dylib",
            "daemon",
            "chroot /tmp",
            "dev-node /dev/tun0",
            "askpass /tmp/pw",
            "auth-user-pass /tmp/creds",
            "dns-updown force",
            "ignore-unknown-option up",
            "frobnicate 1",
            "dev tap",
            "compress lz4-v2",
            "compress lzo",
            "comp-lzo",
            "comp-lzo yes",
            "allow-compression yes",
            "remote -vpn.example.com 1194",
            "remote vpn.example.com 99999",
            "remote vpn.example.com 1194 icmp",
            "remote vpn.example.com;id",
            "remote $(id) 1194",
            "route 10.0.0.0/8",
            "route 10.0.0.0 255.0.0.0 `id`",
            "verify-x509-name \"a\\\" up /tmp/x\"",
            "verify-x509-name 'CN=x' bogus",
            "pull-filter ignore \"x\"y\"",
            "pull-filter drop route",
            "cipher -foo",
            "redirect-gateway def1 evil",
            "tls-version-min 1.2 x",
            "verb 99",
            "--up /tmp/x.sh",
        ] {
            let conf = sample().replace("verb 3\n", &format!("{bad}\n"));
            assert!(sanitize(&conf).is_err(), "kabul edilmemeliydi: {bad}");
        }
    }

    #[test]
    fn inline_blocks_are_strict() {
        // Şifreli anahtar: anlaşılır hata.
        let enc = sample()
            .replace("BEGIN PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY")
            .replace("END PRIVATE KEY", "END ENCRYPTED PRIVATE KEY");
        assert!(err(&enc).contains("şifreli"));
        let legacy = sample().replace(
            "-----BEGIN PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n",
        );
        assert!(err(&legacy).contains("şifreli"));
        // Blok içinden yönerge kaçırılamaz.
        let smuggle = sample().replace(
            "-----END CERTIFICATE-----\n</cert>",
            "up /tmp/x.sh\n-----END CERTIFICATE-----\n</cert>",
        );
        assert!(sanitize(&smuggle).is_err());
        // Kapanmamış blok, bilinmeyen blok, satır içi parola.
        assert!(sanitize(&sample().replace("</key>\n", "")).is_err());
        assert!(sanitize(&format!(
            "{}<connection>\nremote x\n</connection>\n",
            sample()
        ))
        .is_err());
        assert!(sanitize(&format!(
            "{}<auth-user-pass>\nu\np\n</auth-user-pass>\n",
            sample()
        ))
        .is_err());
        assert!(sanitize(&format!("{}<ca>\nno pem here\n</ca>\n", sample())).is_err());
    }

    #[test]
    fn needs_a_remote_and_limits_size() {
        assert!(sanitize("client\ndev tun\n").is_err());
        assert!(sanitize(&"#".repeat(MAX_LEN + 1)).is_err());
        let s = sanitize("remote 2001:db8::1 1194\n").unwrap();
        assert_eq!(s.remote, "[2001:db8::1]:1194");
        assert_eq!(
            sanitize("remote vpn.example.com\n").unwrap().remote,
            "vpn.example.com"
        );
    }

    #[test]
    fn rejects_null_ciphers_and_library_loaders() {
        for bad in [
            "cipher none",
            "cipher NONE",
            "auth none",
            "data-ciphers-fallback none",
            "data-ciphers AES-256-GCM:none",
            "data-ciphers none",
            "providers legacy default",
            "engine dynamic",
            "pkcs11-providers /tmp/x.dylib",
            "pkcs11-id 'x'",
            "pkcs11-id-management",
            "tls-export-cert /tmp",
        ] {
            let conf = sample().replace("verb 3\n", &format!("{bad}\n"));
            let e = err(&conf);
            let d = bad.split(' ').next().unwrap();
            assert!(e.contains(d), "{bad}: {e}");
        }
        assert!(err(&sample().replace("verb 3\n", "cipher none\n")).contains("şifrelemesiz"));
        assert!(err(&sample().replace("verb 3\n", "providers legacy\n")).contains("kitaplık"));
        // Adında "none" geçen gerçek şifreler etkilenmez.
        assert!(sanitize(&sample().replace("verb 3\n", "data-ciphers-fallback BF-CBC\n")).is_ok());
    }

    #[test]
    fn errors_do_not_echo_pasted_secrets() {
        // Başka türden kalmış "PSK\nparola" kaydı yapılandırma sanılırsa
        // hata iletisinde PSK ya da parola görünmemeli.
        for secret in [
            "Gizli-PSK-9x\nP@rola 123\n",
            "s3cr3t_Psk\nparola\n",
            "<Gizli>\nparola\n",
            "<gizli\nparola\n",
            "abcdefghijklmnopqrstuvwxyz0123456789-abc\nparola\n",
        ] {
            let e = err(secret);
            assert!(e.starts_with("satır 1:"), "{e}");
            for word in [
                "Gizli",
                "PSK",
                "Psk",
                "rola",
                "s3cr3t",
                "abcdefghijklmnopqrstuvwxyz",
            ] {
                assert!(!e.contains(word), "{secret:?} -> {e}");
            }
        }
        // Yalnız bilinen yönerge ve blok adları yazılır.
        assert!(
            err("dhcp-option DNS 203.0.113.53\n").contains("desteklenmeyen yönerge: dhcp-option")
        );
        assert!(err("<connection>\n</connection>\n").contains("<connection>"));
        // Biçimi yönergeye benzeyen ama bilinmeyen sözcük (parola olabilir) yazılmaz.
        let e = err("dogru-at-pil\n");
        assert!(!e.contains("dogru-at-pil"), "{e}");
        assert!(!printable_name("supersecret") && !printable_name(""));
    }

    #[test]
    fn long_lines_are_rejected() {
        let fit = format!(
            "tls-cipher {}\n",
            "A".repeat(MAX_LINE - "tls-cipher ".len())
        );
        let s = sanitize(&format!("remote vpn.example.com\n{fit}")).unwrap();
        assert!(s.text.lines().all(|l| l.len() <= MAX_LINE));
        let long = format!(
            "tls-cipher {}\n",
            "A".repeat(MAX_LINE + 1 - "tls-cipher ".len())
        );
        let e = err(&format!("remote vpn.example.com\n{long}"));
        assert!(e.contains("satır 2") && e.contains("çok uzun"), "{e}");
        // Uzun ama atılan satırlar (yorum) sorun değil.
        let c = format!("remote vpn.example.com\n# {}\n", "x".repeat(1000));
        assert!(sanitize(&c).is_ok());
    }

    #[test]
    fn generated_configs_are_accepted() {
        // openvpn-install (angristan) tarzı istemci dosyası.
        let installer = format!(
            "client\nproto udp\nexplicit-exit-notify\nremote 203.0.113.7 1194\ndev tun\n\
             resolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\n\
             verify-x509-name server_AbCdEf0123456789 name\nauth SHA256\nauth-nocache\n\
             cipher AES-128-GCM\ntls-client\ntls-version-min 1.2\n\
             tls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256\n\
             ignore-unknown-option block-outside-dns\n\
             setenv opt block-outside-dns # Prevent Windows 10 DNS leak\nverb 3\n\
             <ca>\n{PEM_CERT}\n</ca>\n<cert>\n{PEM_CERT}\n</cert>\n<key>\n{PEM_KEY}\n</key>\n\
             <tls-crypt>\n{STATIC_KEY}\n</tls-crypt>\n"
        );
        let s = sanitize(&installer).unwrap();
        assert_eq!(s.remote, "203.0.113.7:1194");
        assert!(!s.needs_auth);
        assert!(!s.text.contains("setenv") && !s.text.contains("ignore-unknown-option"));

        // OpenVPN Access Server tarzı dosya.
        let access_server = format!(
            "# Automatically generated OpenVPN client config file\n\
             # OVPN_ACCESS_SERVER_PROFILE=user@vpn.example.com\n\
             setenv FORWARD_COMPATIBLE 1\nclient\nserver-poll-timeout 4\nnobind\n\
             remote vpn.example.com 1194 udp\nremote vpn.example.com 443 tcp\n\
             dev tun\ndev-type tun\nremote-cert-tls server\ntls-version-min 1.2\n\
             reneg-sec 604800\ntun-mtu 1420\nauth-user-pass\nauth-retry interact\n\
             setenv PUSH_PEER_INFO\nsetenv CLIENT_CERT 0\npush-peer-info\n\
             user nobody\ngroup nogroup\nverb 3\n\
             <ca>\n{PEM_CERT}\n</ca>\nkey-direction 1\n<tls-auth>\n{STATIC_KEY}\n</tls-auth>\n"
        );
        let s = sanitize(&access_server).unwrap();
        assert_eq!(s.remote, "vpn.example.com:1194");
        assert!(s.needs_auth);
        for gone in ["setenv", "auth-retry", "user ", "group ", "OVPN_ACCESS"] {
            assert!(!s.text.contains(gone), "{gone}");
        }
        assert!(s.text.lines().all(|l| l.len() <= MAX_LINE));

        // Benzer görünen ama tanınmayan biçimler reddedilmeye devam eder.
        for bad in [
            "setenv opt",
            "setenv FORWARD_COMPATIBLE 0",
            "setenv PUSH_PEER_INFO 1",
            "setenv CLIENT_CERT 1",
            "setenv PATH /tmp",
            "setenv-safe opt x",
            "ignore-unknown-option block-outside-dns up",
            "ignore-unknown-option up",
            "user root",
            "user nobody extra",
            "group wheel",
            "block-outside-dns x",
            "auth-retry bogus",
        ] {
            let conf = sample().replace("verb 3\n", &format!("{bad}\n"));
            assert!(sanitize(&conf).is_err(), "kabul edilmemeliydi: {bad}");
        }
    }

    #[test]
    fn comments_and_dashes() {
        let s = sanitize("--remote vpn.example.com 1194 # yedek\n  ; yorum\nnobind ;x\n").unwrap();
        assert_eq!(s.text, "remote vpn.example.com 1194\nnobind\n");
    }
}

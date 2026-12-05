//! multigate-helper: MultiGate VPN'in root yetkisiyle çalışan küçük yardımcısı.
//!
//! /etc/sudoers.d/multigate-vpn kuralıyla parolasız çalıştırılır. Bu yüzden
//! aldığı her girdiyi sıkı biçimde denetler ve openfortivpn'e yalnızca
//! kendi kurduğu, bilinen seçenekleri verir.
//!
//!   multigate-helper version
//!   multigate-helper status
//!   multigate-helper connect <id> --host H --port P --user U [--cert SHA256]... [--realm R] [--otp KOD]
//!        (parola stdin'in ilk satırından okunur)
//!   multigate-helper disconnect <id>

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const RUN_DIR: &str = "/var/run/multigate-vpn";
const OPENFORTIVPN: [&str; 2] = [
    "/opt/homebrew/bin/openfortivpn",
    "/usr/local/bin/openfortivpn",
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("version") => {
            println!("{VERSION}");
            Ok(0)
        }
        Some("status") => status(),
        Some("connect") => connect(&args[1..]),
        Some("disconnect") => disconnect(&args[1..]),
        _ => Err("kullanım: multigate-helper version|status|connect|disconnect".into()),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("MULTIGATE-ERROR: {e}");
            ExitCode::from(2)
        }
    }
}

type R<T> = Result<T, String>;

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
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
}

fn valid_cert(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_realm(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn valid_otp(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Yapılandırma dosyasına girecek serbest metin (kullanıcı adı, parola):
/// satır sonu ve denetim karakteri olmamalı, başta/sonda boşluk olmamalı.
fn valid_value(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control()) && s.trim() == s
}

// ---------- yardımcılar ----------

fn openfortivpn_path() -> R<&'static str> {
    OPENFORTIVPN
        .iter()
        .copied()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| "openfortivpn bulunamadı (brew install openfortivpn)".into())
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

fn conf_file(id: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{id}.conf"))
}

fn alive(pid: i32) -> bool {
    pid > 1 && unsafe { libc::kill(pid, 0) } == 0
}

/// pid gerçekten bir openfortivpn süreci mi? (Eski pid dosyası başka bir
/// sürece denk gelirse onu öldürmemek için.)
fn is_openfortivpn(pid: i32) -> bool {
    if !alive(pid) {
        return false;
    }
    Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .ends_with("openfortivpn")
        })
        .unwrap_or(false)
}

fn read_pid(id: &str) -> Option<i32> {
    fs::read_to_string(pid_file(id)).ok()?.trim().parse().ok()
}

// ---------- komutlar ----------

fn status() -> R<u8> {
    let Ok(entries) = fs::read_dir(RUN_DIR) else {
        return Ok(0);
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_suffix(".pid") else {
            continue;
        };
        if !valid_id(id) {
            continue;
        }
        match read_pid(id) {
            Some(pid) if is_openfortivpn(pid) => println!("{id} {pid}"),
            _ => {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(0)
}

fn connect(args: &[String]) -> R<u8> {
    let id = args.first().ok_or("profil kimliği eksik")?.clone();
    if !valid_id(&id) {
        return Err("geçersiz profil kimliği".into());
    }

    let (mut host, mut port, mut user, mut realm, mut otp) = (None, None, None, None, None);
    let mut certs: Vec<String> = Vec::new();
    let mut it = args[1..].iter();
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("{flag} için değer eksik"))?;
        match flag.as_str() {
            "--host" if valid_host(val) => host = Some(val.clone()),
            "--port" => port = Some(val.parse::<u16>().map_err(|_| "geçersiz port")?),
            "--user" if valid_value(val, 128) => user = Some(val.clone()),
            "--cert" if valid_cert(val) => certs.push(val.to_ascii_lowercase()),
            "--realm" if valid_realm(val) => realm = Some(val.clone()),
            "--otp" if valid_otp(val) => otp = Some(val.clone()),
            _ => return Err(format!("geçersiz seçenek ya da değer: {flag}")),
        }
    }
    let host = host.ok_or("--host eksik")?;
    let port = port.filter(|p| *p > 0).ok_or("--port eksik")?;
    let user = user.ok_or("--user eksik")?;

    let mut password = String::new();
    io::stdin()
        .lock()
        .read_line(&mut password)
        .map_err(|e| e.to_string())?;
    let password = password.trim_end_matches(['\r', '\n']).to_string();
    if !valid_value(&password, 256) {
        return Err("parola boş ya da geçersiz karakter içeriyor".into());
    }

    let ofv = openfortivpn_path()?;
    run_dir()?;

    if let Some(pid) = read_pid(&id) {
        if is_openfortivpn(pid) {
            return Err("bu profil zaten bağlı".into());
        }
    }

    // Parola komut satırında görünmesin diye root'a ait, 0600 bir dosyaya
    // yazılır ve openfortivpn okuduktan hemen sonra silinir.
    let conf = conf_file(&id);
    let _ = fs::remove_file(&conf);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&conf)
            .map_err(|e| format!("yapılandırma yazılamadı: {e}"))?;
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
        f.write_all(c.as_bytes()).map_err(|e| e.to_string())?;
    }

    let mut cmd = Command::new(ofv);
    cmd.arg("-c").arg(&conf);
    if let Some(o) = &otp {
        // Tek kullanımlık kod: komut satırında görünmesinin sakıncası yok.
        cmd.arg(format!("--otp={o}"));
    }
    let mut child = match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&conf);
            return Err(format!("openfortivpn başlatılamadı: {e}"));
        }
    };

    let pid = child.id() as i32;
    let _ = fs::write(pid_file(&id), format!("{pid}\n"));
    println!("MULTIGATE-PID: {pid}");
    let _ = io::stdout().flush();

    let conf_for_cleanup = conf.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(3));
        let _ = fs::remove_file(conf_for_cleanup);
    });

    let code = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
    let _ = fs::remove_file(&conf);
    if read_pid(&id) == Some(pid) {
        let _ = fs::remove_file(pid_file(&id));
    }
    println!("MULTIGATE-EXIT: {code}");
    Ok(code.clamp(0, 255) as u8)
}

fn disconnect(args: &[String]) -> R<u8> {
    let id = args.first().ok_or("profil kimliği eksik")?;
    if !valid_id(id) {
        return Err("geçersiz profil kimliği".into());
    }
    let Some(pid) = read_pid(id) else {
        return Ok(0);
    };
    if !is_openfortivpn(pid) {
        let _ = fs::remove_file(pid_file(id));
        return Ok(0);
    }
    unsafe { libc::kill(pid, libc::SIGTERM) };
    // openfortivpn kapanırken yolları ve arayüzü temizler; ona süre tanı.
    let start = Instant::now();
    while alive(pid) && start.elapsed() < Duration::from_secs(10) {
        thread::sleep(Duration::from_millis(200));
    }
    if is_openfortivpn(pid) {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let _ = fs::remove_file(pid_file(id));
    Ok(0)
}

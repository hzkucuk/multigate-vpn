//! Uygulamanın tek örneği.
//!
//! İkinci örnek, birincinin tünellerini kendi açılışında "önceki oturumdan"
//! sayıp çıkışta keserdi; macOS'ta menü çubuğunda iki simge olurdu (ör. biri
//! DMG'den, biri Programlar'dan açılınca).
//!
//! macOS: kullanıcının kendi geçici klasöründe bir dosyaya özel `flock`.
//! Kilidi tutan örnek aynı klasörde bir Unix soketi dinler. İkinci örnek
//! sokete "ping" yazar; birinci, isteği ana iş parçacığında (arayüz
//! döngüsünde) işleyip penceresini öne getirir ve "ok" der, ikinci kapanır.
//! Birinci yanıt vermezse (arayüzü takılmışsa) ikinci onu kapatır ve kendisi
//! açılır. Kapatılan süreç yalnızca kilit dosyasına yazılı, aynı kullanıcıya
//! ait ve aynı ada sahip çalıştırılabilir dosyadan çalışan bir süreç olabilir.
//!
//! Windows: adlandırılmış mutex (bkz. ras.rs); yanıt denetimi yok.

#[cfg(not(windows))]
pub use unix::{first_instance, serve};

#[cfg(windows)]
pub fn first_instance() -> bool {
    // Güncellemeden sonra yeniden başlatmada eski süreç mutex'i birkaç an
    // daha tutabilir.
    for _ in 0..50 {
        if crate::ras::single_instance() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[cfg(windows)]
pub fn serve(_handle: tauri::AppHandle) {}

#[cfg(not(windows))]
mod unix {
    use std::fs::File;
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const NAME: &str = "com.hzkucuk.multigatevpn";
    /// Birincinin arayüz döngüsünün yanıt vermesi için tanınan süre.
    const REPLY: Duration = Duration::from_secs(5);
    /// Yeni açılan birincinin soketi dinlemeye başlaması için tanınan süre.
    const STARTUP: Duration = Duration::from_secs(5);

    /// Kullanıcıya özel geçici klasör. macOS'ta ortamdaki $TMPDIR'e değil
    /// sistemin söylediğine (/var/folders/…/T/, 0700) bakılır: uygulama
    /// TMPDIR=/tmp gibi ortak bir ortamla başlatılırsa başka bir kullanıcı
    /// soketi taklit edip uygulamayı açılır açılmaz kapattıramasın.
    fn dir() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            let mut buf = vec![0u8; 1024];
            let n = unsafe {
                libc::confstr(
                    libc::_CS_DARWIN_USER_TEMP_DIR,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n > 1 && n <= buf.len() {
                buf.truncate(n - 1);
                if let Ok(s) = String::from_utf8(buf) {
                    let p = PathBuf::from(s);
                    if private_dir(&p) {
                        return p;
                    }
                }
            }
        }
        std::env::temp_dir()
    }

    /// Bizim, bağlantı olmayan ve başkalarına kapalı bir klasör mü?
    #[cfg(target_os = "macos")]
    fn private_dir(p: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(p).is_ok_and(|m| {
            m.is_dir() && m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 == 0
        })
    }

    fn lock_path() -> PathBuf {
        dir().join(format!("{NAME}.lock"))
    }

    fn sock_path() -> PathBuf {
        dir().join(format!("{NAME}.sock"))
    }

    /// Kilidi almayı dener; alırsa dosyaya kendi PID'ini yazar ve dosyayı
    /// süreç boyunca açık bırakır (kilit çökmede çekirdekçe bırakılır).
    /// Kilit dosyası hiç açılamıyorsa uygulama engellenmez.
    fn try_lock() -> bool {
        let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(lock_path())
        else {
            return true;
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return false;
        }
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        std::mem::forget(file);
        true
    }

    fn lock_owner() -> Option<i32> {
        let mut s = String::new();
        File::open(lock_path()).ok()?.read_to_string(&mut s).ok()?;
        parse_pid(&s)
    }

    pub(super) fn parse_pid(s: &str) -> Option<i32> {
        let pid: i32 = s.trim().parse().ok()?;
        (pid > 1).then_some(pid)
    }

    /// Birinci örneğe sorar: true ise yanıt verdi (penceresini öne getirdi).
    fn ping() -> bool {
        let start = Instant::now();
        let mut stream = loop {
            match UnixStream::connect(sock_path()) {
                Ok(s) => break s,
                // Birinci yeni açılıyor olabilir: soketi biraz bekle.
                Err(_) if start.elapsed() < STARTUP => {
                    std::thread::sleep(Duration::from_millis(200))
                }
                Err(_) => return false,
            }
        };
        let _ = stream.set_read_timeout(Some(REPLY + Duration::from_secs(1)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        if stream.write_all(b"ping\n").is_err() {
            return false;
        }
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).is_ok() && line.trim() == "ok"
    }

    /// PID bizim uygulamamızın (aynı ada sahip çalıştırılabilir dosya) bir
    /// süreci mi? Başka kullanıcının sürecine kill zaten izin vermez.
    #[cfg(target_os = "macos")]
    fn is_ours(pid: i32) -> bool {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return false;
        }
        let path = PathBuf::from(String::from_utf8_lossy(&buf[..n as usize]).into_owned());
        let me = std::env::current_exe().ok();
        same_program(&path, me.as_deref())
    }

    #[cfg(not(target_os = "macos"))]
    fn is_ours(pid: i32) -> bool {
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        let me = std::env::current_exe().ok();
        path.is_some_and(|p| same_program(&p, me.as_deref()))
    }

    pub(super) fn same_program(other: &std::path::Path, me: Option<&std::path::Path>) -> bool {
        match (other.file_name(), me.and_then(|m| m.file_name())) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    fn alive(pid: i32) -> bool {
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Yanıt vermeyen birinci örneği kapatır: önce SIGTERM, 3 sn sonra
    /// SIGKILL.
    fn stop(pid: i32) {
        if pid == std::process::id() as i32 || !is_ours(pid) {
            return;
        }
        eprintln!("MultiGate VPN: önceki örnek (PID {pid}) yanıt vermiyor, kapatılıyor");
        unsafe { libc::kill(pid, libc::SIGTERM) };
        let start = Instant::now();
        while alive(pid) && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(100));
        }
        if alive(pid) {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }

    fn lock_within(d: Duration) -> bool {
        let start = Instant::now();
        loop {
            if try_lock() {
                return true;
            }
            if start.elapsed() >= d {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// true: bu süreç tek örnek, açılmaya devam etsin. false: kapansın.
    pub fn first_instance() -> bool {
        if try_lock() {
            return true;
        }
        if ping() {
            return false; // Birinci çalışıyor ve penceresini öne getirdi.
        }
        // Güncellemeden sonra yeniden başlatmada eski süreç kapanıyor olabilir.
        if lock_within(Duration::from_secs(3)) {
            return true;
        }
        // Birinci takılmış: kapat, yerine geç.
        if let Some(pid) = lock_owner() {
            stop(pid);
        }
        lock_within(Duration::from_secs(5))
    }

    /// Birinci örnekte: ikinci örneklerin "ping"ine arayüz döngüsünden
    /// yanıt verir ve penceresini öne getirir.
    pub fn serve(handle: tauri::AppHandle) {
        let path = sock_path();
        // Kilit bizde: eski soket dosyası artık kimsenin değil.
        let _ = std::fs::remove_file(&path);
        let listener = match UnixListener::bind(&path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("MultiGate VPN: tek örnek soketi açılamadı: {e}");
                return;
            }
        };
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let handle = handle.clone();
                std::thread::spawn(move || answer(stream, handle));
            }
        });
    }

    fn answer(mut stream: UnixStream, handle: tauri::AppHandle) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut line = String::new();
        let Ok(reader) = stream.try_clone() else {
            return;
        };
        if BufReader::new(reader.take(64))
            .read_line(&mut line)
            .is_err()
            || line.trim() != "ping"
        {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let h = handle.clone();
        let sent = handle.run_on_main_thread(move || {
            crate::show_window(&h, None);
            let _ = tx.send(());
        });
        if sent.is_ok() && rx.recv_timeout(REPLY).is_ok() {
            let _ = stream.write_all(b"ok\n");
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::unix::{parse_pid, same_program};
    use std::path::Path;

    #[test]
    fn lock_file_pid() {
        assert_eq!(parse_pid("1234\n"), Some(1234));
        assert_eq!(parse_pid(""), None);
        assert_eq!(parse_pid("1"), None);
        assert_eq!(parse_pid("-5"), None);
        assert_eq!(parse_pid("12ab"), None);
    }

    #[test]
    fn only_our_program_is_stopped() {
        let me = Path::new("/Applications/MultiGate VPN.app/Contents/MacOS/multigate-vpn");
        assert!(same_program(
            Path::new("/Volumes/dmg.x/MultiGate VPN.app/Contents/MacOS/multigate-vpn"),
            Some(me)
        ));
        assert!(!same_program(Path::new("/usr/bin/ssh"), Some(me)));
        assert!(!same_program(Path::new("/"), Some(me)));
        assert!(!same_program(Path::new("/x/multigate-vpn"), None));
    }
}

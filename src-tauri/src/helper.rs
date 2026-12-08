//! Root yardımcısını çalıştırmak (macOS).
//!
//! İki yol var, ikisi de yardımcıya aynı argümanları ve aynı stdin/stdout/
//! stderr borularını verir; tünel kodu farkı görmez:
//!
//! - **Servis** (macOS 13+, yayın derlemesi): uygulama paketindeki yardımcı
//!   SMAppService ile launchd servisi olarak kayıtlıdır. Uygulama servisin
//!   soketine bağlanır; servis istemciyi denetleyip `?` yazınca argümanları
//!   ve üç borunun karşı uçlarını (SCM_RIGHTS) gönderir. Servis `+`
//!   (başladı), iş bitince çıkış kodunu tek bayt olarak yazar. Bkz.
//!   helper/src/daemon.rs.
//! - **sudo** (macOS 12 ve geliştirme derlemeleri): 0.7.x'teki gibi
//!   `/usr/local/libexec/multigate-helper`, sudoers NOPASSWD kuralıyla.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// 0.7.x'in sudo ile kurulan yardımcısı.
pub const LEGACY_HELPER: &str = "/usr/local/libexec/multigate-helper";
const SUDO: &str = "/usr/bin/sudo";
/// Servisin launchd soketi (plist'teki SockPathName ile aynı).
pub const SOCKET: &str = "/var/run/multigate-vpn-helper.sock";
/// Servisin "başladı" yanıtı için beklenen en uzun süre. launchd servisi
/// başlatamazsa (onay geri çekilmiş, ikili kurcalanmış) bağlantı kabul edilir
/// ama yanıt hiç gelmez.
const START_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Service,
    Sudo,
}

/// Bu makinede ve bu derlemede hangi yol kullanılır.
pub fn mode() -> Mode {
    if cfg!(debug_assertions) {
        return Mode::Sudo;
    }
    if crate::service::supported() {
        Mode::Service
    } else {
        Mode::Sudo
    }
}

/// Çalışan yardımcı: boruları ve bitişini beklemenin yolu.
pub struct Proc {
    pub stdin: File,
    pub stdout: File,
    pub stderr: File,
    waiter: Waiter,
}

enum Waiter {
    Child(std::process::Child),
    Control(UnixStream),
}

impl Proc {
    /// Borular ve bitişi bekleyen iş, ayrı ayrı.
    pub fn into_parts(self) -> (File, File, File, impl FnOnce() -> Option<i32> + Send) {
        let Proc {
            stdin,
            stdout,
            stderr,
            waiter,
        } = self;
        (stdin, stdout, stderr, move || Self::wait_on(waiter))
    }

    fn wait_on(waiter: Waiter) -> Option<i32> {
        match waiter {
            Waiter::Child(mut c) => c.wait().ok().and_then(|s| s.code()),
            Waiter::Control(mut s) => {
                let _ = s.set_read_timeout(None);
                let mut b = [0u8; 1];
                match s.read(&mut b) {
                    Ok(1) => Some(b[0] as i32),
                    _ => None,
                }
            }
        }
    }
}

/// Yardımcıyı başlatır.
pub fn spawn(args: &[String]) -> io::Result<Proc> {
    match mode() {
        Mode::Sudo => spawn_sudo(args),
        Mode::Service => spawn_service(args),
    }
}

/// Kısa komutlar (status, disconnect, version): stdout ve başarı.
pub fn output(args: &[String]) -> io::Result<(bool, String)> {
    run_output(args, None)
}

/// `output`, en çok `limit` süreyle. Süre dolarsa yardımcı durdurulur
/// (sudo yolunda sudo'ya SIGTERM, o da yardımcıya iletir; servis yolunda
/// denetim soketi ve borular kapatılır), `TimedOut` hatası döner.
pub fn output_within(args: &[String], limit: Duration) -> io::Result<(bool, String)> {
    run_output(args, Some(limit))
}

fn run_output(args: &[String], limit: Option<Duration>) -> io::Result<(bool, String)> {
    collect(spawn(args)?, limit)
}

/// Çalışan yardımcının stdout'unu ve çıkış kodunu toplar.
fn collect(p: Proc, limit: Option<Duration>) -> io::Result<(bool, String)> {
    let deadline = limit.map(|d| Instant::now() + d);
    let Proc {
        stdin,
        mut stdout,
        mut stderr,
        waiter,
    } = p;
    // stdin hemen kapanır: yardımcı girdi beklemez.
    drop(stdin);
    // stderr boşaltılır (boru dolup yardımcı beklemesin); beklenmez, boru
    // kapanınca iş parçacığı kendiliğinden biter.
    std::thread::spawn(move || {
        let _ = io::copy(&mut stderr, &mut io::sink());
    });
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = String::new();
        let r = stdout.read_to_string(&mut out).map(|_| out);
        let _ = tx.send(r);
    });
    let got = match deadline {
        None => rx
            .recv()
            .map_err(|_| io::Error::other("yardımcının çıktısı okunamadı")),
        Some(d) => rx
            .recv_timeout(d.saturating_duration_since(Instant::now()))
            .map_err(|_| timed_out()),
    };
    let out = match got {
        Ok(r) => r?,
        Err(e) => {
            abort(waiter);
            return Err(e);
        }
    };
    let code = match deadline {
        None => Proc::wait_on(waiter),
        Some(d) => wait_until(waiter, d)?,
    };
    Ok((code == Some(0), out))
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "VPN yardımcısı zamanında yanıt vermedi",
    )
}

/// Çıkış kodunu `deadline`e kadar bekler; dolarsa yardımcıyı durdurur.
fn wait_until(waiter: Waiter, deadline: Instant) -> io::Result<Option<i32>> {
    match waiter {
        Waiter::Child(mut c) => loop {
            match c.try_wait()? {
                Some(s) => return Ok(s.code()),
                None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                None => {
                    abort(Waiter::Child(c));
                    return Err(timed_out());
                }
            }
        },
        Waiter::Control(mut s) => {
            let left = deadline.saturating_duration_since(Instant::now());
            s.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            let mut b = [0u8; 1];
            match s.read(&mut b) {
                Ok(1) => Ok(Some(b[0] as i32)),
                Ok(_) => Ok(None),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    abort(Waiter::Control(s));
                    Err(timed_out())
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// Yanıt vermeyen yardımcıyı bırakır. sudo yolunda önce SIGTERM (sudo onu
/// root yardımcıya iletir), kısa süre sonra hâlâ yaşıyorsa SIGKILL; süreç
/// toplanır. Servis yolunda denetim soketi kapatılır; servisin çocuğu
/// borular kapanınca yazamaz, işi bitince çıkar.
fn abort(waiter: Waiter) {
    match waiter {
        Waiter::Child(mut c) => {
            if let Ok(pid) = i32::try_from(c.id()) {
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
            let until = Instant::now() + Duration::from_secs(1);
            while Instant::now() < until {
                if matches!(c.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
        Waiter::Control(s) => {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn spawn_sudo(args: &[String]) -> io::Result<Proc> {
    let mut child = Command::new(SUDO)
        .arg("-n")
        .arg(LEGACY_HELPER)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin = File::from(OwnedFd::from(child.stdin.take().expect("stdin")));
    let stdout = File::from(OwnedFd::from(child.stdout.take().expect("stdout")));
    let stderr = File::from(OwnedFd::from(child.stderr.take().expect("stderr")));
    Ok(Proc {
        stdin,
        stdout,
        stderr,
        waiter: Waiter::Child(child),
    })
}

/// pipe(2): (okuma ucu, yazma ucu), ikisi de FD_CLOEXEC.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for f in [&r, &w] {
        unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok((r, w))
}

/// İstek çerçevesi: 4 bayt büyük sonlu uzunluk + NUL ile ayrılmış argümanlar.
pub(crate) fn frame(args: &[String]) -> io::Result<Vec<u8>> {
    if args.is_empty() || args.iter().any(|a| a.contains('\0')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "geçersiz argüman",
        ));
    }
    let body = args.join("\0");
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "argümanlar çok uzun"))?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

/// Çerçeveyi ve üç tanımlayıcıyı tek sendmsg ile gönderir, kalanı yazar.
fn send_request(sock: &UnixStream, frame: &[u8], fds: [i32; 3]) -> io::Result<()> {
    let mut cbuf = [0u64; 16];
    let fd_bytes = std::mem::size_of_val(&fds) as u32;
    let mut iov = libc::iovec {
        iov_base: frame.as_ptr() as *mut _,
        iov_len: frame.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(fd_bytes) } as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(fd_bytes) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(c) as *mut i32, 3);
    }
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sent = n as usize;
    while sent < frame.len() {
        let r = unsafe {
            libc::write(
                sock.as_raw_fd(),
                frame[sent..].as_ptr().cast(),
                frame.len() - sent,
            )
        };
        if r <= 0 {
            return Err(io::Error::last_os_error());
        }
        sent += r as usize;
    }
    Ok(())
}

/// Soket root'a ait bir soket mi ve karşıdaki (launchd) root mu? Parolalar
/// bu bağlantının borularından geçer: sahte bir servise yazılmasın.
fn server_is_root(sock: &UnixStream) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = std::fs::symlink_metadata(SOCKET)?;
    if !m.file_type().is_socket() || m.uid() != 0 {
        return Err(io::Error::other(
            "VPN yardımcı servisinin soketi root'a ait değil",
        ));
    }
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            0, // SOL_LOCAL
            libc::LOCAL_PEERCRED,
            (&mut cred as *mut libc::xucred).cast(),
            &mut len,
        )
    };
    if r != 0 || cred.cr_uid != 0 {
        return Err(io::Error::other(
            "VPN yardımcı servisinin karşısındaki süreç root değil",
        ));
    }
    Ok(())
}

/// Servisten tek bayt bekler (zaman aşımıyla). Bağlantı kapandıysa None.
fn read_byte(sock: &mut UnixStream) -> io::Result<Option<u8>> {
    sock.set_read_timeout(Some(START_TIMEOUT))?;
    let mut b = [0u8; 1];
    match sock.read(&mut b) {
        Ok(1) => Ok(Some(b[0])),
        Ok(_) => Ok(None),
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "VPN yardımcı servisi yanıt vermiyor; Sistem Ayarları'nda izin verildiğini denetle ya da yardımcıyı onar",
            ))
        }
        Err(e) => Err(e),
    }
}

/// Servisin `?`, `+` dışındaki yanıtları.
fn refused(b: Option<u8>) -> io::Error {
    io::Error::other(match b {
        Some(b'!') => "VPN yardımcı servisi meşgul; biraz sonra yeniden dene",
        _ => "VPN yardımcı servisi isteği reddetti (yönetici hesabı ve imzalı uygulama gerekir)",
    })
}

/// El sıkışma: bağlan → servis denetler, `?` yazar → istek ve borular
/// gönderilir → servis kimliği yeniden denetler, `+` yazar → komut çalışır,
/// bitince çıkış kodu tek bayt gelir. İstek `?`'ten önce gönderilirse servis
/// reddeder (bkz. helper/src/daemon.rs).
fn spawn_service(args: &[String]) -> io::Result<Proc> {
    let frame = frame(args)?;
    let mut sock = UnixStream::connect(SOCKET).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("VPN yardımcı servisine bağlanılamadı ({e}); yardımcıyı etkinleştir"),
        )
    })?;
    server_is_root(&sock)?;
    match read_byte(&mut sock)? {
        Some(b'?') => {}
        b => return Err(refused(b)),
    }
    let (in_r, in_w) = pipe()?;
    let (out_r, out_w) = pipe()?;
    let (err_r, err_w) = pipe()?;
    send_request(
        &sock,
        &frame,
        [in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
    )?;
    // Karşı uçlar artık serviste: kendi kopyalarımızı kapat ki EOF doğru işlesin.
    drop((in_r, out_w, err_w));
    match read_byte(&mut sock)? {
        Some(b'+') => {}
        b => return Err(refused(b)),
    }
    Ok(Proc {
        stdin: File::from(in_w),
        stdout: File::from(out_r),
        stderr: File::from(err_r),
        waiter: Waiter::Control(sock),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(cmd: &str, args: &[&str]) -> Proc {
        let mut child = Command::new(cmd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Proc {
            stdin: File::from(OwnedFd::from(child.stdin.take().unwrap())),
            stdout: File::from(OwnedFd::from(child.stdout.take().unwrap())),
            stderr: File::from(OwnedFd::from(child.stderr.take().unwrap())),
            waiter: Waiter::Child(child),
        }
    }

    #[test]
    fn output_within_a_time_limit() {
        let (ok, out) = collect(
            local("/bin/echo", &["ofis pid 1"]),
            Some(Duration::from_secs(5)),
        )
        .unwrap();
        assert!(ok);
        assert_eq!(out, "ofis pid 1\n");
        let (ok, _) = collect(local("/usr/bin/false", &[]), None).unwrap();
        assert!(!ok);
        // Yanıt vermeyen süreç: süre dolunca hata, süreç durdurulur.
        let start = Instant::now();
        let e = collect(
            local("/bin/sleep", &["30"]),
            Some(Duration::from_millis(200)),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn request_frame() {
        let f = frame(&["ipsec-up".into(), "abc".into()]).unwrap();
        assert_eq!(&f[..4], &12u32.to_be_bytes());
        assert_eq!(&f[4..], b"ipsec-up\0abc");
        assert!(frame(&[]).is_err());
        assert!(frame(&["a\0b".into()]).is_err());
    }
}

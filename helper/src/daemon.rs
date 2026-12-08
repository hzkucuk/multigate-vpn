//! `multigate-helper daemon`: launchd'nin (SMAppService) başlattığı root
//! servisi. sudoers kuralının yerini alır.
//!
//! launchd soketi (`Sockets` → `Listener`) servisi ilk bağlantıda başlatır.
//! Ana süreç yalnız bağlantıyı kabul eder, çatallar (exec yok) ve çocukları
//! bekler. Security ve CoreFoundation'a hiç dokunmaz: imza denetimi
//! XPC/libdispatch iş parçacıkları açar ve iş parçacıklı bir süreçten exec'siz
//! çatallamak tanımsızdır. Her bağlantıyı bir çocuk işler:
//!
//! 1. Karşı tarafın kullanıcısı yönetici (admin grubu) olmalı: 0.7.x'te
//!    sudoers kuralını da bir yönetici kuruyordu.
//! 2. Karşı süreç kod imzasıyla denetlenir (LOCAL_PEERTOKEN → audit token →
//!    SecCode): Developer ID ile imzalı, bizim ekibimizin MultiGate VPN'i,
//!    hardened runtime açık, hata ayıklanamaz, kod eklemeye izin veren yetkisi
//!    yok. Değilse bağlantı yanıtsız kapatılır.
//! 3. İstek okunur: 4 bayt uzunluk (büyük sonlu) ve NUL ile ayrılmış
//!    argümanlar; ilk `recvmsg` ile SCM_RIGHTS üzerinden tam 3 tanımlayıcı
//!    gelir: uygulamanın stdin, stdout ve stderr boruları.
//! 4. Çocuk `+` (başladı) yazar, boruları 0, 1, 2'ye bağlar ve sudo ile
//!    çalıştırılan yardımcıyla aynı komut dağıtıcısını çalıştırır; bitince
//!    çıkış kodunu tek bayt olarak bağlantıya yazar. Uygulama kapanınca (çökse
//!    bile) stdin borusu kapanır ve çocuk tüneli indirir: sudo'lu yoldaki
//!    davranışın aynısı.
//!
//! Asıl güvenlik sınırı hâlâ komutların izin listeleridir: imza denetimi
//! kimin çağırdığını daraltır, ne gönderildiğini değil.
//!
//! Çocuk yokken IDLE süresi dolunca çıkar; launchd bir sonraki bağlantıda
//! yeniden başlatır (güncellemeden sonra yeni ikili).

use std::collections::HashSet;
use std::ffi::{c_char, c_int, c_void, CString};
use std::io::Write;
use std::time::{Duration, Instant};

/// Kabul edilen istemci: MultiGate VPN, Developer ID Application sertifikası
/// (Apple Development / Distribution değil), bizim ekibimiz. Uygulamanın
/// kendi designated requirement'ıyla aynı.
#[cfg(not(feature = "devtest"))]
const REQUIREMENT: &str = "anchor apple generic and identifier \"com.hzkucuk.multigatevpn\" \
     and certificate 1[field.1.2.840.113635.100.6.2.6] \
     and certificate leaf[field.1.2.840.113635.100.6.1.13] \
     and certificate leaf[subject.OU] = \"MRFDL75UWH\"";
#[cfg(feature = "devtest")]
const REQUIREMENT: &str = "anchor apple generic and identifier \"com.hzkucuk.mgdevtest\" \
     and certificate 1[field.1.2.840.113635.100.6.2.6] \
     and certificate leaf[field.1.2.840.113635.100.6.1.13] \
     and certificate leaf[subject.OU] = \"MRFDL75UWH\"";
/// İstemcide bulunmaması gereken yetkiler: başka bir sürecin ona bağlanmasına
/// ya da kod sokmasına izin verirler.
const DENIED_ENTITLEMENTS: [&str; 4] = [
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
];
/// Çalışan kodun durum bayrakları (cs_blobs.h).
const CS_VALID: u32 = 0x0000_0001;
const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
const CS_RUNTIME: u32 = 0x0001_0000;
const CS_DEBUGGED: u32 = 0x1000_0000;
/// macOS'ta admin grubunun numarası.
const ADMIN_GID: libc::gid_t = 80;
/// Çocuk yokken bu süre sonunda çıkılır.
const IDLE: Duration = Duration::from_secs(30);
/// Aynı anda en çok bu kadar çocuk (tüneller ve denetimdeki bağlantılar).
const MAX_CHILDREN: usize = 32;
/// İsteğin tamamı bu sürede gelmeli.
const REQUEST_DEADLINE: Duration = Duration::from_secs(3);
/// Bağlantı yanıtları: denetim geçti (istek gönderilebilir), komut başladı,
/// servis meşgul.
const READY: &[u8; 1] = b"?";
const BUSY: &[u8; 1] = b"!";
/// İstek çerçevesinin en büyük boyu ve argüman sayısı.
const MAX_FRAME: usize = 16 * 1024;
const MAX_ARGS: usize = 128;
/// Servis üzerinden çalıştırılabilen komutlar. `daemon` yok: çocuk servis
/// başlatamaz.
const COMMANDS: [&str; 8] = [
    "version",
    "status",
    "connect",
    "oc-connect",
    "wg-up",
    "ovpn-up",
    "ipsec-up",
    "disconnect",
];

// ---- launchd, Security ve CoreFoundation ---------------------------------

type CFTypeRef = *const c_void;
type OSStatus = i32;

#[repr(C)]
struct CFDictionaryKeyCallBacks {
    _p: [u8; 0],
}
#[repr(C)]
struct CFDictionaryValueCallBacks {
    _p: [u8; 0],
}

extern "C" {
    fn launch_activate_socket(
        name: *const c_char,
        fds: *mut *mut c_int,
        cnt: *mut libc::size_t,
    ) -> c_int;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CFDictionaryKeyCallBacks;
    static kCFTypeDictionaryValueCallBacks: CFDictionaryValueCallBacks;
    fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: isize) -> CFTypeRef;
    #[cfg(test)]
    fn CFNumberCreate(alloc: CFTypeRef, kind: isize, value: *const c_void) -> CFTypeRef;
    fn CFNumberGetValue(n: CFTypeRef, kind: isize, out: *mut c_void) -> u8;
    fn CFDictionaryCreate(
        alloc: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        n: isize,
        kcb: *const CFDictionaryKeyCallBacks,
        vcb: *const CFDictionaryValueCallBacks,
    ) -> CFTypeRef;
    fn CFDictionaryGetValue(d: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithCString(alloc: CFTypeRef, s: *const c_char, enc: u32) -> CFTypeRef;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecGuestAttributeAudit: CFTypeRef;
    #[cfg(test)]
    static kSecGuestAttributePid: CFTypeRef;
    static kSecCodeInfoStatus: CFTypeRef;
    static kSecCodeInfoEntitlementsDict: CFTypeRef;
    fn SecCodeCopyGuestWithAttributes(
        host: CFTypeRef,
        attrs: CFTypeRef,
        flags: u32,
        guest: *mut CFTypeRef,
    ) -> OSStatus;
    fn SecRequirementCreateWithString(text: CFTypeRef, flags: u32, req: *mut CFTypeRef)
        -> OSStatus;
    fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, req: CFTypeRef) -> OSStatus;
    fn SecCodeCopySigningInformation(code: CFTypeRef, flags: u32, info: *mut CFTypeRef)
        -> OSStatus;
}

// membership.h (libSystem)
extern "C" {
    fn mbr_uid_to_uuid(uid: libc::uid_t, uu: *mut u8) -> c_int;
    fn mbr_gid_to_uuid(gid: libc::gid_t, uu: *mut u8) -> c_int;
    fn mbr_check_membership(user: *const u8, group: *const u8, ismember: *mut c_int) -> c_int;
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
#[cfg(test)]
const K_CF_NUMBER_SINT32: isize = 3;
const K_CF_NUMBER_SINT64: isize = 4;
/// Sertifika zinciri ve gereksinim her durumda denetlenir; katı denetim de.
const K_SEC_CS_STRICT_VALIDATE: u32 = 1 << 4;
const K_SEC_CS_REQUIREMENT_INFORMATION: u32 = 1 << 2;
const K_SEC_CS_DYNAMIC_INFORMATION: u32 = 1 << 3;
const SOL_LOCAL: c_int = 0;
const LOCAL_PEERTOKEN: c_int = 6;

/// Sahibi biz olan CF nesnesi; düşünce bırakılır.
struct Cf(CFTypeRef);
impl Drop for Cf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

fn peer_token(fd: c_int) -> Option<[u8; 32]> {
    let mut tok = [0u8; 32];
    let mut len = tok.len() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            tok.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (r == 0 && len as usize == tok.len()).then_some(tok)
}

/// audit_token_t: val[1] = euid, val[5] = pid.
fn token_uid_pid(tok: &[u8; 32]) -> (u32, i32) {
    let word = |i: usize| u32::from_ne_bytes(tok[i * 4..i * 4 + 4].try_into().unwrap());
    (word(1), word(5) as i32)
}

/// Kullanıcı yönetici mi (root ya da admin grubunda)? Grup üyeliği Open
/// Directory'den sorulur (iç içe gruplar dahil).
fn is_admin(uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    let mut u = [0u8; 16];
    let mut g = [0u8; 16];
    let mut member: c_int = 0;
    unsafe {
        mbr_uid_to_uuid(uid, u.as_mut_ptr()) == 0
            && mbr_gid_to_uuid(ADMIN_GID, g.as_mut_ptr()) == 0
            && mbr_check_membership(u.as_ptr(), g.as_ptr(), &mut member) == 0
            && member == 1
    }
}

/// Çalışan kodun durum bayrakları: geçerli, hardened runtime açık, hata
/// ayıklanabilir değil ve hata ayıklayıcı bağlı değil.
fn status_ok(status: u32) -> Result<(), String> {
    if status & CS_VALID == 0 {
        return Err("kod imzası geçersiz".into());
    }
    if status & CS_RUNTIME == 0 {
        return Err("hardened runtime kapalı".into());
    }
    if status & (CS_GET_TASK_ALLOW | CS_DEBUGGED) != 0 {
        return Err("hata ayıklanabilir süreç".into());
    }
    Ok(())
}

/// Bir öznitelikle (audit token ya da PID) çalışan kodu bulur.
fn guest(key: CFTypeRef, value: &Cf) -> Result<Cf, String> {
    unsafe {
        let keys = [key];
        let values = [value.0];
        let attrs = Cf(CFDictionaryCreate(
            std::ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            1,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        ));
        if attrs.0.is_null() {
            return Err("CFDictionary".into());
        }
        let mut code: CFTypeRef = std::ptr::null();
        let st = SecCodeCopyGuestWithAttributes(std::ptr::null(), attrs.0, 0, &mut code);
        let code = Cf(code);
        if st != 0 || code.0.is_null() {
            return Err(format!("SecCodeCopyGuestWithAttributes {st}"));
        }
        Ok(code)
    }
}

fn cf_string(s: &str) -> Result<Cf, String> {
    let text = CString::new(s).map_err(|e| e.to_string())?;
    let s = Cf(unsafe {
        CFStringCreateWithCString(std::ptr::null(), text.as_ptr(), K_CF_STRING_ENCODING_UTF8)
    });
    if s.0.is_null() {
        return Err("CFString".into());
    }
    Ok(s)
}

/// Çalışan kod bizim istemcimiz mi: gereksinim, durum bayrakları, yetkiler.
fn check_code(code: &Cf) -> Result<(), String> {
    unsafe {
        let text = cf_string(REQUIREMENT)?;
        let mut req: CFTypeRef = std::ptr::null();
        let st = SecRequirementCreateWithString(text.0, 0, &mut req);
        let req = Cf(req);
        if st != 0 || req.0.is_null() {
            return Err(format!("SecRequirementCreateWithString {st}"));
        }
        let st = SecCodeCheckValidity(code.0, K_SEC_CS_STRICT_VALIDATE, req.0);
        if st != 0 {
            return Err(format!("SecCodeCheckValidity {st}"));
        }
        let mut info: CFTypeRef = std::ptr::null();
        let st = SecCodeCopySigningInformation(
            code.0,
            K_SEC_CS_DYNAMIC_INFORMATION | K_SEC_CS_REQUIREMENT_INFORMATION,
            &mut info,
        );
        let info = Cf(info);
        if st != 0 || info.0.is_null() {
            return Err(format!("SecCodeCopySigningInformation {st}"));
        }
        let n = CFDictionaryGetValue(info.0, kSecCodeInfoStatus);
        let mut status: i64 = 0;
        if n.is_null()
            || CFNumberGetValue(n, K_CF_NUMBER_SINT64, (&mut status as *mut i64).cast()) == 0
        {
            return Err("kod durumu okunamadı".into());
        }
        status_ok(status as u32)?;
        let ents = CFDictionaryGetValue(info.0, kSecCodeInfoEntitlementsDict);
        if !ents.is_null() {
            for e in DENIED_ENTITLEMENTS {
                let k = cf_string(e)?;
                if !CFDictionaryGetValue(ents, k.0).is_null() {
                    return Err(format!("izin verilmeyen yetki: {e}"));
                }
            }
        }
    }
    Ok(())
}

/// Karşı süreç bizim imzalı uygulamamız mı? Audit token PID yeniden
/// kullanımına karşı güvenlidir (pidversion içerir).
fn peer_allowed(tok: &[u8; 32]) -> Result<(), String> {
    let data = Cf(unsafe { CFDataCreate(std::ptr::null(), tok.as_ptr(), tok.len() as isize) });
    if data.0.is_null() {
        return Err("CFData".into());
    }
    check_code(&guest(unsafe { kSecGuestAttributeAudit }, &data)?)
}

/// Denemeler için: çalışan bir sürecin kodunu PID ile denetler.
#[cfg(test)]
fn pid_allowed(pid: i32) -> Result<(), String> {
    let n = Cf(unsafe {
        CFNumberCreate(
            std::ptr::null(),
            K_CF_NUMBER_SINT32,
            (&pid as *const i32).cast(),
        )
    });
    check_code(&guest(unsafe { kSecGuestAttributePid }, &n)?)
}

// ---- günlük --------------------------------------------------------------

/// Servisin kendi günlüğü (root, 0600). stdout/stderr kullanılmaz: çocuk
/// onları uygulamanın borularına bağlar.
fn log(msg: &str) {
    let path = format!("{}/daemon.log", crate::RUN_DIR);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 512 * 1024) {
        let _ = std::fs::rename(&path, format!("{path}.1"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "{t} {}", msg.replace(['\r', '\n'], " "));
    }
}

// ---- istek çerçevesi -----------------------------------------------------

/// Çerçeve gövdesini argümanlara ayırır ve komutu izin listesiyle denetler.
pub(crate) fn parse_frame(body: &[u8]) -> Result<Vec<String>, String> {
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err("çerçeve boyu".into());
    }
    let text = std::str::from_utf8(body).map_err(|_| "UTF-8 değil")?;
    let args: Vec<String> = text.split('\0').map(String::from).collect();
    if args.len() > MAX_ARGS {
        return Err("çok fazla argüman".into());
    }
    if !COMMANDS.contains(&args[0].as_str()) {
        return Err(format!("izin verilmeyen komut: {:.32}", args[0]));
    }
    Ok(args)
}

/// İlk parçayı ve SCM_RIGHTS ile gelen 3 tanımlayıcıyı alır, kalan gövdeyi
/// okur. Bağlantıda okuma zaman aşımı kurulu olmalı.
fn read_request(fd: c_int) -> Result<(Vec<String>, [c_int; 3]), String> {
    let mut buf = vec![0u8; 4 + MAX_FRAME];
    // 3 tanımlayıcı için denetim tamponu (CMSG_SPACE hizalı, cömert).
    let mut cbuf = [0u64; 16];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n <= 0 {
        return Err("istek yok".into());
    }
    let mut fds: Vec<c_int> = Vec::new();
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c) as *const c_int;
                let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                    / std::mem::size_of::<c_int>();
                for i in 0..count {
                    fds.push(*data.add(i));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    let close_all = |fds: &[c_int]| {
        for &f in fds {
            unsafe { libc::close(f) };
        }
    };
    if msg.msg_flags & libc::MSG_CTRUNC != 0 || fds.len() != 3 {
        close_all(&fds);
        return Err(format!("{} tanımlayıcı geldi, 3 bekleniyordu", fds.len()));
    }
    let mut got = n as usize;
    if got < 4 {
        close_all(&fds);
        return Err("kısa çerçeve".into());
    }
    let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
    if len == 0 || len > MAX_FRAME {
        close_all(&fds);
        return Err("çerçeve boyu".into());
    }
    let started = Instant::now();
    while got < 4 + len {
        // SO_RCVTIMEO her okumada baştan başlar: toplam süre ayrıca sınırlı.
        if started.elapsed() > REQUEST_DEADLINE {
            close_all(&fds);
            return Err("istek süresi doldu".into());
        }
        let r = unsafe { libc::read(fd, buf[got..].as_mut_ptr().cast(), 4 + len - got) };
        if r <= 0 {
            close_all(&fds);
            return Err("eksik çerçeve".into());
        }
        got += r as usize;
    }
    if got != 4 + len {
        close_all(&fds);
        return Err("çerçeveden sonra fazla veri".into());
    }
    match parse_frame(&buf[4..4 + len]) {
        Ok(args) => Ok((args, [fds[0], fds[1], fds[2]])),
        Err(e) => {
            close_all(&fds);
            Err(e)
        }
    }
}

// ---- ana döngü -----------------------------------------------------------

fn listener() -> Result<c_int, String> {
    let name = CString::new("Listener").unwrap();
    let mut fds: *mut c_int = std::ptr::null_mut();
    let mut cnt: libc::size_t = 0;
    let r = unsafe { launch_activate_socket(name.as_ptr(), &mut fds, &mut cnt) };
    if r != 0 || cnt == 0 || fds.is_null() {
        return Err(format!("launch_activate_socket: {r}"));
    }
    let fd = unsafe { *fds };
    for i in 1..cnt {
        unsafe { libc::close(*fds.add(i)) };
    }
    unsafe { libc::free(fds.cast()) };
    Ok(fd)
}

/// Ana süreçteki iş parçacığı sayısı (exec'siz fork için 1 olmalı).
fn thread_count() -> i32 {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo).cast(),
            size,
        )
    };
    if n == size {
        info.pti_threadnum
    } else {
        -1
    }
}

/// Bir bağlantıyı baştan sona işleyen çocuk: denetim, istek, komut.
fn serve(listen: c_int, conn: c_int) -> ! {
    unsafe { libc::close(listen) };
    let quit = |why: &str| -> ! {
        log(why);
        unsafe {
            libc::close(conn);
            libc::_exit(0)
        }
    };
    let Some(tok) = peer_token(conn) else {
        quit("bağlantı: audit token alınamadı");
    };
    let (uid, pid) = token_uid_pid(&tok);
    if !is_admin(uid) {
        quit(&format!("reddedildi: pid {pid} uid {uid}: yönetici değil"));
    }
    if let Err(e) = peer_allowed(&tok) {
        quit(&format!("reddedildi: pid {pid} uid {uid}: {e}"));
    }
    // LOCAL_PEERTOKEN bağlantı anının değil, soketi en son kullanan sürecin
    // o anki kimliğidir: istemci isteği yollayıp imzalı uygulamaya exec
    // ederse denetim uygulamayı görürdü. Bu yüzden istek ancak denetimden
    // sonra, `?` (hazır) yanıtından sonra kabul edilir ve istek okunduktan
    // sonra kimlik yeniden alınıp ilkiyle karşılaştırılır (pidversion dahil).
    let mut queued: c_int = 0;
    if unsafe { libc::ioctl(conn, libc::FIONREAD, &mut queued) } != 0 || queued != 0 {
        quit(&format!(
            "reddedildi: pid {pid} uid {uid}: istek denetimden önce geldi"
        ));
    }
    if unsafe { libc::write(conn, READY.as_ptr().cast(), 1) } != 1 {
        quit("bağlantı kapandı");
    }
    let (args, pipes) = match read_request(conn) {
        Ok(r) => r,
        Err(e) => quit(&format!("geçersiz istek: pid {pid} uid {uid}: {e}")),
    };
    if peer_token(conn) != Some(tok) {
        for f in pipes {
            unsafe { libc::close(f) };
        }
        quit(&format!(
            "reddedildi: pid {pid} uid {uid}: istek başka bir süreçten geldi"
        ));
    }
    log(&format!("istek: pid {pid} uid {uid}: {}", args[0]));
    // Başladı işareti: uygulama bunu beklemeden boruları kullanmaz; gelmezse
    // (servis başlatılamadı, istek reddedildi) vazgeçer.
    unsafe {
        if libc::write(conn, b"+".as_ptr().cast(), 1) != 1 {
            libc::_exit(0);
        }
        for (i, &f) in pipes.iter().enumerate() {
            if libc::dup2(f, i as c_int) < 0 {
                libc::_exit(2);
            }
        }
        for &f in &pipes {
            if f > 2 {
                libc::close(f);
            }
        }
    }
    // Kapsam soketin karşı tarafından (audit token) gelir; ortamdan değil.
    crate::set_caller(Some(uid));
    let code = crate::dispatch(&args);
    let _ = std::io::stdout().flush();
    unsafe {
        libc::write(conn, [code].as_ptr().cast(), 1);
        libc::_exit(code as c_int)
    }
}

/// Dosyanın kimliği: aygıt, düğüm, boyut, değişiklik zamanı. Yerinde
/// değiştirilse de yenisiyle değiştirilse de farklı çıkar.
fn file_id(path: &std::path::Path) -> Option<(u64, u64, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

pub fn run() -> crate::R<u8> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("servis root olarak çalışmalı".into());
    }
    crate::run_dir()?;
    let listen = listener()?;
    log(&format!("başladı, sürüm {}", crate::VERSION));
    // Yerel denemede kullanıcının çalışan 0.7.x kurulumuna dokunulmaz.
    #[cfg(not(feature = "devtest"))]
    crate::migrate_legacy(log);
    // Çökme ya da elektrik kesintisinden kalan tünel DNS dosyaları.
    #[cfg(not(feature = "devtest"))]
    crate::dns::reap("");
    let mut children: HashSet<i32> = HashSet::new();
    let mut idle_since = Instant::now();
    let exe = std::env::current_exe().ok();
    let born = exe.as_deref().and_then(file_id);
    loop {
        // Uygulama güncellenince paketteki yardımcı dosyası değişir; çalışan
        // ana süreç eski koddur ve her çocuğu eski kodla çatallar. Yeni
        // bağlantı kabul etmeden çıkılır: bekleyen bağlantı soketin
        // kuyruğunda kalır, launchd onu yeni dosyayla başlattığı sürece
        // verir. Açık tüneller (çocuklar) etkilenmez (AbandonProcessGroup).
        if born.is_some() && exe.as_deref().and_then(file_id) != born {
            log("yardımcı dosyası değişti (güncelleme), çıkılıyor; açık tüneller sürer");
            return Ok(0);
        }
        // Biten çocukları topla (çıkış kodunu çocuk kendisi yazar).
        loop {
            let mut st: c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
            children.remove(&pid);
        }
        if !children.is_empty() {
            idle_since = Instant::now();
        } else if idle_since.elapsed() >= IDLE {
            log("boşta, çıkılıyor");
            return Ok(0);
        }
        let mut pfd = libc::pollfd {
            fd: listen,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, 500) } <= 0 {
            continue;
        }
        let conn = unsafe { libc::accept(listen, std::ptr::null_mut(), std::ptr::null_mut()) };
        if conn < 0 {
            continue;
        }
        idle_since = Instant::now();
        if children.len() >= MAX_CHILDREN {
            log("çok fazla eşzamanlı bağlantı, reddedildi");
            unsafe {
                libc::write(conn, BUSY.as_ptr().cast(), 1);
                libc::close(conn);
            }
            continue;
        }
        unsafe {
            libc::fcntl(conn, libc::F_SETFD, libc::FD_CLOEXEC);
            let one: c_int = 1;
            libc::setsockopt(
                conn,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const c_int).cast(),
                std::mem::size_of::<c_int>() as _,
            );
            let tv = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            libc::setsockopt(
                conn,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as _,
            );
        }
        // Exec'siz fork yalnız tek iş parçacıklı süreçten güvenlidir. Öyle
        // değilse çık: launchd bir sonraki bağlantıda temiz bir süreç başlatır
        // (çalışan çocuklar, yani tüneller, ana süreçten bağımsız sürer).
        let threads = thread_count();
        if threads > 1 {
            log(&format!(
                "ana süreçte {threads} iş parçacığı var; yeniden başlamak için çıkılıyor"
            ));
            unsafe { libc::close(conn) };
            return Ok(0);
        }
        let child = unsafe { libc::fork() };
        if child == 0 {
            serve(listen, conn);
        }
        unsafe { libc::close(conn) };
        if child < 0 {
            log("fork başarısız");
            continue;
        }
        children.insert(child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_allows_only_known_commands() {
        assert_eq!(
            parse_frame(b"ipsec-up\0abc\0--server\0vpn.example.com").unwrap(),
            vec!["ipsec-up", "abc", "--server", "vpn.example.com"]
        );
        assert_eq!(parse_frame(b"status").unwrap(), vec!["status"]);
        assert!(parse_frame(b"daemon").is_err());
        assert!(parse_frame(b"").is_err());
        assert!(parse_frame(b"rm\0-rf").is_err());
        assert!(parse_frame(b"\0status").is_err());
        assert!(parse_frame(&[0xff, 0xfe]).is_err());
        let many = vec!["status"; MAX_ARGS + 1].join("\0");
        assert!(parse_frame(many.as_bytes()).is_err());
        assert!(parse_frame(&vec![b'a'; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn audit_token_fields() {
        let mut tok = [0u8; 32];
        tok[4..8].copy_from_slice(&501u32.to_ne_bytes());
        tok[20..24].copy_from_slice(&4242u32.to_ne_bytes());
        assert_eq!(token_uid_pid(&tok), (501, 4242));
    }

    #[test]
    #[cfg(not(feature = "devtest"))]
    fn requirement_names_app_and_team() {
        assert!(REQUIREMENT.contains("identifier \"com.hzkucuk.multigatevpn\""));
        assert!(REQUIREMENT.contains("subject.OU] = \"MRFDL75UWH\""));
        assert!(REQUIREMENT.starts_with("anchor apple generic"));
        // Developer ID Application (ara sertifika ve yaprak işaretleri).
        assert!(REQUIREMENT.contains("certificate 1[field.1.2.840.113635.100.6.2.6]"));
        assert!(REQUIREMENT.contains("certificate leaf[field.1.2.840.113635.100.6.1.13]"));
    }

    #[test]
    fn replaced_file_has_a_new_id() {
        let dir = std::env::temp_dir().join(format!("mg-fileid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("helper");
        std::fs::write(&f, b"eski").unwrap();
        let a = file_id(&f);
        assert!(a.is_some());
        assert_eq!(file_id(&f), a);
        // Güncellemedeki gibi: yeni dosya yazılıp eskisinin yerine taşınır.
        let n = dir.join("helper.new");
        std::fs::write(&n, b"yeni surum").unwrap();
        std::fs::rename(&n, &f).unwrap();
        assert_ne!(file_id(&f), a);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(file_id(&f), None);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn code_status_flags() {
        assert!(status_ok(CS_VALID | CS_RUNTIME).is_ok());
        assert!(status_ok(CS_RUNTIME).is_err());
        assert!(status_ok(CS_VALID).is_err());
        assert!(status_ok(CS_VALID | CS_RUNTIME | CS_GET_TASK_ALLOW).is_err());
        assert!(status_ok(CS_VALID | CS_RUNTIME | CS_DEBUGGED).is_err());
    }

    #[test]
    fn root_and_admins_only() {
        assert!(is_admin(0));
        // nobody (-2) hiçbir zaman yönetici değil.
        assert!(!is_admin(u32::MAX - 1));
    }

    /// Kurulu, imzalı uygulamaya karşı:
    /// `MG_TEST_PID=$(pgrep -x multigate-vpn) cargo test -p multigate-helper -- --ignored running_app`
    #[test]
    #[ignore]
    fn running_app_passes_and_this_test_does_not() {
        let pid: i32 = std::env::var("MG_TEST_PID").unwrap().parse().unwrap();
        pid_allowed(pid).unwrap();
        assert!(pid_allowed(std::process::id() as i32).is_err());
    }
}

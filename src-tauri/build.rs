use sha2::{Digest, Sha256};

fn main() {
    // Pakete giren root yardımcısının özeti uygulamaya gömülür; kurulumda
    // root'a ait kopya bununla doğrulanır.
    // Windows'ta root yardımcısı yok: tüneli Windows'un kendi IKEv2 istemcisi
    // (RAS) kurar, uygulama kullanıcı yetkisiyle çalışır.
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    // Windows: uygulama kullanıcının yazabildiği bir klasörde durur. Bağımlı
    // DLL'ler (VERSION, IPHLPAPI, NETAPI32… KnownDLLs değil) yalnız
    // System32'den yüklensin: exe'nin yanına bırakılan bir DLL yüklenmez
    // (LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800).
    if os == "windows" && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
    }
    // Kurulu yardımcı, uygulamanın değil yardımcının kendi sürümüyle
    // karşılaştırılır: yalnız uygulama değişen bir sürümde yardımcı (ve
    // yönetici parolası) gerekmez.
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let manifest = format!("{dir}/../helper/Cargo.toml");
    println!("cargo:rerun-if-changed={manifest}");
    let version = std::fs::read_to_string(&manifest)
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("version = \"")?
                    .strip_suffix('"')
                    .map(String::from)
            })
        })
        .expect("helper/Cargo.toml içinde version yok");
    println!("cargo:rustc-env=HELPER_VERSION={version}");
    if os != "macos" {
        println!("cargo:rustc-env=HELPER_SHA256=");
        tauri_build::build();
        return;
    }
    let helper = format!("{dir}/../target/release/multigate-helper");
    println!("cargo:rerun-if-changed={helper}");
    let hash = match std::fs::read(&helper) {
        Ok(bytes) => Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        Err(_) if std::env::var("PROFILE").as_deref() == Ok("release") => {
            panic!("Önce yardımcıyı derle: cargo build --release -p multigate-helper")
        }
        Err(_) => String::new(),
    };
    println!("cargo:rustc-env=HELPER_SHA256={hash}");
    tauri_build::build()
}

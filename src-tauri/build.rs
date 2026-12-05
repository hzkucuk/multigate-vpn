use sha2::{Digest, Sha256};

fn main() {
    // Pakete giren root yardımcısının özeti uygulamaya gömülür; kurulumda
    // root'a ait kopya bununla doğrulanır.
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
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

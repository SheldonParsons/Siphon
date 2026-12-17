fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/biometric_macos.m");
        cc::Build::new()
            .file("src/biometric_macos.m")
            .flag("-fobjc-arc")
            .compile("siphon_biometric_macos");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=AppKit");
    }

    // Allow `cargo check` / `cargo test --workspace` on fresh checkouts without running
    // `prepare:sidecar` first. Release builds never create a stub so missing binaries fail loudly.
    if std::env::var("PROFILE").as_deref() == Ok("debug") {
        if let Ok(target) = std::env::var("TARGET") {
            let ext = if target.contains("windows") { ".exe" } else { "" };
            let dir = std::path::Path::new("binaries");
            let sidecar = dir.join(format!("siphon-{target}{ext}"));
            if !sidecar.exists() {
                let _ = std::fs::create_dir_all(dir);
                let _ = std::fs::write(&sidecar, b"");
            }
        }
    }

    tauri_build::build();
}

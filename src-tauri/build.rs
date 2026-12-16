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
    }

    tauri_build::build();
}

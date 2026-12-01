fn main() {
    // Embed the app icon in Windows executables only.
    if std::env::var("CARGO_CFG_TARGET_OS").map(|v| v == "windows").unwrap_or(false) {
        let _ = embed_resource::compile("don.rc", embed_resource::NONE).manifest_optional();
    }
    println!("cargo:rerun-if-changed=don.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");
}

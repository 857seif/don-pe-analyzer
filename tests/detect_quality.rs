use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn plain_msvcrt_import_is_not_msvc_evidence() {
    // upx.exe is GNU-ld linked (linker 2.28) and imports msvcrt.dll but has no Rich header
    let t = don(&["tools/upx.exe", "compiler"]);
    assert!(t.contains("MinGW / GCC"), "{t}");
    assert!(!t.contains("MSVC / Visual Studio"), "{t}");
}

#[test]
fn rich_header_still_gives_msvc() {
    let t = don(&["tests/fixtures/t64-signed.exe", "compiler"]);
    assert!(t.contains("MSVC / Visual Studio"), "{t}");
}

#[test]
fn bundled_rules_still_match_upx_after_single_pass_matcher() {
    let t = don(&["tools/upx.exe", "rules"]);
    assert!(t.contains("MATCH [info] upx_packer"), "{t}");
}

#[test]
fn cpuid_in_compressed_data_is_not_reported_but_real_cpuid_is() {
    let upx = don(&["tools/upx.exe", "behavior"]);
    assert!(!upx.to_lowercase().contains("cpuid"), "{upx}");
    let real = don(&["tests/fixtures/t64-crypto.exe", "behavior"]);
    assert!(real.to_lowercase().contains("cpuid"), "{real}");
}

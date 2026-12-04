use std::process::Command;

#[test]
fn report_includes_profile_ransom_and_vt_without_key() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lookalike-locker.exe");
    let md = std::env::temp_dir().join(format!("don_rx_{}.md", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_don")).arg(f).args(["report", "--md"]).arg(&md).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let t = std::fs::read_to_string(&md).unwrap();
    assert!(t.contains("Behavior and family guess (heuristic)"), "{t}");
    assert!(t.contains("Ransomware variant report"), "{t}");
    assert!(!t.contains("VirusTotal (hash lookup)"), "VT must be opt-in");
    // --vt without a key fails clearly and writes nothing about a key
    let out = Command::new(env!("CARGO_BIN_EXE_don")).env_remove("DON_VT_KEY").env_remove("VT_API_KEY").env("HOME", std::env::temp_dir().join("don_nokey")).env("APPDATA", std::env::temp_dir().join("don_nokey")).arg(f).args(["report", "--vt", "--md"]).arg(&md).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("API key"));
    let _ = std::fs::remove_file(&md);
}

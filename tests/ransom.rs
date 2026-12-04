use std::process::Command;

#[test]
fn ransom_variant_report_on_lookalike() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lookalike-locker.exe");
    let out = Command::new(env!("CARGO_BIN_EXE_don")).arg(f).arg("ransom").output().unwrap();
    let o = String::from_utf8_lossy(&out.stdout);
    assert!(o.contains("HEURISTIC"), "{o}");
    assert!(o.contains("Variant:"), "{o}");
    assert!(o.contains("evidence:"), "{o}");
    assert!(o.contains("Recovery sabotage"), "{o}");
}

#[test]
fn ransom_report_quiet_on_plain_binary() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe");
    let out = Command::new(env!("CARGO_BIN_EXE_don")).arg(f).arg("ransom").output().unwrap();
    let o = String::from_utf8_lossy(&out.stdout);
    assert!(o.contains("no ransomware signals"), "{o}");
}

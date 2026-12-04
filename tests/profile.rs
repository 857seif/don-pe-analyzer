use std::process::Command;

fn run(file: &str, args: &[&str]) -> String {
    let exe = env!("CARGO_BIN_EXE_don");
    let out = Command::new(exe).arg(file).arg("profile").args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn profile_is_labeled_heuristic_and_quiet_on_plain_binary() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe");
    let o = run(f, &[]);
    assert!(o.contains("HEURISTIC"), "{o}");
    assert!(o.contains("ordinary program"), "{o}");
    assert!(!o.contains("ransomware-like"), "{o}");
}

#[test]
fn profile_json_flag_is_set() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe");
    let exe = env!("CARGO_BIN_EXE_don");
    let out = Command::new(exe).arg("--json").arg(f).arg("profile").output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["heuristic"], true);
}

#[test]
fn lookalike_locker_is_classified_with_evidence() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lookalike-locker.exe");
    let o = run(f, &[]);
    assert!(o.contains("ransomware-like"), "{o}");
    assert!(o.contains("vssadmin"), "evidence missing: {o}");
    assert!(o.contains("Where it writes") && o.contains("How it encrypts"), "{o}");
    assert!(!o.contains("Emotet"), "createremotethread must not match the emotet marker: {o}");
}

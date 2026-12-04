use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

#[test]
fn refuses_without_explicit_confirmation() {
    let outdir = std::env::temp_dir().join("don_vmho_cli_refuse");
    let _ = std::fs::remove_dir_all(&outdir);
    std::fs::create_dir_all(&outdir).unwrap();
    let (ok, out) = run(&["tests/fixtures/t64.exe", "vm-handoff", "--out", outdir.to_str().unwrap()]);
    assert!(!ok, "must fail without confirmation: {out}");
    assert!(out.contains("refused") && out.contains("--i-have-an-isolated-offline-vm"), "{out}");
    assert!(out.contains("network is OFF"), "checklist printed: {out}");
    assert!(!outdir.join("t64.exe.vmhandoff").exists(), "no folder written without confirmation");
}

#[test]
fn builds_handoff_package_when_confirmed() {
    let outdir = std::env::temp_dir().join("don_vmho_cli_ok");
    let _ = std::fs::remove_dir_all(&outdir);
    std::fs::create_dir_all(&outdir).unwrap();
    let (ok, out) = run(&["tests/fixtures/t64.exe", "vm-handoff", "--i-have-an-isolated-offline-vm", "--out", outdir.to_str().unwrap()]);
    assert!(ok, "hand-off failed: {out}");
    assert!(out.contains("hand-off folder ready"), "{out}");
    let dir = outdir.join("t64.exe.vmhandoff");
    let orig = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let copied = std::fs::read(dir.join("sample.bin")).unwrap();
    assert_eq!(orig, copied, "sample.bin must be a byte-identical copy");
    let man = std::fs::read_to_string(dir.join("MANIFEST.sha256")).unwrap();
    assert!(man.contains("sample.bin") && man.lines().any(|l| l.len() >= 64 && l.chars().take(64).all(|c| c.is_ascii_hexdigit())), "manifest has sha256 line: {man}");
    let readme = std::fs::read_to_string(dir.join("README.txt")).unwrap();
    assert!(readme.contains("network is OFF") && readme.contains("snapshot"), "{readme}");
    let _ = std::fs::remove_dir_all(&outdir);
}

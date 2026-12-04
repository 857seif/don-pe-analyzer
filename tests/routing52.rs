use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into())
}

fn write_tmp(name: &str, data: &[u8]) -> String {
    let p = std::env::temp_dir().join(name);
    std::fs::write(&p, data).unwrap();
    p.to_str().unwrap().into()
}

// A binary blob whose head is all zeros (used to be misread as UTF-16 script).
fn zero_head_blob() -> String {
    let pe = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let mut blob = vec![0u8; 512];
    blob.extend_from_slice(&pe);
    write_tmp("don_r52_zerohead.dat", &blob)
}

#[test]
fn explicit_byte_commands_beat_the_script_guess() {
    let blob = zero_head_blob();
    // carve is explicit: it must carve, not fall into the script scan
    let (ok, out) = run(&[&blob, "carve"]);
    assert!(ok && out.contains("PE image"), "carve did not run on the blob: {out}");
    assert!(!out.contains("static text scan"), "carve was hijacked by the script scan");
    // strings on a real script prints raw strings now, not the scan
    let ps1 = write_tmp("don_r52.ps1", b"Write-Host hello\nDownloadString http://x.invalid/a\n");
    let (ok, out) = run(&[&ps1, "strings"]);
    assert!(ok && out.contains("ascii"), "strings not honored on a script: {out}");
    assert!(!out.contains("static text scan"), "strings was hijacked by the script scan");
}

#[test]
fn unknown_file_defaults_to_triage() {
    let blob = zero_head_blob();
    // no command at all on an unknown non-PE: triage, not an error
    let (ok, out) = run(&[&blob]);
    assert!(ok, "default run failed on unknown blob");
    assert!(out.contains("TRIAGE"), "expected triage output: {out}");
    assert!(!out.contains("static text scan"), "zero-head blob still classed as script");
    // a real script still gets the script scan by default
    let ps1 = write_tmp("don_r52b.ps1", b"Write-Host hello\n");
    let (ok, out) = run(&[&ps1]);
    assert!(ok && out.contains("static text scan"), "script default changed: {out}");
}

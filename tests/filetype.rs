use std::process::Command;

fn true_type_line(fixture: &str, as_name: &str) -> String {
    triage_named(fixture, as_name).lines().filter(|l| l.starts_with("true type") || l.starts_with("name check")).collect::<Vec<_>>().join("\n")
}

fn triage_named(fixture: &str, as_name: &str) -> String {
    let tmp = std::env::temp_dir().join(format!("ft_{}_{}", std::process::id(), as_name));
    std::fs::copy(format!("tests/fixtures/{fixture}"), &tmp).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg(&tmp).arg("triage").output().unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn renamed_exe_is_flagged() {
    let t = triage_named("go-hello.exe", "renamed.jar");
    assert!(t.contains("extension mismatch") && t.contains(".jar") && t.contains("Windows PE"), "{t}");
    let t = triage_named("t64.exe", "payload.bin");
    assert!(t.contains("extension mismatch"), "{t}");
    let t = triage_named("lookalike-dl.ps1", "notes.txt");
    assert!(t.contains("extension mismatch") && t.contains("PowerShell"), "{t}");
}

#[test]
fn honest_names_are_not_flagged() {
    for (f, n) in [("go-hello.exe", "go-hello.exe"), ("lookalike-dl.ps1", "dl.ps1"), ("lookalike-a.js", "a.js"), ("lookalike-run.vbs", "run.vbs"), ("lookalike-r.bat", "r.bat"), ("android-sample.apk", "app.apk")] {
        let t = triage_named(f, n);
        assert!(!t.contains("extension mismatch"), "{n}: {t}");
    }
}

#[test]
fn script_language_from_content() {
    assert!(true_type_line("lookalike-a.js", "a.js").contains("JScript"));
    assert!(true_type_line("lookalike-run.vbs", "run.vbs").contains("VBScript"));
    assert!(true_type_line("lookalike-dl.ps1", "dl.ps1").contains("PowerShell"));
    assert!(true_type_line("lookalike-r.bat", "r.bat").contains("batch"));
    // a JScript that runs powershell is still JScript (host syntax wins)
    assert!(!true_type_line("lookalike-a.js", "a.js").contains("PowerShell"));
}

#[test]
fn gpl_die_rules_in_default_set() {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg("tests/fixtures/t64-crypto.exe").arg("rules").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(t.contains("BASE64_table") || t.contains("Chacha_256_constant"), "{t}");
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg("tests/fixtures/go-hello.exe").arg("rules").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(!t.contains("BASE64_table"), "false positive on clean Go binary: {t}");
}

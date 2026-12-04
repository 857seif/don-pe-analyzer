use std::process::Command;

fn run(f: &str) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg(format!("tests/fixtures/{f}")).output().unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn script_kinds_and_rules() {
    assert!(run("lookalike-a.js").contains("JScript"));
    assert!(run("lookalike-run.vbs").contains("VBScript"));
    assert!(run("lookalike-r.bat").contains("batch"));
    let ps = run("lookalike-dl.ps1");
    assert!(ps.contains("PowerShell") && ps.contains("Invoke-WebRequest"), "{ps}");
}

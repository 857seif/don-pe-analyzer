use std::process::Command;

fn run(cmd: &str) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don"))
        .arg("tests/fixtures/t64.exe")
        .arg(cmd)
        .output()
        .expect("runs the binary");
    assert!(o.status.success(), "{cmd} exited non-zero");
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn each_command_opens_with_what_it_read() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").expect("fixture");
    let s = don::strings::extract(&bytes, 5);
    let expected = format!(
        "read      : {} byte(s) read, {} string(s) at a floor of 5, before what is listed below",
        bytes.len(),
        s.len()
    );
    for cmd in ["classify", "behavior", "compiler", "config-extract", "net", "ransom", "profile", "info"] {
        let out = run(cmd);
        let first = out.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        assert_eq!(first, expected, "{cmd} does not open with the line it should:\n{out}");
    }
}

use std::process::Command;

#[test]
fn go_runtime_is_not_called_an_injector() {
    let out = Command::new(env!("CARGO_BIN_EXE_don"))
        .args(["tests/fixtures/go-hello.exe", "profile"])
        .output()
        .unwrap();
    let t = String::from_utf8_lossy(&out.stdout).to_lowercase();
    assert!(!t.contains("injector"), "{t}");
    assert!(!t.contains("packed or encrypted"), "{t}");
    assert!(t.contains("ordinary program"), "{t}");
}

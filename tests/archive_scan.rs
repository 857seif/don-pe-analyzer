use std::process::Command;

fn scan() -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg("tests/fixtures/archive-mixed.zip").arg("archive").output().unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn every_entry_is_scanned_and_listed() {
    let t = scan();
    for name in ["readme.txt", "setup.jar", "run.vbs", "nested.zip", "../evil.dat", "nested.zip!notes.txt"] {
        assert!(t.contains(name), "missing {name}: {t}");
    }
    assert!(t.contains("nothing executed"));
}

#[test]
fn renamed_payloads_and_slip_are_flagged() {
    let t = scan();
    assert!(t.contains("setup.jar: extension mismatch"), "{t}");
    assert!(t.contains("zip-slip"), "{t}");
    assert!(t.contains("nested.zip!notes.txt: extension mismatch"), "{t}");
    assert!(t.contains("overall   :"), "{t}");
    assert!(t.contains("HIGH"), "{t}");
}

#[test]
fn non_archive_gets_clear_message() {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg("tests/fixtures/t64.exe").arg("archive").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(t.contains("not a ZIP archive") && t.contains("Windows PE"), "{t}");
}

use std::process::Command;

fn kg(list: &str, args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don"))
        .env("DON_KNOWN_GOOD", list)
        .arg("tests/fixtures/t64.exe")
        .arg("known-good")
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn export_then_import_moves_the_list() {
    let d = std::env::temp_dir().join(format!("kgp{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let (a, b, x) = (d.join("a.txt"), d.join("b.txt"), d.join("x.txt"));
    kg(a.to_str().unwrap(), &["--add", "--note", "mine"]);
    assert!(kg(a.to_str().unwrap(), &["--export-list", x.to_str().unwrap()]).contains("exported 1"));
    assert!(kg(b.to_str().unwrap(), &["--import-list", x.to_str().unwrap()]).contains("imported 1 new"));
    assert!(kg(b.to_str().unwrap(), &["--import-list", x.to_str().unwrap()]).contains("imported 0 new"));
    assert!(kg(b.to_str().unwrap(), &["--list"]).contains("KNOWN-GOOD"));
}

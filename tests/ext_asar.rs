use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn asar_lists_and_extracts() {
    let t = don(&["tests/fixtures/app.asar", "asar"]);
    assert!(t.contains("4 files"), "{t}");
    assert!(t.contains("main.js"), "{t}");
    assert!(t.contains("native.node (executable)"), "{t}");
    let dir = std::env::temp_dir().join("don-asar-test");
    let _ = std::fs::remove_dir_all(&dir);
    let t = don(&["tests/fixtures/app.asar", "asar", "--extract", dir.to_str().unwrap()]);
    assert!(t.contains("extracted 4 files"), "{t}");
    assert!(std::fs::read_to_string(dir.join("main.js")).unwrap().contains("electron"));
}

#[test]
fn crx_high_risk_permissions_flagged() {
    let t = don(&["tests/fixtures/evil-ext.crx"]);
    assert!(t.contains("browser extension"), "{t}");
    assert!(t.contains("cookies"), "{t}");
    assert!(t.contains("webRequestBlocking"), "{t}");
    assert!(t.contains("nativeMessaging"), "{t}");
    assert!(t.contains("<all_urls>"), "{t}");
    assert!(t.contains("update_url"), "{t}");
    assert!(t.contains("Totally Safe Coupons"), "{t}");
}

#[test]
fn xpi_detected_and_scored() {
    let t = don(&["tests/fixtures/ext.xpi"]);
    assert!(t.contains("browser extension"), "{t}");
    assert!(t.contains("Reader Helper"), "{t}");
    assert!(t.contains("clipboardRead"), "{t}");
}

#[test]
fn crx_true_type() {
    let t = don(&["tests/fixtures/evil-ext.crx"]);
    assert!(t.contains("true type : Chrome/Edge extension"), "{t}");
}

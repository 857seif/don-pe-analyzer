use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn apk_protector_marker_named() {
    let t = don(&["tests/fixtures/android-packed.apk"]);
    assert!(t.contains("360 Jiagu"), "{t}");
    assert!(t.contains("stub only"), "{t}");
}

#[test]
fn apk_v1_signing_cert_details() {
    let t = don(&["tests/fixtures/android-packed.apk"]);
    assert!(t.contains("v1 signing cert"), "{t}");
    assert!(t.contains("CN=Microsoft Corporation"), "{t}");
    assert!(t.contains("self-signed"), "{t}");
    assert!(t.contains("serial"), "{t}");
}

#[test]
fn plain_apk_has_no_packer_finding() {
    let t = don(&["tests/fixtures/android-sample.apk"]);
    assert!(!t.contains("360 Jiagu"), "{t}");
}

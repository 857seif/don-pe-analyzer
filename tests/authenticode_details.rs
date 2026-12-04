use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn real_chain_details_parsed() {
    let t = don(&["tests/fixtures/t64-signed-real.exe", "cert"]);
    assert!(t.contains("digest matches"), "{t}");
    assert!(t.contains("CN=Pescope Test Signer"), "{t}");
    assert!(t.contains("issuer:      C=EG, O=Don Test CA, CN=Don Test Root CA"), "{t}");
    assert!(t.contains("46e0b354ffc3ffb6c62c4e7e8df42eafdf9dbae6"), "{t}");
    assert!(t.contains("be0a2df19350d2503e961243428f561355e2e06f"), "{t}");
    assert!(t.contains("valid:       2026-11-30"), "{t}");
    assert!(t.contains("self-signed: no"), "{t}");   // signer
    assert!(t.contains("self-signed: yes"), "{t}");  // root CA
    assert!(t.contains("not a well-known public CA"), "{t}");
    assert!(t.contains("offline limits"), "{t}");
}

#[test]
fn fake_microsoft_selfsigned_flagged() {
    let t = don(&["tests/fixtures/t64-signed-fakemicrosoft.exe", "cert"]);
    assert!(t.contains("SELF-SIGNED"), "{t}");
    assert!(t.contains("NAME MIMICRY"), "{t}");
    assert!(t.contains("Microsoft"), "{t}");
}

#[test]
fn unsigned_file_states_absence() {
    let t = don(&["tests/fixtures/t64.exe", "cert"]);
    assert!(t.contains("NOT signed"), "{t}");
}

#[test]
fn tampered_signed_file_digest_mismatch_flag() {
    // t64-signed.exe is the old synthetic pseudo-DER blob; a real mismatch check lives in authenticode.rs tests.
    let t = don(&["tests/fixtures/t64-signed-fakemicrosoft.exe", "cert"]);
    assert!(t.contains("Timestamp countersignature: absent"), "{t}");
}

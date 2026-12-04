//! v23: cert CN extraction, ordinal resolution, (hex cross-links are GUI-only).
use don::{ordinals, pe_info};

#[test]
fn der_cn_extraction() {
    // synthetic DER fragment: OID 2.5.4.3 + PrintableString "Example CA"
    let mut blob = vec![0x30, 0x82, 0x01, 0x00];
    blob.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0a]);
    blob.extend_from_slice(b"Example CA");
    blob.extend_from_slice(&[0xaa, 0xbb]);
    blob.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08]);
    blob.extend_from_slice(b"Signer 1");
    let cns = pe_info::der_cn_strings(&blob);
    assert_eq!(cns, vec!["Example CA".to_string(), "Signer 1".to_string()]);
}

#[test]
fn der_cn_long_form_length() {
    // long-form length (0x81)
    let mut blob = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x81, 0x0b];
    blob.extend_from_slice(b"LongName CA");
    let cns = pe_info::der_cn_strings(&blob);
    assert_eq!(cns, vec!["LongName CA".to_string()]);
}

#[test]
fn der_cn_ignores_junk() {
    let blob = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x02, 0x01, 0x05]; // OID then INTEGER, not a string
    assert!(pe_info::der_cn_strings(&blob).is_empty());
    assert!(pe_info::der_cn_strings(&[]).is_empty());
}

#[test]
fn ordinal_resolution() {
    assert_eq!(ordinals::resolve("ws2_32.dll", 23), Some("socket"));
    assert_eq!(ordinals::resolve("WS2_32.dll", 115), Some("WSAStartup"));
    assert_eq!(ordinals::resolve("ws2_32.dll", 99), None);
    assert_eq!(ordinals::resolve("ntdll.dll", 23), None);
    assert_eq!(
        ordinals::display_name("ws2_32.dll", "ordinal#23", 23),
        "ordinal#23 (socket, ordinal table)"
    );
    // named imports pass through untouched
    assert_eq!(ordinals::display_name("kernel32.dll", "CreateFileW", 0), "CreateFileW");
}

#[test]
fn signed_fixture_cns_end_to_end() {
    // synthetic fixture: t64.exe + a WIN_CERTIFICATE entry whose fake PKCS#7
    // blob carries two CN strings (issuer + signer)
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64-signed.exe").unwrap()).unwrap();
    assert_eq!(p.certs.len(), 1);
    assert_eq!(p.certs[0].cns, vec!["Test Root CA".to_string(), "PescopeSigner1".to_string()]);
}

#[test]
fn unsigned_fixture_has_no_cert_cns() {
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    assert!(p.certs.is_empty() || p.certs.iter().all(|c| c.cns.is_empty()));
}

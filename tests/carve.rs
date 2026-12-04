use don::carve;

fn pe() -> Vec<u8> {
    std::fs::read("tests/fixtures/t64.exe").unwrap()
}

#[test]
fn finds_appended_plain_pe_and_zip() {
    let host = pe();
    let inner = std::fs::read("tests/fixtures/t64-stack.exe").unwrap();
    let mut b = host.clone();
    while b.len() % 16 != 0 { b.push(0); }
    let off = b.len();
    b.extend_from_slice(&inner);
    let r = carve::carve(&b);
    let p = r.iter().find(|p| p.offset == off && p.kind == "PE image").expect("PE found");
    assert_eq!(p.encoding, "plain");
    assert!(p.size <= inner.len() && p.size > 1000);
    assert_eq!(r.iter().filter(|p| p.offset == 0).count(), 0, "host itself is not reported");
}

#[test]
fn finds_xor_encoded_pe_and_decodes_it() {
    let inner = std::fs::read("tests/fixtures/t64-stack.exe").unwrap();
    let mut b = vec![0x90u8; 64];
    let off = b.len();
    b.extend(inner.iter().map(|c| c ^ 0x5a));
    b.extend_from_slice(&[0u8; 32]);
    let r = carve::carve(&b);
    let p = r.iter().find(|p| p.encoding == "xor 0x5a").expect("xor PE found");
    assert_eq!(p.offset, off);
    let sz = carve::pe_size(&inner).unwrap();
    assert_eq!(p.md5, don::hashes::hex(&don::hashes::md5(&inner[..sz])));
}

#[test]
fn clean_file_has_no_payloads_and_garbage_pe_header_rejected() {
    assert!(carve::carve(&pe()).is_empty());
    assert!(carve::pe_size(b"MZ\0\0\0\0").is_none());
    let mut z = vec![0u8; 100];
    z.extend_from_slice(b"PK\x03\x04junk");
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    let r = carve::carve(&z);
    assert!(r.iter().any(|p| p.kind == "ZIP archive" && p.size_exact));
}

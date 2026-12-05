fn pair(id: u32, val: &[u8]) -> Vec<u8> {
    let mut v = ((val.len() + 4) as u64).to_le_bytes().to_vec();
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(val);
    v
}

fn signing_block(pairs: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in pairs {
        body.extend_from_slice(p);
    }
    let total = body.len() + 8 + 16;
    let mut out = (total as u64).to_le_bytes().to_vec();
    out.extend_from_slice(&body);
    out.extend_from_slice(&(total as u64).to_le_bytes());
    out.extend_from_slice(b"APK Sig Block 42");
    out
}

#[test]
fn v2_and_v3_blocks_are_named() {
    let blk = signing_block(&[pair(0x7109871a, &[1, 2, 3]), pair(0xf05368c0, &[4, 5])]);
    let mut apk = b"PK\x03\x04rest of the zip".to_vec();
    apk.extend_from_slice(&blk);
    assert_eq!(don::apk_scan::signing_schemes(&apk), vec!["v2", "v3"]);
}

#[test]
fn a_plain_zip_has_no_scheme_and_garbage_does_not_panic() {
    assert!(don::apk_scan::signing_schemes(b"PK\x03\x04nothing here").is_empty());
    assert!(don::apk_scan::signing_schemes(b"APK Sig Block 42").is_empty());
    assert!(don::apk_scan::signing_schemes(&[0xff; 4096]).is_empty());
    assert!(don::apk_scan::signing_schemes(b"").is_empty());
}

#[test]
fn endpoints_in_dex_strings_are_named() {
    let strings: Vec<String> = vec![
        "https://api.telegram.org/bot123456:AAHsecret/sendMessage".into(),
        "https://discord.com/api/webhooks/1234/abcd".into(),
        "connect to 45.9.148.12:4444 now".into(),
        "http://c2.example.net/gate.php".into(),
        "abcdefghijklmnop.onion".into(),
        "version 1.2.3 and 10.0.0.1 alone".into(),
    ];
    let e = don::apk_scan::dex_endpoints(&strings);
    let kinds: Vec<&str> = e.iter().map(|x| x.1).collect();
    assert!(kinds.contains(&"telegram bot API"), "{e:?}");
    assert!(kinds.contains(&"discord webhook"), "{e:?}");
    assert!(kinds.contains(&"tor hidden service"), "{e:?}");
    let hp = e.iter().find(|x| x.1 == "hard-coded host:port").expect("host:port");
    assert_eq!(hp.0, "45.9.148.12:4444");
    assert!(!e.iter().any(|x| x.0.contains("10.0.0.1")), "{e:?}");
}

#[test]
fn the_real_apk_still_scans_and_reports_a_scheme_line() {
    let b = std::fs::read("tests/fixtures/android-sample.apk").unwrap();
    let r = don::apk_scan::scan(&b);
    let kinds: Vec<&str> = r.findings.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.contains(&"signature scheme") || kinds.contains(&"v1 signing cert") || kinds.contains(&"unsigned APK"), "{kinds:?}");
}

fn v2_block_with_cert(cert: &[u8]) -> Vec<u8> {
    let mut signed = Vec::new();
    signed.extend_from_slice(&0u32.to_le_bytes());
    let mut certs = Vec::new();
    certs.extend_from_slice(&(cert.len() as u32).to_le_bytes());
    certs.extend_from_slice(cert);
    signed.extend_from_slice(&(certs.len() as u32).to_le_bytes());
    signed.extend_from_slice(&certs);
    signed.extend_from_slice(&0u32.to_le_bytes());
    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signed);
    signer.extend_from_slice(&0u32.to_le_bytes());
    signer.extend_from_slice(&0u32.to_le_bytes());
    let mut signers = Vec::new();
    signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    signers.extend_from_slice(&signer);
    let mut value = Vec::new();
    value.extend_from_slice(&(signers.len() as u32).to_le_bytes());
    value.extend_from_slice(&signers);
    signing_block(&[pair(0x7109871a, &value)])
}

#[test]
fn the_v2_signer_fingerprint_is_the_certificate_hash() {
    let cert = vec![0x30u8; 96];
    let mut apk = b"PK\x03\x04zip".to_vec();
    apk.extend_from_slice(&v2_block_with_cert(&cert));
    let fps = don::apk_scan::signer_fingerprints(&apk);
    assert_eq!(fps.len(), 1, "{fps:?}");
    assert_eq!(fps[0], don::hashes::hex(&don::hashes::sha256(&cert)));
    assert_eq!(don::apk_scan::signing_schemes(&apk), vec!["v2"]);
}

#[test]
fn a_block_without_certificates_yields_nothing() {
    let mut apk = b"PK\x03\x04zip".to_vec();
    apk.extend_from_slice(&signing_block(&[pair(0x7109871a, &0u32.to_le_bytes())]));
    assert!(don::apk_scan::signer_fingerprints(&apk).is_empty());
}

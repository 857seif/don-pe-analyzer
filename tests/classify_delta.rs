//! Build 101 deltas from the Malware-Analyzer repo audit: Ethereum addresses,
//! crypto in the IOC set, base64 blobs decoded when they hold readable text.

#[test]
fn ethereum_address_classified() {
    let data = b"pay to 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe thanks\0".to_vec();
    let found = don::strings::extract(&data, 5);
    let c = don::classify::classify(&found);
    assert!(c.crypto_addresses.iter().any(|a| a.starts_with("0xde0B")), "{:?}", c.crypto_addresses);
}

#[test]
fn crypto_addresses_in_ioc_set() {
    let data = b"btc 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa eth 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe\0".to_vec();
    let io = don::export::collect(&data);
    assert!(io.crypto.len() >= 2, "{:?}", io.crypto);
}

#[test]
fn base64_blob_decoded_when_readable() {
    // "http://evil.example/gate.php?id=1234" in base64
    let data = b"config aHR0cDovL2V2aWwuZXhhbXBsZS9nYXRlLnBocD9pZD0xMjM0 end\0".to_vec();
    let found = don::strings::extract(&data, 5);
    let c = don::classify::classify(&found);
    assert!(c.base64_blobs.iter().any(|b| b.starts_with("aHR0cDov")), "{:?}", c.base64_blobs);
    let dec = c.decoded_b64.iter().find(|(b, _)| b.starts_with("aHR0cDov")).map(|(_, d)| d.clone());
    assert_eq!(dec.as_deref(), Some("http://evil.example/gate.php?id=1234"));
}

#[test]
fn base64_random_binary_not_shown_decoded() {
    // base64 of non-printable bytes must stay a blob, no fake decode
    let raw: Vec<u8> = (0u32..24).map(|i| (i * 37 % 256) as u8).collect();
    let mut s = String::new();
    let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for ch in raw.chunks(3) {
        let v = ch.iter().fold(0u32, |a, &b| (a << 8) | b as u32);
        let n = ch.len() * 8;
        s.push(alpha[(v >> (n + 6 - 6)) as usize & 63] as char);
        s.push(alpha[(v >> (n + 6 - 12)) as usize & 63] as char);
        if ch.len() > 1 { s.push(alpha[(v >> (n + 6 - 18)) as usize & 63] as char); }
        if ch.len() > 2 { s.push(alpha[v as usize & 63] as char); }
    }
    while s.len() % 4 != 0 { s.push('='); }
    let mut data = s.into_bytes();
    data.extend_from_slice(b" pad pad pad pad\0");
    let found = don::strings::extract(&data, 5);
    let c = don::classify::classify(&found);
    assert!(c.decoded_b64.is_empty(), "{:?}", c.decoded_b64);
}

use don::{crypto, evasion};

#[test]
fn sha1_and_keccak_constants() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&[0x99, 0x79, 0x82, 0x5a, 0xa1, 0xeb, 0xd9, 0x6e]); // SHA-1 K1, K2 (little endian)
    let h = crypto::scan_bytes(&buf);
    assert!(h.iter().any(|x| x.algo.contains("SHA-1")), "{:?}", h.iter().map(|x| x.algo).collect::<Vec<_>>());
}

#[test]
fn pem_key_marker() {
    let h = crypto::scan_bytes(b"xx-----BEGIN RSA PRIVATE KEY-----yy");
    assert!(h.iter().any(|x| x.algo.contains("PEM") || x.algo.contains("RSA")));
}

#[test]
fn ror13_hash_loop_pattern() {
    let code: Vec<u8> = vec![0x90, 0xAC, 0x3C, 0x61, 0x7C, 0x02, 0x2C, 0x20, 0xC1, 0xCF, 0x0D, 0x01, 0xC7, 0x90];
    let (n, at) = evasion::count_pattern(&code, &[(0, code.len())], "AC 3C 61 7C 02 2C 20 C1 CF 0D");
    assert_eq!((n, at), (1, 1));
}

#[test]
fn syscall_stub_pattern() {
    let code: Vec<u8> = vec![0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3];
    let (n, _) = evasion::count_pattern(&code, &[(0, code.len())], "4C 8B D1 B8 ?? ?? 00 00 0F 05");
    assert_eq!(n, 1);
}

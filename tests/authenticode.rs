use don::{authenticode, hashes, pe_info};

fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    if c.len() < 128 {
        o.push(c.len() as u8);
    } else {
        o.extend_from_slice(&[0x82, (c.len() >> 8) as u8, c.len() as u8]);
    }
    o.extend_from_slice(c);
    o
}

fn pkcs7(alg_oid: &[u8], digest: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &[tlv(6, alg_oid), vec![5, 0]].concat());
    let di = tlv(0x30, &[alg, tlv(4, digest)].concat());
    let spc = tlv(0x30, &[tlv(0x30, &[]), di].concat());
    let ci = tlv(0x30, &[tlv(6, &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 4]), tlv(0xa0, &spc)].concat());
    let sd = tlv(0x30, &[tlv(2, &[1]), tlv(0x31, &[]), ci].concat());
    tlv(0x30, &[tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]), tlv(0xa0, &sd)].concat())
}

/// Sign t64.exe with a synthetic PKCS#7 carrying the right digest. Returns (bytes, cert_off).
fn signed(oid: &[u8], algo: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut b = std::fs::read("tests/fixtures/t64.exe").unwrap();
    while b.len() % 8 != 0 {
        b.push(0);
    }
    let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let dd = opt + if u16::from_le_bytes([b[opt], b[opt + 1]]) == 0x20b { 112 } else { 96 };
    let mut hashed = b[..opt + 64].to_vec();
    hashed.extend_from_slice(&b[opt + 68..dd + 32]);
    hashed.extend_from_slice(&b[dd + 40..]);
    let p7 = pkcs7(oid, &algo(&hashed));
    let off = b.len();
    let total = 8 + p7.len();
    b.extend_from_slice(&(total as u32).to_le_bytes());
    b.extend_from_slice(&[0, 2, 2, 0]);
    b.extend_from_slice(&p7);
    b[dd + 32..dd + 36].copy_from_slice(&(off as u32).to_le_bytes());
    b[dd + 36..dd + 40].copy_from_slice(&(total as u32).to_le_bytes());
    b
}

const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const SHA1: &[u8] = &[0x2b, 0x0e, 3, 2, 0x1a];

#[test]
fn matching_digest_sha256_and_sha1() {
    for (oid, f) in [(SHA256, (|d: &[u8]| hashes::sha256(d).to_vec()) as fn(&[u8]) -> Vec<u8>), (SHA1, |d: &[u8]| authenticode::sha1(d).to_vec())] {
        let p = pe_info::parse(signed(oid, f)).unwrap();
        let r = authenticode::check(&p);
        assert!(r.signed);
        assert_eq!(r.digest_matches, Some(true), "{}", r.note);
        assert!(r.note.contains("NOT verified"));
    }
}

#[test]
fn modified_file_is_flagged() {
    let mut b = signed(SHA256, |d| hashes::sha256(d).to_vec());
    b[0x200] ^= 0xff; // flip a byte inside the first section/header area
    let p = pe_info::parse(b).unwrap();
    let r = authenticode::check(&p);
    assert_eq!(r.digest_matches, Some(false), "{}", r.note);
}

#[test]
fn unsigned_and_garbage_blob() {
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    assert!(!authenticode::check(&p).signed);
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64-signed.exe").unwrap()).unwrap();
    let r = authenticode::check(&p);
    assert!(r.signed && r.digest_matches.is_none());
}

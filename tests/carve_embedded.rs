fn pe() -> Vec<u8> {
    let mut b = vec![0u8; 0x400];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0x14cu16.to_le_bytes());
    b[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    b[0x48..0x4c].copy_from_slice(&0x5f000000u32.to_le_bytes());
    b[0x54..0x56].copy_from_slice(&224u16.to_le_bytes());
    let sec = 0x40 + 24 + 224;
    b[sec..sec + 5].copy_from_slice(b".text");
    b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    b
}

fn b64(data: &[u8]) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(A[(n >> 18) as usize & 63]);
        out.push(A[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 { A[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if c.len() > 2 { A[n as usize & 63] } else { b'=' });
    }
    out
}

fn dex(size: usize) -> Vec<u8> {
    let mut b = vec![0u8; size];
    b[..8].copy_from_slice(b"dex\n035\0");
    b[0x20..0x24].copy_from_slice(&(size as u32).to_le_bytes());
    b[0x80..0x94].copy_from_slice(b"http://c2.ex/payload");
    b
}

#[test]
fn dex_is_carved_with_its_declared_size() {
    let mut data = b"junk-junk-junk".to_vec();
    data.extend_from_slice(&dex(0x200));
    data.extend_from_slice(b"tail");
    let list = don::carve::carve(&data);
    let d = list.iter().find(|p| p.kind == "Android DEX").expect("DEX payload");
    assert_eq!(d.offset, 14);
    assert_eq!(d.size, 0x200);
    assert!(d.size_exact);
    assert_eq!(d.encoding, "plain");
}

#[test]
fn java_class_is_carved() {
    let mut c = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34, 0x00, 0x10];
    c.extend_from_slice(&[0u8; 64]);
    let mut data = b"prefix".to_vec();
    data.extend_from_slice(&c);
    let list = don::carve::carve(&data);
    let j = list.iter().find(|p| p.kind == "Java class file").expect("class payload");
    assert_eq!(j.offset, 6);
    assert!(!j.size_exact);
}

#[test]
fn base64_wrapped_pe_is_decoded_and_hashed() {
    let p = pe();
    let enc = b64(&p);
    let mut data = b"config blob: ".to_vec();
    data.extend_from_slice(&enc);
    data.extend_from_slice(b" ; end");
    let list = don::carve::carve(&data);
    let b = list.iter().find(|p| p.encoding == "base64").unwrap_or_else(|| panic!("kinds={:?}", list.iter().map(|p| (&p.kind, &p.encoding, p.offset, p.size)).collect::<Vec<_>>()));
    assert_eq!(b.kind, "PE image");
    assert_eq!(b.size, 0x400);
    assert!(b.size_exact);
    assert_eq!(b.md5, don::hashes::hex(&don::hashes::md5(&p)));
}

#[test]
fn macho_fat_header_is_not_mistaken_for_a_class() {
    let mut m = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02];
    m.extend_from_slice(&[0u8; 64]);
    let mut data = b"prefix".to_vec();
    data.extend_from_slice(&m);
    let list = don::carve::carve(&data);
    assert!(list.iter().all(|p| p.kind != "Java class file"), "{:?}", list.iter().map(|p| &p.kind).collect::<Vec<_>>());
}

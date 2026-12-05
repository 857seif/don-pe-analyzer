use std::process::Command;

fn don(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

fn pe32(stub: &[u8]) -> Vec<u8> {
    let text_raw = 0x400usize;
    let stub_raw = 0x600usize;
    let mut b = vec![0u8; 0x400 + text_raw + stub_raw];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    b[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes());
    b[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes());
    b[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes());
    b[pe + 22..pe + 24].copy_from_slice(&0x0102u16.to_le_bytes());
    let o = pe + 24;
    b[o..o + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    b[o + 16..o + 20].copy_from_slice(&0x2000u32.to_le_bytes());
    b[o + 28..o + 32].copy_from_slice(&0x400000u32.to_le_bytes());
    b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
    b[o + 92..o + 96].copy_from_slice(&16u32.to_le_bytes());
    let sec = o + 0xe0;
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&(text_raw as u32).to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&(text_raw as u32).to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    let s2 = sec + 40;
    b[s2..s2 + 8].copy_from_slice(b".stub\0\0\0");
    b[s2 + 8..s2 + 12].copy_from_slice(&(stub_raw as u32).to_le_bytes());
    b[s2 + 12..s2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    b[s2 + 16..s2 + 20].copy_from_slice(&(stub_raw as u32).to_le_bytes());
    b[s2 + 20..s2 + 24].copy_from_slice(&0x800u32.to_le_bytes());
    b[s2 + 36..s2 + 40].copy_from_slice(&0xE000_0040u32.to_le_bytes());
    b[0x800..0x800 + stub.len()].copy_from_slice(stub);
    b
}

fn stub_with_both_shapes() -> Vec<u8> {
    let mut s = vec![0x00u8; 0x600];
    let code: [u8; 12] = [
        0xb3, 0x00, 0x80, 0xfb, 0x00, 0x75, 0x10, 0x68, 0x00, 0x10, 0x40, 0x00,
    ];
    s[0..code.len()].copy_from_slice(&code);
    s[code.len()] = 0xc3;
    s
}

#[test]
fn a_stub_that_tampers_with_the_stack_and_carries_a_decoy_is_reported() {
    let dir = std::env::temp_dir().join(format!("don-shapes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let packed = dir.join("shapes.exe");
    std::fs::write(&packed, pe32(&stub_with_both_shapes())).unwrap();
    let out = dir.join("shapes.out.exe");
    let (ok, text) = don(&[
        packed.to_str().unwrap(),
        "unpack",
        "--emu",
        "--steps",
        "200000",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert!(text.contains("call-stack tampering tail"), "no tail reported: {text}");
    assert!(text.contains("0x401000"), "the handoff target is missing: {text}");
    assert!(text.contains("decoy opaque predicate"), "no predicate reported: {text}");
    let _ = ok;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stub_with_neither_shape_says_nothing_about_them() {
    let dir = std::env::temp_dir().join(format!("don-shapes-none-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let packed = dir.join("plain.exe");
    let mut stub = vec![0x90u8; 0x600];
    stub[0..2].copy_from_slice(&[0x33, 0xc0]);
    stub[2] = 0xc3;
    std::fs::write(&packed, pe32(&stub)).unwrap();
    let out = dir.join("plain.out.exe");
    let (_, text) = don(&[
        packed.to_str().unwrap(),
        "unpack",
        "--emu",
        "--steps",
        "200000",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert!(!text.contains("call-stack tampering tail"), "{text}");
    assert!(!text.contains("decoy opaque predicate"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

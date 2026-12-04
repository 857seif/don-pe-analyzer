use std::process::Command;

fn don(path: &std::path::Path, cmd: &str) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg(path).arg(cmd).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// A Rust-looking PE: native PE plus Rust runtime strings, and ALSO the strings "mscorlib" / "mscoree.dll"
/// that used to make Don say ".NET". No CLR header, so it must not be .NET.
fn rustish() -> Vec<u8> {
    let mut b = std::fs::read("tests/fixtures/t64.exe").unwrap();
    b.extend_from_slice(b"\0rust_begin_unwind\0/rustc/abcdef0123456789/library/core/src/panicking.rs\0core::panicking::panic\0RUST_BACKTRACE\0mscorlib\0mscoree.dll\0");
    b
}

#[test]
fn rust_with_mscorlib_string_is_rust_not_dotnet() {
    let f = std::env::temp_dir().join("don-rustish.exe");
    std::fs::write(&f, rustish()).unwrap();
    let t = don(&f, "compiler");
    assert!(t.contains("Rust"), "{t}");
    assert!(!t.contains(".NET"), "{t}");
}

#[test]
fn real_clr_header_still_gives_dotnet() {
    let mut b = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let u32at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let pe = u32at(&b, 0x3c) as usize;
    let soh = u16::from_le_bytes(b[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let sec = pe + 24 + soh; // first section header (.text)
    let (rva, off) = (u32at(&b, sec + 12), u32at(&b, sec + 20) as usize);
    // minimal COR20 header (cb=72, v2.5, metadata at rva+0x80) and a tiny "BSJB" metadata root
    let mut cor = Vec::new();
    for v in [72u32] { cor.extend_from_slice(&v.to_le_bytes()); }
    cor.extend_from_slice(&2u16.to_le_bytes());
    cor.extend_from_slice(&5u16.to_le_bytes());
    cor.extend_from_slice(&(rva + 0x80).to_le_bytes());
    cor.extend_from_slice(&0x40u32.to_le_bytes());
    cor.resize(72, 0);
    b[off..off + 72].copy_from_slice(&cor);
    let mut md = b"BSJB".to_vec();
    md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0, 0]);
    md.extend_from_slice(b"v4.0.30319\0\0\0\0\0\0");
    b[off + 0x80..off + 0x80 + md.len()].copy_from_slice(&md);
    let dd = pe + 24 + 112 + 14 * 8; // data directory #14 = CLR runtime header (PE32+)
    b[dd..dd + 4].copy_from_slice(&rva.to_le_bytes());
    b[dd + 4..dd + 8].copy_from_slice(&72u32.to_le_bytes());
    let f = std::env::temp_dir().join("don-clr.exe");
    std::fs::write(&f, b).unwrap();
    let t = don(&f, "compiler");
    assert!(t.contains(".NET"), "{t}");
}

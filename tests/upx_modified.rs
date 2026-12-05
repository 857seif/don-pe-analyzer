fn text_of(pe: &[u8]) -> Vec<u8> {
    let p = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let nsec = u16::from_le_bytes([pe[p + 6], pe[p + 7]]) as usize;
    let optsz = u16::from_le_bytes([pe[p + 20], pe[p + 21]]) as usize;
    for i in 0..nsec {
        let s = &pe[p + 24 + optsz + i * 40..p + 24 + optsz + i * 40 + 40];
        if s[..5] == *b".text" {
            let size = u32::from_le_bytes(s[16..20].try_into().unwrap()) as usize;
            let ptr = u32::from_le_bytes(s[20..24].try_into().unwrap()) as usize;
            return pe[ptr..ptr + size].to_vec();
        }
    }
    Vec::new()
}

fn unpack_text(path: &str) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let u = don::gpl::upx::unpack_pe(&bytes).unwrap_or_else(|e| panic!("{path}: {e}"));
    text_of(&u.pe)
}

fn check(orig: &str, prefix: &str) {
    let want = text_of(&std::fs::read(orig).unwrap());
    assert!(!want.is_empty());
    for v in ["names", "magic", "header", "all", "stub", "stuball"] {
        let got = unpack_text(&format!("tests/fixtures/upx-variants/{prefix}-{v}.exe"));
        assert_eq!(got, want, "{prefix}-{v}");
    }
}

#[test]
fn modified_upx_variants_unpack_to_the_original_code_section() {
    check("tests/fixtures/t64.exe", "upxmod");
}

#[test]
fn lzma_packed_upx_variants_unpack_to_the_original_code_section() {
    check("tests/fixtures/t64.exe", "upxlz");
}

#[test]
fn thirty_two_bit_upx_variants_unpack_to_the_original_code_section() {
    check("tests/fixtures/c32-plain.exe", "upx32");
}

#[test]
fn thirty_two_bit_lzma_upx_variants_unpack_to_the_original_code_section() {
    check("tests/fixtures/c32-plain.exe", "upx32lz");
}

#[test]
fn zeroed_lengths_and_checksums_are_beyond_the_static_path() {
    for p in ["upxmod-sizes", "upxlz-sizes", "upx32-sizes", "upx32lz-sizes"] {
        let bytes = std::fs::read(format!("tests/fixtures/upx-variants/{p}.exe")).unwrap();
        assert!(don::gpl::upx::unpack_pe(&bytes).is_err(), "{p}");
    }
}

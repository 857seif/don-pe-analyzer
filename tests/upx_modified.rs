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

#[test]
fn modified_upx_variants_unpack_to_the_original_code_section() {
    let orig = text_of(&std::fs::read("tests/fixtures/t64.exe").unwrap());
    assert!(!orig.is_empty());
    for v in ["names", "magic", "header", "all"] {
        let bytes = std::fs::read(format!("tests/fixtures/upxmod-{v}.exe")).unwrap();
        let u = don::gpl::upx::unpack_pe(&bytes).unwrap_or_else(|e| panic!("{v}: {e}"));
        assert_eq!(text_of(&u.pe), orig, "{v}");
    }
}

#[test]
fn zeroed_lengths_and_checksums_are_beyond_the_static_path() {
    let bytes = std::fs::read("tests/fixtures/upxmod-sizes.exe").unwrap();
    assert!(don::gpl::upx::unpack_pe(&bytes).is_err());
}

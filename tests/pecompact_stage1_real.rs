//! PECompact2 stage 1 against real files.
//!
//! There is no real PECompact sample in this repository, so this reads
//! DON_PECOMPACT_SAMPLE and DON_PECOMPACT_SAMPLE2 and returns early when they
//! are unset, the way tests/aspack_lzx_real.rs does.
//!
//! What it pins, measured on packing-box/docker-packing-box
//! tests/samples/packed/PECompact/:
//! - pecompact_cmd.exe (sha256 4b9cefc4...c943) and pecompact_du.exe (sha256
//!   13f5f953...b4) both enter through the SEH-handler shape, so the unpacker
//!   address comes from the entry stub, not from a fixed section;
//! - the handler's descriptor table decodes to exactly its declared length:
//!   0x16dc and 0x167c bytes of aPLib;
//! - the decoded stage-2 header is where the stub's own length field says it
//!   is, declares 5 and 6 import descriptors (four and five real ones plus the
//!   all-zero terminator), and the import descriptor table is NOT in the file -
//!   it is written at run time by generated code, which is the fact that keeps
//!   the payload out of reach, so it is asserted rather than described.

use don::pecompact;

#[test]
fn a_real_pecompact_file_yields_stage_one_and_no_payload() {
    let (Ok(p1), Ok(p2)) = (
        std::env::var("DON_PECOMPACT_SAMPLE"),
        std::env::var("DON_PECOMPACT_SAMPLE2"),
    ) else {
        return;
    };
    for (path, stage1_len, stage2_entry, header_len, import_records) in [
        (p1, 0x16dcusize, 0x9e0usize, 0xe0usize, 5u32),
        (p2, 0x167cusize, 0x980usize, 0xfcusize, 6u32),
    ] {
        let data = std::fs::read(&path).expect("sample");
        let s = pecompact::analyse(&data).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(s.stage1_len, stage1_len, "{path}: stage-1 length");
        assert_eq!(s.stage2_entry, stage2_entry, "{path}: stage-2 entry");
        assert_eq!(s.header_len, header_len, "{path}: stage-2 header length");
        assert_eq!(s.import_records, import_records, "{path}: import descriptors");
        assert!(
            !s.table_in_file,
            "{path}: the import descriptor table at {:#x} must not be in the file - if it ever is, the payload may become reachable and this test should be replaced, not relaxed",
            s.table_rva
        );
    }
}

#[test]
fn a_file_that_is_not_this_shape_is_refused() {
    // A PE with no SEH-handler entry: the analyser must say so rather than
    // decode whatever it finds at the entry point.
    let mut b = vec![0u8; 0x400];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let e = pecompact::analyse(&b).unwrap_err();
    assert!(!e.is_empty(), "a refusal has a reason");
}

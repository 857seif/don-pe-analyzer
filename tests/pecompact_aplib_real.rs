//! The aPLib stream PECompact stores its stage-1 object in, against real files.
//!
//! There is no real PECompact sample in this repository, so this test reads
//! samples from DON_PECOMPACT_SAMPLE and DON_PECOMPACT_SAMPLE2 and returns
//! early when they are unset, the way tests/aspack_lzx_real.rs does.
//!
//! What it pins, measured on packing-box/docker-packing-box
//! tests/samples/packed/PECompact/:
//! - pecompact_cmd.exe (sha256 4b9cefc4...c943): the PECompact2 loader keeps a
//!   9-dword descriptor table immediately before its SEH handler; field [0] is
//!   the packed source RVA, field [1] is the exact decompressed length (0x16dc)
//!   and field [3] is the aPLib decoder's RVA.
//! - pecompact_du.exe (sha256 13f5f953...b4): same table shape, length 0x167c.
//! - decoding at those lengths yields a stage-2 stub, not an image: it opens
//!   with `jmp rel32` at offset 8 in both files and holds no MZ/PE header, so
//!   a decoded stage 1 must never be reported as an unpacked program.
//!
//! The decoder is reached through the exact-length entry point because the
//! stream is followed by the next object in the same buffer; the strict
//! decoder refuses those bytes, which is correct for a stream that is meant to
//! fill its whole buffer.

use don::packrec::{aplib_decompress, aplib_decompress_exact, RecPe};

/// Read the 9-dword descriptor table that sits immediately before the SEH
/// handler, given the handler's RVA. The table is not before the decoder: the
/// handler reads it through a base computed at run time, so the anchor is the
/// handler.
fn descriptor(data: &[u8], pe: &RecPe, handler_rva: u32) -> [u32; 9] {
    let off = rva_to_offset(pe, handler_rva).expect("decoder rva maps to a file offset");
    let mut v = [0u32; 9];
    for (i, slot) in v.iter_mut().enumerate() {
        let at = off - 0x24 + i * 4;
        *slot = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    }
    v
}

fn rva_to_offset(pe: &RecPe, rva: u32) -> Option<usize> {
    pe.sections
        .iter()
        .find(|s| rva >= s.rva && rva < s.rva + s.size.max(s.virtual_size))
        .map(|s| (s.offset + (rva - s.rva)) as usize)
}

#[test]
fn a_real_pecompact_stage_one_decodes_at_the_table_length() {
    let (Ok(p1), Ok(p2)) = (std::env::var("DON_PECOMPACT_SAMPLE"), std::env::var("DON_PECOMPACT_SAMPLE2")) else {
        return;
    };
    for (path, expected_len, first_jmp) in [
        (p1, 0x16dcusize, [0x08u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe9]),
        (p2, 0x167cusize, [0x08u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe9]),
    ] {
        let data = std::fs::read(&path).expect("sample");
        let pe = RecPe::parse(&data).expect("parse");
        // The handler's address comes from the entry stub itself: the first
        // instruction is `mov eax,<handler VA>`. The table sits 0x24 bytes
        // before the handler, so the entry stub is the only anchor needed and
        // no scan of the file is involved.
        let entry_off = rva_to_offset(&pe, pe.entry).expect("entry maps");
        assert_eq!(data[entry_off], 0xb8, "{path}: entry opens with mov eax,imm32");
        let handler_va = u32::from_le_bytes(data[entry_off + 1..entry_off + 5].try_into().unwrap());
        let handler_rva = handler_va
            .checked_sub(pe.image_base as u32)
            .expect("handler VA is inside the image");
        let _handler_off = rva_to_offset(&pe, handler_rva).expect("handler maps");
        assert!(
            pe.sections.iter().any(|s| handler_rva >= s.rva && handler_rva < s.rva + s.size.max(s.virtual_size)),
            "{path}: handler lands in a section"
        );
        let table = descriptor(&data, &pe, handler_rva);
        assert_eq!(table[1] as usize, expected_len, "{path}: decompressed length");

        let src = rva_to_offset(&pe, table[0]).expect("packed source maps");
        let out = aplib_decompress_exact(&data[src..], table[1] as usize).expect("stage 1 decodes");
        assert_eq!(out.len(), expected_len, "{path}: exact length");
        assert_eq!(&out[..9], &first_jmp[..], "{path}: stage-2 entry");

        // A decoded stage 1 is a stub, not a program.
        assert!(!out.windows(2).any(|w| w == b"MZ"), "{path}: stage 1 must not look like an image");

        // The strict decoder still refuses this stream, because bytes from the
        // next object follow the end marker. That behaviour is what keeps a
        // short decode from being reported as success.
        assert!(aplib_decompress(&data[src..], expected_len).is_err(), "{path}: strict path still refuses");
    }
}

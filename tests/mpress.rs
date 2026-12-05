// Build 106: MPRESS full static unpack + LZMAT decoder (RetDec MIT port).

#[test]
fn lzmat_decoder_roundtrips_reference_encoder() {
    // .bin files were produced by the reference LZMAT encoder (GPL tool used
    // offline only; never shipped); .raw files are the originals.
    for i in 1..=3 {
        let packed = std::fs::read(format!("tests/fixtures/t-lzmat{i}.bin")).unwrap();
        let raw = std::fs::read(format!("tests/fixtures/t-lzmat{i}.raw")).unwrap();
        let out = don::mpress::lzmat_decompress(&packed, raw.len()).map_err(|e| format!("fixture {i}: {e}")).unwrap();
        assert_eq!(out, raw, "LZMAT decode mismatch on fixture {i}");
    }
}

#[test]
fn lzmat_rejects_garbage() {
    assert!(don::mpress::lzmat_decompress(&[], 100).is_err());
}

// ---------------------------------------------------------------------------
// Synthetic MPRESS 2.01-layout PE32 end-to-end test. The fixture is built
// offline with the reference LZMAT encoder (never shipped): a minimal PE32
// with .MPRESS1 (packed content) + .MPRESS2 (stub), import hints for
// KERNEL32.dll!ExitProcess + ordinal 42, OEP fixup fields and E8/E9 samples.
// ---------------------------------------------------------------------------

fn u32at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

#[test]
fn mpress_unpacks_synthetic_pe32() {
    let data = std::fs::read("tests/fixtures/t-mpress1.exe").expect("fixture");
    assert_eq!(don::mpress::mpress_version(&data), Some("MPRESS 2.01"));
    let r = don::mpress::unpack_pe(&data).expect("unpack");
    assert_eq!(r.version, "MPRESS 2.01");
    assert_eq!(r.compression, "LZMAT");
    assert_eq!(r.oep_rva, 0x1100);
    assert_eq!(r.imports.len(), 1);
    assert_eq!(r.imports[0].0, "KERNEL32.dll");
    assert_eq!(
        r.imports[0].1,
        vec![
            don::mpress::MpressThunk::Name("ExitProcess".to_string()),
            don::mpress::MpressThunk::Ordinal(42)
        ]
    );

    // Output PE structure.
    let out = r.pe;
    let peoff = u32at(&out, 0x3C) as usize;
    assert_eq!(&out[peoff..peoff + 4], b"PE\0\0");
    let nsec = u16::from_le_bytes(out[peoff + 6..peoff + 8].try_into().unwrap()) as usize;
    assert_eq!(nsec, 3);
    let opt = peoff + 24;
    assert_eq!(u32at(&out, opt + 16), 0x1100, "AddressOfEntryPoint restored");
    let optsz = u16::from_le_bytes(out[peoff + 20..peoff + 22].try_into().unwrap()) as usize;
    let table = opt + optsz;
    let mut names = Vec::new();
    let mut m1 = (0usize, 0usize, 0u32); // offset, size, rva
    let mut imp = (0usize, 0usize, 0u32);
    for i in 0..nsec {
        let h = table + i * 40;
        let name = String::from_utf8_lossy(&out[h..h + 8])
            .trim_end_matches('\0')
            .to_string();
        let (vs, rva, rs, ro) = (
            u32at(&out, h + 8),
            u32at(&out, h + 12),
            u32at(&out, h + 16) as usize,
            u32at(&out, h + 20) as usize,
        );
        let _ = vs;
        if name == ".MPRESS1" {
            m1 = (ro, rs, rva);
        }
        if name == ".imports" {
            imp = (ro, rs, rva);
        }
        names.push(name);
    }
    assert!(names.contains(&".imports".to_string()), "sections: {names:?}");

    // Import directory points at .imports.
    let dir = opt + 96;
    assert_eq!(u32at(&out, dir + 8), imp.2, "import dir RVA");
    // IAT directory: [0x1B00, 8).
    assert_eq!(u32at(&out, dir + 12 * 8), 0x1B00, "IAT RVA");
    assert_eq!(u32at(&out, dir + 12 * 8 + 4), 4, "IAT size (RetDec: per-module FirstThunk range + 4)");

    // Unpacked blob in the expanded .MPRESS1.
    let blob = &out[m1.0..m1.0 + 0x2000];
    assert_eq!(blob[0], 0xE8);
    assert_eq!(u32at(blob, 1), 0x4FF, "positive E8 displacement rewritten");
    assert_eq!(blob[0x10], 0xE9);
    assert_eq!(u32at(blob, 0x11) as i32, -0x20, "negative displacement kept");
    assert_eq!(blob[0x100], 0xC3, "OEP code byte");
    // Fix stub + hints zeroed.
    assert!(blob[0x800..0x800 + 0x128 + 16].iter().all(|b| *b == 0), "fix stub zeroed");
    assert!(blob[0xA00..0xA00 + 40].iter().all(|b| *b == 0), "hints zeroed");
    // IAT mirrored into the blob: name thunk then ordinal thunk.
    let t0 = u32at(blob, 0xB00);
    let t1 = u32at(blob, 0xB04);
    assert_eq!(t0 & 0x8000_0000, 0);
    assert!(t0 >= imp.2 && t0 < imp.2 + imp.1 as u32, "name thunk into .imports");
    assert_eq!(t1, 0x8000_002A, "ordinal thunk");

    // Import descriptor chain in .imports.
    let imp_data = &out[imp.0..imp.0 + imp.1];
    let ilt_rva = u32at(imp_data, 0);
    let name_rva = u32at(imp_data, 12);
    let ft = u32at(imp_data, 16);
    assert_eq!(ft, 0x1B00);
    let mname_off = (name_rva - imp.2) as usize;
    let mname_end = imp_data[mname_off..].iter().position(|b| *b == 0).unwrap();
    assert_eq!(&imp_data[mname_off..mname_off + mname_end], b"KERNEL32.dll");
    let ilt_off = (ilt_rva - imp.2) as usize;
    assert_eq!(u32at(imp_data, ilt_off), t0, "ILT matches IAT");
    assert_eq!(u32at(imp_data, ilt_off + 4), t1, "ILT ordinal matches IAT");
    // Null descriptor terminates.
    assert!(imp_data[20..40].iter().all(|b| *b == 0));
}

#[test]
fn mpress_rejects_non_mpress() {
    // A plain PE without the stub signature must not unpack.
    let mut data = std::fs::read("tests/fixtures/t-mpress1.exe").expect("fixture");
    let peoff = u32at(&data, 0x3C) as usize;
    let opt = peoff + 24;
    let ep = u32at(&data, opt + 16);
    // EP = 0x3000 -> section 2 raw offset 0x400 (rva 0x3000): sig at +8
    let sig_off = 0x400 + (ep - 0x3000) as usize + 8;
    data[sig_off..sig_off + 4].copy_from_slice(&0x1234u32.to_le_bytes());
    assert!(don::mpress::mpress_version(&data).is_none());
    assert!(don::mpress::unpack_pe(&data).is_err());
}

#[test]
fn real_mpress_sample_unpacks_under_the_emulator() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_don"))
        .args(["tests/fixtures/mpress-real.exe", "unpack", "--emu"])
        .output()
        .expect("run don");
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(!text.contains("did not finish"), "the emulator must finish on a real MPRESS sample:\n{text}");
    assert!(text.contains("recovered layer 1"), "the embedded stub images must be recovered:\n{text}");
    assert!(!text.contains("unsupported instruction"), "the stub prologue must run:\n{text}");
}

// ---------------------------------------------------------------------------
// The real fixture, through the static path. Before build 107 every one of
// these assertions failed: the import-hints word is a negative 32-bit delta
// (0xFFFFF923 on this file) and the old usize arithmetic pushed the hints
// offset past the end of the decoded blob, so `unpack_pe` returned
// "MPRESS import hints outside unpacked content" on every real MPRESS file and
// the CLI fell back to structural recovery, which then failed too.
// ---------------------------------------------------------------------------

#[test]
fn mpress_real_fixture_decodes_statically() {
    let data = std::fs::read("tests/fixtures/mpress-real.exe").expect("fixture");
    let r = don::mpress::unpack_pe(&data).expect("static unpack of the real MPRESS fixture");
    assert_eq!(r.version, "MPRESS 2.12-2.19 (LZMAT)");
    assert_eq!(r.compression, "LZMAT");
    assert_eq!(r.oep_rva, 0x1306e);
    assert_eq!(r.imports.len(), 2, "modules: {:?}", r.imports.iter().map(|(m, _)| m).collect::<Vec<_>>());
    let imps: usize = r.imports.iter().map(|(_, f)| f.len()).sum();
    assert_eq!(imps, 92);

    // The rebuilt image must re-parse, and its entry point must land inside a
    // section that is actually mapped and executable.
    let p = don::pe_info::parse(r.pe.clone()).expect("unpacked image re-parses");
    assert_eq!(p.headers.entry_rva, 0x1306e);
    let ep_sec = p.section_of_rva(p.headers.entry_rva).expect("entry point inside a section");
    assert!(ep_sec.executable, "entry section {:?} must be executable", ep_sec.name);
    assert!(!ep_sec.name.is_empty());
    assert_eq!(p.sections.len(), 4);
}

// Build 105: static packer recovery (orcastor/unpack-derived, MIT).
use std::process::Command;

fn don(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

/// Minimal PE32 with .text (rva 0x1000, exec) and .aspack (rva 0x2000),
/// entry point at the start of .aspack. `stub` fills .aspack's raw data.
fn aspack_pe(stub: &[u8]) -> Vec<u8> {
    let text_raw = 0x400usize;
    let asp_raw = 0x600usize;
    let mut b = vec![0u8; 0x400 + text_raw + asp_raw];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    b[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes()); // i386
    b[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    b[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes()); // opt size
    b[pe + 22..pe + 24].copy_from_slice(&0x0102u16.to_le_bytes()); // characteristics
    let o = pe + 24;
    b[o..o + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
    b[o + 16..o + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // entry = .aspack
    b[o + 28..o + 32].copy_from_slice(&0x400000u32.to_le_bytes()); // image base
    b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section align
    b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
    b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // size of image
    b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes()); // size of headers
    b[o + 92..o + 96].copy_from_slice(&16u32.to_le_bytes()); // dir count
    let sec = o + 0xe0;
    // .text
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&(text_raw as u32).to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&(text_raw as u32).to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    // .aspack
    let s2 = sec + 40;
    b[s2..s2 + 8].copy_from_slice(b".aspack\0");
    b[s2 + 8..s2 + 12].copy_from_slice(&(asp_raw as u32).to_le_bytes());
    b[s2 + 12..s2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    b[s2 + 16..s2 + 20].copy_from_slice(&(asp_raw as u32).to_le_bytes());
    b[s2 + 20..s2 + 24].copy_from_slice(&0x800u32.to_le_bytes());
    b[s2 + 36..s2 + 40].copy_from_slice(&0xE000_0040u32.to_le_bytes());
    b[0x800..0x800 + stub.len()].copy_from_slice(stub);
    b
}

/// ASPack 2.1-layout stub: OEP stored at 0x4f4, marker at 0x4fd.
fn aspack21_stub(oep: u32) -> Vec<u8> {
    let mut stub = vec![0x90u8; 0x600];
    stub[0x4f4..0x4f8].copy_from_slice(&oep.to_le_bytes());
    stub[0x4fd..0x503].copy_from_slice(&[0x68, 0, 0, 0, 0, 0xc3]);
    stub
}

#[test]
fn crc32_known_vector() {
    assert_eq!(don::packrec::crc32(b"123456789"), 0xCBF4_3926);
}

#[test]
fn aplib_tiny_stream_roundtrip() {
    // literal 'A' (first raw byte), literal 'B' (bit 0), end marker (1,1,0 + 0x00)
    let stream = [b'A', 0b0110_0000, b'B', 0x00];
    let out = don::packrec::aplib_decompress(&stream, 1024).unwrap();
    assert_eq!(out, b"AB");
}

#[test]
fn legacy_lz_roundtrip() {
    // tag 0b110_01_000: literal 'A', literal 'B', backref dist 2 len 3 -> "ABABA"
    let stream = [0xC8, b'A', b'B', 0xFE, 0xFF];
    let out = don::packrec::legacy_lz(&stream, 5).unwrap();
    assert_eq!(out, b"ABABA");
}

#[test]
fn aspack_recovery_restores_oep_and_imports() {
    let stub = aspack21_stub(0x1234);
    let pe = aspack_pe(&stub);
    // layout identification
    let rp = don::packrec::RecPe::parse(&pe).unwrap();
    let code = rp.entry_code(&pe).unwrap();
    let layout = don::packrec::aspack_identify(code).unwrap().unwrap();
    assert_eq!(layout.id, 1);
    // recovery
    let (out, notes, decoded) = don::packrec::recover(&pe, "ASPack", layout.id, 1 << 20).unwrap();
    assert!(!decoded, "2.1 layout has no block table, so no decode");
    assert!(notes.iter().any(|n| n.contains("0x1234")), "{notes:?}");
    let rp2 = don::packrec::RecPe::parse(&out).unwrap();
    assert_eq!(rp2.entry, 0x1234);
    // CLI end-to-end: file detects as ASPack, unpack writes a recovered file
    let dir = std::env::temp_dir().join("don-packrec-test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("a.exe");
    std::fs::write(&f, &pe).unwrap();
    let (ok, t) = don(&[f.to_str().unwrap(), "unpack"]);
    assert!(ok, "{t}");
    assert!(t.contains("STRUCTURAL RECOVERY ONLY"), "{t}");
    assert!(t.contains("original entry point restored"), "{t}");
    assert!(dir.join("a.exe.recovered").exists());
}

#[test]
fn generic_oep_find_via_push_ret() {
    // non-ASPack packer path: OEP found from push imm32; ret in stub
    let mut stub = aspack21_stub(0x1000);
    stub[0x4fe..0x502].copy_from_slice(&0x1000u32.to_le_bytes()); // push imm32 = OEP
    let mut pe = aspack_pe(&stub);
    // rename .aspack section to .petite so ASPack layout logic is not used
    let sec0 = 0x80 + 24 + 0xe0;
    pe[sec0 + 40..sec0 + 48].copy_from_slice(b".petite\0");
    let rp = don::packrec::RecPe::parse(&pe).unwrap();
    let code = rp.entry_code(&pe).unwrap();
    let oep = don::packrec::find_oep(code, &rp).unwrap();
    assert_eq!(oep, 0x1000);
    let (_out, notes, _d) = don::packrec::recover(&pe, "Petite", 0, 1 << 20).unwrap();
    assert!(notes.iter().any(|n| n.contains("0x1000")), "{notes:?}");
}

#[test]
fn english_only() {
    // packrec reports must stay English (project-wide rule)
    let pe = aspack_pe(&aspack21_stub(0x1234));
    let (_out, notes, _d) = don::packrec::recover(&pe, "ASPack", 1, 1 << 20).unwrap();
    for n in notes {
        assert!(n.is_ascii(), "{n}");
    }
}

// ---------------------------------------------------------------------------
// The object table real ASPack 2.12 stubs carry at the layout's blocks offset
// is 12-byte (va, size, flags) records with no count. recover_aspack_blocks
// read that first va as a block count, so every real file died with an
// "unsupported block table count" style error instead of naming what it found.
// ---------------------------------------------------------------------------

#[test]
fn a_real_aspack_object_table_is_read_as_records_not_as_a_count() {
    let mut code = vec![0u8; 0x40];
    let recs: [(u32, u32, u32); 3] = [
        (0x1000, 0x22e00, 0x6000_0020),
        (0x24000, 0x1ca00, 0xc000_0040),
        (0x41350, 0x82b0, 0x4000_0040),
    ];
    for (i, (va, size, flags)) in recs.iter().enumerate() {
        let p = 0x10 + i * 12;
        code[p..p + 4].copy_from_slice(&va.to_le_bytes());
        code[p + 4..p + 8].copy_from_slice(&size.to_le_bytes());
        code[p + 8..p + 12].copy_from_slice(&flags.to_le_bytes());
    }
    let objects = don::packrec::aspack_object_table(&code, 0x10)
        .expect("parse")
        .expect("record-shaped table");
    assert_eq!(objects.len(), 3);
    assert_eq!(objects[0].va, 0x1000);
    assert_eq!(objects[1].size, 0x1ca00);
    assert_eq!(objects[2].flags, 0x4000_0040);
}

#[test]
fn a_count_prefixed_legacy_table_is_not_mistaken_for_records() {
    let mut code = vec![0u8; 0x40];
    code[0x10..0x14].copy_from_slice(&2u32.to_le_bytes());
    assert!(don::packrec::aspack_object_table(&code, 0x10).expect("parse").is_none());
}

#[test]
fn packed_sections_cover_the_families_whose_stub_sections_were_missing() {
    for name in [".fsg", "fsg!", "FSG", ".upack", ".bydwing", ".rick", "kkrunchy"] {
        assert!(
            don::packrec::PACKED_SECTIONS.contains(&name),
            "{name} must never be accepted as an OEP target"
        );
    }
}

// ---------------------------------------------------------------------------
// The audit's two findings, as tests. find_oep fires on 0 of 22 real samples
// through its push/ret and jmp shapes; the mov eax,imm32 ; push eax ;
// add eax,[ebp+..] shape is the one ASPack 2.1x stubs use, and entry_code's
// 8 KiB window hid anything living late in a 0x2400-0x2c00-byte stub.
// ---------------------------------------------------------------------------

#[test]
fn entry_code_scans_past_eight_kibibytes() {
    let data = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let rp = don::packrec::RecPe::parse(&data).unwrap();
    let code = rp.entry_code(&data).unwrap();
    assert!(
        code.len() > 8192,
        "entry_code returned {} bytes, still capped at the old 8 KiB window",
        code.len()
    );
    let section = rp.section_at(rp.entry).unwrap();
    let expected = section.offset as usize + section.size as usize - rp.offset(rp.entry).unwrap();
    assert_eq!(
        code.len(),
        expected.min(64 * 1024),
        "the window should be the stub section itself, not a fixed 8 KiB"
    );
}

#[test]
fn the_aspack_mov_push_add_shape_yields_the_original_entry_point() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let rp = don::packrec::RecPe::parse(&bytes).unwrap();
    // 0x5000 sits inside .text of this fixture and is not the header entry point.
    let oep = 0x5000u32;
    let mut code = vec![0x90u8; 0x100];
    code[0x40] = 0xb8;
    code[0x41..0x45].copy_from_slice(&oep.to_le_bytes());
    code[0x45] = 0x50;
    code[0x46] = 0x03;
    code[0x47] = 0x85;
    assert_eq!(don::packrec::imm_add_at(&code, 0x40), Some(oep));
    // find_oep applies valid_oep on top: an immediate outside every section is
    // not an entry point, and neither is one in the stub's own section.
    let mut bad = code.clone();
    bad[0x41..0x45].copy_from_slice(&0x9999_9999u32.to_le_bytes());
    assert_eq!(don::packrec::imm_add_at(&bad, 0x40), Some(0x9999_9999));
    assert_eq!(don::packrec::find_oep(&bad, &rp), None);
    let _ = rp;
}

// Petite 2.2 opens its stub with `mov eax, <its own section VA>` and
// `push <original entry VA>`: the push installs the original entry as the
// stub's exception handler. Measured on three real files, this shape is where
// the entry point is recorded, and the reference's two magic words are not
// present in two of them.
fn petite22_stub(oep_va: u32, stub_va: u32) -> Vec<u8> {
    let mut stub = vec![0x90u8; 0x600];
    stub[0] = 0xb8;
    stub[1..5].copy_from_slice(&stub_va.to_le_bytes());
    stub[5] = 0x68;
    stub[6..10].copy_from_slice(&oep_va.to_le_bytes());
    stub
}

#[test]
fn the_petite22_mov_push_shape_yields_the_original_entry_point() {
    // .aspack sits at RVA 0x2000, so the stub's own section VA is 0x402000 and
    // .text at RVA 0x1000 is the earlier, executable section the push names.
    let mut pe = aspack_pe(&petite22_stub(0x401000, 0x402000));
    let sec0 = 0x80 + 24 + 0xe0;
    pe[sec0 + 40..sec0 + 48].copy_from_slice(b".petite\0");
    let rp = don::packrec::RecPe::parse(&pe).unwrap();
    let code = rp.entry_code(&pe).unwrap();
    assert_eq!(don::packrec::find_oep(code, &rp), Some(0x1000));
    let (_out, notes, _d) = don::packrec::recover(&pe, "Petite", 0, 1 << 20).unwrap();
    assert!(notes.iter().any(|n| n.contains("original entry point restored: RVA 0x1000")), "{notes:?}");
}

#[test]
fn the_petite22_shape_is_refused_when_either_structural_check_fails() {
    let sec0 = 0x80 + 24 + 0xe0;
    let find = |stub: Vec<u8>, tweak: &dyn Fn(&mut Vec<u8>)| {
        let mut pe = aspack_pe(&stub);
        pe[sec0 + 40..sec0 + 48].copy_from_slice(b".petite\0");
        tweak(&mut pe);
        let rp = don::packrec::RecPe::parse(&pe).unwrap();
        let code = rp.entry_code(&pe).unwrap().to_vec();
        don::packrec::find_oep(&code, &rp)
    };
    // the base immediate has to name the stub's own section
    assert_eq!(find(petite22_stub(0x401000, 0x403000), &|_| {}), None);
    // the pushed value has to land in an earlier section, not the stub's own
    assert_eq!(find(petite22_stub(0x402010, 0x402000), &|_| {}), None);
    // and that section has to be executable code
    assert_eq!(
        find(petite22_stub(0x401000, 0x402000), &|pe| {
            pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        }),
        None
    );
    // an ordinary file of the same shape carries no such pair at its entry
    let mut plain = aspack_pe(&vec![0x90u8; 0x600]);
    plain[sec0 + 40..sec0 + 48].copy_from_slice(b".petite\0");
    let rp = don::packrec::RecPe::parse(&plain).unwrap();
    let code = rp.entry_code(&plain).unwrap().to_vec();
    assert_eq!(don::packrec::find_oep(&code, &rp), None);
}

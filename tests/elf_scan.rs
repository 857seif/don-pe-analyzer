// Build 103: ELF deep scan, ROT13 indicator reveal, EXIF, recommended actions.

#[test]
fn elf_scan_reads_dynamic_info() {
    let b = std::fs::read("tests/fixtures/t-elf").unwrap();
    let r = don::elf_scan::scan(&b).unwrap();
    assert_eq!(r.class, "ELF64");
    assert!(r.needed.contains(&"libc.so.6".to_string()), "{:?}", r.needed);
    let rp = r.rpath.as_deref().or(r.runpath.as_deref()).unwrap_or("");
    assert!(rp.contains("$ORIGIN"), "rpath={:?} runpath={:?}", r.rpath, r.runpath);
    assert!(r.imported.iter().any(|s| s == "system"), "{:?}", r.imported);
    assert!(!r.stripped);
    assert!(r.findings.iter().any(|(_, f)| f.contains("$ORIGIN")), "{:?}", r.findings);
    assert!(r.entry_section.is_some());
    assert!(!r.sections.is_empty());
    let text = don::elf_scan::report(&b);
    assert!(text.contains("libc.so.6"), "{text}");

    let so = don::elf_scan::scan(&std::fs::read("tests/fixtures/t-elf.so").unwrap()).unwrap();
    assert!(so.exported.iter().any(|s| s == "my_export"), "{:?}", so.exported);

    let s = don::elf_scan::scan(&std::fs::read("tests/fixtures/t-elf-stripped").unwrap()).unwrap();
    assert!(s.stripped);
    assert!(s.findings.iter().any(|(_, f)| f.contains("stripped")), "{:?}", s.findings);
}

#[test]
fn elf_scan_rejects_non_elf() {
    assert!(don::elf_scan::scan(b"MZ\x90\x00").is_err());
    assert!(!don::elf_scan::is_elf(b"MZ\x90\x00"));
}

#[test]
fn rot13_hidden_url_is_revealed() {
    // "uggcf://cebsbhaq.rknzcyr" is ROT13 for "https://profound.example"
    let f = don::strings::Found { text: "uggcf://cebsbhaq.rknzcyr".into(), offset: 0, encoding: "ascii" };
    let c = don::classify::classify(&[f]);
    assert!(c.rot13_decoded.iter().any(|(_, d)| d.contains("https://")), "{:?}", c.rot13_decoded);
    // a plain URL is NOT reported (nothing hidden)
    let f2 = don::strings::Found { text: "https://plain.example".into(), offset: 0, encoding: "ascii" };
    let c2 = don::classify::classify(&[f2]);
    assert!(c2.rot13_decoded.is_empty());
}

#[test]
fn exif_make_tag_is_read() {
    // minimal JPEG: SOI + APP1 "Exif\0\0" + TIFF (LE) with IFD0 -> Make "TestCam"
    let mut tiff = vec![0u8; 64];
    tiff[0..2].copy_from_slice(b"II");
    tiff[2..4].copy_from_slice(&42u16.to_le_bytes());
    tiff[4..8].copy_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
    tiff[8..10].copy_from_slice(&1u16.to_le_bytes()); // 1 entry
    tiff[10..12].copy_from_slice(&0x010fu16.to_le_bytes()); // Make
    tiff[12..14].copy_from_slice(&2u16.to_le_bytes()); // ASCII
    tiff[14..18].copy_from_slice(&8u32.to_le_bytes()); // count 8
    tiff[18..22].copy_from_slice(&30u32.to_le_bytes()); // value offset
    tiff[30..38].copy_from_slice(b"TestCam\0");
    let mut jpg = vec![0xff, 0xd8, 0xff, 0xe1];
    let len = (tiff.len() + 8) as u16;
    jpg.extend_from_slice(&len.to_be_bytes());
    jpg.extend_from_slice(b"Exif\0\0");
    jpg.extend_from_slice(&tiff);
    let lines = don::image_scan::exif_lines(&jpg);
    assert!(lines.iter().any(|l| l == "Make: TestCam"), "{lines:?}");
}

#[test]
fn packed_sample_gets_unpack_recommendation() {
    let t = don::triage::triage(&std::fs::read("tests/fixtures/t64-upx.exe").unwrap());
    assert!(t.contains("recommended:"), "{t}");
    assert!(t.contains("unpack first"), "{t}");
}

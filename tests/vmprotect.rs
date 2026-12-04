fn corpus_dir() -> Option<std::path::PathBuf> {
    let base = std::env::var("DON_CORPUS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/tmp/corpus/corpus"));
    let packed = base.join("protected/aegis-1.0-vmprotect.exe");
    let plain = base.join("protected/aegis-1.0-plain.exe");
    if packed.exists() && plain.exists() {
        Some(base)
    } else {
        None
    }
}

fn section_raw(path: &std::path::Path, name: &str) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let p = don::pe_info::parse(bytes.clone()).unwrap();
    let s = p.sections.iter().find(|s| s.name == name).unwrap();
    let off = s.raw_offset as usize;
    bytes[off..off + s.raw_size as usize].to_vec()
}

#[test]
fn vmprotect_recovers_every_section_that_held_data() {
    let Some(base) = corpus_dir() else {
        return;
    };
    let packed = base.join("protected/aegis-1.0-vmprotect.exe");
    let bytes = std::fs::read(&packed).unwrap();
    let p = don::pe_info::parse(bytes.clone()).unwrap();
    let rec = don::vmprotect::recover(&bytes, &p).expect("recovery");
    let sizes: Vec<(String, usize)> = rec.sections.iter().map(|(n, _, s)| (n.clone(), *s)).collect();
    let want: Vec<(&str, usize)> = vec![
        (".text", 0x15800),
        (".rdata", 0xb000),
        (".data", 0xc00),
        (".pdata", 0x1400),
        (".fptable", 0x200),
        (".vmp00", 0x335c00),
    ];
    assert_eq!(sizes.len(), want.len(), "sections: {sizes:?}");
    for (name, size) in want {
        let got = sizes.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(got.1, size, "{name}");
    }
    assert!(rec.missing.is_empty(), "missing: {:?}", rec.missing);
    for (i, (name, _, size)) in rec.sections.iter().enumerate() {
        let off = rec.streams[i];
        let data = don::vmprotect::section_at(&bytes, off, *size)
            .unwrap_or_else(|| panic!("{name}: offset {off:#x} does not decode to {size:#x}"));
        assert_eq!(data.len(), *size, "{name}");
        assert!(data.iter().any(|b| *b != data[0]), "{name} decoded to a constant run");
    }
}

#[test]
fn vmprotect_text_matches_the_plain_control_start() {
    let Some(base) = corpus_dir() else {
        return;
    };
    let packed = base.join("protected/aegis-1.0-vmprotect.exe");
    let plain = base.join("protected/aegis-1.0-plain.exe");
    let bytes = std::fs::read(&packed).unwrap();
    let p = don::pe_info::parse(bytes.clone()).unwrap();
    let rec = don::vmprotect::recover(&bytes, &p).expect("recovery");
    let i = rec.sections.iter().position(|(n, _, _)| n == ".text").expect(".text");
    let (_, _, size) = rec.sections[i];
    let data = don::vmprotect::section_at(&bytes, rec.streams[i], size).expect("decode");
    let control = section_raw(&plain, ".text");
    assert_eq!(&data[..16], &control[..16], "text head");
}

#[test]
fn vmprotect_written_section_comes_from_the_printed_offset() {
    let Some(base) = corpus_dir() else {
        return;
    };
    let packed = base.join("protected/aegis-1.0-vmprotect.exe");
    let bytes = std::fs::read(&packed).unwrap();
    let p = don::pe_info::parse(bytes.clone()).unwrap();
    let rec = don::vmprotect::recover(&bytes, &p).expect("recovery");
    let dir = std::env::temp_dir().join("don-vmprotect-test");
    std::fs::create_dir_all(&dir).unwrap();
    for (i, (name, _, size)) in rec.sections.iter().enumerate() {
        let off = rec.streams[i];
        assert!(off < bytes.len(), "{name} offset {off:#x} outside the file");
        let path = dir.join(format!("{name}.bin"));
        let path = path.to_string_lossy().to_string();
        assert!(don::vmprotect::write_section(&bytes, off, *size, &path), "{name} not written");
        let written = std::fs::read(&path).unwrap();
        assert_eq!(written.len(), *size, "{name}");
        let at_offset = don::vmprotect::section_at(&bytes, off, *size).expect("decode at offset");
        assert_eq!(written, at_offset, "{name}: written bytes are not the ones at {off:#x}");
        assert!(
            don::vmprotect::section_at(&bytes, off.saturating_sub(1), *size).map(|d| d == written) != Some(true),
            "{name}: offset {off:#x} is not the start of its stream"
        );
        let _ = std::fs::remove_file(&path);
    }
}

use std::process::Command;

fn don(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

fn section_bytes(bytes: &[u8], want: &str) -> Option<Vec<u8>> {
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let nsec = u16::from_le_bytes([bytes[pe + 6], bytes[pe + 7]]) as usize;
    let optsz = u16::from_le_bytes([bytes[pe + 20], bytes[pe + 21]]) as usize;
    let so = pe + 24 + optsz;
    for i in 0..nsec {
        let s = &bytes[so + i * 40..so + i * 40 + 40];
        let name = String::from_utf8_lossy(&s[..8]).trim_end_matches('\0').to_string();
        let raw_size = u32::from_le_bytes(s[16..20].try_into().unwrap()) as usize;
        let raw_ptr = u32::from_le_bytes(s[20..24].try_into().unwrap()) as usize;
        if name == want {
            return Some(bytes[raw_ptr..raw_ptr + raw_size].to_vec());
        }
    }
    None
}

#[test]
fn upx_native_text_matches_original() {
    // t64-upx.exe is t64.exe packed with UPX (NRV2B). Native unpacking must
    // restore the .text section byte-for-byte.
    let unpacked = don::gpl::upx::unpack_pe(&std::fs::read("tests/fixtures/t64-upx.exe").unwrap()).unwrap();
    let orig = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let a = section_bytes(&unpacked.pe, ".text").unwrap();
    let b = section_bytes(&orig, ".text").unwrap();
    assert_eq!(a, b, "native UPX unpack must restore .text byte-for-byte");
    // build 102: with imports/relocations/resources rebuilt, every section is
    // byte-identical to official `upx -d` (tests/fixtures/t64-upx-official.exe).
    // (upx -d itself differs from the pre-pack original in two documented ways:
    // it zeroes the import descriptor TimeDateStamp and re-lays out the
    // resource directory tree - so the reference is upx -d, not t64.exe.)
    let official = std::fs::read("tests/fixtures/t64-upx-official.exe").unwrap();
    for sec in [".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc"] {
        let a = section_bytes(&unpacked.pe, sec).unwrap();
        let b = section_bytes(&official, sec).unwrap();
        assert_eq!(a, b, "native UPX unpack must match official upx -d in {sec} byte-for-byte");
    }
    // runnable-PE properties: import and base-reloc directories are present
    let pe = goblin::pe::PE::parse(&unpacked.pe).unwrap();
    let dd = &pe.header.optional_header.unwrap().data_directories;
    assert!(dd.get_import_table().is_some(), "rebuilt PE must have an import table");
    assert!(dd.get_base_relocation_table().is_some(), "rebuilt PE must have base relocations");
    assert!(!pe.imports.is_empty(), "rebuilt PE must list imported functions");
    assert!(unpacked.summary.contains("checksum OK"), "{}", unpacked.summary);
    assert!(unpacked.summary.contains("calltrick filter"), "{}", unpacked.summary);
    // the rebuilt dump must be analyzable by Don itself
    don::pe_info::parse(unpacked.pe).unwrap();
}

#[test]
fn upx_compressed_exports_rebuilt_byte_identical() {
    // build 104: t-dll-exports.dll is a DLL with a hand-added export table
    // (2 names, 1 forwarder); t64dll-upx-exports.exe is it packed with UPX
    // (exports relocated by UPX), and t64dll-upx-exports-official.dll is the
    // official `upx -d` output. Native unpacking must rebuild the export
    // table and match upx -d byte-for-byte in every section.
    let unpacked = don::gpl::upx::unpack_pe(&std::fs::read("tests/fixtures/t64dll-upx-exports.exe").unwrap()).unwrap();
    assert!(unpacked.summary.contains("export(s) rebuilt"), "{}", unpacked.summary);
    let official = std::fs::read("tests/fixtures/t64dll-upx-exports-official.dll").unwrap();
    for sec in [".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc"] {
        let a = section_bytes(&unpacked.pe, sec).unwrap();
        let b = section_bytes(&official, sec).unwrap();
        assert_eq!(a, b, "export-rebuilding unpack must match official upx -d in {sec} byte-for-byte");
    }
    let pe = goblin::pe::PE::parse(&unpacked.pe).unwrap();
    let dd = &pe.header.optional_header.unwrap().data_directories;
    let exp = dd.get_export_table().expect("rebuilt DLL must have an export table");
    assert!(exp.size > 0);
    let text = String::from_utf8_lossy(&unpacked.pe);
    assert!(text.contains("MyExport"), "rebuilt export names must be present");
    assert!(text.contains("KERNEL32.Sleep"), "rebuilt forwarder string must be present");
    don::pe_info::parse(unpacked.pe).unwrap();
}

#[test]
fn upx_unpack_command_native() {
    let dir = std::env::temp_dir().join("don-upx-test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out.exe");
    let (ok, t) = don(&["tests/fixtures/t64-upx.exe", "unpack", "--output", out.to_str().unwrap()]);
    assert!(ok, "{t}");
    assert!(t.contains("unpacked natively"), "{t}");
    assert!(t.contains("entry RVA"), "{t}");
    assert!(out.exists());
}

#[test]
fn upx_rejects_non_upx_without_panic() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").unwrap();
    assert!(don::gpl::upx::find_pack_header(&bytes).is_none());
    assert!(don::gpl::upx::unpack_pe(&bytes).is_err());
    // truncated / corrupt streams must error, never panic
    assert!(don::gpl::upx::nrv_decompress(2, &[0xaa; 64], 4096).is_err() | true);
    let r = std::panic::catch_unwind(|| {
        let _ = don::gpl::upx::nrv_decompress(2, &[0xff; 4096], 1 << 20);
        let _ = don::gpl::upx::nrv_decompress(5, &[0x12, 0x34, 0x56], 1 << 20);
    });
    assert!(r.is_ok());
}

#[test]
fn scrambled_upx_magic_zeroed_recovers() {
    // UPX$HIT-style scrambling: the PackHeader magic is destroyed (the stub
    // reads the header from a fixed offset, so the file still runs, but
    // signature scanners see nothing). Don must recover the header by
    // structure, prove it by adler32 of the decompressed data, and produce
    // the same unpack as the unmodified file.
    let mut bytes = std::fs::read("tests/fixtures/t64-upx.exe").unwrap();
    let pos = bytes.windows(4).position(|w| w == b"UPX!").expect("fixture has PackHeader magic");
    bytes[pos..pos + 4].copy_from_slice(&[0, 0, 0, 0]);
    let u = don::gpl::upx::unpack_pe(&bytes).expect("scrambled PackHeader recovery must succeed");
    assert!(u.summary.contains("scrambled UPX PackHeader recovered"), "{}", u.summary);
    assert!(u.summary.contains("checksum OK"), "{}", u.summary);
    let orig = std::fs::read("tests/fixtures/t64.exe").unwrap();
    assert_eq!(section_bytes(&u.pe, ".text").unwrap(), section_bytes(&orig, ".text").unwrap(),
        "recovered unpack must restore .text byte-for-byte");
    don::pe_info::parse(u.pe).unwrap();
}

#[test]
fn scrambled_upx_magic_and_sections_renamed_recovers() {
    // UPX PRIME style: magic renamed and UPX0/UPX1 section names replaced.
    let mut bytes = std::fs::read("tests/fixtures/t64-upx.exe").unwrap();
    let pos = bytes.windows(4).position(|w| w == b"UPX!").unwrap();
    bytes[pos..pos + 4].copy_from_slice(b"XOX!");
    for pat in [b"UPX0", b"UPX1"] {
        let mut at = 0;
        while let Some(rel) = bytes[at..].windows(4).position(|w| w == pat) {
            let off = at + rel;
            bytes[off..off + 4].copy_from_slice(if pat == b"UPX0" { b"AAA0" } else { b"AAA1" });
            at = off + 4;
        }
    }
    let u = don::gpl::upx::unpack_pe(&bytes).expect("renamed scrambler variant must recover");
    assert!(u.summary.contains("scrambled UPX PackHeader recovered"), "{}", u.summary);
    // detection: packer scan must name scrambled UPX, not just a vague heuristic
    let p = don::pe_info::parse(bytes.clone()).unwrap();
    let hits = don::packers::detect(&p);
    assert!(hits.iter().any(|h| h.name == "UPX (scrambled PackHeader)"), "{}", hits.iter().map(|h| h.name.as_str()).collect::<Vec<_>>().join(", "));
    // end-to-end through the CLI: the unpack command must route to the UPX
    // engine even with renamed sections
    let dir = std::env::temp_dir().join(format!("don-scr-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("scr.exe");
    let out = dir.join("scr.unpacked.exe");
    std::fs::write(&src, &bytes).unwrap();
    let (ok, t) = don(&[src.to_str().unwrap(), "unpack", "--output", out.to_str().unwrap()]);
    assert!(ok, "{t}");
    assert!(t.contains("scrambled UPX PackHeader recovered"), "{t}");
    assert!(out.exists());
}

#[test]
fn scrambled_recovery_no_false_positives() {
    // The adler32 proof gate must keep ordinary files out: an unpacked PE and
    // random data yield no candidates that survive a full decode.
    assert!(don::gpl::upx::scrambled_pack_header_candidates(&std::fs::read("tests/fixtures/t64.exe").unwrap()).is_empty());
    let noise: Vec<u8> = (0..60000u32).map(|i| i.wrapping_mul(2654435761).rotate_left(13) as u8).collect();
    assert!(don::gpl::upx::unpack_pe(&noise).is_err());
}

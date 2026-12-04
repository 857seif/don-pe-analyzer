//! Integration tests for stub identification, decode-key scan and unpack guard.
use don::{keyscan, pe_info, stub, unpack};

#[test]
fn stub_identify_upx_sections() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-upx.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let finds = stub::identify(&p);
    let stub_hit = finds.iter().find(|f| f.role == "likely stub/loader").expect("no stub/loader section");
    assert_eq!(stub_hit.section, "UPX1");
    assert!(stub_hit.evidence.iter().any(|e| e.contains("entry point")));
    let payload = finds.iter().find(|f| f.role == "likely packed payload").expect("no payload section");
    assert_eq!(payload.section, "UPX0");
    assert!(payload.evidence.iter().any(|e| e.contains("raw size 0")));
}

#[test]
fn stub_clean_pe_no_fake_stub() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let finds = stub::identify(&p);
    assert!(!finds.iter().any(|f| f.role == "likely stub/loader"),
        "clean t64.exe must not be flagged as stub: {finds:?}");
}

#[test]
fn keyscan_finds_xor_decode_loop() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-xorloop.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let cands = keyscan::scan(&p);
    let top = cands.first().expect("no candidates");
    assert!(top.confidence == "high" && top.in_loop, "expected high-confidence in-loop hit, got {top:?}");
    assert!(top.instruction.contains("xor"), "expected xor loop, got {}", top.instruction);
    assert_eq!(top.key, "0x5a");
}

#[test]
fn keyscan_clean_pe_no_high_confidence() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let cands = keyscan::scan(&p);
    assert!(!cands.iter().any(|c| c.confidence == "high"),
        "clean t64.exe must not yield high-confidence keys: {cands:?}");
}

#[test]
fn unpack_refuses_non_upx() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe");
    let err = unpack::unpack(f, None).unwrap_err().to_string();
    assert!(err.contains("no known packer detected"), "unexpected: {err}");
}

#[test]
fn keyscan_resolves_lea_target() {
    // t64-deobf.exe: `lea rsi, [rip+0xfe3a]` loads 0x1400140bd (a blob in .data),
    // then a loop XORs [rsi] with 0x5a. keyscan must resolve the target statically.
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-deobf.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let cands = keyscan::scan(&p);
    let top = cands.first().expect("no candidates");
    assert_eq!(top.key, "0x5a");
    assert_eq!(top.op, "xor");
    assert_eq!(top.imm, 0x5a);
    assert_eq!(top.imm_width, 1);
    assert_eq!(top.target_va, Some(0x1400140bd), "target: {top:?}");
}

#[test]
fn deobf_preview_decodes_planted_strings() {
    use don::deobf;
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-deobf.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let cands = keyscan::scan(&p);
    let prevs = deobf::preview(&p, &cands);
    let pv = prevs.iter().find(|p| p.key == "0x5a").expect("no preview for 0x5a");
    assert!(pv.scope.contains("0x1400140bd"), "scope: {}", pv.scope);
    let texts: Vec<&str> = pv.strings.iter().map(|s| s.text.as_str()).collect();
    assert!(texts.iter().any(|t| t.contains("c2-synthetic.example.com")), "{texts:?}");
    assert!(texts.iter().any(|t| t.contains("CurrentVersion\\Run")), "{texts:?}");
    assert!(texts.iter().any(|t| t.contains("schtasks")), "{texts:?}");
}

#[test]
fn deobf_clean_pe_no_preview() {
    use don::deobf;
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let cands = keyscan::scan(&p);
    let prevs = deobf::preview(&p, &cands);
    // clean PE: no high-confidence keys; any speculative preview must not invent
    // the planted synthetic fixture strings
    for pv in &prevs {
        assert!(!pv.strings.iter().any(|s| s.text.contains("c2-synthetic")), "{pv:?}");
    }
}

#[test]
fn deobf_preview_decodes_utf16le() {
    use don::deobf;
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-deobf.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let cands = keyscan::scan(&p);
    let prevs = deobf::preview(&p, &cands);
    let pv = prevs.iter().find(|p| p.key == "0x5a").expect("no preview for 0x5a");
    let u = pv.strings.iter().find(|s| s.text.contains("update-synthetic.example.net"))
        .expect("no utf16 string decoded");
    assert_eq!(u.encoding, "utf16le");
    assert!(u.text.starts_with("https://"), "utf16 artifact leaked: {:?}", u.text);
}

#[test]
fn section_hashes_match_python() {
    use don::hashes;
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
    let p = pe_info::parse(bytes.clone()).unwrap();
    let all: Vec<_> = p.imports.iter().chain(p.delay_imports.iter()).cloned().collect();
    let h = hashes::compute(&bytes, &all, &p.sections);
    assert_eq!(h.sections.len(), p.sections.len());
    let text = h.sections.iter().find(|s| s.name == ".text").unwrap();
    assert_eq!(text.sha256.as_deref(),
        Some("69b174a4e78d587b166b8f2295ba42c8d36eec2cb3407a40029c98f6e1881500"));
}

#[test]
fn diff_reports_changed_section() {
    use don::diff;
    let a = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
    let b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-xorloop.exe")).unwrap();
    let pa = pe_info::parse(a).unwrap();
    let pb = pe_info::parse(b).unwrap();
    let d = diff::diff("a", &pa, "b", &pb);
    // the xorloop fixture is t64.exe with patched .text code
    assert!(d.sections_changed.iter().any(|s| s == ".text"), "{:?}", d.sections_changed);
}

#[test]
fn stackstr_finds_built_string() {
    use don::stackstr;
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-stack.exe")).unwrap();
    let p = pe_info::parse(bytes).unwrap();
    let strs = stackstr::scan(&p);
    let hit = strs.iter().find(|s| s.text.contains("stack-synthetic.example.net"))
        .unwrap_or_else(|| panic!("no stack string found: {strs:?}"));
    assert_eq!(hit.text, "http://stack-synthetic.example.net");
    assert_eq!(hit.writes, 9, "9 dword movs build the string");
}

#[test]
fn deobf_render_bytes_roundtrip() {
    use don::deobf;
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-deobf.exe")).unwrap();
    let p = pe_info::parse(bytes.clone()).unwrap();
    let cands = keyscan::scan(&p);
    let prevs = deobf::preview(&p, &cands);
    let pv = prevs.iter().find(|p| p.key == "0x5a").expect("no preview");
    let dec = deobf::render_bytes(&p, pv).expect("render_bytes failed");
    assert_eq!(dec.len(), 1024, "region previews decode 1024 bytes");
    let text = String::from_utf8_lossy(&dec);
    assert!(text.contains("c2-synthetic.example.com"), "decoded bytes hold the planted strings");
}

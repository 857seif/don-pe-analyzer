//! PECompact v2 vendor-documented identification (bitsum.com/pec2av.htm).
use don::packers;

#[test]
fn seh_entry_pattern_matches_vendor_description() {
    // mov eax, imm32 ; push eax ; push fs:[0] ; mov fs:[0],esp ;
    // xor eax,eax ; mov [eax],ecx ; db 'PECompact2',0
    let mut ep = vec![0xB8, 0x78, 0x56, 0x34, 0x12, 0x50];
    ep.extend_from_slice(b"\x64\xff\x35\x00\x00\x00\x00");
    ep.extend_from_slice(b"\x64\x89\x25\x00\x00\x00\x00");
    ep.extend_from_slice(b"\x33\xc0\x89\x08");
    ep.extend_from_slice(b"PECompact2\0");
    assert!(packers::pecompact2_ep_matches(&ep));
    // PEC2 short signature variant
    let mut ep2 = ep.clone();
    let pos = ep2.windows(11).position(|w| w == b"PECompact2\0").unwrap();
    ep2[pos..pos + 10].copy_from_slice(b"PEC2\0xxxxx");
    assert!(packers::pecompact2_ep_matches(&ep2));
}

#[test]
fn ordinary_entry_points_do_not_match() {
    assert!(!packers::pecompact2_ep_matches(b"\x55\x8b\xec\x83\xec\x20\x53\x56\x57"));
    assert!(!packers::pecompact2_ep_matches(&[0u8; 128]));
    // SEH setup but no PECompact signature behind it
    let mut ep = vec![0x50];
    ep.extend_from_slice(b"\x64\xff\x35\x00\x00\x00\x00");
    ep.extend_from_slice(b"\x64\x89\x25\x00\x00\x00\x00");
    ep.extend_from_slice(b"\x33\xc0\x89\x08");
    ep.extend_from_slice(b"NotPECompact");
    assert!(!packers::pecompact2_ep_matches(&ep));
}

#[test]
fn cep2_section_marker_detected_in_real_pe() {
    // patch the first section's (normally zero) PointerToRelocations to '2CEP'
    // in a benign PE and expect the vendor-marker evidence
    let mut bytes = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let optsz = u16::from_le_bytes([bytes[pe + 20], bytes[pe + 21]]) as usize;
    let sh = pe + 24 + optsz;
    bytes[sh + 16..sh + 20].copy_from_slice(b"2CEP");
    let p = don::pe_info::parse(bytes).unwrap();
    let hits = packers::detect(&p);
    let h = hits.iter().find(|h| h.name == "PECompact v2").unwrap_or_else(|| panic!("expected PECompact v2 hit, got: {}", hits.iter().map(|h| h.name.as_str()).collect::<Vec<_>>().join(", ")));
    assert!(h.evidence.iter().any(|e| e.contains("2CEP")), "{:?}", h.evidence);
    // unpatched file must NOT produce the hit
    let p2 = don::pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    assert!(!packers::detect(&p2).iter().any(|h| h.name == "PECompact v2"));
}

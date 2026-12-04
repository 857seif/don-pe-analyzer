//! v24: entropy-region scan.
use don::{entropy, pe_info};

#[test]
fn upx_fixture_regions_land_in_upx1() {
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64-upx.exe").unwrap()).unwrap();
    let regions = entropy::scan(&p);
    assert!(!regions.is_empty(), "packed payload should light up");
    assert!(regions.iter().all(|r| r.peak >= entropy::HIGH));
    assert!(regions.iter().any(|r| r.section.as_deref() == Some("UPX1")), "packed payload should live in UPX1: {regions:?}");
    assert!(regions.len() <= 12);
}

#[test]
fn scan_merges_windows_and_finds_blob() {
    // craft: 4KB zeros + 2KB high-entropy + 4KB zeros inside a real section range
    let mut p = pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    let base = p.sections[0].raw_offset as usize; // inside .text
    let mut bytes = vec![0u8; base + 10 * 1024];
    // simple xorshift for deterministic pseudo-random bytes
    let mut x: u32 = 0x12345678;
    for i in 0..bytes.len() {
        if (base + 4096..base + 6144).contains(&i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            bytes[i] = (x >> 16) as u8;
        }
    }
    p.bytes = bytes;
    let regions = entropy::scan(&p);
    assert_eq!(regions.len(), 1, "one blob expected: {regions:?}");
    let r = &regions[0];
    assert!(r.offset <= base + 4096 && r.offset + r.size >= base + 6144, "blob covered: {r:?}");
    assert_eq!(r.section.as_deref(), Some(p.sections[0].name.as_str()));
}

#[test]
fn clean_zero_file_has_no_regions() {
    let mut p = pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    p.bytes = vec![0u8; 8192];
    assert!(entropy::scan(&p).is_empty());
}

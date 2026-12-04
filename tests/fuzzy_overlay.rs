//! v22: fuzzy hashing, manifest/UAC anomalies, overlay embedded-magic scan.
use don::{anomaly, fuzzy, pe_info};

#[test]
fn fuzzy_hash_format_and_identity() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let h = fuzzy::hash(&bytes);
    let mut parts = h.splitn(3, ':');
    let block: u32 = parts.next().unwrap().parse().unwrap();
    assert!(block >= 3);
    assert!(!parts.next().unwrap().is_empty());
    assert_eq!(fuzzy::compare(&h, &h), Some(100));
}

#[test]
fn fuzzy_similar_variants_different_files() {
    let a = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let b = std::fs::read("tests/fixtures/t64-deobf.exe").unwrap(); // t64 with a small patched region
    let upx = std::fs::read("tests/fixtures/t64-upx.exe").unwrap();
    let ha = fuzzy::hash(&a);
    let hb = fuzzy::hash(&b);
    let hu = fuzzy::hash(&upx);
    let near = fuzzy::compare(&ha, &hb).unwrap();
    let far = fuzzy::compare(&ha, &hu).unwrap();
    // a small patch keeps most of the file: should out-score a full UPX repack
    assert!(near > far, "near={near} far={far}");
    assert!(far < 100);
}

#[test]
fn manifest_anomalies_fire() {
    let mi = pe_info::ManifestInfo {
        requested_level: Some("requireAdministrator".into()),
        ui_access: None,
        auto_elevate: Some("true".into()),
        dpi_aware: None,
        supported_os: vec![],
        common_controls: false,
    };
    let a = anomaly::manifest_anomalies(&mi);
    assert!(a.iter().any(|x| x.title.contains("administrator")));
    assert!(a.iter().any(|x| x.severity == "alert" && x.title.contains("autoElevate")));
    let clean = pe_info::ManifestInfo {
        requested_level: Some("asInvoker".into()),
        ui_access: None,
        auto_elevate: None,
        dpi_aware: None,
        supported_os: vec![],
        common_controls: false,
    };
    assert!(anomaly::manifest_anomalies(&clean).is_empty());
}

#[test]
fn overlay_magic_scan() {
    // MZ only counts at offset 0 of the overlay
    let mut data = vec![0u8; 64];
    data[8..11].copy_from_slice(b"MZ!");
    assert!(pe_info::scan_embedded_magic(&data, 0).is_empty(), "MZ mid-overlay must not fire");
    let mut data2 = b"MZ\x90\x00".to_vec();
    data2.extend_from_slice(&[0u8; 32]);
    data2.extend_from_slice(b"PK\x03\x04");
    let hits = pe_info::scan_embedded_magic(&data2, 0x1000);
    assert!(hits.iter().any(|(off, k)| *off == 0x1000 && k.contains("PE")));
    assert!(hits.iter().any(|(off, k)| *off == 0x1000 + 36 && k.contains("ZIP")));
}

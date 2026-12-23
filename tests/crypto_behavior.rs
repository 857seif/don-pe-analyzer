use don::{behavior, crypto};

#[test]
fn detects_aes_sbox() {
    let mut buf = vec![0u8; 64];
    buf.extend_from_slice(&[
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    ]);
    let hits = crypto::scan_bytes(&buf);
    assert!(hits.iter().any(|h| h.algo == "AES (Rijndael)"));
    assert_eq!(hits[0].offset, Some(64));
}

#[test]
fn detects_base64_and_chacha() {
    let buf = b"xxABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ yy expand 32-byte k".to_vec();
    let hits = crypto::scan_bytes(&buf);
    assert!(hits.iter().any(|h| h.algo == "base64"));
    assert!(hits.iter().any(|h| h.algo == "ChaCha20 / Salsa20"));
}

#[test]
fn clean_buffer_has_no_hits() {
    let buf = vec![0x41u8; 4096];
    assert!(crypto::scan_bytes(&buf).is_empty());
}

#[test]
fn injection_chain_detected() {
    let names: Vec<String> = ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let bs = behavior::scan(&names, &[], Default::default());
    let b = bs.iter().find(|b| b.name == "classic remote-thread injection").expect("injection hit");
    assert_eq!(b.confidence, "high");
}

#[test]
fn partial_chain_is_not_classic_injection() {
    let names = vec!["WriteProcessMemory".to_string()];
    let bs = behavior::scan(&names, &[], Default::default());
    assert!(!bs.iter().any(|b| b.name == "classic remote-thread injection"));
}

#[test]
fn run_key_persistence_needs_both_halves() {
    let names = vec!["RegSetValueExA".to_string()];
    let strs = vec!["software\\microsoft\\windows\\currentversion\\run".to_string()];
    let bs = behavior::scan(&names, &strs, Default::default());
    assert!(bs.iter().any(|b| b.name == "registry Run key autostart"));
    // reg write without the run-key string: no hit
    let bs2 = behavior::scan(&names, &[], Default::default());
    assert!(!bs2.iter().any(|b| b.name == "registry Run key autostart"));
}

#[test]
fn vm_strings_and_cpuid() {
    let strs = vec!["vmtoolsd.exe".to_string()];
    let ops = behavior::OpcodeCounts { cpuid: 2, cpuid_hv: 2, rdtsc: 1 };
    let bs = behavior::scan(&[], &strs, ops);
    assert!(bs.iter().any(|b| b.name == "VM and sandbox artifact checks"));
    assert!(bs.iter().any(|b| b.name == "CPUID hypervisor fingerprinting"));
    assert!(bs.iter().any(|b| b.name == "timing checks"));
    // cpuid without a hypervisor leaf is feature detection (what the Go runtime does), not a VM probe
    let ops2 = behavior::OpcodeCounts { cpuid: 2, cpuid_hv: 0, rdtsc: 1 };
    let bs2 = behavior::scan(&[], &strs, ops2);
    assert!(bs2.iter().any(|b| b.name == "CPUID feature detection (no hypervisor leaf)"));
    assert!(!bs2.iter().any(|b| b.name == "CPUID hypervisor fingerprinting"));
}

#[test]
fn keylogger_combo() {
    let names: Vec<String> = ["SetWindowsHookExA", "GetAsyncKeyState"].iter().map(|s| s.to_string()).collect();
    let bs = behavior::scan(&names, &[], Default::default());
    assert!(bs.iter().any(|b| b.category == "keylogging" && b.confidence == "high"));
}

#[test]
fn fixture_end_to_end() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-crypto.exe")).unwrap();
    let p = don::pe_info::parse(bytes).unwrap();
    let hits = crypto::scan(&p);
    assert!(hits.iter().any(|h| h.algo == "AES (Rijndael)" && h.section.as_deref() == Some(".text")));
    assert!(hits.iter().any(|h| h.algo == "base64"));
    let s = don::strings::extract(&p.bytes, 5);
    let strs: Vec<String> = s.iter().map(|f| f.text.clone()).collect();
    let bs = behavior::scan_parsed(&p, &strs);
    assert!(bs.iter().any(|b| b.name == "classic remote-thread injection"));
    assert!(bs.iter().any(|b| b.name == "registry Run key autostart"));
    assert!(bs.iter().any(|b| b.name == "VM and sandbox artifact checks"));
}

#[test]
fn anomaly_flags_upx_but_not_clean() {
    let dirty = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-upx.exe")).unwrap();
    let p = don::pe_info::parse(dirty).unwrap();
    let a = don::anomaly::scan(&p);
    assert!(a.iter().any(|x| x.severity == "alert" && x.title.contains("writable + executable")));
    assert!(a.iter().any(|x| x.title.contains("no file content")));
    let clean = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
    let p2 = don::pe_info::parse(clean).unwrap();
    let a2 = don::anomaly::scan(&p2);
    assert!(!a2.iter().any(|x| x.severity == "alert"), "clean fixture must have no alerts: {a2:?}");
}

#[test]
fn nano_node_wallet_file_is_a_wallet_hit() {
    // the Nano node keeps its wallets in %LOCALAPPDATA%\\Nano\\wallets.ldb
    let names = vec!["CopyFileW".to_string()];
    let strs = vec!["c:\\users\\a\\appdata\\local\\nano\\wallets.ldb".to_string()];
    let bs = behavior::scan(&names, &strs, Default::default());
    let b = bs.iter().find(|b| b.name == "crypto wallet file access").expect("wallet hit");
    assert!(b.evidence.iter().any(|e| e == "string: \\nano\\wallets.ldb"));
}

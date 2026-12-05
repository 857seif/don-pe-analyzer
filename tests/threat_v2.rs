use don::{behavior, classify, pe_info, strings, verdict};

fn fixture(name: &str) -> pe_info::Parsed {
    let bytes = std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    pe_info::parse(bytes).unwrap()
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn hit(bs: &[behavior::Behavior], name: &str) -> bool {
    bs.iter().any(|b| b.name == name)
}

fn b(cat: &'static str, name: &'static str, conf: &'static str) -> behavior::Behavior {
    behavior::Behavior { category: cat, name, evidence: vec![], explanation: "", confidence: conf }
}

#[test]
fn browser_store_theft_needs_the_paths_too() {
    let strs = vec!["\\user data\\default\\login data".to_string(), "\\local state".to_string()];
    let bs = behavior::scan(&names(&["CopyFileW"]), &strs, Default::default());
    assert!(hit(&bs, "browser credential and cookie store access"), "{:?}", bs.iter().map(|b| b.name).collect::<Vec<_>>());
    let bs2 = behavior::scan(&names(&["CopyFileW"]), &[], Default::default());
    assert!(!hit(&bs2, "browser credential and cookie store access"));
}

#[test]
fn lsass_read_needs_a_process_handle_and_the_name() {
    let bs = behavior::scan(&names(&["OpenProcess", "ReadProcessMemory"]), &["lsass.exe".into()], Default::default());
    assert!(hit(&bs, "LSASS memory read"));
    let quiet = behavior::scan(&names(&["OpenProcess", "ReadProcessMemory"]), &[], Default::default());
    assert!(!hit(&quiet, "LSASS memory read"));
}

#[test]
fn download_and_execute_is_one_behaviour() {
    let bs = behavior::scan(&names(&["URLDownloadToFileW", "CreateProcessW"]), &[], Default::default());
    assert!(hit(&bs, "download then execute"));
    let half = behavior::scan(&names(&["URLDownloadToFileW"]), &[], Default::default());
    assert!(!hit(&half, "download then execute"));
}

#[test]
fn privilege_names_and_token_calls() {
    let bs = behavior::scan(&names(&["LookupPrivilegeValueW", "AdjustTokenPrivileges"]), &["SeDebugPrivilege".into()], Default::default());
    assert!(hit(&bs, "token privilege adjustment"));
}

#[test]
fn listening_socket_needs_every_step() {
    let full = behavior::scan(&names(&["WSAStartup", "bind", "listen", "accept"]), &[], Default::default());
    assert!(hit(&full, "listening socket"));
    let partial = behavior::scan(&names(&["WSAStartup", "connect"]), &[], Default::default());
    assert!(!hit(&partial, "listening socket"));
}

#[test]
fn strong_pair_is_malicious_and_one_weak_signal_is_not() {
    let p = fixture("t64.exe");
    let found = strings::extract(&p.bytes, 5);
    let two = verdict::assess(&p, &[b("credential access", "LSASS memory read", "high"), b("process injection", "classic remote-thread injection", "high")], &found, false);
    assert_eq!(two.level, "malicious", "score {} reasons {:?}", two.score, two.reasons);
    assert!(two.score >= 60);
    assert!(!two.reasons.is_empty());
    let one = verdict::assess(&p, &[b("anti-debug", "debugger detection", "medium")], &found, false);
    assert_ne!(one.level, "malicious");
    let none = verdict::assess(&p, &[], &found, false);
    assert_eq!(none.level, "benign-looking");
    assert_eq!(none.score, 0);
}

#[test]
fn opaque_payload_carries_the_caveat() {
    let p = fixture("t64.exe");
    let found = strings::extract(&p.bytes, 5);
    let t = verdict::assess(&p, &[], &found, true);
    assert!(t.caveats.iter().any(|c| c.contains("packed or encrypted")), "{:?}", t.caveats);
}

#[test]
fn analyze_leads_with_the_threat_line() {
    let p = fixture("t64.exe");
    let v = verdict::analyze(&p);
    assert!(v.reasons.first().map(|r| r.starts_with("malicious / benign:")).unwrap_or(false), "{:?}", v.reasons.first());
    assert_ne!(v.threat.level, "malicious");
    assert!(v.threat.caveats.iter().any(|c| c.contains("static analysis only")));
}

#[test]
fn packed_fixture_is_not_called_benign() {
    let p = fixture("t64-upx.exe");
    let v = verdict::analyze(&p);
    assert_ne!(v.threat.level, "benign-looking", "score {}", v.threat.score);
}

#[test]
fn command_lines_and_exfil_endpoints_are_classified() {
    let data = b"powershell -enc SQBFAFgA\0https://discord.com/api/webhooks/1/abc\0".to_vec();
    let found = strings::extract(&data, 5);
    let c = classify::classify(&found);
    assert!(c.commands.iter().any(|s| s.starts_with("powershell")), "{:?}", c.commands);
    assert!(c.exfil_endpoints.iter().any(|s| s.contains("discord")), "{:?}", c.exfil_endpoints);
}

#[test]
fn anomaly_scan_survives_both_fixtures() {
    let clean = don::anomaly::scan(&fixture("t64.exe"));
    assert!(!clean.iter().any(|a| a.severity == "alert"), "{clean:?}");
    let packed = don::anomaly::scan(&fixture("t64-upx.exe"));
    assert!(packed.iter().any(|a| a.severity == "alert"));
}

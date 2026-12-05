use don::{behavior, classify, evasion, mitre, pe_info, rules, strings, verdict};

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn hit(bs: &[behavior::Behavior], name: &str) -> bool {
    bs.iter().any(|b| b.name == name)
}

fn b(cat: &'static str, name: &'static str, conf: &'static str) -> behavior::Behavior {
    behavior::Behavior {
        category: cat,
        name,
        evidence: vec!["OpenProcess".into(), "string: lsass".into()],
        explanation: "opens another process and reads its memory",
        confidence: conf,
    }
}

#[test]
fn browser_store_theft_needs_the_paths_too() {
    let strs = vec!["\\user data\\default\\login data".to_string(), "\\local state".to_string()];
    let bs = behavior::scan(&names(&["CopyFileW"]), &strs, Default::default());
    assert!(hit(&bs, "browser credential and cookie store access"));
    let quiet = behavior::scan(&names(&["CopyFileW"]), &[], Default::default());
    assert!(!hit(&quiet, "browser credential and cookie store access"));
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
fn token_privilege_adjustment_needs_the_privilege_name() {
    let names_ = names(&["LookupPrivilegeValueW", "AdjustTokenPrivileges"]);
    assert!(hit(&behavior::scan(&names_, &["SeDebugPrivilege".into()], Default::default()), "token privilege adjustment"));
    assert!(!hit(&behavior::scan(&names_, &[], Default::default()), "token privilege adjustment"));
}

#[test]
fn listening_socket_needs_every_step() {
    let full = behavior::scan(&names(&["WSAStartup", "bind", "listen", "accept"]), &[], Default::default());
    assert!(hit(&full, "listening socket"));
    let partial = behavior::scan(&names(&["WSAStartup", "connect"]), &[], Default::default());
    assert!(!hit(&partial, "listening socket"));
}

#[test]
fn a_signal_carries_evidence_a_reason_and_a_technique() {
    let s = verdict::signal_from_behavior(&b("credential access", "LSASS memory read", "high"), 34);
    assert_eq!(s.kind, "behaviour");
    assert_eq!(s.points, 34);
    assert_eq!(s.technique, "T1003");
    assert!(s.evidence.iter().any(|e| e == "OpenProcess"), "{:?}", s.evidence);
    assert!(s.why.contains("reads its memory"));
    assert!(s.name.contains("LSASS"));
}

#[test]
fn bands_hold_at_the_edges() {
    assert_eq!(verdict::band(0, false), "benign-looking");
    assert_eq!(verdict::band(9, true), "benign-looking");
    assert_eq!(verdict::band(10, false), "low suspicion");
    assert_eq!(verdict::band(29, true), "low suspicion");
    assert_eq!(verdict::band(30, false), "suspicious");
    assert_eq!(verdict::band(59, true), "suspicious");
    assert_eq!(verdict::band(55, false), "suspicious");
    assert_eq!(verdict::band(54, true), "suspicious");
    assert_eq!(verdict::band(55, true), "malicious");
    assert_eq!(verdict::band(100, true), "malicious");
}

#[test]
fn every_detector_category_resolves_to_a_technique_or_is_listed_as_none() {
    let mut cats = behavior::categories();
    cats.extend(evasion::categories());
    cats.sort();
    cats.dedup();
    assert!(cats.len() >= 20, "category list looks truncated: {cats:?}");
    let missing: Vec<&str> = cats
        .into_iter()
        .filter(|c| mitre::category_technique(c).is_none() && !mitre::NO_TECHNIQUE.contains(c))
        .collect();
    assert!(missing.is_empty(), "categories with no technique and no explicit none: {missing:?}");
}

#[test]
fn benign_buffer_stays_clean_in_the_bundled_ruleset() {
    let benign = b"GetProcAddress\0CreateFileW\0Software\\Microsoft\\Windows\\CurrentVersion\0\
                   hello world\0an ordinary updater\0https://example.com/update.json\0"
        .to_vec();
    let m = rules::match_rules(&benign, rules::BUNDLED, None).unwrap();
    let loud: Vec<&str> = m.iter().filter(|x| x.severity != "info").map(|x| x.rule.as_str()).collect();
    assert!(loud.is_empty(), "a benign buffer must not trip a warn/high rule: {loud:?}");
    let (w, label) = rules::verdict(&m);
    assert_eq!(w, 0, "{m:?}");
    assert_eq!(label, "clean");
}

#[test]
fn a_rule_hit_reports_its_name_and_severity() {
    let evil = b"powershell.exe -w hidden -ep bypass -nop -c whoami\0".to_vec();
    let m = rules::match_rules(&evil, rules::BUNDLED, None).unwrap();
    let r = m.iter().find(|x| x.rule == "hidden_powershell_bypass").expect("the powershell rule must fire");
    assert_eq!(r.severity, "high");
    assert!(!r.description.is_empty());
    assert!(!r.matched_strings.is_empty(), "a match must say which strings fired");
    let (w, _) = rules::verdict(&m);
    assert!(w > 0);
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
fn threat_object_keeps_its_wire_shape() {
    let j = serde_json::to_value(verdict::Threat::default()).unwrap();
    for k in ["level", "score", "confidence", "reasons", "benign_signals", "caveats", "behaviours", "signals", "techniques"] {
        assert!(j.get(k).is_some(), "Threat lost the field {k}: {j}");
    }
    let s = verdict::signal_from_behavior(&b("process injection", "classic remote-thread injection", "high"), 26);
    let sj = serde_json::to_value(&s).unwrap();
    for k in ["kind", "category", "name", "points", "confidence", "technique", "evidence", "why"] {
        assert!(sj.get(k).is_some(), "Signal lost the field {k}: {sj}");
    }
}

fn fixture(name: &str) -> pe_info::Parsed {
    let bytes = std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    pe_info::parse(bytes).unwrap()
}

#[test]
fn two_strong_signals_reach_the_malicious_band() {
    let p = fixture("t64.exe");
    let found = strings::extract(&p.bytes, 5);
    let t = verdict::assess(
        &p,
        &[b("credential access", "LSASS memory read", "high"), b("process injection", "classic remote-thread injection", "high")],
        &found,
        false,
        0,
    );
    assert_eq!(t.level, "malicious", "score {} signals {:?}", t.score, t.reasons);
    assert!(t.score >= 55);
    assert!(t.techniques.iter().any(|x| x == "T1003"), "{:?}", t.techniques);
    assert!(t.techniques.iter().any(|x| x == "T1055"), "{:?}", t.techniques);
    assert!(t.signals.iter().any(|s| s.kind == "behaviour" && !s.evidence.is_empty()), "a behaviour signal must carry evidence");
    assert!(t.signals.iter().all(|s| !s.why.is_empty()), "every signal must carry its reason");
}

#[test]
fn a_packed_fixture_is_never_benign_looking() {
    let p = fixture("t64-upx.exe");
    let v = verdict::analyze(&p);
    assert!(v.score >= 5, "the packing score should see this fixture: {}", v.score);
    assert_ne!(v.threat.level, "benign-looking", "threat {} score {}", v.threat.level, v.threat.score);
}

#[test]
fn privilege_names_and_token_calls_fire_the_detector() {
    let bs = behavior::scan(&names(&["LookupPrivilegeValueW", "AdjustTokenPrivileges"]), &["SeDebugPrivilege".into()], Default::default());
    assert!(hit(&bs, "token privilege adjustment"), "{:?}", bs.iter().map(|b| b.name).collect::<Vec<_>>());
}

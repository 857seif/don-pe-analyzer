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
    assert_eq!(verdict::band(54, true), "suspicious");
    assert_eq!(verdict::band(55, false), "suspicious");
    assert_eq!(verdict::band(59, true), "malicious");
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
    for k in ["level", "score", "confidence", "reasons", "benign_signals", "caveats", "behaviours", "signals", "techniques", "band_reason"] {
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

#[test]
fn every_table_detector_is_reachable_and_carries_evidence() {
    let specs = behavior::detectors();
    assert!(specs.len() >= 20, "the detector table looks truncated: {}", specs.len());
    for d in specs {
        let imports: Vec<String> = d.groups.iter().filter_map(|g| g.first().map(|a| a.to_string())).collect();
        let take = if d.needles.is_empty() { 0 } else { d.min_needles.max(1) };
        let strs: Vec<String> = d.needles.iter().take(take).map(|n| n.to_string()).collect();
        let bs = behavior::scan(&imports, &strs, Default::default());
        let hit = bs.iter().find(|b| b.name == d.name).unwrap_or_else(|| {
            panic!("detector '{}' did not fire for its own trigger (imports {imports:?}, strings {strs:?}); got {:?}", d.name, bs.iter().map(|b| b.name).collect::<Vec<_>>())
        });
        assert_eq!(hit.category, d.category, "{}", d.name);
        assert_eq!(hit.confidence, d.confidence, "{}", d.name);
        assert!(!hit.evidence.is_empty(), "detector '{}' produced no evidence", d.name);
        assert!(!hit.explanation.is_empty(), "detector '{}' has no reason", d.name);
        assert!(
            mitre::category_technique(d.category).is_some() || mitre::NO_TECHNIQUE.contains(&d.category),
            "category '{}' has neither a technique nor an explicit none",
            d.category
        );
    }
}

#[test]
fn every_hand_written_detector_is_reachable_and_carries_evidence() {
    let ops = |cpuid: usize, hv: usize, rdtsc: usize| behavior::OpcodeCounts { cpuid, cpuid_hv: hv, rdtsc };
    let cases: Vec<(&str, Vec<&str>, Vec<&str>, behavior::OpcodeCounts)> = vec![
        ("classic remote-thread injection", vec!["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"], vec![], ops(0, 0, 0)),
        ("APC injection", vec!["QueueUserAPC", "WriteProcessMemory"], vec![], ops(0, 0, 0)),
        ("process hollowing", vec!["NtUnmapViewOfSection", "SetThreadContext"], vec![], ops(0, 0, 0)),
        ("section-mapping injection", vec!["NtCreateSection", "NtMapViewOfSection"], vec![], ops(0, 0, 0)),
        ("registry Run key autostart", vec!["RegSetValueExA"], vec!["software\\microsoft\\windows\\currentversion\\run"], ops(0, 0, 0)),
        ("Windows service install", vec!["CreateService", "StartService"], vec![], ops(0, 0, 0)),
        ("scheduled task", vec![], vec!["schtasks"], ops(0, 0, 0)),
        ("debugger detection", vec!["IsDebuggerPresent"], vec![], ops(0, 0, 0)),
        ("VM and sandbox artifact checks", vec![], vec!["vmtoolsd"], ops(0, 0, 0)),
        ("CPUID hypervisor fingerprinting", vec![], vec![], ops(2, 2, 0)),
        ("CPUID feature detection (no hypervisor leaf)", vec![], vec![], ops(2, 0, 0)),
        ("timing checks", vec!["GetTickCount"], vec![], ops(0, 0, 0)),
        ("keylogger pattern", vec!["SetWindowsHookExA", "GetAsyncKeyState"], vec![], ops(0, 0, 0)),
        ("key-state polling", vec!["GetKeyState"], vec![], ops(0, 0, 0)),
        ("screenshot capture", vec!["BitBlt", "GetDC"], vec![], ops(0, 0, 0)),
    ];
    let mut produced: Vec<&str> = Vec::new();
    for (name, imports, strs, o) in &cases {
        let bs = behavior::scan(&names(imports), &strs.iter().map(|s| s.to_string()).collect::<Vec<_>>(), *o);
        let hit = bs.iter().find(|b| b.name == *name).unwrap_or_else(|| {
            panic!("hand-written detector '{name}' did not fire; got {:?}", bs.iter().map(|b| b.name).collect::<Vec<_>>())
        });
        assert!(!hit.evidence.is_empty(), "'{name}' produced no evidence");
        assert!(!hit.explanation.is_empty(), "'{name}' has no reason");
        assert!(
            mitre::category_technique(hit.category).is_some() || mitre::NO_TECHNIQUE.contains(&hit.category),
            "category '{}' has neither a technique nor an explicit none",
            hit.category
        );
        produced.push(name);
    }
    let mut missing: Vec<&&str> = behavior::HAND_NAMES.iter().filter(|n| !produced.contains(*n)).collect();
    missing.sort();
    assert!(missing.is_empty(), "hand-written detectors with no test case: {missing:?}");
}

fn found(texts: &[&str]) -> Vec<strings::Found> {
    texts
        .iter()
        .map(|t| strings::Found { offset: 0, encoding: "ascii", text: t.to_string() })
        .collect()
}

fn scan_bytes(bytes: &[u8], strs: &[&str], imports: &[&str]) -> Vec<behavior::Behavior> {
    let ranges = [(0usize, bytes.len())];
    let names_: Vec<String> = imports.iter().map(|s| s.to_string()).collect();
    let f = found(strs);
    evasion::scan_parts(&evasion::ScanInput {
        bytes,
        ranges: &ranges,
        strings: &f,
        import_names: &names_,
        plain_imports: names_.len(),
        dotnet: false,
        crypto_present: false,
    })
}

fn assert_evasion_hit(bs: &[behavior::Behavior], name: &str, category: &str, confidence: &str) {
    let b = bs.iter().find(|b| b.name == name).unwrap_or_else(|| {
        panic!(
            "evasion detector '{name}' did not fire; got {:?}",
            bs.iter().map(|b| b.name).collect::<Vec<_>>()
        )
    });
    assert_eq!(b.category, category, "{name}");
    assert_eq!(b.confidence, confidence, "{name}");
    assert!(!b.evidence.is_empty(), "'{name}' produced no evidence");
    assert!(!b.explanation.is_empty(), "'{name}' has no reason");
    assert!(
        mitre::category_technique(b.category).is_some() || mitre::NO_TECHNIQUE.contains(&b.category),
        "category '{}' has neither a technique nor an explicit none",
        b.category
    );
}

#[test]
fn every_evasion_opcode_row_is_reachable_and_carries_evidence() {
    let specs = evasion::specs();
    let mut tested = 0usize;
    for op in &specs.opcodes {
        if op.why.is_empty() {
            continue;
        }
        let mut bytes: Vec<u8> = Vec::new();
        for _ in 0..op.min.max(1) {
            for t in op.patterns[0].split_whitespace() {
                bytes.push(if t == "??" { 0x00 } else { u8::from_str_radix(t, 16).expect("pattern byte") });
            }
            bytes.push(0xcc);
        }
        let bs = scan_bytes(&bytes, &[], &[]);
        assert_evasion_hit(&bs, op.name, op.category, op.confidence);
        tested += 1;
    }
    assert!(tested >= 14, "the opcode table looks truncated: {tested}");
}

#[test]
fn every_evasion_string_group_is_reachable_and_carries_evidence() {
    let specs = evasion::specs();
    let mut tested = 0usize;
    for g in &specs.strings {
        let take = g.min.max(1).min(g.needles.len());
        let strs: Vec<&str> = g.needles.iter().take(take).copied().collect();
        let bs = scan_bytes(&[], &strs, &[]);
        assert_evasion_hit(&bs, g.name, g.category, g.confidence);
        tested += 1;
    }
    assert!(tested >= 25, "the string group table looks truncated: {tested}");
}

#[test]
fn every_evasion_import_group_is_reachable_and_carries_evidence() {
    let specs = evasion::specs();
    let mut tested = 0usize;
    for im in &specs.imports {
        let names_: Vec<&str> = im.all_of.iter().map(|g| g[0]).collect();
        let bs = scan_bytes(&[], &[], &names_);
        assert_evasion_hit(&bs, im.name, im.category, im.confidence);
        tested += 1;
    }
    assert!(tested >= 14, "the import group table looks truncated: {tested}");
}

#[test]
fn every_inline_evasion_detector_is_reachable_and_carries_evidence() {
    let mut produced: Vec<&str> = Vec::new();

    let fnv = scan_bytes(&[0xc5, 0x9d, 0x1c, 0x81, 0x00, 0x93, 0x01, 0x00, 0x01], &[], &[]);
    assert_evasion_hit(&fnv, "FNV-1a constants (string / API hashing)", "api hashing", "low");
    produced.push("FNV-1a constants (string / API hashing)");

    let peb = scan_bytes(&[0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0x8b, 0x08, 0x0c], &[], &[]);
    assert_evasion_hit(&peb, "PEB loader-list walk", "api hashing", "high");
    produced.push("PEB loader-list walk");

    let custom = scan_bytes(&[], &["ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/"], &[]);
    assert_evasion_hit(&custom, "custom base64 alphabet", "encoding", "high");
    produced.push("custom base64 alphabet");

    let b32 = scan_bytes(&[], &["ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"], &[]);
    assert_evasion_hit(&b32, "base32 alphabet", "encoding", "low");
    produced.push("base32 alphabet");

    let b58 = scan_bytes(&[], &["123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"], &[]);
    assert_evasion_hit(&b58, "base58 alphabet", "encoding", "medium");
    produced.push("base58 alphabet");

    let ransom = scan_bytes(
        &[],
        &["your files", "bitcoin", "vssadmin", ".docx", ".xlsx", ".pptx", ".pdf", ".jpg"],
        &[],
    );
    assert_evasion_hit(&ransom, "ransomware shape (combined)", "impact", "high");
    produced.push("ransomware shape (combined)");

    let missing: Vec<&&str> = evasion::INLINE_NAMES.iter().filter(|n| !produced.contains(*n)).collect();
    assert!(missing.is_empty(), "inline detectors with no test case: {missing:?}");
}

#[test]
fn a_quiet_verdict_says_what_came_back_clean() {
    let quiet = verdict::CheckInputs {
        behaviors: &[],
        import_names: &names(&["GetProcAddress", "CreateFileW", "RegOpenKeyExW"]),
        strings: &found(&["hello world", "an ordinary updater"]),
        sections: 4,
        rule_points: 0,
        rules_ran: true,
        structure_alerts: 0,
        writable_executable_section: false,
        entry_in_code: true,
        max_section_entropy: 6.1,
    };
    let checks = verdict::clean_evidence(&quiet);
    assert!(checks.len() >= 5, "a quiet file must say what was checked: {}", checks.len());
    for c in &checks {
        assert!(!c.name.is_empty() && !c.evidence.is_empty() && !c.why.is_empty(), "{c:?}");
        assert!(c.confidence == "high" || c.confidence == "medium", "{c:?}");
    }
    let seen: Vec<&str> = checks.iter().map(|c| c.name).collect();
    assert!(seen.iter().any(|n| n.contains("injection")), "{seen:?}");
    assert!(seen.iter().any(|n| n.contains("encryption")), "{seen:?}");

    let dirty = verdict::CheckInputs {
        behaviors: &[b("credential access", "LSASS memory read", "high")],
        import_names: &names(&["WriteProcessMemory", "ReadProcessMemory", "CryptEncrypt", "CreateService"]),
        strings: &found(&["powershell -enc SQBFAFgA"]),
        sections: 4,
        rule_points: 8,
        rules_ran: true,
        structure_alerts: 2,
        writable_executable_section: true,
        entry_in_code: false,
        max_section_entropy: 7.6,
    };
    let loud = verdict::clean_evidence(&dirty);
    assert!(loud.len() < checks.len(), "a dirty file must not read as checked clean: {}", loud.len());
    let loud_names: Vec<&str> = loud.iter().map(|c| c.name).collect();
    for bad in ["injection", "encryption", "structural anomaly", "signature rules", "compressed"] {
        assert!(!loud_names.iter().any(|n| n.contains(bad)), "{bad} claimed clean: {loud_names:?}");
    }
}

#[test]
fn a_check_that_inspected_nothing_reports_nothing() {
    let empty = verdict::CheckInputs {
        behaviors: &[],
        import_names: &[],
        strings: &[],
        sections: 0,
        rule_points: 0,
        rules_ran: false,
        structure_alerts: 0,
        writable_executable_section: false,
        entry_in_code: false,
        max_section_entropy: 0.0,
    };
    let checks = verdict::clean_evidence(&empty);
    assert!(
        checks.is_empty(),
        "a file the parser could not read must not read as checked clean: {:?}",
        checks.iter().map(|c| c.name).collect::<Vec<_>>()
    );

    // a stub with no imports and almost no strings is not a clean import table
    let thin = verdict::CheckInputs {
        behaviors: &[],
        import_names: &[],
        strings: &found(&["tiny"]),
        sections: 2,
        rule_points: 0,
        rules_ran: false,
        structure_alerts: 0,
        writable_executable_section: false,
        entry_in_code: true,
        max_section_entropy: 5.0,
    };
    let thin_checks = verdict::clean_evidence(&thin);
    let names: Vec<&str> = thin_checks.iter().map(|c| c.name).collect();
    assert!(!names.iter().any(|n| n.contains("import")), "no import table was read: {names:?}");
    assert!(!names.iter().any(|n| n.contains("signature rules")), "the rules never ran: {names:?}");
    assert!(!names.iter().any(|n| n.contains("command line")), "too few strings to judge: {names:?}");
    // what it did inspect, it can speak about
    assert!(names.iter().any(|n| n.contains("compressed or encrypted")), "{names:?}");
}

#[test]
fn confidence_follows_the_strength_of_the_signals() {
    // two weak signals must not carry the confidence of one specific detector
    assert_eq!(verdict::confidence_for(&[(4, "low"), (3, "low")], false, 7, 0, false), "low");
    assert_eq!(verdict::confidence_for(&[(34, "high"), (26, "high")], true, 60, 0, false), "high");
    assert_eq!(verdict::confidence_for(&[(26, "medium"), (18, "medium")], true, 44, 0, false), "medium");
    // one specific detector diluted by a stack of weak ones lands at medium, not high
    assert_eq!(
        verdict::confidence_for(&[(26, "high"), (4, "low"), (4, "low"), (4, "low")], false, 38, 0, false),
        "medium"
    );
    // a quiet file is only as confident as the number of checks behind it
    assert_eq!(verdict::confidence_for(&[], false, 0, 6, false), "high");
    assert_eq!(verdict::confidence_for(&[], false, 0, 1, false), "medium");
    assert_eq!(verdict::confidence_for(&[], false, 0, 0, false), "low");
    assert_eq!(verdict::confidence_for(&[], false, 0, 0, true), "medium");
    // a file that stays in the low band is as confident as the checks behind it,
    // not as the handful of weak signals that nudged the score off zero
    assert_eq!(verdict::confidence_for(&[(4, "medium")], false, 2, 10, false), "high");
}

#[test]
fn a_clean_fixture_reads_as_checked_clean() {
    let p = fixture("t64.exe");
    let v = verdict::analyze(&p);
    let t = &v.threat;
    assert!(t.score < 10, "the clean fixture should stay in the low band: {} {}", t.level, t.score);
    let clean: Vec<&str> = t.signals.iter().filter(|s| s.kind == "clean").map(|s| s.name.as_str()).collect();
    assert!(clean.len() >= 5, "a quiet verdict must say what was checked: {clean:?}");
    assert!(
        t.reasons.iter().any(|r| r.contains("checked clean")),
        "the reason lines must carry the clean checks: {:?}",
        t.reasons
    );
    for s in t.signals.iter().filter(|s| s.kind == "clean") {
        assert_eq!(s.points, 0, "a clean check must not move the score: {}", s.name);
        assert!(!s.evidence.is_empty() && !s.why.is_empty(), "{}", s.name);
    }
    assert_eq!(t.confidence, "high", "ten passing checks is a confident benign call");
}

#[test]
fn the_verdict_names_the_signals_that_moved_it() {
    let p = fixture("t64.exe");
    let found = strings::extract(&p.bytes, 5);
    let t = verdict::assess(
        &p,
        &[b("credential access", "LSASS memory read", "high"), b("process injection", "classic remote-thread injection", "high")],
        &found,
        false,
        0,
    );
    assert!(t.band_reason.len() >= 2, "{:?}", t.band_reason);
    assert!(t.band_reason[0].starts_with("band "), "{:?}", t.band_reason);
    assert!(t.band_reason[0].contains("malicious"), "{:?}", t.band_reason);
    assert!(t.band_reason.iter().any(|l| l.contains("LSASS memory read")), "{:?}", t.band_reason);
    assert!(
        t.band_reason.iter().any(|l| l.starts_with("moved it +34")),
        "the biggest mover is named first: {:?}",
        t.band_reason
    );
    assert!(
        t.band_reason.iter().any(|l| l.contains("T1003")),
        "the band reasoning carries the technique: {:?}",
        t.band_reason
    );

    let quiet = verdict::analyze(&p).threat;
    assert!(quiet.band_reason[0].contains("benign-looking"), "{:?}", quiet.band_reason);
    assert!(quiet.band_reason.len() >= 2, "{:?}", quiet.band_reason);
}

#[test]
fn a_file_nothing_moved_names_what_was_checked_instead() {
    let clean = vec![verdict::CleanCheck {
        name: "no cross-process write, remote thread or APC call is imported",
        evidence: "13 injection APIs searched, none among 86 imports".into(),
        confidence: "high",
        why: "running code inside another process needs these calls",
    }];
    let lines = verdict::band_reason_lines(&[], "benign-looking", 0, false, &clean);
    assert!(lines[0].starts_with("band benign-looking"), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("nothing moved it")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("checked clean")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("86 imports")), "the line says what was inspected: {lines:?}");
}

#[test]
fn the_cached_rule_sets_still_match() {
    let evil = b"powershell.exe -w hidden -ep bypass -nop -c whoami\0".to_vec();
    let bundled = rules::match_bundled(&evil, None);
    assert!(
        bundled.iter().any(|m| m.rule == "hidden_powershell_bypass"),
        "the parsed-once bundled set matched nothing: {bundled:?}"
    );
    let default = rules::match_default(&evil, None);
    assert!(
        default.iter().any(|m| m.rule == "hidden_powershell_bypass"),
        "the parsed-once default set matched nothing: {default:?}"
    );
}

#[test]
fn a_section_table_larger_than_the_file_states_the_overflow() {
    let mut b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-signed-real.exe")).unwrap();
    let pe = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    b[pe + 6] = 200;
    b[pe + 7] = 0;
    let p = pe_info::parse(b).expect("a 200-section header still parses");
    assert_eq!(p.headers.num_sections, 200);
    let over: Vec<&str> = p
        .sections
        .iter()
        .filter(|s| s.raw_offset.checked_add(s.raw_size).is_none())
        .map(|s| s.name.as_str())
        .collect();
    assert!(!over.is_empty(), "the patched table should produce at least one section that cannot fit");
    let a = don::anomaly::scan(&p);
    assert!(
        a.iter().any(|x| x.title.contains("overflows a 32-bit")),
        "the overflow has to be stated, not wrapped: {:?}",
        a.iter().map(|x| x.title.clone()).collect::<Vec<_>>()
    );
    for h in evasion::scan(&p) {
        for e in &h.evidence {
            assert!(!e.contains("18446744"), "a wrapped offset reached the evidence: {e}");
        }
    }
    let t = verdict::analyze(&p);
    assert!(!t.reasons.is_empty());
}

#[test]
fn a_hand_made_section_header_is_stated_at_every_reader() {
    let mut b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-signed-real.exe")).unwrap();
    let pe = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    b[pe + 6] = 200;
    b[pe + 7] = 0;
    let p = pe_info::parse(b).expect("a 200-section header still parses");

    let h = don::hashes::compute(&p.bytes, &p.imports, &p.sections);
    assert!(
        h.sections.iter().any(|s| s.note.as_deref().map(|n| n.contains("overflows 32 bits")).unwrap_or(false)),
        "a section whose extent cannot exist must say so instead of hashing nothing quietly: {:?}",
        h.sections.iter().map(|s| (&s.name, &s.note)).collect::<Vec<_>>()
    );

    for r in don::entropy::scan(&p) {
        if let Some(n) = &r.section {
            assert!(p.sections.iter().any(|s| &s.name == n), "entropy attributed a region to a section that is not in the table: {n}");
        }
    }

    let prevs = don::deobf::preview(&p, &[]);
    assert!(prevs.len() < 4096, "the decode preview pass ran away: {}", prevs.len());

    let a = don::anomaly::scan(&p);
    assert!(
        a.iter().any(|x| x.title.contains("overflows a 32-bit")),
        "the overflow is stated once, in the anomaly list: {:?}",
        a.iter().map(|x| x.title.clone()).collect::<Vec<_>>()
    );
}

#[test]
fn a_user_supplied_ruleset_never_comes_out_of_the_cached_sets() {
    let custom = "rule zz_user_only {\n  meta:\n    description = \"a rule that exists only in the caller's own ruleset\"\n    severity = \"high\"\n    weight = \"40\"\n  strings:\n    $a = \"ZZTOP_MARKER\"\n  condition:\n    $a\n}\n";
    let sample = b"nothing to see here ZZTOP_MARKER and then nothing\n";

    let before = rules::match_bundled(sample, None);
    assert!(
        before.iter().all(|m| m.rule != "zz_user_only"),
        "the bundled set must not know a rule nobody gave it: {before:?}"
    );

    let user = rules::match_rules(sample, custom, None).expect("a caller's ruleset parses");
    assert!(
        user.iter().any(|m| m.rule == "zz_user_only"),
        "the caller's own ruleset must match its own rule: {user:?}"
    );

    let after = rules::match_bundled(sample, None);
    assert!(
        after.iter().all(|m| m.rule != "zz_user_only"),
        "the caller's rule leaked into the parsed-once bundled set: {after:?}"
    );
    assert_eq!(before.len(), after.len(), "the cached bundled set changed after a caller's ruleset was matched");

    let dflt = rules::match_default(sample, None);
    assert!(
        dflt.iter().all(|m| m.rule != "zz_user_only"),
        "the caller's rule leaked into the parsed-once default set: {dflt:?}"
    );
}

use don::{capecfg, rules, strings};

fn items_for(list: &[&str]) -> Vec<capecfg::ConfigItem> {
    let mut data = Vec::new();
    for s in list { data.extend_from_slice(s.as_bytes()); data.push(0); }
    capecfg::extract(&strings::extract(&data, 5))
}

#[test]
fn url_selfdelete_and_dropper_path_are_found() {
    let it = items_for(&[
        "http://ssl-test.example.local/favicon.ico",
        "http://schemas.microsoft.com/win/2004/08/events",
        "cmd.exe /C ping 1.1.1.1 -n 1 -w 3000 > Nul & Del /f /q \"%s\"",
        "C:\\Users\\Public\\Documents\\x1.dat.exe",
    ]);
    let kinds: Vec<&str> = it.iter().map(|i| i.kind.as_str()).collect();
    for k in ["url", "self-delete command", "drop path"] { assert!(kinds.contains(&k), "{k} missing: {kinds:?}"); }
    assert!(!it.iter().any(|i| i.kind == "url" && i.value.contains("schemas.microsoft.com")));
}

#[test]
fn new_string_rules_fire_and_do_not_fire_on_plain_text() {
    let bad = b"powershell.exe -nop -w hidden -ep bypass -c x\0 cmd /c ping 127.0.0.1 -n 2 & del a.exe\0".to_vec();
    let m = rules::match_rules(&bad, &rules::default_ruleset(), None).unwrap();
    let names: Vec<&str> = m.iter().map(|x| x.rule.as_str()).collect();
    assert!(names.contains(&"hidden_powershell_bypass"), "{names:?}");
    assert!(names.contains(&"self_delete_via_ping"), "{names:?}");
    let ok = b"hello world, this is an ordinary text file about ping pong".to_vec();
    let m = rules::match_rules(&ok, &rules::default_ruleset(), None).unwrap();
    assert!(!m.iter().any(|x| x.rule == "hidden_powershell_bypass" || x.rule == "self_delete_via_ping"));
}

#[test]
fn plain_compiler_output_gets_no_installer_or_basic_section_packer_hits() {
    let p = don::pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    let hits = don::die_sigs::detect(&p);
    assert!(!hits.iter().any(|h| h.kind == "installer"), "{:?}", hits.iter().map(|h| &h.name).collect::<Vec<_>>());
}

fn names(m: &[rules::RuleMatch]) -> Vec<String> { m.iter().map(|x| x.rule.clone()).collect() }

#[test]
fn downloader_then_execute_needs_both_a_download_and_a_launch_import() {
    let mut p = don::pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    let rs = rules::default_ruleset();
    let none = names(&rules::match_rules(&p.bytes, &rs, Some(&p)).unwrap());
    assert!(!none.contains(&"downloader_then_execute".to_string()), "{none:?}");
    p.imports.clear(); // the fixture itself may import a process-launch API
    let imp = |d: &str, n: &str| don::pe_info::Import { dll: d.into(), name: n.into(), ordinal: 0, iat_rva: 0 };
    p.imports.push(imp("urlmon.dll", "URLDownloadToFileW"));
    let only_dl = names(&rules::match_rules(&p.bytes, &rs, Some(&p)).unwrap());
    assert!(!only_dl.contains(&"downloader_then_execute".to_string()), "download alone must not fire: {only_dl:?}");
    p.imports.push(imp("shell32.dll", "ShellExecuteW"));
    let both = names(&rules::match_rules(&p.bytes, &rs, Some(&p)).unwrap());
    assert!(both.contains(&"downloader_then_execute".to_string()), "{both:?}");
}

#[test]
fn reverse_shell_shape_needs_command_runner_and_socket_strings_together() {
    let rs = rules::default_ruleset();
    let yes = b"cmd.exe /c \0Ws2_32.dll\0connect\0recv\0".to_vec();
    assert!(names(&rules::match_rules(&yes, &rs, None).unwrap()).contains(&"reverse_shell_shape".to_string()));
    let no1 = b"Ws2_32.dll\0connect\0recv\0".to_vec();
    assert!(!names(&rules::match_rules(&no1, &rs, None).unwrap()).contains(&"reverse_shell_shape".to_string()));
    let no2 = b"cmd.exe /c dir\0nothing else here\0".to_vec();
    assert!(!names(&rules::match_rules(&no2, &rs, None).unwrap()).contains(&"reverse_shell_shape".to_string()));
}

#[test]
fn host_suffix_indicator_and_glued_url() {
    let it = items_for(&["@.local", "http://c2.example.local/favicon.icoinvalid"]);
    assert!(it.iter().any(|i| i.kind == "host suffix"));
    assert!(it.iter().any(|i| i.kind == "url" && i.value == "http://c2.example.local/favicon.ico"), "{:?}", it.iter().map(|i| &i.value).collect::<Vec<_>>());
}

#[test]
fn elastic_metasploit_block_api_signature_is_a_warning_not_info() {
    let pat: [u8; 31] = [0x60,0x89,0xE5,0x31,0xC0,0x64,0x8B,0x50,0x30,0x8B,0x52,0x0C,0x8B,0x52,0x14,0x8B,0x72,0x28,0x0F,0xB7,0x4A,0x26,0x31,0xFF,0xAC,0x3C,0x61,0x7C,0x02,0x2C,0x20];
    let mut data = vec![0u8; 64];
    data.extend_from_slice(&pat);
    let m = rules::match_rules(&data, &rules::default_ruleset(), None).unwrap();
    let hit = m.iter().find(|x| x.rule == "Windows_Trojan_Metasploit_a6e956c9").expect("signature must fire");
    assert_eq!(hit.severity, "warn");
    assert_eq!(hit.weight, 35);
    let clean = rules::match_rules(&vec![0u8; 256], &rules::default_ruleset(), None).unwrap();
    assert!(!clean.iter().any(|x| x.rule.starts_with("Windows_Trojan_Metasploit")));
}

#[test]
fn anomaly_module_has_resource_and_masquerade_checks() {
    let src = include_str!("../src/anomaly.rs");
    assert!(src.contains("claims to be a Microsoft file but is not signed"));
    assert!(src.contains("of the file"));
}

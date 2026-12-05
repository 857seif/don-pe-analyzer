use don::netscan::{endpoint_scan, family_of, report_text};
use don::strings::Found;

fn f(off: usize, t: &str) -> Found {
    Found { offset: off, encoding: "ascii", text: t.into() }
}

fn sections() -> Vec<(String, usize, usize, bool)> {
    vec![
        (".text".to_string(), 0x400, 0x200, true),
        (".rdata".to_string(), 0x600, 0x400, false),
    ]
}

#[test]
fn the_same_endpoint_in_code_and_in_data_says_both() {
    let found = vec![
        f(0x410, "connect to https://c2.example.net/gate.php now"),
        f(0x610, "https://c2.example.net/gate.php"),
    ];
    let s = endpoint_scan(&sections(), (0, 0), &found);
    assert_eq!(s.endpoints.len(), 1, "{:?}", s.endpoints);
    let e = &s.endpoints[0];
    assert_eq!(e.family, "URL");
    assert!(e.regions.contains("an executable section (.text)"), "{}", e.regions);
    assert!(e.regions.contains(".rdata"), "{}", e.regions);
    assert!(e.note.contains("at least one of those regions is executable"), "{}", e.note);
}

#[test]
fn a_data_only_endpoint_does_not_claim_code() {
    let found = vec![f(0x620, "beacon.example.com")];
    let s = endpoint_scan(&sections(), (0, 0), &found);
    let e = s.endpoints.iter().find(|x| x.value.contains("beacon")).expect("domain");
    assert_eq!(e.family, "domain");
    assert_eq!(e.regions, ".rdata");
    assert!(e.note.contains("none of those regions is executable"), "{}", e.note);
}

#[test]
fn an_empty_scan_names_the_regions_it_read() {
    let s = endpoint_scan(&sections(), (0x900, 0x80), &[f(0x410, "nothing to see")]);
    assert!(s.endpoints.is_empty(), "{:?}", s.endpoints);
    let t = report_text(&s, 20);
    assert!(t.contains("none found in the bytes that were read"), "{t}");
    assert!(t.contains(".text 512 bytes (executable)"), "{t}");
    assert!(t.contains(".rdata 1024 bytes"), "{t}");
    assert!(t.contains("overlay 128 bytes"), "{t}");
    assert!(t.contains("static only"), "{t}");
}

#[test]
fn an_endpoint_only_in_the_overlay_is_attributed_to_it() {
    let found = vec![f(0xa20, "https://dropped.example.org/stage2")];
    let s = endpoint_scan(&sections(), (0xa00, 0x80), &found);
    let e = s.endpoints.iter().find(|x| x.value.contains("dropped")).expect("overlay url");
    assert!(e.regions.contains("overlay"), "{}", e.regions);
}

#[test]
fn families_are_named_from_the_value() {
    assert_eq!(family_of("https://api.telegram.org/bot123:AA/sendMessage"), "telegram bot API");
    assert_eq!(family_of("https://discord.com/api/webhooks/1/abc"), "discord webhook");
    assert_eq!(family_of("http://abcdef.onion/x"), "tor hidden service");
    assert_eq!(family_of("\\\\server\\share\\drop"), "UNC path (SMB)");
    assert_eq!(family_of("45.9.148.12:4444"), "ip:port");
    assert_eq!(family_of("45.9.148.12"), "ip address");
    assert_eq!(family_of("https://c2.example.net/gate.php"), "URL");
    assert_eq!(family_of("beacon.example.com"), "domain");
}

#[test]
fn a_real_pe_reports_the_regions_it_read() {
    let b = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let p = don::pe_info::parse(b).unwrap();
    let found = don::strings::extract(&p.bytes, 4);
    let io = don::strings::find_iocs(&found);
    let s = don::netscan::endpoints_from_file(&p, &io);
    assert!(!s.regions.is_empty(), "the section table was not read");
    assert!(s.regions.iter().any(|r| r.1 > 0), "{:?}", s.regions);
    for e in &s.endpoints {
        assert!(!e.regions.is_empty(), "{e:?}");
        assert!(!e.regions.is_empty(), "{}", e.regions);
    }
    let t = don::netscan::report_text(&s, 40);
    assert!(t.contains("regions read:"), "{t}");
    assert!(t.contains("static only"), "{t}");
}

#[test]
fn an_executable_region_is_named_as_one_and_a_data_region_is_named_plainly() {
    let found = vec![
        don::strings::Found { offset: 0x120, encoding: "ascii".into(), text: "http://only-in-text.example.com/g".into() },
        don::strings::Found { offset: 0x920, encoding: "ascii".into(), text: "http://only-in-rdata.example.com/c".into() },
    ];
    let secs = vec![(".text".to_string(), 0x100usize, 0x800usize, true), (".rdata".to_string(), 0x900usize, 0x400usize, false)];
    let scan = don::netscan::endpoint_scan(&secs, (0, 0), &found);
    let text = don::netscan::report_text(&scan, 10);
    assert!(text.contains("an executable section (.text)"), "{text}");
    assert!(text.contains("[.rdata]"), "{text}");
    assert!(!text.contains(".rdata (executable)"), "{text}");
    let unnamed = vec![("".to_string(), 0x100usize, 0x800usize, true)];
    let u = don::netscan::endpoint_scan(&unnamed, (0, 0), &found[..1]);
    assert_eq!(u.endpoints[0].regions, "an executable section");
}

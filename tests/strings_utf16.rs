use don::strings::{find_iocs, Found};

fn f(off: usize, enc: &'static str, t: &str) -> Found {
    Found { offset: off, encoding: enc, text: t.into() }
}

#[test]
fn a_url_in_both_encodings_is_listed_once_and_keeps_the_ascii_form() {
    let v = vec![
        f(10, "ascii", "https://c2.example.net/gate.php?id=1"),
        f(200, "utf16le", "https://c2.example.net/gate.php?id=1"),
    ];
    let io = find_iocs(&v);
    assert_eq!(io.urls.len(), 1, "{:?}", io.urls);
    assert_eq!(io.urls[0], "https://c2.example.net/gate.php?id=1", "the value stays clean");
    assert_eq!(don::strings::encoding_label(&io, &io.urls[0]), " (ascii+utf16le)");
}

#[test]
fn a_url_only_in_utf16_is_labelled() {
    let v = vec![f(300, "utf16le", "https://hidden.example.org/panel")];
    let io = find_iocs(&v);
    assert_eq!(io.urls.len(), 1, "{:?}", io.urls);
    assert_eq!(io.urls[0], "https://hidden.example.org/panel");
    assert_eq!(don::strings::encoding_label(&io, &io.urls[0]), " (utf16le)");
}

#[test]
fn domains_and_mailboxes_follow_the_same_rule() {
    let v = vec![
        f(1, "ascii", "beacon.example.com"),
        f(2, "utf16le", "beacon.example.com"),
        f(3, "utf16le", "ops@hidden.example.org"),
    ];
    let io = find_iocs(&v);
    assert_eq!(io.domains.iter().filter(|d| d.starts_with("beacon.example.com")).count(), 1, "{:?}", io.domains);
    let mail = io.emails.iter().find(|e| e.contains("ops@")).expect("mail");
    assert_eq!(don::strings::encoding_label(&io, mail), " (utf16le)");
}

#[test]
fn the_label_is_produced_where_the_line_is_rendered() {
    let mut d = Vec::new();
    for c in "https://only16.example.org/panel".bytes() {
        d.push(c);
        d.push(0);
    }
    let found = don::strings::extract(&d, 4);
    let io = find_iocs(&found);
    assert_eq!(io.urls, vec!["https://only16.example.org/panel"]);
    let secs = vec![(".text".to_string(), 0usize, 0x1000usize, false)];
    let scan = don::netscan::endpoint_scan(&secs, (0, 0), &found);
    assert_eq!(scan.endpoints[0].value, "https://only16.example.org/panel");
    assert_eq!(scan.endpoints[0].encoding, "utf16le");
    let text = don::netscan::report_text(&scan, 10);
    assert!(text.contains("https://only16.example.org/panel"), "{text}");
    assert!(text.contains("[.text] (utf16le)"), "{text}");
}

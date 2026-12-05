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
    assert_eq!(io.urls[0], "https://c2.example.net/gate.php?id=1 (ascii, utf16le)");
}

#[test]
fn a_url_only_in_utf16_is_labelled() {
    let v = vec![f(300, "utf16le", "https://hidden.example.org/panel")];
    let io = find_iocs(&v);
    assert_eq!(io.urls.len(), 1, "{:?}", io.urls);
    assert!(io.urls[0].starts_with("https://hidden.example.org/panel"), "{:?}", io.urls);
    assert!(io.urls[0].ends_with(" (utf16le)"), "{:?}", io.urls);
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
    assert!(io.emails.iter().any(|e| e.ends_with(" (utf16le)")), "{:?}", io.emails);
}

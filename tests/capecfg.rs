use don::{capecfg, strings};

#[test]
fn extracts_generic_config_indicators_and_decodes_base64() {
    let mut data = Vec::new();
    for s in [
        "Global\\XyzMutex_7731",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "https://discord.com/api/webhooks/123/abc",
        "203.0.113.7:4444",
        "powershell -nop -w hidden -enc AAAA",
        "vssadmin delete shadows /all",
        "aHR0cDovL2V2aWwuZXhhbXBsZS9wYXkuZXhlIC1vdXQgYy5leGU=",
        "just some plain text here",
    ] {
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    let items = capecfg::extract(&strings::extract(&data, 5));
    let kinds: Vec<&str> = items.iter().map(|i| i.kind.as_str()).collect();
    for k in ["mutex / named object", "persistence key", "user agent", "remote endpoint", "ip:port", "script launch line", "recovery-inhibit command", "base64 text"] {
        assert!(kinds.contains(&k), "missing {k}: {kinds:?}");
    }
    assert!(items.iter().any(|i| i.value.contains("evil.example/pay.exe")));
    assert!(!items.iter().any(|i| i.value.contains("plain text")));
}

#[test]
fn clean_fixture_has_no_loud_findings() {
    let b = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let items = capecfg::extract(&strings::extract(&b, 5));
    assert!(!items.iter().any(|i| i.kind == "wallet-like string" || i.kind == "remote endpoint"), "{items:?}");
}

// The GUI shows unknown non-PE files as a triage report card; this parses the
// formatted triage text into that card's data.
#[test]
fn triage_text_becomes_a_report() {
    let png = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let mut poly = png.clone();
    poly.extend_from_slice(b"PK\x03\x04fake-zip-bytes");
    let t = don::triage::triage(&poly);
    let rep = don::triage::to_report(&t);
    assert!(!rep.file_kind.is_empty(), "no file kind parsed from: {t}");
    // an unknown blob with an embedded PE: kind + score + the embedded-program reason
    let mut blob = vec![7u8; 3000];
    blob.extend_from_slice(&png);
    let t2 = don::triage::triage(&blob);
    let rep2 = don::triage::to_report(&t2);
    assert!(rep2.score > 0, "score not parsed from: {t2}");
    assert!(rep2.findings.iter().any(|f| f.severity == "high" && f.value.contains("embedded")), "embedded finding missing: {t2}");
    assert!(rep2.findings.iter().all(|f| f.kind == "triage"));
}

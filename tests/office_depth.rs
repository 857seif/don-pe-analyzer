fn scan(name: &str) -> don::script_scan::ScriptReport {
    don::office_scan::scan(&std::fs::read(format!("tests/fixtures/{name}")).unwrap())
}

#[test]
fn a_macro_document_names_its_macros() {
    let r = scan("office-macro.docm");
    let kinds: Vec<&str> = r.findings.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.contains(&"VBA macros present"), "{kinds:?}");
    assert!(!kinds.contains(&"no macros, no embedded objects"), "{kinds:?}");
}

#[test]
fn a_clean_document_says_so_plainly() {
    let r = scan("office-clean.docx");
    let quiet = r.findings.iter().find(|f| f.kind == "no macros, no embedded objects").expect("the quiet line");
    assert!(quiet.note.contains("nothing in this file runs code on open"), "{}", quiet.note);
    assert!(!r.findings.iter().any(|f| f.kind == "VBA macros present"));
}

#[test]
fn the_equation_object_is_called_out() {
    let r = scan("office-equation.rtf");
    let kinds: Vec<&str> = r.findings.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.iter().any(|k| k.contains("Equation")), "{kinds:?}");
    assert!(!kinds.contains(&"no macros, no embedded objects"), "{kinds:?}");
}

#[test]
fn an_encrypted_workbook_says_it_could_not_be_read() {
    let mut b = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    b.extend(std::iter::repeat_n(0u8, 512));
    for name in ["EncryptionInfo", "EncryptedPackage"] {
        for c in name.encode_utf16() {
            b.extend_from_slice(&c.to_le_bytes());
        }
    }
    b.extend(std::iter::repeat_n(0u8, 256));
    let r = don::office_scan::scan(&b);
    let kinds: Vec<&str> = r.findings.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.contains(&"encrypted document"), "{kinds:?}");
    assert!(!kinds.contains(&"no macros, no embedded objects"), "an unreadable file must not be called quiet: {kinds:?}");
}

#[test]
fn a_clean_document_scores_zero_and_still_says_it_is_clean() {
    let r = scan("office-clean.docx");
    assert_eq!(r.score, 0, "saying \"nothing here\" must cost nothing: {:?}", r.findings);
    assert!(r.findings.iter().any(|f| f.kind == "no macros, no embedded objects"), "{:?}", r.findings.iter().map(|f| &f.kind).collect::<Vec<_>>());
    assert!(!r.findings.iter().any(|f| f.kind == "unclassified finding"), "{:?}", r.findings.iter().map(|f| &f.kind).collect::<Vec<_>>());
}

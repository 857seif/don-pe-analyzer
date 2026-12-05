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

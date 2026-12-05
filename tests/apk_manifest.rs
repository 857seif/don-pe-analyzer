use don::apk_scan::Manifest;

#[test]
fn weak_manifest_settings_become_findings() {
    let m = Manifest {
        package: "com.example".into(),
        permissions: vec!["android.permission.INTERNET".into()],
        components: vec![("activity".into(), ".Main".into())],
        debuggable: true,
        allow_backup: true,
        cleartext: true,
        target_sdk: "26".into(),
        min_sdk: "21".into(),
        exported: 2,
    };
    let notes = don::apk_scan::manifest_notes(&m);
    let kinds: Vec<&str> = notes.iter().map(|n| n.1).collect();
    assert!(kinds.contains(&"debuggable"), "{kinds:?}");
    assert!(kinds.contains(&"backup allowed"), "{kinds:?}");
    assert!(kinds.contains(&"cleartext traffic"), "{kinds:?}");
    assert!(kinds.contains(&"old target SDK"), "{kinds:?}");
    assert!(kinds.contains(&"exported components"), "{kinds:?}");
    let sev: Vec<&str> = notes.iter().filter(|n| n.1 == "cleartext traffic").map(|n| n.0).collect();
    assert_eq!(sev, vec!["warn"]);
    let exp = notes.iter().find(|n| n.1 == "exported components").unwrap();
    assert_eq!(exp.2, "2");
}

#[test]
fn a_modern_manifest_stays_quiet() {
    let m = Manifest { package: "com.example".into(), target_sdk: "34".into(), min_sdk: "24".into(), ..Default::default() };
    assert!(don::apk_scan::manifest_notes(&m).is_empty());
}

#[test]
fn the_sample_apk_is_still_read() {
    let b = std::fs::read("tests/fixtures/android-sample.apk").unwrap();
    let r = don::apk_scan::scan(&b);
    assert!(r.file_kind.contains("APK"), "{}", r.file_kind);
    assert!(!r.findings.is_empty());
}

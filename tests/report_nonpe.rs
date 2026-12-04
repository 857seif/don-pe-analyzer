use std::process::Command;

#[test]
fn script_and_office_files_get_reports() {
    let d = std::env::temp_dir().join(format!("rnp{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    for (f, needle) in [("lookalike-dl.ps1", "Invoke-WebRequest"), ("office-macro.docm", "findings")] {
        let md = d.join(format!("{f}.md"));
        let html = d.join(format!("{f}.html"));
        let o = Command::new(env!("CARGO_BIN_EXE_don"))
            .arg(format!("tests/fixtures/{f}"))
            .args(["report", "--md", md.to_str().unwrap(), "--html", html.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(o.status.success());
        let t = std::fs::read_to_string(&md).unwrap();
        assert!(t.contains("SHA-256") && t.contains(needle), "{t}");
        assert!(std::fs::read_to_string(&html).unwrap().contains("<html"));
    }
}

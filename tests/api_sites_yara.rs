//! v25: API call sites + yara-export.
use don::{apis, pe_info, xrefs};

#[test]
fn api_call_sites_resolve() {
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    let hits = apis::scan(&p.imports, &p.delay_imports);
    let r = xrefs::build(&p, 2000);
    let sites = xrefs::api_call_sites(&r, &hits);
    let gp = sites.iter().find(|(n, _)| n.ends_with("!GetProcAddress"));
    assert!(gp.is_some(), "GetProcAddress sites expected: {sites:?}");
    let (_, v) = gp.unwrap();
    assert!(!v.is_empty());
    assert!(v.iter().all(|&a| a >= 0x140000000), "sites are VAs");
}

#[test]
fn yara_export_shape() {
    let p = pe_info::parse(std::fs::read("tests/fixtures/t64.exe").unwrap()).unwrap();
    let rule = don_yara(&p, "tests/fixtures/t64.exe");
    assert!(rule.contains("rule don_t64 {"));
    assert!(rule.contains("sha256 = \"81a618f21cb87db9076134e70388b6e9cb7c2106739011b6a51772d22cae06b7\""));
    assert!(rule.contains("condition:"));
    assert!(!rule.contains("(also matches"), "annotation text must not leak into a rule string");
    assert!(rule.contains("AUTO-GENERATED"));
}

// main.rs owns yara_export as a bin-private fn; mirror the call through the CLI path is
// not available from tests, so this test calls the same building blocks directly.
fn don_yara(p: &pe_info::Parsed, path: &str) -> String {
    // The function lives in the binary; for test purposes we re-run the CLI.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_don"))
        .arg(path)
        .arg("yara-export")
        .output()
        .expect("run don");
    String::from_utf8(out.stdout).unwrap()
}

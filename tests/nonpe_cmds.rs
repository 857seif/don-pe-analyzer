use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into())
}

// Build a non-PE blob: filler bytes with a real PE image embedded in the middle.
fn blob_path() -> std::path::PathBuf {
    let pe = std::fs::read("tests/fixtures/t64.exe").unwrap();
    let mut blob: Vec<u8> = (0u32..512).map(|i| ((i * 37 + 11) % 251) as u8).collect();
    blob.extend_from_slice(&pe);
    blob.extend_from_slice(&[7u8; 64]);
    let p = std::env::temp_dir().join("don_nonpe_blob.dat");
    std::fs::write(&p, &blob).unwrap();
    p
}

#[test]
fn carve_finds_embedded_pe_in_non_pe_container() {
    let blob = blob_path();
    let (ok, out) = run(&[blob.to_str().unwrap(), "carve"]);
    assert!(ok, "carve failed on a non-PE container: {out}");
    assert!(out.contains("embedded payload"), "no payload reported: {out}");
    assert!(out.contains("PE image"), "embedded PE not recognised: {out}");
}

#[test]
fn byte_commands_work_on_non_pe_files() {
    let blob = blob_path();
    let path = blob.to_str().unwrap();
    let (ok, out) = run(&[path, "strings"]);
    assert!(ok && out.contains("DOS mode"), "strings broke on non-PE: {out}");
    let (ok, out) = run(&[path, "hashes"]);
    assert!(ok && out.contains("MD5") && out.contains("SHA256"), "hashes broke on non-PE: {out}");
    let (ok, _out) = run(&[path, "entropy"]);
    assert!(ok, "entropy broke on non-PE");
    let (ok, out) = run(&[path, "net"]);
    assert!(ok && out.contains("URLs"), "net broke on non-PE: {out}");
    // PE behaviour is unchanged: section names still attached to entropy regions
    let (ok, out) = run(&["tests/fixtures/t64-upx.exe", "entropy"]);
    assert!(ok && out.contains("UPX"), "PE entropy lost its section names: {out}");
}

#[test]
fn pe_only_command_on_non_pe_suggests_triage() {
    let blob = blob_path();
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args([blob.to_str().unwrap(), "sections"]).output().unwrap();
    assert!(!o.status.success(), "sections should fail on a non-PE");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("needs a Windows PE file"), "no friendly error: {err}");
    assert!(err.contains("triage"), "no triage suggestion: {err}");
}

#[test]
fn yara_export_works_on_non_pe() {
    let blob = blob_path();
    let out = run(&[blob.to_str().unwrap(), "yara-export"]);
    assert!(out.1.contains("rule don_"), "no rule generated: {}", out.1);
}

#[test]
fn version_flag_matches_beta() {
    // The flag has to report the version the crate is built as, not a label
    // from an older build.
    let out = run(&["--version"]);
    assert!(out.1.contains(env!("CARGO_PKG_VERSION")), "wrong version: {} (expected {})", out.1, env!("CARGO_PKG_VERSION"));
}

#[test]
fn rules_work_on_non_pe() {
    let blob = blob_path();
    let (ok, out) = run(&[blob.to_str().unwrap(), "rules"]);
    assert!(ok, "rules should succeed on a non-PE: {out}");
    assert!(!out.contains("not a valid PE file"), "parser error leaked: {out}");
    let (ok2, out2) = run(&[blob.to_str().unwrap(), "rules", "--json"]);
    assert!(ok2 && out2.contains("verdict"), "json verdict missing: {out2}");
}

#[test]
fn xstrings_and_similar_work_on_non_pe() {
    let blob = blob_path();
    let (ok, out) = run(&[blob.to_str().unwrap(), "xstrings"]);
    assert!(ok && !out.contains("not a valid PE file"), "xstrings failed on non-PE: {out}");
    let (ok2, out2) = run(&[blob.to_str().unwrap(), "similar", blob.to_str().unwrap()]);
    assert!(ok2 && out2.contains("100"), "similar self-compare failed: {out2}");
}

#[test]
fn triage_suggests_universal_commands() {
    let blob = blob_path();
    let (_, out) = run(&[blob.to_str().unwrap(), "triage"]);
    assert!(out.contains("rules") && out.contains("yara-export"), "universal commands missing from next steps: {out}");
}

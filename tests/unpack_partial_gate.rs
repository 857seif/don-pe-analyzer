//! The gate on a real partial unpack.
//!
//! `tests/presence_gate.rs` holds the gate to both directions with files this
//! repository generates. This test uses a real one: a benign demo program packed
//! by VMProtect 3.4.0 in "pack" mode, which Don's static path does rebuild an
//! image for - an image that re-parses and is structurally valid while the
//! program's own code is not in it. The report has to say so, in its first word,
//! and name the evidence.
//!
//! The binary is not committed: the corpus it comes from carries no licence
//! file, so the repository does not redistribute it. Fetch it once with
//! `sh scripts/fetch-vmp340-pack-fixture.sh`; without it these tests skip with a
//! line that says how, so a clean checkout still has a green suite. Provenance
//! and the checksum are in `tests/fixtures/vmp340-pack-demo.PROVENANCE.md`.
//! Nothing here executes the file.

use std::path::PathBuf;

const FIXTURE: &str = "vmp340-pack-demo.exe";
const FETCH: &str = "sh scripts/fetch-vmp340-pack-fixture.sh";

fn fixture() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(FIXTURE);
    if p.exists() {
        Some(p)
    } else {
        println!(
            "skipping the real-partial-unpack test: {FIXTURE} is not present (it is not committed). Fetch it with: {FETCH}"
        );
        None
    }
}

#[test]
fn a_real_partial_unpack_is_reported_as_partial() {
    let Some(src) = fixture() else { return };
    let dir = std::env::temp_dir().join("don-partial-gate-test");
    let _ = std::fs::create_dir_all(&dir);
    let out = dir.join("image.bin");
    let _ = std::fs::remove_file(&out);
    let text = don::unpack::unpack(src.to_str().unwrap(), Some(out.to_str().unwrap()))
        .expect("the static VMProtect path rebuilds an image from this fixture");

    assert!(text.starts_with("PARTIAL"), "the first word is PARTIAL: {text}");
    assert!(text.contains("not an unpacked image"), "it says what it is not: {text}");
    assert!(
        text.lines().any(|l| l.contains("gate:") && l.contains("does not decode as code")),
        "the gate names the entry point that does not decode: {text}"
    );
    assert!(
        text.lines().any(|l| l.contains("gate:") && l.contains("the packed file's own entry bytes")),
        "the gate names the entry bytes that never moved: {text}"
    );
    assert!(out.exists(), "the image is still written, for analysis: {text}");
}

#[test]
fn the_partial_fixture_is_still_the_file_the_gate_was_written_for() {
    // A cheap guard against the fetched file being something other than the one
    // the gate was measured on, or the fixture drifting into a full decode: if it
    // ever decodes cleanly, the test above stops meaning anything.
    let Some(src) = fixture() else { return };
    let bytes = std::fs::read(&src).expect("fixture present");
    assert_eq!(bytes.len(), 660_992, "the fixture is the file the gate was measured on");
    let p = don::pe_info::parse(bytes).expect("it parses as a PE");
    let vmp = p.sections.iter().any(|s| {
        let n = s.name.to_ascii_lowercase();
        n.starts_with(".vmp") || s.entropy >= 7.0
    });
    assert!(
        vmp,
        "the fixture still carries the protector's section: {:?}",
        p.sections.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
}

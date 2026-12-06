//! MPRESS on a committed fixture: a real MPRESS file in the repo goes through
//! the emulator path, the payload the stub produces is written out and re-parses,
//! and the entry RVA it claims is pinned here.
//!
//! The packed-corpus oracle in tests/corpus_oracle.rs needs samples that are not
//! in the repo, so it is #[ignore]d and a clean checkout never runs it. This is
//! the part of that claim the repo can check on its own.

use std::process::Command;

#[test]
fn mpress_real_fixture_payload_is_recovered_while_the_run_verdict_stays_partial() {
    let tmp = std::env::temp_dir().join(format!("don-mp-oracle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let sample = tmp.join("mpress-real.exe");
    std::fs::copy("tests/fixtures/mpress-real.exe", &sample).unwrap();
    let out_path = tmp.join("payload.exe");
    let o = Command::new(env!("CARGO_BIN_EXE_don"))
        .arg(&sample)
        .args(["unpack", "--emu", "--steps", "20000000", "--output"])
        .arg(&out_path)
        .output()
        .unwrap();
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{text}");
    assert!(text.contains("verdict: PARTIAL MEMORY IMAGE"), "{text}");
    assert!(text.contains("sample called ExitProcess (code 1)"), "{text}");
    assert!(text.contains("GetModuleHandleA(mscoree.dll"), "the run asked for the CLR and got nothing back: {text}");
    assert!(text.contains("-> 0x0"), "the mscoree lookup returned NULL: {text}");
    assert!(!text.to_lowercase().contains("unpacked"), "{text}");
    assert!(text.contains("the stub produced a complete PE"), "{text}");
    assert!(text.contains("entry RVA 0x2e5e"), "{text}");
    assert!(text.contains("structurally valid and re-parsed"), "{text}");
    let bytes = std::fs::read(&out_path).unwrap();
    assert_eq!(bytes.len(), 6656, "the written payload changed size: {text}");
    assert!(don::pe_info::parse(bytes).is_ok(), "the written payload must parse: {text}");
    std::fs::remove_dir_all(&tmp).ok();
}

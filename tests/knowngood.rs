use std::process::Command;

fn don(kg: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_don")).env("DON_KNOWN_GOOD", kg).args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn mark_known_good_ignore_rule_and_why() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lookalike-locker.exe");
    let kg = std::env::temp_dir().join(format!("don_kg_cli_{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&kg);
    let o = don(&kg, &[f, "why"]);
    assert!(o.contains("Known-good: not marked"), "{o}");
    assert!(o.contains("process_injection_chain"), "{o}");
    assert!(don(&kg, &[f, "known-good", "--add", "--note", "teaching sample"]).contains("marked known-good"));
    assert!(don(&kg, &[f, "known-good", "--ignore-rule", "persistence_run_key"]).contains("will be ignored"));
    let o = don(&kg, &[f, "why"]);
    assert!(o.contains("KNOWN-GOOD"), "{o}");
    assert!(o.contains("[IGNORED by you]"), "{o}");
    assert!(o.contains("with your ignored rules removed"), "{o}");
    // findings stay visible
    assert!(o.contains("matched:"), "{o}");
    let o = don(&kg, &[f, "known-good", "--remove"]);
    assert!(o.contains("removed from known-good"), "{o}");
    let _ = std::fs::remove_file(&kg);
}

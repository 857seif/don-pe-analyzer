use std::process::Command;

fn run(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    String::from_utf8_lossy(&o.stdout).into()
}

#[test]
fn single_file_markdown_report() {
    let md = run(&["tests/fixtures/t64-crypto.exe", "triage", "--markdown"]);
    assert!(md.starts_with("# Don triage report:"), "missing title: {md}");
    assert!(md.contains("| field | value |"));
    assert!(md.contains("| sha256 |"));
    assert!(md.contains("> static analysis only"), "missing the static-only note");
    assert!(md.contains("```text"), "next steps are not in a code block");
    // the explained version grows a meaning column
    let ex = run(&["tests/fixtures/t64-crypto.exe", "triage", "--markdown", "--explain"]);
    assert!(ex.contains("| severity | reason | meaning |"), "explain did not add the meaning column");
    assert!(!md.contains("| severity | reason | meaning |"), "meanings leaked into the plain report");
}

#[test]
fn folder_markdown_table_and_filter() {
    let all = run(&["tests/fixtures", "triage", "--markdown"]);
    assert!(all.starts_with("# Don folder triage:"), "missing folder title");
    assert!(all.contains("| file | type | verdict | score | sha256 |"));
    assert!(all.contains("> static analysis only: no file was run."));
    let filtered = run(&["tests/fixtures", "triage", "--markdown", "--min-score", "50"]);
    assert!(filtered.contains("showing "), "filter note missing");
    assert!(filtered.lines().count() < all.lines().count(), "filter did not shrink the table");
    let rows: Vec<&str> = filtered.lines().filter(|l| l.starts_with("| ") && !l.starts_with("| file") && !l.starts_with("|---")).collect();
    assert!(!rows.is_empty(), "no rows survived");
    for r in rows {
        let score: u32 = r.split('|').nth(4).unwrap().trim().parse().unwrap();
        assert!(score >= 50, "row under the limit: {r}");
    }
}

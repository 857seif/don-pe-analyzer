use std::process::Command;

fn run(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    String::from_utf8_lossy(&o.stdout).into()
}

#[test]
fn folder_min_score_filters_rows() {
    let all = run(&["tests/fixtures", "triage", "--csv"]);
    let some = run(&["tests/fixtures", "triage", "--csv", "--min-score", "50"]);
    assert!(all.lines().count() > some.lines().count(), "filter did not drop any row");
    for line in some.lines().skip(1) {
        let score: u32 = line.split(',').nth(3).unwrap().parse().unwrap();
        assert!(score >= 50, "row under the limit survived: {line}");
    }
    assert!(some.lines().skip(1).count() > 0, "nothing survived the limit");
}

#[test]
fn min_score_zero_and_text_header() {
    let plain = run(&["tests/fixtures", "triage", "--csv"]);
    let zero = run(&["tests/fixtures", "triage", "--csv", "--min-score", "0"]);
    assert_eq!(plain, zero);
    let text = run(&["tests/fixtures", "triage", "--min-score", "50"]);
    assert!(text.contains("showing "), "text header lost the filter note");
    assert!(text.contains("score >= 50"));
    let js = run(&["tests/fixtures", "triage", "--json", "--min-score", "50"]);
    assert!(js.contains("\"min_score\": 50"));
    let shown: u32 = js.split("\"shown\": ").nth(1).unwrap().split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
    let total: u32 = js.split("\"total\": ").nth(1).unwrap().split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
    assert!(shown > 0 && shown <= total);
}

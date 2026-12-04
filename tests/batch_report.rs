use std::process::Command;

fn run(args: &[&str]) -> (String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}

#[test]
fn batch_html_and_baseline_diff() {
    let tmp = std::env::temp_dir();
    let html = tmp.join("don-batch-test.html");
    let base = tmp.join("don-batch-base.jsonl");
    let (out, _) = run(&["tests/fixtures", "batch", "--html-file", html.to_str().unwrap()]);
    assert!(out.lines().count() >= 5);
    let page = std::fs::read_to_string(&html).unwrap();
    assert!(page.contains("<table>") && page.contains("no file was executed"));
    // baseline = same output minus one file, with another one's hash altered
    let mut lines: Vec<String> = out.lines().map(String::from).collect();
    lines.remove(0);
    lines[0] = lines[0].replacen("\"sha256\":\"", "\"sha256\":\"00", 1);
    std::fs::write(&base, lines.join("\n")).unwrap();
    let (out2, _) = run(&["tests/fixtures", "batch", "--baseline", base.to_str().unwrap()]);
    assert!(out2.contains("\"status\":\"new\""));
    assert!(out2.contains("\"status\":\"changed\""));
    assert!(out2.contains("\"status\":\"unchanged\""));
}

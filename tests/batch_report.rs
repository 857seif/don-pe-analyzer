use std::process::Command;

fn run(args: &[&str]) -> (String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    (String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}

/// The fixture files git tracks, so artifacts a previous run left behind cannot
/// change the input set. Falls back to a filtered directory scan when the
/// repository metadata is not there (a packaged copy of the tree).
fn tracked_fixtures() -> Vec<std::path::PathBuf> {
    if let Ok(o) = Command::new("git").args(["ls-files", "tests/fixtures"]).output() {
        if o.status.success() {
            let list: Vec<std::path::PathBuf> = String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.is_empty())
                .map(std::path::PathBuf::from)
                .collect();
            if !list.is_empty() {
                return list;
            }
        }
    }
    let mut list: Vec<std::path::PathBuf> = std::fs::read_dir("tests/fixtures")
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            !name.contains(".rebuilt.") && !name.contains(".recovered") && !name.contains(".unpacked")
        })
        .collect();
    list.sort();
    list
}

/// Copy the tracked fixtures into a fresh directory and return it, so `batch`
/// sees the same files a clean checkout has.
fn staged_fixtures(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("don-batch-fixtures-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for p in tracked_fixtures() {
        let name = p.file_name().unwrap().to_owned();
        std::fs::copy(&p, dir.join(name)).unwrap();
    }
    dir
}

#[test]
fn batch_html_and_baseline_diff() {
    let tmp = std::env::temp_dir();
    let html = tmp.join("don-batch-test.html");
    let base = tmp.join("don-batch-base.jsonl");
    let fixtures = staged_fixtures("main");
    let dir = fixtures.to_str().unwrap();
    let (out, _) = run(&[dir, "batch", "--html-file", html.to_str().unwrap()]);
    assert!(out.lines().count() >= 5);
    let page = std::fs::read_to_string(&html).unwrap();
    assert!(page.contains("<table>") && page.contains("no file was executed"));
    // baseline = same output minus one file, with another one's hash altered
    let mut lines: Vec<String> = out.lines().map(String::from).collect();
    lines.remove(0);
    lines[0] = lines[0].replacen("\"sha256\":\"", "\"sha256\":\"00", 1);
    std::fs::write(&base, lines.join("\n")).unwrap();
    let (out2, _) = run(&[dir, "batch", "--baseline", base.to_str().unwrap()]);
    assert!(out2.contains("\"status\":\"new\""));
    assert!(out2.contains("\"status\":\"changed\""));
    assert!(out2.contains("\"status\":\"unchanged\""));
    std::fs::remove_dir_all(&fixtures).ok();
}

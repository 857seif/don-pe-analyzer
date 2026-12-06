use std::process::Command;

fn strings_run(file: &str, extra: &[&str]) -> String {
    let mut c = Command::new(env!("CARGO_BIN_EXE_don"));
    c.arg(file).arg("strings");
    for a in extra { c.arg(a); }
    let o = c.output().expect("runs the binary");
    assert!(o.status.success(), "strings exited non-zero");
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn rows_before(out: &str, line: &str) -> usize {
    let at = out.find(line).unwrap_or_else(|| panic!("the summary line is missing from the PE output:\n{out}"));
    out[..at]
        .lines()
        .filter(|l| {
            let b = l.as_bytes();
            b.len() > 9 && l.starts_with("0x") && b[2..8].iter().all(|c| c.is_ascii_hexdigit()) && b[8] == b' '
        })
        .count()
}

#[test]
fn the_pe_strings_path_prints_the_summary_line_its_module_writes() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").expect("fixture");
    let out = strings_run("tests/fixtures/t64.exe", &[]);
    let s = don::strings::extract(&bytes, 6);
    let expected = don::strings::summary_line(s.len(), 6, bytes.len());
    assert!(out.contains(&expected), "expected the summary line the module writes\n  {expected}\noutput:\n{out}");
    assert_eq!(rows_before(&out, &expected), s.len(), "the printed rows and the printed count disagree:\n{out}");
    assert!(expected.contains(&format!("from {} byte(s)", bytes.len())), "byte total is not the file's own: {expected}");
}

#[test]
fn the_pe_summary_follows_the_min_length_flag() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").expect("fixture");
    let out = strings_run("tests/fixtures/t64.exe", &["--min-len", "10"]);
    let s = don::strings::extract(&bytes, 10);
    let expected = don::strings::summary_line(s.len(), 10, bytes.len());
    assert!(out.contains(&expected), "the flag did not reach the summary line\n  {expected}\noutput tail:\n{}", out.lines().rev().take(6).collect::<Vec<_>>().join("\n"));
    assert_eq!(rows_before(&out, &expected), s.len(), "the printed rows and the printed count disagree at --min-len 10");
}

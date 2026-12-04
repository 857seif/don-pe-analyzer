use std::process::Command;

fn run(f: &str) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg(format!("tests/fixtures/{f}")).args(["diedb", "--stats"]).output().unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn real_die_scripts_identify_upx_and_go() {
    let u = run("t64-upx.exe");
    assert!(u.contains("packer") && u.contains("UPX"), "{u}");
    let g = run("go-hello.exe");
    assert!(g.contains("compiler") && g.contains("Go "), "{g}");
}

#[test]
fn most_scripts_run() {
    let t = run("t64.exe");
    let line = t.lines().find(|l| l.starts_with("scripts:")).unwrap();
    let nums: Vec<u32> = line.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect();
    assert!(nums[0] >= 1100, "{line}");
    assert!(nums[1] * 100 / nums[0] >= 90, "{line}");
}

#[test]
fn report_has_die_section() {
    let d = std::env::temp_dir().join(format!("dier{}.md", std::process::id()));
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg("tests/fixtures/t64-upx.exe").args(["report", "--md", d.to_str().unwrap()]).output().unwrap();
    assert!(o.status.success());
    let t = std::fs::read_to_string(&d).unwrap();
    assert!(t.contains("Detect It Easy database") && t.contains("UPX"), "{t}");
}

#[test]
fn detections_show_rule_and_evidence() {
    let u = run("t64-upx.exe");
    assert!(u.contains("rule: PE/"), "{u}");
    assert!(u.contains("entry point (stub on packed files): file offset"), "{u}");
    assert!(u.contains("RVA"), "{u}");
    // UPX detection must carry concrete evidence with an offset
    let upx_line = u.lines().position(|l| l.contains("UPX")).expect(&u);
    let tail: String = u.lines().skip(upx_line).take(6).collect();
    assert!(tail.contains("0x"), "{tail}");
}

#[test]
fn binary_mode_identifies_archives() {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg("tests/fixtures/android-sample.apk").arg("diedb").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(t.contains("archive") && t.contains("Zip"), "{t}");
}

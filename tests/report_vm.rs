use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

fn artifacts_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("don_reportvm_cli");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let csv = "\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\"\n\
               \"1:00:00\",\"t64.exe\",\"100\",\"CreateFile\",\"C:\\Temp\\dropped.dll\",\"SUCCESS\",\"\"\n\
               \"1:00:01\",\"t64.exe\",\"100\",\"RegSetValue\",\"HKLM\\SOFTWARE\\T64\\Run\",\"SUCCESS\",\"\"\n\
               \"1:00:02\",\"t64.exe\",\"100\",\"Load Image\",\"C:\\Windows\\System32\\kernel32.dll\",\"SUCCESS\",\"\"";
    std::fs::write(dir.join("procmon.csv"), csv).unwrap();
    dir
}

#[test]
fn report_folds_vm_correlation_into_verdict_and_files() {
    let dir = artifacts_dir();
    let md = std::env::temp_dir().join("don_reportvm.md");
    let js = std::env::temp_dir().join("don_reportvm.json");
    let _ = std::fs::remove_file(&md);
    let _ = std::fs::remove_file(&js);
    let (ok, out) = run(&["tests/fixtures/t64.exe", "report", "--md", md.to_str().unwrap(), "--json-file", js.to_str().unwrap(), "--vm-artifacts", dir.to_str().unwrap()]);
    assert!(ok, "report failed: {out}");
    let mdtext = std::fs::read_to_string(&md).unwrap();
    assert!(mdtext.contains("Isolated-VM run correlation"), "correlation section in md: {}", &mdtext[..mdtext.len().min(400)]);
    assert!(mdtext.to_lowercase().contains("dynamic (your isolated vm)"), "verdict reason with source in md");
    let jstext = std::fs::read_to_string(&js).unwrap();
    assert!(jstext.contains("vm_correlation"), "correlation in json");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_without_vm_artifacts_has_no_correlation_section() {
    let md = std::env::temp_dir().join("don_reportnovm.md");
    let _ = std::fs::remove_file(&md);
    let (ok, out) = run(&["tests/fixtures/t64.exe", "report", "--md", md.to_str().unwrap()]);
    assert!(ok, "report failed: {out}");
    let mdtext = std::fs::read_to_string(&md).unwrap();
    assert!(!mdtext.contains("Isolated-VM run correlation"), "no correlation section without --vm-artifacts");
}

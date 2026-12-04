use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

// The full dynamic loop, end to end, on the teaching fixture:
// emulate (phase B) -> vm-handoff package (phase C out) -> vm-correlate (phase C in).
#[test]
fn full_dynamic_loop_emulate_handoff_correlate() {
    // B: emulation produces a fake-run report and never executes anything
    let (ok, out) = run(&["tests/fixtures/t64.exe", "emulate", "--steps", "50000"]);
    assert!(ok, "emulate failed: {out}");
    assert!(out.contains("emulation stopped"), "{out}");

    // C-out: hand-off refuses without the explicit confirmation flag
    let dir = std::env::temp_dir().join("don_e2e_dyn");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (ok, _) = run(&["tests/fixtures/t64.exe", "vm-handoff", "--out", dir.to_str().unwrap()]);
    assert!(!ok, "hand-off must refuse without confirmation");
    let (ok, out) = run(&["tests/fixtures/t64.exe", "vm-handoff", "--i-have-an-isolated-offline-vm", "--out", dir.to_str().unwrap()]);
    assert!(ok && out.contains("hand-off folder ready"), "{out}");
    let manifest = std::fs::read_to_string(dir.join("t64.exe.vmhandoff/MANIFEST.sha256")).unwrap();
    assert!(manifest.contains("sample.bin"), "{manifest}");

    // C-in: correlate a fake VM run's exports with the static analysis
    let art = dir.join("artifacts");
    std::fs::create_dir_all(&art).unwrap();
    let csv = "\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\"\n\
               \"1:00:00\",\"t64.exe\",\"100\",\"CreateFile\",\"C:\\Temp\\e2e.dll\",\"SUCCESS\",\"\"\n\
               \"1:00:02\",\"t64.exe\",\"100\",\"Load Image\",\"C:\\Windows\\System32\\kernel32.dll\",\"SUCCESS\",\"\"";
    std::fs::write(art.join("procmon.csv"), csv).unwrap();
    let (ok, out) = run(&["tests/fixtures/t64.exe", "vm-correlate", "--artifacts", art.to_str().unwrap()]);
    assert!(ok, "vm-correlate failed: {out}");
    assert!(out.contains("Confirmed by the run"), "{out}");

    // and the report folds it into the verdict with a source label
    let md = dir.join("e2e.md");
    let (ok, out) = run(&["tests/fixtures/t64.exe", "report", "--md", md.to_str().unwrap(), "--vm-artifacts", art.to_str().unwrap()]);
    assert!(ok, "report failed: {out}");
    let mdtext = std::fs::read_to_string(&md).unwrap();
    assert!(mdtext.to_lowercase().contains("dynamic (your isolated vm)"), "verdict reason present");
    let _ = std::fs::remove_dir_all(&dir);
}

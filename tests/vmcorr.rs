use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

fn artifacts_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("don_vmcorr_cli");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let csv = "\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\"\n\
               \"1:00:00\",\"t64.exe\",\"100\",\"CreateFile\",\"C:\\Temp\\dropped.dll\",\"SUCCESS\",\"\"\n\
               \"1:00:01\",\"t64.exe\",\"100\",\"RegSetValue\",\"HKLM\\SOFTWARE\\T64\\Run\",\"SUCCESS\",\"\"\n\
               \"1:00:02\",\"t64.exe\",\"100\",\"Load Image\",\"C:\\Windows\\System32\\kernel32.dll\",\"SUCCESS\",\"\"";
    std::fs::write(dir.join("procmon.csv"), csv).unwrap();
    std::fs::write(dir.join("regshot.txt"), "Regshot comparison\nHKCU\\Software\\T64\\x: 1\n").unwrap();
    std::fs::write(dir.join("dropped.dll"), b"MZ fake dropped teaching file").unwrap();
    dir
}

#[test]
fn correlates_vm_artifacts_with_static_analysis() {
    let dir = artifacts_dir();
    let (ok, out) = run(&["tests/fixtures/t64.exe", "vm-correlate", "--artifacts", dir.to_str().unwrap()]);
    assert!(ok, "vm-correlate failed: {out}");
    assert!(out.contains("VM-run correlation"), "{out}");
    assert!(out.contains("3 source(s)"), "all three artifact kinds read: {out}");
    assert!(out.to_lowercase().contains("kernel32.dll"), "imported DLL confirmed: {out}");
    assert!(out.contains("HKCU\\Software\\T64\\x"), "regshot key listed: {out}");
    assert!(out.contains("dropped.dll"), "dropped file hashed: {out}");
    assert!(out.contains("Nothing was executed"), "safety line present: {out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn errors_on_empty_artifacts_folder() {
    let dir = std::env::temp_dir().join("don_vmcorr_empty");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (ok, out) = run(&["tests/fixtures/t64.exe", "vm-correlate", "--artifacts", dir.to_str().unwrap()]);
    assert!(!ok, "must fail on empty folder: {out}");
    assert!(out.contains("no usable artifacts"), "{out}");
}

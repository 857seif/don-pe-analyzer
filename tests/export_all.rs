use std::process::Command;

#[test]
fn pseudo_out_dir_writes_one_file_per_function_plus_index_and_combined() {
    let dir = std::env::temp_dir().join("don-export-test");
    let _ = std::fs::remove_dir_all(&dir);
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(["tests/fixtures/t64-signed.exe", "pseudo", "--out"]).arg(&dir).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let idx = std::fs::read_to_string(dir.join("index.txt")).unwrap();
    let n = idx.lines().filter(|l| !l.starts_with('#')).count();
    assert!(n > 10, "only {n} functions");
    let files = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with("fn_")).count();
    assert_eq!(files, n);
    let all = std::fs::read_to_string(dir.join("all_functions.c")).unwrap();
    assert!(all.contains("=====") && all.len() > 1000);
}

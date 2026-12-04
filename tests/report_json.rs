use std::process::Command;

#[test]
fn json_report_is_valid_and_static() {
    let out = std::env::temp_dir().join("don-report-test.json");
    let st = Command::new(env!("CARGO_BIN_EXE_don"))
        .args(["tests/fixtures/t64-signed.exe", "report", "--json-file"])
        .arg(&out)
        .status()
        .unwrap();
    assert!(st.success());
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["tool"], "don");
    assert_eq!(v["md5"].as_str().unwrap().len(), 32);
    assert!(v["sections"].as_array().unwrap().len() > 0);
    assert!(v["note"].as_str().unwrap().contains("never executed"));
}

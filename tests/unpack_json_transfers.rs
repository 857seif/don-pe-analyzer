use std::process::Command;

fn json(args: &[&str]) -> serde_json::Value {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().expect("runs the binary");
    assert!(o.status.success(), "{args:?} exited non-zero");
    serde_json::from_slice(&o.stdout).expect("valid json")
}

#[test]
fn the_unpack_json_carries_the_transfers_the_emulator_recorded() {
    let file = "tests/fixtures/c32-upx.exe";
    let u = json(&[file, "unpack", "--emu", "--json"]);
    let e = json(&[file, "emulate", "--json"]);
    let ut = u["transfers"].as_array().expect("the wrapper has a transfers array");
    let et = e["transfers"].as_array().expect("the emulator report has one");
    assert!(et.len() >= 4, "this fixture must record transfers or the test proves nothing: {}", et.len());
    assert_eq!(ut.len(), et.len(), "the wrapper carries a different number of transfers than the run recorded");
    assert_eq!(ut, et, "the wrapper's transfers are not the emulator's");
    assert_eq!(u["transfers_dropped"], e["transfers_dropped"], "the dropped count disagrees");
    assert_eq!(u["wx_events"], e["wx_events"], "the write-then-execute events disagree");
    assert_eq!(u["emulator_report"], "don FILE emulate --json");
}

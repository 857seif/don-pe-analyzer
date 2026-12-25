// An import takes the number of arguments its prototype declares. The registers past that count
// hold whatever the caller had in them, and printing them made a one-argument call read as a
// five-argument one. A variadic callee keeps every argument the body passes.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn an_import_call_shows_only_the_arguments_it_takes() {
    let t = don(&[F, "pseudo", "--all"]);
    assert!(t.contains("KERNEL32.dll!GetFileType(rcx);"), "GetFileType kept its register window");
    assert!(!t.contains("GetFileType(rcx, rdx"), "GetFileType still prints the window");
    assert!(t.contains("KERNEL32.dll!DecodePointer(g_u64_1400153c8);"), "DecodePointer kept its window");
    assert!(t.contains("KERNEL32.dll!GetStartupInfoW(&var_a90);"), "GetStartupInfoW kept its window");
}

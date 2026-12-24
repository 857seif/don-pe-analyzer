// A value written to a register and read once, with the register dead afterwards, is a temporary
// the compiler needed and the reader does not. Folding it removes a line and shortens another,
// and the guard is that the register is never read again anywhere later in the same function.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_temporary_is_folded_into_the_line_that_reads_it() {
    let t = don(&[F, "pseudo", "--all"]);
    assert!(
        t.contains("if ((*(u32*)(rbp-0x64) & 0x600) == 0) {"),
        "the load and the test are still two statements"
    );
    let folded = t.lines().filter(|l| l.contains("if ((*(u") || l.contains("= (sub_")).count();
    assert!(folded > 40, "only {folded} folded expressions in the file");
}

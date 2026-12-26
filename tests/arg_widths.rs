// An argument register the body overwrites before it ever reads is not a parameter, even when the
// body calls something: a call carrying rcx says nothing about what this function reads, and taking
// it as evidence gave every function that calls anything a full four-argument signature. A register
// the body does read keeps the width it is read at, so a body reading ecx takes a u32.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_register_written_before_it_is_read_is_not_a_parameter() {
    let t = don(&[F, "pseudo", "--func", "sub_140001564"]);
    assert!(
        t.contains("void sub_140001564(u64 arg_3, u64 arg_4) {"),
        "the body overwrites rcx and rdx before reading them, so they are not parameters: {t}"
    );
    assert!(!t.contains("arg_1 (rcx)"), "arg_1 is still claimed as a parameter: {t}");
}

#[test]
fn an_argument_keeps_the_width_the_body_reads_it_at() {
    let t = don(&[F, "pseudo", "--func", "sub_14000b83c"]);
    assert!(
        t.contains("void sub_14000b83c(u64 arg_1, u32 arg_2, u32 arg_3, u32 arg_4) {"),
        "arguments read as 32 bits are not declared that wide: {t}"
    );
}

// A signature that says nothing about the stack arguments a body reads is a claim by omission:
// the reader sees `void f(void)` and then a body using its sixth argument. The evidence line is
// the honest form - it states what the body proves without inventing names the binary does not
// carry.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_body_that_reads_the_stack_says_how_many_arguments_it_needs() {
    let t = don(&[F, "pseudo", "--func", "sub_140001150"]);
    // arguments are numbered by position: four registers, then the stack, so the slot this body
    // reads is the tenth argument and the numbering says so
    assert!(t.contains("void sub_140001150(u64 arg_1, u64 arg_4) {"), "{t}");
    assert!(
        t.contains("// the body reads 1 stack argument (arg_a), so this function takes at least 10 parameters"),
        "the stack argument is read but not declared anywhere: {t}"
    );
    assert!(t.contains("// parameters: arg_1 (rcx), arg_4 (r9) read before this function writes them"), "{t}");
}

#[test]
fn a_function_that_reads_no_stack_argument_gets_no_line() {
    let t = don(&[F, "pseudo", "--func", "sub_140001000"]);
    assert!(!t.contains("stack argument"), "a line was printed for a body that reads none: {t}");
}

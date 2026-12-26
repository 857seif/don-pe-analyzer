// A signature is evidence, not a guess: the parameters are named by the position the calling
// convention gives them, and the evidence line says which register each name came from, so a gap
// in the numbering reads as a register the body never touched.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_parameter_is_named_by_its_position_and_the_register_is_recorded() {
    let t = don(&[F, "pseudo", "--func", "sub_140001000"]);
    assert!(t.contains("void sub_140001000(u32 arg_1, u64 arg_2, u64 arg_3, u64 arg_4) {"), "{t}");
    assert!(
        t.contains("// parameters: arg_1 (rcx), arg_2 (rdx), arg_3 (r8), arg_4 (r9) read before this function writes them"),
        "{t}"
    );
}

#[test]
fn a_register_the_body_never_reads_leaves_a_gap_in_the_numbering() {
    let t = don(&[F, "pseudo", "--func", "sub_140002208"]);
    assert!(t.contains("void sub_140002208(u64 arg_1, u64 arg_4) {"), "{t}");
    assert!(!t.contains("arg_2"), "a register the body never read was named anyway: {t}");
}

#[test]
fn a_register_the_body_overwrites_before_reading_is_not_a_parameter() {
    let t = don(&[F, "pseudo", "--func", "sub_140001150"]);
    assert!(t.contains("void sub_140001150(u64 arg_1) {"), "{t}");
}

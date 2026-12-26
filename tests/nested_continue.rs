// A jump back to the top of the loop the body is already in is a continue, and C spells it that
// way. A jump to an outer loop's head from inside an inner one is not the same thing: C has no
// labelled continue, so that one stays a goto rather than becoming an inverted condition or a
// hoisted flag that is only usually equivalent.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_jump_to_the_loop_you_are_in_is_a_continue_and_an_outer_one_stays_a_goto() {
    let t = don(&[F, "pseudo", "--all"]);
    assert!(
        t.contains("if ((uint)esi < (uint)*(u32*)(rdi)) continue;"),
        "the conditional jump to this loop's own head is not a continue"
    );
    assert!(!t.contains("goto loc_14000456b;"), "the same jump is still printed as a goto");
    assert!(
        t.contains("goto loc_140004846;"),
        "a jump to an outer loop's head was spelled as a continue, which C cannot express"
    );
    let n = t.lines().filter(|l| l.trim().ends_with("continue;")).count();
    assert!(n > 0, "not one plain continue in the file");
}

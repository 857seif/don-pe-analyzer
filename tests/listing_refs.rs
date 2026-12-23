// A listing that shows an address where the program loads a string is only half readable: the
// reader has to jump to the address to find out what the code is saying. These tests pin the two
// halves of naming it in place - the string is named, and a code address is not named as one.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_string_the_code_loads_is_named_in_the_listing() {
    let t = don(&[F, "disasm", "--all"]);
    assert!(t.contains("; \"Unable to read from file\""), "the string is not named next to the instruction that loads it");
    assert!(t.contains("; \"PATHEXT\""), "a second string is not named");
    let named = t.lines().filter(|l| l.contains("   ; \"")).count();
    assert!(named > 20, "only {named} references named across the file");
}

#[test]
fn a_code_address_is_not_named_as_a_string() {
    let t = don(&[F, "disasm", "--all"]);
    for l in t.lines() {
        if l.contains("; \"") {
            assert!(
                l.contains("lea ") || l.contains("mov ") || l.contains("cmp "),
                "a line that is not a data reference was annotated: {l}"
            );
        }
    }
    assert!(!t.contains("call 0x000000014000af10   ; \""), "a call target was annotated as a string");
}

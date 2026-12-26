// A stack slot is declared as wide as the widest access the body makes to it. Declaring it
// narrower than one of its own accesses would print a body reading past its own variable, and the
// width of the last access in the last block — which is what this used to take — is not evidence of
// anything. A narrower access to a wider slot keeps its cast, because that width is real.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_slot_is_declared_as_wide_as_its_widest_access() {
    let t = don(&[F, "pseudo", "--func", "sub_140002330"]);
    assert!(t.contains("u64 var_20;"), "a slot read as 64 bits is not declared that wide: {t}");
    assert!(!t.contains("u32 var_20;"), "the same slot is still declared 32 bits: {t}");
    assert!(
        t.contains("if (*(u32*)((var_20)+0x14) != r12d) goto loc_1400023dc;"),
        "the narrower access lost the width it is made at: {t}"
    );
}

#[test]
fn a_store_at_the_declared_width_needs_no_cast() {
    let t = don(&[F, "pseudo", "--func", "sub_140002ef4"]);
    assert!(t.contains("u64 var_5a8;"), "{t}");
    assert!(t.contains("var_5a8 = r11;"), "a 64 bit store into a 64 bit slot still carries a cast: {t}");
    assert!(!t.contains("*(u64*)var_5a8 = r11;"), "the cast is still there: {t}");
}

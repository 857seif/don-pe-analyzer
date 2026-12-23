// A cross-reference is useful in both directions: who reaches this address, and what this
// address reaches. These pin the second direction and the fact that it is per function.

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn a_function_lists_what_it_references() {
    let t = don(&[F, "xrefs", "--from", "0x140001150"]);
    assert!(t.starts_with("34 references out of 0x140001150"), "{t}");
    assert!(t.contains("sub_140001074"), "the callee is not named");
    assert!(!t.contains("most-referenced targets"), "the summary was printed instead of the list");
}

#[test]
fn the_two_directions_agree_on_the_same_edge() {
    let out = don(&[F, "xrefs", "--from", "0x140001150"]);
    assert!(out.contains("0x140001074  call   4x"), "the edges out of the function are missing or miscounted: {out}");
    let into = don(&[F, "xrefs", "--to", "0x140001074"]);
    for site in ["0x14000119f", "0x140001283", "0x1400012e9", "0x14000133e"] {
        assert!(into.contains(&format!("{site}  call")), "the caller does not appear in the incoming list: {site}");
    }
}

use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn real_mpress_binary_named_by_section_signatures() {
    // official MPRESS 2.19 tool, itself MPRESS-packed; redistribution permitted
    // without modification per tests/fixtures/mpress-real-LICENSE.txt
    let t = don(&["tests/fixtures/mpress-real.exe", "packers"]);
    assert!(t.contains("MPRESS"), "{t}");
    assert!(t.contains(".MPRESS1") || t.contains(".MPRESS2"), "{t}");
}

#[test]
fn obsidium_like_named_by_entrypoint_bytes() {
    let t = don(&["tests/fixtures/obsidium-like.exe", "packers"]);
    assert!(t.contains("Obsidium"), "{t}");
    assert!(t.contains("entry-point bytes"), "{t}");
}

#[test]
fn themida_like_named() {
    let t = don(&["tests/fixtures/themida-like.exe", "packers"]);
    assert!(t.contains("Themida"), "{t}");
}

#[test]
fn vmprotect_like_named() {
    let t = don(&["tests/fixtures/vmprotect-like.exe", "packers"]);
    assert!(t.contains("VMProtect"), "{t}");
}

#[test]
fn enigma_like_named() {
    let t = don(&["tests/fixtures/enigma-like.exe", "packers"]);
    assert!(t.contains("Enigma"), "{t}");
}

#[test]
fn aspack_like_named() {
    let t = don(&["tests/fixtures/aspack-like.exe", "packers"]);
    assert!(t.contains("ASPack"), "{t}");
}

#[test]
fn diedb_names_obsidium_on_like_fixture() {
    let t = don(&["tests/fixtures/obsidium-like.exe", "diedb"]);
    assert!(t.contains("Obsidium"), "{t}");
}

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

// The four t64-renamed-sections files are t64.exe with patched section names, not protectors:
// pe_info::depth_tests::the_renamed_section_fixtures_are_t64_with_only_their_names_changed
// pins their bytes against t64.exe. They test what the tool does with a name claim, nothing more.

#[test]
fn a_section_name_claiming_obsidium_plus_patched_entry_bytes_is_named() {
    let t = don(&["tests/fixtures/t64-renamed-sections-obsidium.exe", "packers"]);
    assert!(t.contains("Obsidium"), "{t}");
    assert!(t.contains("entry-point bytes"), "{t}");
}

#[test]
fn a_section_name_claiming_themida_is_named() {
    let t = don(&["tests/fixtures/t64-renamed-sections-themida.exe", "packers"]);
    assert!(t.contains("Themida"), "{t}");
}

#[test]
fn a_section_name_claiming_vmprotect_is_named() {
    let t = don(&["tests/fixtures/t64-renamed-sections-vmprotect.exe", "packers"]);
    assert!(t.contains("VMProtect"), "{t}");
}

#[test]
fn a_section_name_claiming_enigma_is_named() {
    let t = don(&["tests/fixtures/t64-renamed-sections-enigma.exe", "packers"]);
    assert!(t.contains("Enigma"), "{t}");
}

fn published(name: &str) -> Option<String> {
    let p = format!("tests/fixtures/{name}");
    if !std::path::Path::new(&p).exists() {
        return None;
    }
    Some(p)
}

#[test]
fn the_published_themida_sample_is_named() {
    let Some(p) = published("themida-7z-real.exe") else { return };
    let t = don(&[&p, "packers"]);
    assert!(t.contains("Themida"), "{t}");
    assert!(t.contains("high confidence"), "{t}");
}

#[test]
fn the_published_vmprotect_sample_is_named() {
    let Some(p) = published("vmprotect-x64-test-real.exe") else { return };
    let t = don(&[&p, "packers"]);
    assert!(t.contains("VMProtect"), "{t}");
    assert!(t.contains("high confidence"), "{t}");
}

#[test]
fn the_published_petite_sample_is_named() {
    let Some(p) = published("petite-7z-real.exe") else { return };
    let t = don(&[&p, "packers"]);
    assert!(t.contains("Petite"), "{t}");
}

#[test]
fn a_section_name_claiming_aspack_is_named() {
    let t = don(&["tests/fixtures/t64-renamed-sections-aspack.exe", "packers"]);
    assert!(t.contains("ASPack"), "{t}");
}

#[test]
fn diedb_names_obsidium_on_the_patched_t64_fixture() {
    let t = don(&["tests/fixtures/t64-renamed-sections-obsidium.exe", "diedb"]);
    assert!(t.contains("Obsidium"), "{t}");
}

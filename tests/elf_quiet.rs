// The ELF report's quiet case needs a real ELF with no findings: a hardened, unstripped
// binary built from tests/fixtures/quiet_elf.c by tests/fixtures/mk_quiet_elf.sh.
#[test]
fn a_hardened_unstripped_elf_says_what_its_quiet_verdict_covered() {
    let b = std::fs::read("tests/fixtures/quiet-elf").expect("quiet-elf fixture");
    let t = don::elf_scan::report(&b);
    assert!(t.contains("findings : none across "), "{t}");
    assert!(t.contains("section(s), "), "{t}");
    assert!(t.contains("imported and "), "{t}");
    assert!(t.contains("symbol(s) read"), "{t}");
}

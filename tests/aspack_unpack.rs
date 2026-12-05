//! The ASPack 2.1x unpacker end to end, on a real packed file.
//!
//! No real ASPack sample lives in this repository, so the test reads one from
//! DON_ASPACK_SAMPLE and returns early when it is unset, the way the other
//! fixture tests handle samples that cannot be committed.
//!
//! Measured on packing-box/docker-packing-box tests/samples/packed/ASPack/
//! aspack_du.exe (sha256 306edd0f...ba992), aspack_cmd.exe (c9828030...3853)
//! and aspack_calc.exe (92e92ef5...a86f): every call operand restores to a
//! target inside the image, which is the evidence that the E8/E9 fixup used
//! the right comparison byte rather than a plausible one.

use don::aspack_unpack::unpack_pe;

#[test]
fn a_real_aspack_file_unpacks_and_every_call_target_resolves() {
    let Ok(path) = std::env::var("DON_ASPACK_SAMPLE") else {
        return;
    };
    let data = std::fs::read(&path).expect("sample");
    let r = unpack_pe(&data).expect("static unpack");

    assert!(r.objects >= 4, "objects: {}", r.objects);
    assert!(r.fixed_calls > 100, "call operands restored: {}", r.fixed_calls);
    let (ok, total) = r.containment;
    assert_eq!(ok, total, "only {ok} of {total} call targets resolve inside the image");

    // The rebuilt image parses, and the entry point is real code in a real
    // executable section, not the stub.
    let p = don::pe_info::parse(r.pe.clone()).expect("rebuilt image parses");
    assert_eq!(p.headers.entry_rva, r.oep_rva);
    let ep = p.section_of_rva(r.oep_rva).expect("entry point inside a section");
    assert!(ep.executable, "entry section {:?} must be executable", ep.name);
    assert!(!ep.name.eq_ignore_ascii_case(".aspack"), "entry point still in the stub");

    // A decoded image is much larger than the packed file it came from.
    assert!(r.pe.len() > data.len(), "{} vs {}", r.pe.len(), data.len());
}

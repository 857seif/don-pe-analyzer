//! The gate that stops a partial unpack reading as success.
//!
//! A decoder can return bytes that parse as a PE while the program's own code is
//! still packed, so the gate reads the rebuilt image for the code itself. These
//! tests hold it to both directions: a real decode passes, and a file offered as
//! its own rebuild - the shape a partial decode leaves behind - does not.

use don::unpack::code_presence;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("tests/fixtures/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn a_real_upx_decode_passes_the_gate() {
    let packed = fixture("c32-upx.exe");
    let u = don::gpl::upx::unpack_pe(&packed).expect("the fixture decodes");
    let p = code_presence(&u.pe, &packed, &[]);
    assert!(p.ok, "a real decode must pass the gate: {:?}", p.lines);
    assert!(
        p.lines.iter().any(|l| l.starts_with("entry point RVA")),
        "the gate says what it checked: {:?}",
        p.lines
    );
}

#[test]
fn the_packed_file_offered_as_its_own_rebuild_fails_the_gate() {
    let packed = fixture("c32-upx.exe");
    let p = code_presence(&packed, &packed, &[]);
    assert!(!p.ok, "a packed file must not pass as its own unpack: {:?}", p.lines);
}

#[test]
fn a_pattern_from_the_original_program_has_to_be_present() {
    let packed = fixture("c32-upx.exe");
    let u = don::gpl::upx::unpack_pe(&packed).expect("the fixture decodes");
    let p = code_presence(&u.pe, &packed, &[b"a pattern this program never held"]);
    assert!(!p.ok, "a missing known pattern must fail the gate: {:?}", p.lines);
    assert!(
        p.lines.iter().any(|l| l.contains("missing")),
        "the gate names what is missing: {:?}",
        p.lines
    );
}

#[test]
fn a_partial_rebuild_is_never_described_as_unpacked() {
    let lead = "sample.exe.recovered: statically unpacked";
    let failed = don::unpack::Presence { ok: false, lines: vec!["entry point does not decode".into()] };
    let line = don::unpack::gate_line(lead, &failed);
    assert!(line.starts_with("PARTIAL"), "{line}");
    assert!(line.contains("gate: entry point does not decode"), "{line}");
    let passed = don::unpack::Presence { ok: true, lines: vec!["entry point RVA 0x1000 decodes as code".into()] };
    let ok_line = don::unpack::gate_line(lead, &passed);
    assert!(ok_line.starts_with(lead), "{ok_line}");
}

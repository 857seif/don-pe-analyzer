//! The ASPack LZX codec against a real packed file.
//!
//! There is no real ASPack sample in this repository - tests/fixtures only has
//! a hand-built stream and aspack-like.exe, which is t64.exe with two section
//! names rewritten. So this test reads a sample from DON_ASPACK_SAMPLE and
//! returns early when that is unset, the way the other fixture tests do.
//!
//! What it pins, all measured on packing-box/docker-packing-box
//! tests/samples/packed/ASPack/aspack_du.exe (sha256 306edd0f...ba992):
//! - the object table sits at .aspack+0x5d8 and gives the *unpacked* size of
//!   each object, which is smaller than the packed header's VirtualSize;
//! - decoding object 0 over its packed range at the table's size produces
//!   exactly that many bytes of x86;
//! - decoding the same range at VirtualSize is rejected, which is why every
//!   earlier attempt failed.

use don::aspack_lzx::aspack_lzx_decompress;
use don::packrec::{aspack_object_table, RecPe};

#[test]
fn a_real_aspack_object_decodes_at_the_table_size() {
    let Ok(path) = std::env::var("DON_ASPACK_SAMPLE") else {
        return;
    };
    let data = std::fs::read(&path).expect("sample");
    let pe = RecPe::parse(&data).expect("parse");
    let aspack = pe
        .sections
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(".aspack"))
        .expect("an ASPack section");
    let code = &data[aspack.offset as usize..(aspack.offset + aspack.size) as usize];

    let objects = aspack_object_table(code, 0x5d8)
        .expect("table parse")
        .expect("record-shaped object table");
    assert!(objects.len() >= 2, "objects: {objects:?}");
    assert_eq!(objects[0].va, 0x1000, "the first object is the original .text");

    let start = pe.offset(objects[0].va).expect("object 0 has file data") as usize;
    let end = aspack.offset as usize;
    let stream = &data[start..end];

    let out = aspack_lzx_decompress(stream, objects[0].size as usize).expect("decode object 0");
    assert_eq!(out.len(), objects[0].size as usize);
    assert!(out.iter().any(|b| *b != 0), "decoded object must not be all zeros");

    // The packed header's VirtualSize is the wrong number: the stream ends
    // before it produces that many bytes, and the codec must say so rather
    // than pad.
    let vsize = pe
        .section_at(objects[0].va)
        .expect("object 0 in a section")
        .virtual_size as usize;
    assert!(vsize > objects[0].size as usize, "VirtualSize {vsize:#x} should exceed the table size {:#x}", objects[0].size);
    assert!(aspack_lzx_decompress(stream, vsize).is_err());
}

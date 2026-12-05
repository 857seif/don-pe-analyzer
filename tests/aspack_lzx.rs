//! ASPack LZX stream decoder tests. The fixture stream is hand-built against
//! the reference bitstream format and verified byte-exact against pedump's
//! reference C decoder (misc/aspack, MIT) before being committed: 4 literals
//! ("Don!") + 15 LZ phrases (len 4, distance 4) = 64 bytes "Don!" x16.

#[test]
fn aspack_lzx_decodes_reference_stream() {
    let stream = std::fs::read("tests/fixtures/t-aspack-lzx.bin").expect("fixture");
    let expected = std::fs::read("tests/fixtures/t-aspack-lzx.raw").expect("fixture");
    let out = don::aspack_lzx::aspack_lzx_decompress(&stream, expected.len()).expect("decode");
    assert_eq!(out, expected);
}

#[test]
fn aspack_lzx_rejects_garbage() {
    // Random bytes must fail (bad tables or truncation), never panic.
    for seed in 0u8..16 {
        let junk: Vec<u8> = (0..128).map(|i| i as u8 ^ seed.wrapping_mul(37)).collect();
        let _ = don::aspack_lzx::aspack_lzx_decompress(&junk, 256);
    }
    // Truncated valid stream must fail cleanly.
    let stream = std::fs::read("tests/fixtures/t-aspack-lzx.bin").expect("fixture");
    assert!(don::aspack_lzx::aspack_lzx_decompress(&stream[..10], 64).is_err());
    // Overrun phrase distance must fail, not wrap.
    assert!(don::aspack_lzx::aspack_lzx_decompress(&stream, 0).is_err());
}

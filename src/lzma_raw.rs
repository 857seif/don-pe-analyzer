//! Raw LZMA1 streams, decoded through the xz2 crate.
//!
//! A raw LZMA1 stream carries no header of its own: the caller supplies the
//! parameter byte and the dictionary size, and either the uncompressed size or
//! a cap. Every packer that compresses with LZMA names those two things in its
//! own way, so the parts that differ stay with the packer and the decode lives
//! here.
//!
//! The parameter byte is the format's own encoding: `byte = (pb * 5 + lp) * 9 + lc`,
//! which is what `lc = byte % 9`, `lp = (byte / 9) % 5`, `pb = byte / 45` reads
//! back. `pb` past 4 is outside the format and refused.

/// The smallest dictionary the format's encoders use, 1 MiB.
pub const MIN_DICT: u32 = 1 << 20;
/// The largest dictionary this decoder will allocate, 64 MiB.
pub const MAX_DICT: u32 = 1 << 26;

/// The parameter byte's three fields, as `(lc, lp, pb)`.
pub fn props(byte: u8) -> Result<(u32, u32, u32), String> {
    let lc = u32::from(byte % 9);
    let lp = u32::from((byte / 9) % 5);
    let pb = u32::from(byte / 45);
    if pb >= 5 {
        return Err(format!("LZMA: the parameter byte {byte:#04x} names pb {pb}, past the format's 0 to 4"));
    }
    Ok((lc, lp, pb))
}

/// A dictionary size that covers `out_len`, chosen the way the format's own
/// encoders choose one: the next power of two, held between 1 MiB and 64 MiB.
pub fn dict_for(out_len: usize) -> u32 {
    out_len.next_power_of_two().clamp(MIN_DICT as usize, MAX_DICT as usize) as u32
}

/// Decode a raw stream. `cap` is the largest output the caller will take. The
/// second value says whether the stream reached its own end marker: a stream
/// that stops early returns what it produced with `false`, and it is the
/// caller's rule whether a short output is an error.
pub fn decode(stream: &[u8], props_byte: u8, dict_size: u32, cap: usize) -> Result<(Vec<u8>, bool), String> {
    props(props_byte)?;
    if stream.is_empty() {
        return Err("LZMA: the stream is empty".into());
    }
    let mut buf = Vec::with_capacity(stream.len() + 13);
    buf.push(props_byte);
    buf.extend_from_slice(&dict_size.to_le_bytes());
    buf.extend_from_slice(&u64::MAX.to_le_bytes());
    buf.extend_from_slice(stream);
    let mut st = xz2::stream::Stream::new_lzma_decoder(u64::MAX)
        .map_err(|e| format!("LZMA: the decoder refused the stream: {e}"))?;
    let mut out = vec![0u8; cap.max(1)];
    let status = st
        .process(&buf, &mut out, xz2::stream::Action::Finish)
        .map_err(|e| format!("LZMA: the stream did not decode: {e}"))?;
    let produced = (st.total_out() as usize).min(out.len());
    out.truncate(produced);
    if produced == 0 && !matches!(status, xz2::stream::Status::StreamEnd) {
        return Err("LZMA: the stream produced no output".into());
    }
    Ok((out, matches!(status, xz2::stream::Status::StreamEnd)))
}

/// Decode to exactly `out_len` bytes, or refuse. A stream that stops short is
/// an error rather than a partial result, which is the rule an image builder
/// needs: half a section is not a section.
pub fn decode_exact(stream: &[u8], props_byte: u8, out_len: usize) -> Result<Vec<u8>, String> {
    let (out, _) = decode(stream, props_byte, dict_for(out_len), out_len)?;
    if out.len() != out_len {
        return Err(format!(
            "LZMA: the stream stopped after {} bytes where {out_len} were declared",
            out.len()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let b: Vec<u8> = s.as_bytes().iter().filter(|c| !c.is_ascii_whitespace()).copied().collect();
        b.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()
    }

    // Streams from a reference LZMA1 compressor, each with the parameter byte it
    // was made with, over the same plaintext. The expected bytes below are that
    // reference decompressor's own output for each stream.
    const SMALL: &str = "6162636162636162636162636162636162635a5a5a5a5a5a5a5a5a5a";
    const SMALL_302: &str = "00309888aa023e6cce4df3ffffdac00000";
    const SMALL_000: &str = "003099abddc1142909440fffffce1f0000";
    const SMALL_211: &str = "00309888d944dce864ff83ffffe1078000";

    const BIG: &str = concat!(
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "74686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e20",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "303132333435363738393a3b3c3d3e3f4c5a4d41207261772073747265616d2074657374"
    );
    const BIG_302: &str = "003a1a08ce76c7e5e9d60734c3d10ebfce55e1aabde0e48f9801dd8de507549e65255f273a6a7eb4d3490389ced47d3bf290c048236371d8c1c05e2afee93ad124ff9ba1661a7fac5f365ee8ff07095e6ef5b14d6ed36a405c605b9a75105581ac8bb3eaaabe0b3331e40fab8e6587b3af61d991b4645cc5ff0b21754737f90b156dffe5930000";
    const BIG_000: &str = "003a1b37be682f53f84a53426b514abecc5f847df3ef5061ad2952ca442c603e09266b3fecb03e35d3097b513b933f500a6dd619a8a921686f0441de0b30c398fdd02d4a10129ce233937392559e76db00531c16f9ed8c2bca6e5a1029c9bdba3b7d261f531c4d4a098851e17ae3cdb6b38de6628629245fac9df7ffff12fc0000";

    fn props_byte(lc: u8, lp: u8, pb: u8) -> u8 {
        (pb * 5 + lp) * 9 + lc
    }

    #[test]
    fn a_stream_decodes_to_the_bytes_it_was_made_from() {
        let small = hex(SMALL);
        for (s, p) in [(SMALL_302, props_byte(3, 0, 2)), (SMALL_000, props_byte(0, 0, 0)), (SMALL_211, props_byte(2, 1, 1))] {
            let out = decode_exact(&hex(s), p, small.len()).unwrap();
            assert_eq!(out, small, "parameter byte {p:#04x}");
        }
        let big = hex(BIG);
        assert_eq!(big.len(), 444);
        for (s, p) in [(BIG_302, props_byte(3, 0, 2)), (BIG_000, props_byte(0, 0, 0))] {
            let out = decode_exact(&hex(s), p, big.len()).unwrap();
            assert_eq!(out, big, "parameter byte {p:#04x}");
        }
    }

    #[test]
    fn a_size_short_of_the_stream_is_the_streams_prefix() {
        let big = hex(BIG);
        for n in [1usize, 2, 45, 46, 109, 128, 200, 443] {
            let (out, _) = decode(&hex(BIG_302), props_byte(3, 0, 2), dict_for(big.len()), n).unwrap();
            assert_eq!(out, big[..n], "cap {n}");
        }
    }

    #[test]
    fn a_size_the_stream_does_not_reach_is_refused() {
        let e = decode_exact(&hex(SMALL_302), props_byte(3, 0, 2), hex(SMALL).len() + 0x100).unwrap_err();
        assert!(e.contains("stopped after"), "{e}");
    }

    #[test]
    fn a_stream_that_runs_out_is_refused() {
        // the crate tolerates a truncated stream and stops where the bytes do,
        // so the refusal is the declared size not being reached
        let e = decode_exact(&hex(SMALL_302)[..6], props_byte(3, 0, 2), hex(SMALL).len()).unwrap_err();
        assert!(e.contains("stopped after") || e.contains("did not decode") || e.contains("produced no output"), "{e}");
    }

    #[test]
    fn the_parameter_byte_names_its_three_fields() {
        for lc in 0..9u8 {
            for lp in 0..5u8 {
                for pb in 0..5u8 {
                    let b = props_byte(lc, lp, pb);
                    assert_eq!(props(b), Ok((u32::from(lc), u32::from(lp), u32::from(pb))), "byte {b:#04x}");
                }
            }
        }
        let e = props(9 * 5 * 5).unwrap_err();
        assert!(e.contains("past the format"), "{e}");
    }

    #[test]
    fn the_dictionary_size_covers_the_output() {
        assert_eq!(dict_for(1), MIN_DICT);
        assert_eq!(dict_for(0x40000), MIN_DICT);
        assert_eq!(dict_for(0x100001), 0x200000);
        assert_eq!(dict_for(usize::MAX / 2), MAX_DICT);
    }

    #[test]
    fn an_empty_stream_is_refused() {
        let e = decode_exact(&[], props_byte(3, 0, 2), 16).unwrap_err();
        assert!(e.contains("empty"), "{e}");
    }
}

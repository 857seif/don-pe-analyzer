//! FSG's LZ codec.
//!
//! Ported to Rust from ClamAV's `libclamav/packlibs.c` (`cli_unfsg`, `doubledl`),
//! Copyright (C) 2007-2013 Sourcefire, Inc. and (C) 2013-2026 Cisco Systems,
//! Inc., author Alberto Wu, under the GNU General Public License version 2.
//! See NOTICE.
//!
//! What this module does: it decodes one FSG-compressed stream into the bytes
//! the stub would decompress, and it refuses a stream that would read or write
//! outside the buffers it was given. What it does not do: find that stream in a
//! packed file, or rebuild a PE around the result. FSG 2.0 keeps the stream in
//! its stub with the sizes and the original entry point beside it, and where
//! exactly those fields sit has to be measured on a real file before anything
//! here is wired to a file path - see docs/PACKER-MATRIX.md.

/// The bit reader the format uses: bytes are consumed most-significant bit
/// first, and a byte is also where a literal or a distance byte comes from, so
/// the reader and the caller share one cursor.
struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    mask: u8,
}

impl<'a> Bits<'a> {
    fn new(src: &'a [u8]) -> Self {
        Bits { src, pos: 0, mask: 0x80 }
    }

    /// One bit. A mask of 0x80 means "no bits left in the byte I hold", which is
    /// how the format starts: the first bit always comes from a fresh byte.
    fn bit(&mut self) -> Result<u32, String> {
        let old = self.mask;
        let mut mask = old.wrapping_mul(2);
        let mut byte = old;
        if old & 0x7f == 0 {
            if self.pos >= self.src.len() {
                return Err("FSG: the bit stream ran out of input".into());
            }
            byte = self.src[self.pos];
            self.pos += 1;
            mask = byte.wrapping_mul(2).wrapping_add(1);
        }
        self.mask = mask;
        Ok((byte >> 7) as u32)
    }

    /// The next byte the cursor points at, used where the format reads a literal
    /// or a distance out of the stream itself.
    fn byte(&mut self) -> Result<u32, String> {
        if self.pos >= self.src.len() {
            return Err("FSG: the stream ran out of bytes".into());
        }
        let b = self.src[self.pos] as u32;
        self.pos += 1;
        Ok(b)
    }
}

/// Decode one FSG stream to exactly `dsize` bytes.
///
/// The first byte of the stream is copied out as it stands, then each step is a
/// literal byte or a back-reference. A back-reference with distance zero ends
/// the stream. Anything that would read past the input, write past `dsize`, or
/// copy from before the start of the output is an error rather than a guess.
pub fn unfsg(source: &[u8], dsize: usize) -> Result<Vec<u8>, String> {
    if source.is_empty() {
        return Err("FSG: an empty stream".into());
    }
    if dsize == 0 {
        return Err("FSG: the declared output size is zero".into());
    }
    let mut bits = Bits::new(source);
    let mut out: Vec<u8> = Vec::with_capacity(dsize.min(1 << 24));
    let first = bits.byte()? as u8;
    out.push(first);
    let mut oldback: u32 = 0;
    let mut lostbit: u32 = 1;
    loop {
        if bits.bit()? == 0 {
            if out.len() >= dsize {
                return Err("FSG: a literal would write past the declared output size".into());
            }
            let b = bits.byte()? as u8;
            out.push(b);
            lostbit = 1;
            continue;
        }
        let mut backsize: u32;
        let backbytes: u32;
        if bits.bit()? == 1 {
            if bits.bit()? == 1 {
                lostbit = 1;
                backsize = 1;
                let mut dist: u32 = 0x10;
                while dist < 0x100 {
                    dist = dist * 2 + bits.bit()?;
                }
                dist &= 0xff;
                if dist == 0 {
                    if out.len() >= dsize {
                        return Err("FSG: a zero literal would write past the declared output size".into());
                    }
                    out.push(0);
                    continue;
                }
                backbytes = dist;
            } else {
                let b = bits.byte()?;
                backsize = (b & 1) + 2;
                let dist = (b & 0xff) >> 1;
                if dist == 0 {
                    break;
                }
                oldback = dist;
                lostbit = 0;
                backbytes = dist;
            }
        } else {
            backsize = 1;
            loop {
                backsize = backsize * 2 + bits.bit()?;
                if bits.bit()? == 0 {
                    break;
                }
            }
            let len = backsize.wrapping_sub(1).wrapping_sub(lostbit);
            if len == 0 {
                backsize = 1;
                loop {
                    backsize = backsize * 2 + bits.bit()?;
                    if bits.bit()? == 0 {
                        break;
                    }
                }
                backbytes = oldback;
            } else {
                let b = bits.byte()?;
                let dist = b + ((len - 1) << 8);
                backsize = 1;
                loop {
                    backsize = backsize * 2 + bits.bit()?;
                    if bits.bit()? == 0 {
                        break;
                    }
                }
                if dist >= 0x7d00 {
                    backsize += 1;
                }
                if dist >= 0x500 {
                    backsize += 1;
                }
                if dist <= 0x7f {
                    backsize += 2;
                }
                oldback = dist;
                backbytes = dist;
            }
            lostbit = 0;
        }
        let start = match (out.len() as u64).checked_sub(backbytes as u64) {
            Some(s) => s as usize,
            None => return Err(format!("FSG: a back-reference of {backbytes} reaches before the output")),
        };
        if out.len() + backsize as usize > dsize {
            return Err("FSG: a back-reference would write past the declared output size".into());
        }
        for i in 0..backsize as usize {
            let v = out[start + i];
            out.push(v);
        }
    }
    if out.len() != dsize {
        return Err(format!("FSG: the stream ended after {} of the {dsize} bytes it declares", out.len()));
    }
    Ok(out)
}

/// MEW's stub compresses with the same stream format FSG's does. ClamAV keeps
/// two copies of this loop, `cli_unfsg` and `unmew`, and the difference between
/// them is a missing size guard and debug logging, so one decoder serves both
/// families; the second name is here so a caller can say which packer it is
/// reading.
pub fn unmew(source: &[u8], dsize: usize) -> Result<Vec<u8>, String> {
    unfsg(source, dsize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_of_one_literal_decodes_to_that_byte() {
        // 'A' is the byte the format copies out as it stands, then one bit of 0
        // reads the next byte as a literal, then a back-reference of distance
        // zero ends the stream.
        let stream = [b'A', 0b0110_0000, b'B', 0x00];
        assert_eq!(unfsg(&stream, 2).unwrap(), b"AB");
    }

    #[test]
    fn a_stream_that_ends_at_once_decodes_to_its_first_byte() {
        // The first bit pair is 1,1,0: the "0" arm reads a byte whose low half is
        // zero, and a distance of zero ends the stream.
        let stream = [0x41, 0b1100_0000, 0x00];
        assert_eq!(unfsg(&stream, 1).unwrap(), b"A");
    }

    #[test]
    fn a_stream_that_runs_out_is_an_error_not_a_short_output() {
        let stream = [b'A', 0b0110_0000];
        let e = unfsg(&stream, 2).unwrap_err();
        assert!(e.contains("ran out"), "{e}");
    }

    #[test]
    fn a_declared_size_the_stream_does_not_reach_is_an_error() {
        let stream = [b'A', 0b0110_0000, b'B', 0x00];
        let e = unfsg(&stream, 40).unwrap_err();
        assert!(e.contains("declares"), "{e}");
    }

    #[test]
    fn the_mew_entry_point_decodes_the_same_stream_the_same_way() {
        let stream = [b'A', 0b0110_0000, b'B', 0x00];
        assert_eq!(unmew(&stream, 2).unwrap(), unfsg(&stream, 2).unwrap());
        assert_eq!(unmew(&stream, 2).unwrap(), b"AB");
    }

    #[test]
    fn a_back_reference_past_the_declared_output_is_refused() {
        let stream = [b'A', 0b0110_0000, b'B', 0x00];
        let e = unfsg(&stream, 1).unwrap_err();
        assert!(e.contains("past the declared output size"), "{e}");
    }
}

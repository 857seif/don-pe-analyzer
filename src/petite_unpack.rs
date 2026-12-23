//! Petite's LZ codec.
//!
//! Ported to Rust from ClamAV's `libclamav/petite.c` (the inflate loop of
//! `petite_inflate2x_1to9`), Copyright (C) 2007-2013 Sourcefire, Inc. and
//! (C) 2013-2026 Cisco Systems, Inc., author Alberto Wu, under the GNU General
//! Public License version 2. See NOTICE.
//!
//! What this module does: it decodes one Petite 2.2 stream to the byte count the
//! stub declares, and refuses a stream that would read outside its input, write
//! past that count, or copy from before the start of the output. What it does
//! not do: walk Petite's stub for its section table, unmangle the import table,
//! decrypt the original entry point, or rebuild the PE. Those are the parts
//! ClamAV does around this loop, and each needs a real file to measure against -
//! see docs/PACKER-MATRIX.md.
//!
//! One deliberate difference from the C: where the reference takes a negative
//! back distance into a length and lets unsigned arithmetic wrap, this returns
//! an error. A wrapped length is not a decode, and the file it comes from is
//! damaged rather than packed in a way we understand.

/// The bit reader the format uses: most-significant bit first, sharing its
/// cursor with the bytes literals come from.
struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    mask: u8,
}

impl<'a> Bits<'a> {
    fn new(src: &'a [u8]) -> Self {
        Bits { src, pos: 0, mask: 0x80 }
    }

    fn bit(&mut self) -> Result<u32, String> {
        let old = self.mask;
        let mut mask = old.wrapping_mul(2);
        let mut byte = old;
        if old & 0x7f == 0 {
            if self.pos >= self.src.len() {
                return Err("Petite: the bit stream ran out of input".into());
            }
            byte = self.src[self.pos];
            self.pos += 1;
            mask = byte.wrapping_mul(2).wrapping_add(1);
        }
        self.mask = mask;
        Ok((byte >> 7) as u32)
    }

    fn byte(&mut self) -> Result<u8, String> {
        if self.pos >= self.src.len() {
            return Err("Petite: the stream ran out of bytes".into());
        }
        let b = self.src[self.pos];
        self.pos += 1;
        Ok(b)
    }
}

/// Decode one Petite stream to exactly `dst_len` bytes.
///
/// The first byte is copied out as it stands; after that a zero bit is a
/// literal, which the format stores xored with the number of bytes still to
/// come, and a one bit starts a back-reference whose distance grows with the
/// section size.
pub fn inflate(src: &[u8], dst_len: usize) -> Result<Vec<u8>, String> {
    if src.is_empty() {
        return Err("Petite: an empty stream".into());
    }
    if dst_len == 0 {
        return Err("Petite: the declared output size is zero".into());
    }
    // The thresholds and the first length come from the section's own size, the
    // way the stub picks them: a larger section gets a wider distance.
    let (check1, check2, goback): (i64, i64, i64) = if dst_len < 0x10000 {
        (0x0FFFFC060, 0x0FFFFFC60, 5)
    } else if dst_len < 0x40000 {
        (0x0FFFF8180, 0x0FFFFF980, 7)
    } else {
        (0x0FFFF8300, 0x0FFFFFB00, 8)
    };
    let mut bits = Bits::new(src);
    let mut out: Vec<u8> = Vec::with_capacity(dst_len.min(1 << 24));
    out.push(bits.byte()?);
    let mut size = dst_len - 1;
    let mut backbytes: i64 = 0;
    let mut oldback: i64 = 0;
    while size > 0 {
        if bits.bit()? == 0 {
            let b = bits.byte()?;
            out.push(b ^ (size as u8));
            size -= 1;
            continue;
        }
        let mut addsize: i64 = 0;
        backbytes += 1;
        loop {
            if backbytes >= (i32::MAX / 2) as i64 {
                return Err("Petite: the back distance grows without bound, which is not a stream this format defines".into());
            }
            backbytes = backbytes * 2 + bits.bit()? as i64;
            if bits.bit()? == 0 {
                break;
            }
        }
        backbytes -= 3;
        let mut backsize: i64;
        if backbytes >= 0 {
            backsize = goback;
            loop {
                if backbytes >= (i32::MAX / 2) as i64 {
                    return Err("Petite: the back distance grows without bound, which is not a stream this format defines".into());
                }
                backbytes = backbytes * 2 + bits.bit()? as i64;
                backsize -= 1;
                if backsize == 0 {
                    break;
                }
            }
            backbytes = !backbytes;
            addsize = 1 + (backbytes < check2) as i64 + (backbytes < check1) as i64;
            oldback = backbytes;
        } else {
            if backbytes + 1 <= 0 {
                return Err("Petite: a back distance the format does not define, refused rather than wrapped".into());
            }
            backsize = backbytes + 1;
            backbytes = oldback;
        }
        backsize = backsize * 2 + bits.bit()? as i64;
        backsize = backsize * 2 + bits.bit()? as i64;
        if backsize == 0 {
            backsize = 1;
            loop {
                backsize = backsize * 2 + bits.bit()? as i64;
                if bits.bit()? == 0 {
                    break;
                }
            }
            backsize += 2;
        }
        backsize += addsize;
        if backsize <= 0 || backsize as usize > size {
            return Err(format!("Petite: a back-reference of {backsize} byte(s) does not fit in the {size} left"));
        }
        let start = out.len() as i64 + backbytes;
        if start < 0 {
            return Err(format!("Petite: a back-reference of {backbytes} reaches before the output"));
        }
        if start as usize >= out.len() {
            // A distance of zero, or one that points past the bytes already
            // written, has nothing to copy from: the reference reads its own
            // uninitialised destination here, and so does not decode to anything.
            return Err(format!("Petite: a back-reference of {backbytes} points at nothing already decoded"));
        }
        for i in 0..backsize as usize {
            let v = out[start as usize + i];
            out.push(v);
        }
        size -= backsize as usize;
        backbytes = 0;
    }
    if out.len() != dst_len {
        return Err(format!("Petite: the stream ended after {} of the {dst_len} bytes it declares", out.len()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_literal_is_stored_xored_with_the_bytes_still_to_come() {
        // 0x41 is copied out as it stands; the bit byte 0x20 starts with a zero,
        // so the next byte is a literal, and it is xored with the one byte that
        // is still to come.
        let stream = [0x41, 0x20, 0x42];
        assert_eq!(inflate(&stream, 2).unwrap(), vec![0x41, 0x42 ^ 1]);
    }

    #[test]
    fn each_literal_carries_its_own_remaining_count() {
        let stream = [0x41, 0x20, 0x42, 0x43];
        assert_eq!(inflate(&stream, 3).unwrap(), vec![0x41, 0x42 ^ 2, 0x43 ^ 1]);
    }

    #[test]
    fn a_stream_that_runs_out_is_an_error_not_a_short_output() {
        let stream = [0x41, 0x20];
        let e = inflate(&stream, 3).unwrap_err();
        assert!(e.contains("ran out"), "{e}");
    }

    #[test]
    fn a_declared_size_the_stream_does_not_reach_is_an_error() {
        let stream = [0x41, 0x20, 0x42];
        let e = inflate(&stream, 40).unwrap_err();
        assert!(e.contains("ran out") || e.contains("declares"), "{e}");
    }

    #[test]
    fn a_back_reference_copies_from_the_bytes_already_written() {
        // 0x41 as it stands, then a match: bits 1,1,0 give a distance code that
        // lands on the one-byte back-reference, five zero bits leave the
        // distance at one, and the two length bits make four bytes, so the
        // single byte already written is repeated to fill five.
        let stream = [0x41, 0b1100_0000, 0b0100_0000];
        assert_eq!(inflate(&stream, 5).unwrap(), vec![b'A'; 5]);
    }

    #[test]
    fn a_length_the_format_does_not_define_is_refused_rather_than_wrapped() {
        // A match whose distance code leaves the length at zero or below is where
        // the reference lets unsigned arithmetic wrap into a huge length.
        let stream = [0x41, 0b1000_0000];
        let e = inflate(&stream, 8).unwrap_err();
        assert!(e.contains("does not define"), "{e}");
    }

    #[test]
    fn an_empty_stream_is_refused() {
        assert!(inflate(&[], 4).unwrap_err().contains("empty"));
    }
}

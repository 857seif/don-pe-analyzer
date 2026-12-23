//! PECompact 2's loader decompressor, ported from the file's own stub.
//!
//! The loop below is a transcription of the routine the loader calls at RVA
//! 0xd6f1c in `PECompact_pecompact_calc.exe`, read out with Don's disassembler
//! rather than from any reference implementation. It is a bit-oriented LZ: a
//! flag bit chooses between a literal and a match, lengths and distances come
//! out of the bit stream, and the short form carries its distance in the top
//! seven bits of a byte. See docs/PACKER-MATRIX.md for the parameter block that
//! says where the stream and this routine sit.
//!
//! The stream is at file 0x4d154 - RVA 0xd6354, which the parameter block names,
//! inside `.rsrc`'s raw data and not in `.text`. From there this decodes 5908
//! bytes that match, byte for byte, the buffer an emulated run of the stub
//! produced, except for three bytes at 0x924 that the loader itself writes after
//! the call (it stores the decompressor's RVA at +0x14 of the block it copied),
//! and the token stream matches the stub's 2358 copies one for one in
//! destination and length. What is not done: finding that stream in a file that
//! has not been measured, rebuilding the PE, and the second stage the decoded
//! blob runs - so nothing here is wired to a file path or claimed as an unpack. The transcription is kept because every branch of it is
//! read from the file, and the gap is in the transcription, not in the layout.

/// The stub's bit reader: the mask doubles, and a spent mask reloads a byte and
/// shifts the first bit in.
struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    mask: u8,
}

impl<'a> Bits<'a> {
    fn new(src: &'a [u8]) -> Self {
        Bits { src, pos: 0, mask: 0x80 }
    }

    fn bit(&mut self) -> Result<bool, String> {
        let old = self.mask;
        let mut mask = old.wrapping_mul(2);
        let mut byte = old;
        if old & 0x7f == 0 {
            if self.pos >= self.src.len() {
                return Err("PECompact: the bit stream ran out of input".into());
            }
            byte = self.src[self.pos];
            self.pos += 1;
            mask = byte.wrapping_mul(2).wrapping_add(1);
        }
        self.mask = mask;
        Ok(byte & 0x80 != 0)
    }

    fn byte(&mut self) -> Result<u8, String> {
        if self.pos >= self.src.len() {
            return Err("PECompact: the stream ran out of bytes".into());
        }
        let b = self.src[self.pos];
        self.pos += 1;
        Ok(b)
    }
}

/// The stub's variable-length integer: start at one and shift bits in until a
/// zero bit ends it.
fn gamma(bits: &mut Bits, start: u32) -> Result<u32, String> {
    let mut v = start;
    loop {
        v = v.wrapping_mul(2).wrapping_add(bits.bit()? as u32);
        if !bits.bit()? {
            return Ok(v);
        }
    }
}

/// Decode one PECompact 2 stream until the stub's own end condition.
pub fn inflate(src: &[u8]) -> Result<Vec<u8>, String> {
    inflate_pos(src).map(|(out, _)| out)
}

/// Decode one stream, and say how many bytes of it the decode consumed.
///
/// The byte count is what tells a wrong decode from a right one when the output
/// size is not known in advance: a decode that stops after a fraction of the
/// stream has misread a token early, however plausible its bytes look.
pub fn inflate_pos(src: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut bits = Bits::new(src);
    let mut out: Vec<u8> = Vec::with_capacity(0x10000);
    let mut last: u32 = 0;
    let mut bl: u32 = 0;
    loop {
        out.push(bits.byte()?);
        bl = 2;
        loop {
            if !bits.bit()? {
                break;
            }
            let mut ecx: u32 = 0;
            if !bits.bit()? {
                ecx = gamma(&mut bits, 1)?.wrapping_sub(bl);
                if ecx == 0 {
                    ecx = gamma(&mut bits, 1)?;
                    bl = 1;
                    copy(&mut out, last, ecx)?;
                    continue;
                }
                let mut eax = ecx.wrapping_sub(1) << 8;
                eax |= bits.byte()? as u32;
                ecx = gamma(&mut bits, 1)?;
                if eax >= 0x7d00 {
                    ecx = ecx.wrapping_add(2);
                } else if (eax >> 8) & 0xff >= 5 {
                    ecx = ecx.wrapping_add(1);
                } else if eax <= 0x7f {
                    ecx = ecx.wrapping_add(2);
                }
                last = eax;
                bl = 1;
                copy(&mut out, last, ecx)?;
                continue;
            }
            if !bits.bit()? {
                let b = bits.byte()?;
                let eax = (b as u32) >> 1;
                if eax == 0 {
                    return Ok((out, bits.pos));
                }
                ecx = ecx.wrapping_mul(2).wrapping_add((b & 1) as u32);
                ecx = ecx.wrapping_add(1);
                ecx = ecx.wrapping_add(1);
                last = eax;
                bl = 1;
                copy(&mut out, last, ecx)?;
                continue;
            }
            bl = 2;
            ecx = ecx.wrapping_add(1);
            // The loop ends on the carry out of the 8-bit doubling, not on the
            // bit it read: al starts at 0x10, so four bits fill it and the
            // fifth doubling carries, leaving a distance of 0 to 15.
            let mut al: u8 = 0x10;
            loop {
                let b = bits.bit()? as u16;
                let sum = al as u16 * 2 + b;
                al = sum as u8;
                if sum > 0xff {
                    break;
                }
            }
            if al == 0 {
                out.push(al);
                continue;
            }
            copy(&mut out, al as u32, ecx)?;
        }
    }
}

fn copy(out: &mut Vec<u8>, distance: u32, len: u32) -> Result<(), String> {
    if distance == 0 {
        return Err("PECompact: a match with no distance".into());
    }
    if len == 0 || len > 0x1000_0000 {
        return Err(format!("PECompact: a match length of {len} is not a length"));
    }
    // The stub decompresses into a buffer it just allocated, so a match that
    // reaches before the first byte written reads zeros rather than failing.
    let start = out.len() as i64 - distance as i64;
    for i in 0..len as i64 {
        let idx = start + i;
        let v = if idx < 0 || idx as usize >= out.len() { 0 } else { out[idx as usize] };
        out.push(v);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_that_runs_out_is_an_error_not_a_short_output() {
        let e = inflate(&[0x41]).unwrap_err();
        assert!(e.contains("ran out"), "{e}");
    }

    #[test]
    fn a_match_with_no_distance_is_refused() {
        let e = copy(&mut vec![1, 2, 3], 0, 1).unwrap_err();
        assert!(e.contains("no distance"), "{e}");
    }

    #[test]
    fn a_length_that_is_not_a_length_is_refused() {
        let e = copy(&mut vec![1, 2, 3], 1, 0).unwrap_err();
        assert!(e.contains("not a length"), "{e}");
    }
}

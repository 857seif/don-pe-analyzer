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
        if start >= out.len() {
            return Err("FSG: a back-reference points at nothing already decoded".into());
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

/// What a file-level FSG decode found.
#[derive(Debug, Clone, PartialEq)]
pub struct FsgDecode {
    /// where in the file the compressed stream starts
    pub stream_at: usize,
    /// where in the file the stream ends, one past its last byte
    pub stream_end: usize,
    /// the bytes the stub would decompress, in the order it would write them
    pub out: Vec<u8>,
    /// `E8`/`E9` rel32 targets that land inside `out`, and ones that do not
    pub calls_inside: usize,
    pub calls_outside: usize,
    /// what the decoded bytes look like: entropy and call targets on instructions
    pub shape: crate::code_shape::CodeShape,
}

impl FsgDecode {
    /// The share of `E8`/`E9` targets that land inside the decoded bytes.
    ///
    /// A correct decode of code puts almost all of them inside; a wrong one puts
    /// almost none there, because a rel32 read out of the wrong place lands
    /// anywhere in the 4 GiB. It is a check on the decode, not proof of a run.
    pub fn containment(&self) -> f64 {
        let total = self.calls_inside + self.calls_outside;
        if total == 0 {
            0.0
        } else {
            self.calls_inside as f64 / total as f64
        }
    }
}

/// Decode the FSG stream a packed file carries, without running anything.
///
/// FSG 2.0 puts its stub in the header block and its stream further into the
/// file, and which offset that is depends on what the original image held, so
/// the stream is found by trying each start and keeping the one that decodes
/// cleanly: the format's own end marker has to appear, the bytes before it have
/// to satisfy every containment rule in [`unfsg`], and the result has to be big
/// enough to be a section rather than a coincidence. A wrong start fails one of
/// those almost always.
pub fn decode_pe(file: &[u8]) -> Result<FsgDecode, String> {
    let mut best: Option<FsgDecode> = None;
    let limit = file.len().min(0x4000);
    for start in 0x40..limit {
        let Ok((out, end)) = unfsg_open(file, start) else { continue };
        if out.len() < 0x400 {
            continue;
        }
        let (inside, outside) = count_calls(&out);
        // A start that decodes cleanly but produces bytes that are not code is a
        // wrong start, however cleanly it ended.
        let shape = crate::code_shape::sweep(&out, 0x1000);
        if !shape.is_code() {
            continue;
        }
        let cand = FsgDecode { stream_at: start, stream_end: end, out, calls_inside: inside, calls_outside: outside, shape };
        if best.as_ref().map(|b| cand.out.len() > b.out.len()).unwrap_or(true) {
            best = Some(cand);
        }
    }
    best.ok_or_else(|| "FSG: no stream in this file decodes cleanly, so nothing is claimed".to_string())
}

/// Decode from `start` with no declared size: the format's own end marker stops
/// it, and the length is whatever was produced.
fn unfsg_open(file: &[u8], start: usize) -> Result<(Vec<u8>, usize), String> {
    let mut bits = Bits { src: file, pos: start, mask: 0x80 };
    let mut out: Vec<u8> = Vec::with_capacity(0x10000);
    let first = bits.byte()? as u8;
    out.push(first);
    let mut oldback: u32 = 0;
    let mut lostbit: u32 = 1;
    loop {
        if bits.bit()? == 0 {
            let b = bits.byte()? as u8;
            out.push(b);
            lostbit = 1;
            continue;
        }
        let (backsize, backbytes);
        if bits.bit()? == 1 {
            if bits.bit()? == 1 {
                lostbit = 1;
                let mut dist: u32 = 0x10;
                while dist < 0x100 {
                    dist = dist * 2 + bits.bit()?;
                }
                dist &= 0xff;
                if dist == 0 {
                    out.push(0);
                    continue;
                }
                backsize = 1;
                backbytes = dist;
            } else {
                let b = bits.byte()?;
                let len = (b & 1) + 2;
                let dist = (b & 0xff) >> 1;
                if dist == 0 {
                    return Ok((out, bits.pos));
                }
                oldback = dist;
                lostbit = 0;
                backsize = len;
                backbytes = dist;
            }
        } else {
            let mut size: u32 = 1;
            loop {
                size = size * 2 + bits.bit()?;
                if bits.bit()? == 0 {
                    break;
                }
            }
            let len = size.wrapping_sub(1).wrapping_sub(lostbit);
            if len == 0 {
                let mut size: u32 = 1;
                loop {
                    size = size * 2 + bits.bit()?;
                    if bits.bit()? == 0 {
                        break;
                    }
                }
                backsize = size;
                backbytes = oldback;
            } else {
                let b = bits.byte()?;
                let dist = b + ((len - 1) << 8);
                let mut size: u32 = 1;
                loop {
                    size = size * 2 + bits.bit()?;
                    if bits.bit()? == 0 {
                        break;
                    }
                }
                let mut size = size;
                if dist >= 0x7d00 {
                    size += 1;
                }
                if dist >= 0x500 {
                    size += 1;
                }
                if dist <= 0x7f {
                    size += 2;
                }
                oldback = dist;
                backsize = size;
                backbytes = dist;
            }
            lostbit = 0;
        }
        let start_at = match (out.len() as u64).checked_sub(backbytes as u64) {
            Some(s) => s as usize,
            None => return Err("FSG: a back-reference reaches before the output".into()),
        };
        if out.len() + backsize as usize > 1 << 26 {
            return Err("FSG: the output grows past any section this format describes".into());
        }
        if start_at >= out.len() {
            // A distance of zero has nothing behind it to copy: the reference
            // reads its own uninitialised destination here.
            return Err("FSG: a back-reference points at nothing already decoded".into());
        }
        for i in 0..backsize as usize {
            let v = out[start_at + i];
            out.push(v);
        }
    }
}

fn count_calls(out: &[u8]) -> (usize, usize) {
    let mut inside = 0;
    let mut outside = 0;
    let mut i = 0;
    while i + 5 <= out.len() {
        if out[i] == 0xE8 || out[i] == 0xE9 {
            let rel = i32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]) as i64;
            let tgt = i as i64 + 5 + rel;
            if tgt >= 0 && (tgt as usize) < out.len() {
                inside += 1;
            } else {
                outside += 1;
            }
        }
        i += 1;
    }
    (inside, outside)
}

/// What a rebuilt FSG image says about itself.
#[derive(Debug, Clone, PartialEq)]
pub struct FsgRebuild {
    pub bytes: Vec<u8>,
    /// the entry point the image is given, and whether that is where the stub
    /// transferred control or only where the decoded block begins
    pub entry_rva: u32,
    pub entry_confirmed: bool,
}

/// Rebuild a PE around the decoded block, without running anything.
///
/// FSG leaves the image's import directory and resources in a section it does
/// not compress, and replaces the code section with a stream. So the rebuilt
/// image is the original headers, the decoded block as the code section at the
/// RVA that section had, and the packer's other section carried over with its
/// raw data where it was. The entry point is the start of the decoded block:
/// the stub's own transfer into it is not decoded, so the image says the entry
/// is a placement, not a recovered value.
pub fn rebuild(file: &[u8], d: &FsgDecode) -> Result<FsgRebuild, String> {
    let rd16 = |at: usize| -> Result<u16, String> {
        file.get(at..at + 2).and_then(|b| b.try_into().ok()).map(u16::from_le_bytes).ok_or_else(|| "FSG: the header is truncated".to_string())
    };
    let rd32 = |at: usize| -> Result<u32, String> {
        file.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes).ok_or_else(|| "FSG: the header is truncated".to_string())
    };
    let lfanew = rd32(0x3c)? as usize;
    if file.get(lfanew..lfanew + 4) != Some(b"PE  ") {
        return Err("FSG: no PE header to rebuild around".into());
    }
    let nsec = rd16(lfanew + 6)? as usize;
    let optsz = rd16(lfanew + 20)? as usize;
    let opt = lfanew + 24;
    let sec_tab = opt + optsz;
    let file_align = rd32(opt + 36)?.max(0x200) as usize;
    let hdr_end = sec_tab + nsec * 40;
    if file.len() < hdr_end || nsec == 0 {
        return Err("FSG: the section table does not fit in the file".into());
    }
    let align = |v: usize, a: usize| (v + a - 1) / a * a;
    let raw1 = align(hdr_end, file_align);
    let raw1_size = align(d.out.len(), file_align);
    let raw2 = raw1 + raw1_size;
    // The packer's own sections: the first holds no raw data (it is the stream's
    // destination), everything after it is carried over as it stands.
    let s1 = sec_tab;
    let s2 = sec_tab + 40;
    let (v2, vs2, rs2, ro2, ch2) = if nsec >= 2 {
        (rd32(s2 + 12)?, rd32(s2 + 8)?, rd32(s2 + 16)? as usize, rd32(s2 + 20)? as usize, rd32(s2 + 36)?)
    } else {
        (0, 0, 0, 0, 0)
    };
    if nsec >= 2 && (ro2 > file.len() || rs2 > file.len() - ro2) {
        return Err("FSG: the kept section points outside the file".into());
    }
    let mut out = vec![0u8; raw2 + align(rs2, file_align)];
    out[..hdr_end].copy_from_slice(&file[..hdr_end]);
    let put32 = |out: &mut Vec<u8>, at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    // the decoded block becomes the code section, at the RVA the first section had
    let v1 = rd32(s1 + 12)?;
    out[s1..s1 + 8].copy_from_slice(b".text\0\0\0");
    put32(&mut out, s1 + 8, d.out.len() as u32);
    put32(&mut out, s1 + 12, v1);
    put32(&mut out, s1 + 16, raw1_size as u32);
    put32(&mut out, s1 + 20, raw1 as u32);
    put32(&mut out, s1 + 36, 0x6000_0020);
    if nsec >= 2 {
        put32(&mut out, s2 + 12, v2);
        put32(&mut out, s2 + 8, vs2);
        put32(&mut out, s2 + 16, rs2 as u32);
        put32(&mut out, s2 + 20, raw2 as u32);
        put32(&mut out, s2 + 36, ch2);
    }
    out[raw1..raw1 + d.out.len()].copy_from_slice(&d.out);
    if nsec >= 2 && rs2 > 0 {
        out[raw2..raw2 + rs2].copy_from_slice(&file[ro2..ro2 + rs2]);
    }
    let entry = v1;
    put32(&mut out, opt + 16, entry);
    Ok(FsgRebuild { bytes: out, entry_rva: entry, entry_confirmed: false })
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
    fn a_real_fsg_2_0_file_decodes_to_code_that_calls_inside_itself() {
        // tests/fixtures/fsg20_fsg.exe is the FSG 2.0 packer packed with FSG
        // 2.0: entry RVA 0x154 in the header block, the first section with no raw
        // data, and the stream in the file. Nothing is executed.
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fsg20_fsg.exe")).unwrap();
        let d = decode_pe(&file).expect("the sample carries a decodable stream");
        assert_eq!(d.out.len(), 0xc000, "the decoded block is one section, not a coincidence");
        assert_eq!(d.stream_at, 0x6a0);
        assert_eq!(&d.out[..2], &[0x2b, 0xdb], "the decoded bytes are the original code, not noise");
        assert!(d.containment() > 0.8, "most E8/E9 targets land inside the decoded block: {:.3}", d.containment());
        assert!(d.calls_inside > 1000, "{}", d.calls_inside);
    }

    #[test]
    fn a_real_fsg_file_rebuilds_into_a_pe_that_re_parses() {
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fsg20_fsg.exe")).unwrap();
        let d = decode_pe(&file).unwrap();
        let r = rebuild(&file, &d).unwrap();
        let p = crate::pe_info::parse(r.bytes.clone()).expect("the rebuilt image parses");
        assert_eq!(p.headers.bits, 32);
        assert_eq!(p.headers.entry_rva, 0x1000, "the entry is the start of the decoded block");
        assert_eq!(p.sections.len(), 2, "the code section and the packer's kept section");
        assert_eq!(p.sections[0].virtual_address, 0x1000);
        assert_eq!(p.sections[0].virtual_size.max(p.sections[0].raw_size) as usize, d.out.len());
        let raw = p.sections[0].raw_offset as usize;
        assert_eq!(&r.bytes[raw..raw + 2], &[0x2b, 0xdb], "the decoded code is in the file");
        assert!(!r.entry_confirmed, "the entry is a placement until the stub's transfer is decoded");
    }

    #[test]
    fn a_file_with_no_fsg_stream_is_refused() {
        let e = decode_pe(&vec![0u8; 0x2000]).unwrap_err();
        assert!(e.contains("nothing is claimed"), "{e}");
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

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
//! Two deliberate differences from the C. Where the reference takes a back
//! distance below -1 into a length and lets unsigned arithmetic wrap, this
//! returns an error: a wrapped length is not a decode. And where a match runs
//! past the length its record declares, the reference writes the whole match
//! into the image while this copies only the bytes that length still needs, so
//! the declared bytes come out the same and nothing is written past them.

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
    inflate_over(src, dst_len, &[])
}

/// Decode one Petite stream over the bytes the destination already holds.
///
/// The stub inflates in place: its output buffer is the image, so a reference
/// that reaches to or past the byte being written reads what the image already
/// has there rather than uninitialised memory. `prior` is the destination's
/// content before this stream is written, so those references decode to the
/// bytes a run would actually see.
pub fn inflate_over(src: &[u8], dst_len: usize, prior: &[u8]) -> Result<Vec<u8>, String> {
    let image = prior.to_vec();
    inflate_at(src, dst_len, &image, 0)
}

/// Decode one Petite stream into `image` at `dest`, reading back into the image
/// for references that reach before the stream's own output.
///
/// This is what the stub does: its output buffer is the image, so a reference
/// can point at bytes that were in the image before this stream started writing
/// - the packed data, another section, or the stub itself - and those are the
/// bytes a run would see.
pub fn inflate_at(src: &[u8], dst_len: usize, image: &[u8], dest: usize) -> Result<Vec<u8>, String> {
    if src.is_empty() {
        return Err("Petite: an empty stream".into());
    }
    if dst_len == 0 {
        return Err("Petite: the declared output size is zero".into());
    }
    // The thresholds and the first length come from the section's own size, the
    // way the stub picks them: a larger section gets a wider distance.
    // The reference compares the inverted distance against these two constants
    // cast to a signed int, so they are negative thresholds on the distance
    // (928 and 16288 bytes here), and each one the distance passes adds a byte
    // to the match length.
    let (check1, check2, goback): (i64, i64, i64) = if dst_len < 0x10000 {
        (-0x3FA0, -0x3A0, 5)
    } else if dst_len < 0x40000 {
        (-0x7E80, -0x680, 7)
    } else {
        (-0x7D00, -0x500, 8)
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
            // The distance here is the one the previous reference set, inverted,
            // so it is at most -1. -1 gives a length of zero, which the extended
            // length below fills in; 0 is a first reference with no distance yet.
            // Anything further back would wrap to a huge length in the reference
            // implementation's unsigned arithmetic, which is not a decode.
            if backbytes < -1 {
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
        if backsize <= 0 {
            return Err(format!("Petite: a back-reference of {backsize} byte(s) is not a length"));
        }
        let start = (out.len() as i64)
            .checked_add(backbytes)
            .ok_or_else(|| "Petite: a back distance that cannot be represented is refused rather than wrapped".to_string())?;
        // The read may land anywhere in the image, but not before its start; a
        // read past what the image holds is caught byte by byte below.
        let abs_start = start
            .checked_add(dest as i64)
            .ok_or_else(|| "Petite: a back-reference that cannot be represented is refused rather than wrapped".to_string())?;
        if abs_start < 0 {
            return Err(format!("Petite: a back-reference of {backbytes} reaches outside the image"));
        }
        // A match that runs past the length the record declares copies only the
        // bytes that length still needs: the reference implementation writes the
        // whole match into the image, so the bytes inside the declared length are
        // the same either way and the ones past it are not this stream's output.
        let n = (backsize as usize).min(size);
        for i in 0..n {
            let at = start + i as i64;
            let v = if at >= 0 && (at as usize) < out.len() {
                out[at as usize]
            } else {
                // A reference that reaches back before this record's output is
                // read from the image, where the stub's own copy of the packed
                // data still sits. One that reaches before the image itself is
                // refused rather than wrapped.
                let abs = (dest as i64).checked_add(at).ok_or_else(|| {
                    "Petite: a back-reference that cannot be represented is refused rather than wrapped".to_string()
                })?;
                if abs < 0 {
                    return Err(format!("Petite: a back-reference of {backbytes} reaches outside the image"));
                }
                match image.get(abs as usize) {
                    Some(b) => *b,
                    None => {
                        return Err(format!(
                            "Petite: a back-reference of {backbytes} reads past the end of the image"
                        ))
                    }
                }
            };
            out.push(v);
        }
        size -= n;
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
        // 0x41 as it stands, then a literal that the format stores xored with
        // the count still to come, then a match: the distance code leaves the
        // distance at one, so it repeats the byte just written. The match asks
        // for five bytes with three left, which is the case the reference writes
        // past the declared length and this stops at it.
        let stream = [0x41, 0b0110_0000, 0x00, 0x00];
        assert_eq!(inflate(&stream, 5).unwrap(), vec![0x41, 0x04, 0x04, 0x04, 0x04]);
    }

    #[test]
    fn a_match_with_no_distance_is_refused_rather_than_read_past_the_image() {
        // A match with no distance yet reads at the byte being written, which is
        // past the end of a destination that holds nothing else.
        let stream = [0x41, 0b1000_0000];
        let e = inflate(&stream, 8).unwrap_err();
        assert!(e.contains("image"), "{e}");
    }

    #[test]
    fn no_stream_panics_the_decoder() {
        // A back-reference whose distance cannot be represented used to overflow
        // in release builds and panic in debug ones. Any stream, however broken,
        // has to come back as a value or an error.
        let mut seed = 0x1234_5678u32;
        for _ in 0..64 {
            let mut s = Vec::with_capacity(64);
            for _ in 0..64 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                s.push((seed >> 16) as u8);
            }
            let image = vec![0u8; 0x2000];
            let _ = inflate_at(&s, 0x800, &image, 0x400);
            let _ = inflate_at(&s, 0x40, &image, 0);
        }
    }

    #[test]
    fn an_empty_stream_is_refused() {
        assert!(inflate(&[], 4).unwrap_err().contains("empty"));
    }
}

/// One original section the stub writes back into the image.
#[derive(Debug, Clone, PartialEq)]
pub struct PetiteSection {
    /// the RVA the stub unpacks this section to, which is the RVA the original
    /// section had, not a new one
    pub rva: u32,
    /// the bytes the stub writes there
    pub len: usize,
    /// the size the rebuilt section should claim, which the stub takes from the
    /// end of the block before it where that is larger
    pub vsz: u32,
}

/// What a file-level Petite decode found.
#[derive(Debug, Clone, PartialEq)]
pub struct PetiteDecode {
    /// where in the file the record table starts
    pub table_at: usize,
    /// the original sections, in the order the table lists them
    pub sections: Vec<PetiteSection>,
    /// the image after the stub's own work: packed sections where they were,
    /// each original section at its RVA
    pub image: Vec<u8>,
    /// stored (uncompressed) blocks moved into place, which carry no section
    pub stored_blocks: usize,
    /// one past the last byte the last record wrote, which is where the stub's
    /// own code begins in the image
    pub tail_at: usize,
    /// `E8`/`E9` rel32 targets that land inside a decoded section, and ones
    /// that do not
    pub calls_inside: usize,
    pub calls_outside: usize,
    /// what the decoded code section looks like: entropy and call targets on
    /// instructions
    pub shape: crate::code_shape::CodeShape,
}

impl PetiteDecode {
    /// The share of `E8`/`E9` targets that land inside the decoded sections.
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

fn rd32(b: &[u8], at: usize) -> Result<u32, String> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "Petite: a header or record field runs past the end of the file".to_string())
}

/// Walk the stub's record table and run the codec over every record.
///
/// Petite 2.2 keeps a table of 16-byte `(srva, size, thisrva, unused)` records at
/// the last section's RVA plus 0x1b8, ending at a zero `srva`. A record with bit
/// 31 of `srva` set is a block that was stored, not compressed: `size` counts
/// dwords and the copy is anchored at the end of both runs. Every other record
/// is a stream at `srva` that unpacks to `thisrva`, `size` bytes long.
///
/// The stub works on the image, not on the file: `srva` and `thisrva` are RVAs,
/// so the sections are first placed where the loader would put them and the
/// records are walked there. Nothing is executed.
pub fn decode_pe(file: &[u8]) -> Result<PetiteDecode, String> {
    let p = crate::pe_info::parse(file.to_vec()).map_err(|e| format!("Petite: the file does not parse as a PE: {e}"))?;
    if p.sections.is_empty() {
        return Err("Petite: the file has no sections".to_string());
    }
    let mut first: Option<String> = None;
    for table_at in table_candidates(file, &p) {
        match decode_at(file, &p, table_at) {
            Ok(d) => return Ok(d),
            Err(e) => {
                if first.is_none() {
                    first = Some(e);
                }
            }
        }
    }
    Err(first.unwrap_or_else(|| "Petite: the stub names no record table".to_string()))
}

/// Where the stub's record table can be, best first.
///
/// The table's offset is a displacement the stub itself carries: it loads its
/// own base into a register and then points at the table with
/// `lea edx, [eax + disp32]`. That displacement is 0x1b8 in the build the
/// reference was written against and 0x178 in both Petite 2.2 samples in hand,
/// so it is read out of the stub rather than assumed. Every `lea r32, [r32 +
/// disp32]` in the stub section is a candidate, the reference's own 0x1b8 is
/// kept as the last one, and `decode_at` decides: a candidate that does not walk
/// a table that decodes is refused like any other wrong start.
fn table_candidates(file: &[u8], p: &crate::pe_info::Parsed) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    let stub = p.sections.iter().find(|s| {
        let ep = p.headers.entry_rva;
        ep >= s.virtual_address && (ep - s.virtual_address) < s.virtual_size.max(s.raw_size)
    });
    if let Some(stub) = stub {
        let raw = stub.raw_offset as usize;
        let n = (stub.raw_size as usize).min(file.len().saturating_sub(raw));
        if let Some(code) = file.get(raw..raw + n) {
            for i in 0..code.len().saturating_sub(6) {
                if code[i] != 0x8d || code[i + 1] & 0xf8 != 0x90 {
                    continue;
                }
                let disp = u32::from_le_bytes([code[i + 2], code[i + 3], code[i + 4], code[i + 5]]) as usize;
                if disp < 0x40 || disp >= stub.virtual_size.max(stub.raw_size) as usize {
                    continue;
                }
                let at = stub.virtual_address as usize + disp;
                if !out.contains(&at) {
                    out.push(at);
                }
            }
        }
    }
    let last = p.sections.last().map(|s| s.virtual_address as usize + 0x1b8).unwrap_or(0x1b8);
    if !out.contains(&last) {
        out.push(last);
    }
    out
}

fn decode_at(file: &[u8], p: &crate::pe_info::Parsed, table_at: usize) -> Result<PetiteDecode, String> {
    let img_end = p
        .sections
        .iter()
        .map(|s| s.virtual_address as usize + s.virtual_size.max(s.raw_size) as usize)
        .max()
        .unwrap_or(0)
        .max(table_at + 0x200);
    if img_end > 0x1000_0000 {
        return Err("Petite: the image the stub would build is larger than 256 MiB, so nothing is claimed".into());
    }
    let mut image = vec![0u8; img_end];
    for s in &p.sections {
        let rva = s.virtual_address as usize;
        let raw = s.raw_offset as usize;
        let n = s.raw_size as usize;
        if n == 0 || raw.checked_add(n).map(|e| e > file.len()).unwrap_or(true) || rva + n > image.len() {
            continue;
        }
        image[rva..rva + n].copy_from_slice(&file[raw..raw + n]);
    }
    let mut at = table_at;
    let mut sections: Vec<PetiteSection> = Vec::new();
    let mut stored_blocks = 0usize;
    let mut bottom: Option<u32> = None;
    let mut tail_at = 0usize;
    loop {
        if sections.len() >= 96 {
            return Err("Petite: the record table runs past the 96 sections the stub allows".into());
        }
        let srva = rd32(&image, at)?;
        if srva == 0 {
            break;
        }
        if srva & 0x8000_0000 != 0 {
            // stored block: `size` dwords, both runs anchored at their end
            let dwords = (srva & 0x7fff_ffff) as usize;
            let src = rd32(&image, at + 4)? as usize;
            let dst = rd32(&image, at + 8)? as usize;
            let n = dwords
                .checked_mul(4)
                .filter(|n| *n > 0)
                .ok_or_else(|| "Petite: a stored block declares no bytes".to_string())?;
            let from = src
                .checked_sub(n - 4)
                .ok_or_else(|| "Petite: a stored block starts before the image".to_string())?;
            let to = dst
                .checked_sub(n - 4)
                .ok_or_else(|| "Petite: a stored block lands before the image".to_string())?;
            if from + n > image.len() || to + n > image.len() {
                return Err("Petite: a stored block points outside the image".into());
            }
            image.copy_within(from..from + n, to);
            bottom = Some(dst as u32 + 4);
            stored_blocks += 1;
            at += 0x0c;
        } else {
            let size = rd32(&image, at + 4)? as usize;
            let thisrva = rd32(&image, at + 8)? as usize;
            at += 0x10;
            if size == 0 {
                // a ghost section: the stub counts it and writes nothing
                continue;
            }
            let src = srva as usize;
            if src >= image.len() || thisrva + size > image.len() {
                return Err("Petite: a record points outside the image".into());
            }
            let out = {
                let stream = image[src..].to_vec();
                let whole = image.clone();
                inflate_at(&stream, size, &whole, thisrva)?
            };
            image[thisrva..thisrva + size].copy_from_slice(&out);
            tail_at = thisrva + size;
            let vsz = match bottom {
                Some(b) if b as i64 - thisrva as i64 > 0 => b - thisrva as u32,
                _ => size as u32,
            };
            sections.push(PetiteSection { rva: thisrva as u32, len: size, vsz });
        }
    }
    if sections.is_empty() {
        return Err("Petite: the table has no compressed record, so nothing is claimed".into());
    }
    // Each record's claimed size is the space from its own RVA to the end of the
    // original section, which is what the stub's own copy does. Once a build
    // splits one section into several pieces those claims overlap, and a PE
    // cannot: the lookup for an RVA would find the first piece and stop, which
    // made the entry point in a later piece look like it had no file data. Clamp
    // each piece to where the next one starts.
    sections.sort_by_key(|s| s.rva);
    for i in 0..sections.len().saturating_sub(1) {
        let next = sections[i + 1].rva;
        let cur = sections[i].rva;
        if next > cur {
            sections[i].vsz = sections[i].vsz.min(next - cur).max(sections[i].len as u32);
        }
    }
    let (inside, outside) = count_calls(&image, &sections);
    // The table has to have produced code, not just bytes: a record walk over a
    // file that is not Petite-packed can inflate something and still be wrong.
    let code = sections.iter().min_by_key(|s| s.rva).map(|s| s.rva as usize).unwrap_or(0);
    let len = sections.iter().min_by_key(|s| s.rva).map(|s| s.len).unwrap_or(0);
    let shape = crate::code_shape::sweep(&image[code..code + len], code as u64);
    if !shape.is_code() {
        return Err(format!("Petite: the decoded code section does not look like code ({}), so nothing is claimed", shape.summary()));
    }
    Ok(PetiteDecode { table_at, sections, image, stored_blocks, tail_at, calls_inside: inside, calls_outside: outside, shape })
}

/// Count `E8`/`E9` rel32 targets that land inside a decoded section.
///
/// Only the lowest-RVA decoded section is scanned: that is the original code
/// section, and the others are resources and data, where a byte that happens to
/// be `E8` is not an instruction and counting it would drown the measurement in
/// noise. Targets are checked against every decoded section, because code calls
/// into the ones after it.
fn count_calls(image: &[u8], sections: &[PetiteSection]) -> (usize, usize) {
    let mut inside = 0usize;
    let mut outside = 0usize;
    for s in sections.iter().min_by_key(|s| s.rva) {
        let start = s.rva as usize;
        let end = (start + s.len).min(image.len());
        // Decoded instructions, not a byte scan: an immediate that happens to
        // hold E8 or E9 is not a call, and counting those bytes as calls is what
        // made a correct decode of the 2.2 samples measure 0.380 instead of
        // 0.711. The sweep is the same one `code_shape` uses.
        for target in crate::code_shape::relative_targets(&image[start..end], start as u64) {
            let lands = sections
                .iter()
                .any(|t| target >= t.rva as u64 && target < t.rva as u64 + t.len as u64);
            if lands {
                inside += 1;
            } else {
                outside += 1;
            }
        }
    }
    (inside, outside)
}


/// What the stub's own code says about the original entry point and imports.
#[derive(Debug, Clone, PartialEq)]
pub struct PetiteTail {
    /// the entry point the stub recorded, decrypted with the value the two
    /// magic words give; a value, not a placement
    pub entry_rva: u32,
    /// where the stub's array of imports sits
    pub imports_rva: u32,
    /// whether the import array is mangled and has to be rebuilt
    pub imports_mangled: bool,
    /// how many bytes at the end of the last section are the stub's own code
    pub stub_len: usize,
    /// the reloc skew the stub was found under, 0 when the original had none
    pub skew: u32,
}

/// Read the entry point and the import array out of the stub's own code.
///
/// The stub sits at the end of the last section it wrote, and its code carries
/// the original entry point and the import array as two words xored with a
/// value the code itself gives. The reference finds the code by two long magic
/// words and then decrypts those two fields; this does the same reads over the
/// image and refuses anything that does not land inside it, so a file that is
/// not Petite-packed comes back as nothing rather than as a made-up entry point.
pub fn tail(image: &[u8], end: usize) -> Option<PetiteTail> {
    const GROWN: usize = 0x355;
    const SKEW: u32 = 0x35;
    let rd = |at: i64| -> Option<u32> {
        if at < 0 {
            return None;
        }
        let at = at as usize;
        image.get(at..at + 4).and_then(|s| s.try_into().ok()).map(u32::from_le_bytes)
    };
    let e = end as i64;
    let magic = |base: i64| -> bool {
        rd(base + 5 + 0x4f) == Some(0x645e_c033) && rd(base + 5 + 0x4f + 4) == Some(0x1b8b_188b)
    };
    let reloc = if end > GROWN && magic(e - GROWN as i64) {
        0u32
    } else if end > GROWN + SKEW as usize && magic(e - GROWN as i64 - SKEW as i64) {
        SKEW
    } else {
        return None;
    };
    let r = reloc as i64;
    let test1 = rd(e - GROWN as i64 + 0x0f - 8 - r)? ^ 0x9d66_61aa;
    let test2 = rd(e - GROWN as i64 + 0x0f - 4 - r)? ^ 0xe908_c483;
    if test1 != test2 {
        return None;
    }
    let entry_rva = rd(e - GROWN as i64 + 0x0f - r)? ^ test1;
    let imports_rva = rd(e - GROWN as i64 + 0x121 - r)?;
    let imports_mangled = rd(e - GROWN as i64 + 0x1c0 - r)? != 0x9090_9090;
    Some(PetiteTail { entry_rva, imports_rva, imports_mangled, stub_len: GROWN + reloc as usize, skew: reloc })
}


#[cfg(test)]
mod tail_tests {
    use super::*;

    #[test]
    fn an_image_without_the_stub_magics_has_no_entry_point_to_give() {
        let image = vec![0u8; 0x1000];
        assert_eq!(tail(&image, 0x800), None);
    }

    #[test]
    fn a_tail_that_ends_before_the_stub_could_sit_there_is_refused() {
        let image = vec![0u8; 0x1000];
        assert_eq!(tail(&image, 0x100), None);
        assert_eq!(tail(&image, 0), None);
    }
}


/// The original entry point as the stub's own first instructions give it.
///
/// Petite 2.2 opens its stub with `mov eax, <VA of the section the stub lives
/// in>` and then `push <original entry VA>`: that push installs the original
/// entry as the stub's own exception handler, which is where the stub returns
/// once the sections are decoded. Three checks gate the read, so a file that is
/// not Petite-packed comes back as nothing: the first immediate has to name the
/// section the entry point is in, the pushed value has to land in a different
/// section that comes before it, and that section has to be executable code.
pub fn entry_from_stub(file: &[u8]) -> Option<u32> {
    let p = crate::pe_info::parse(file.to_vec()).ok()?;
    let ep = p.headers.entry_rva;
    let stub = p
        .sections
        .iter()
        .find(|s| ep >= s.virtual_address && (ep - s.virtual_address) < s.virtual_size.max(s.raw_size))?;
    let off = stub.raw_offset as usize + (ep - stub.virtual_address) as usize;
    let at = file.get(off..off + 10)?;
    if at[0] != 0xb8 || at[5] != 0x68 {
        return None;
    }
    let stub_va = u64::from(u32::from_le_bytes(at[1..5].try_into().ok()?));
    let oep_va = u64::from(u32::from_le_bytes(at[6..10].try_into().ok()?));
    if stub_va != p.headers.image_base + u64::from(stub.virtual_address) {
        return None;
    }
    let rva = u32::try_from(oep_va.checked_sub(p.headers.image_base)?).ok()?;
    if rva == ep {
        return None;
    }
    let target = p
        .sections
        .iter()
        .find(|s| rva >= s.virtual_address && (rva - s.virtual_address) < s.virtual_size.max(s.raw_size))?;
    if target.virtual_address >= stub.virtual_address || target.characteristics & 0x2000_0020 == 0 {
        return None;
    }
    Some(rva)
}

/// What a rebuilt Petite image says about itself.
#[derive(Debug, Clone, PartialEq)]
pub struct PetiteRebuild {
    pub bytes: Vec<u8>,
    /// the entry point the image is given, and whether that is where the stub
    /// transferred control or only where the decoded code begins
    pub entry_rva: u32,
    pub entry_confirmed: bool,
    /// how many sections the rebuilt image has
    pub sections: usize,
}

/// Rebuild a PE around the sections the stub decoded, without running anything.
///
/// Petite keeps every original section at the RVA it had, so the rebuilt image
/// is the original headers with the decoded sections laid out at those RVAs and
/// the stub's own section dropped. That also keeps the header's data directories
/// pointing where they did: the import table, the resources and the relocations
/// live inside the sections the stub wrote back, not in a section of the
/// packer's. The entry point is the start of the first decoded section, and the
/// image says that is a placement: the stub's own code is where the original
/// entry point is recorded, and this build's stub does not carry it where the
/// reference reads it.
pub fn rebuild(file: &[u8], d: &PetiteDecode) -> Result<PetiteRebuild, String> {
    let rd16 = |at: usize| -> Result<u16, String> {
        file.get(at..at + 2).and_then(|b| b.try_into().ok()).map(u16::from_le_bytes).ok_or_else(|| "Petite: the header is truncated".to_string())
    };
    let rd32 = |at: usize| -> Result<u32, String> {
        file.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes).ok_or_else(|| "Petite: the header is truncated".to_string())
    };
    let lfanew = rd32(0x3c)? as usize;
    if file.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
        return Err("Petite: no PE header to rebuild around".into());
    }
    let nsec = rd16(lfanew + 6)? as usize;
    let optsz = rd16(lfanew + 20)? as usize;
    let opt = lfanew + 24;
    let sec_tab = opt + optsz;
    let sect_align = rd32(opt + 32)?.max(0x1000) as usize;
    let file_align = rd32(opt + 36)?.max(0x200) as usize;
    if file.len() < sec_tab + nsec * 40 || nsec == 0 {
        return Err("Petite: the section table does not fit in the file".into());
    }
    let mut secs: Vec<&PetiteSection> = d.sections.iter().collect();
    secs.sort_by_key(|s| s.rva);
    if secs.is_empty() || secs.len() > 96 {
        return Err("Petite: the rebuilt image needs between one and 96 sections".into());
    }
    let align = |v: usize, a: usize| (v + a - 1) / a * a;
    let new_tab_end = sec_tab + secs.len() * 40;
    let mut cursor = align(new_tab_end, file_align);
    let mut plan: Vec<(usize, usize, usize)> = Vec::new(); // (raw_at, raw_size, len)
    for s in &secs {
        let raw_size = align(s.len, file_align);
        plan.push((cursor, raw_size, s.len));
        cursor += raw_size;
    }
    // The stub records the original entry point in its own first instructions.
    // Where that read lands inside a section this rebuild writes, it is the entry
    // point; where it does not, the start of the first decoded section is stated
    // as a placement instead.
    let recovered = entry_from_stub(file)
        .filter(|r| secs.iter().any(|s| *r >= s.rva && (*r - s.rva) < s.vsz.max(s.len as u32)));
    let entry = recovered.unwrap_or(secs[0].rva);
    let mut out = vec![0u8; cursor];
    out[..sec_tab].copy_from_slice(&file[..sec_tab]);
    out[lfanew + 6..lfanew + 8].copy_from_slice(&(secs.len() as u16).to_le_bytes());
    let put32 = |out: &mut Vec<u8>, at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    for (i, (s, (raw_at, raw_size, len))) in secs.iter().zip(plan.iter()).enumerate() {
        let at = sec_tab + i * 40;
        // take the original entry that covered this RVA, for its name and its
        // flags, and rewrite only where it lives and how big it is
        let covering = (0..nsec).find(|k| {
            let e = sec_tab + k * 40;
            let va = u32::from_le_bytes([file[e + 12], file[e + 13], file[e + 14], file[e + 15]]) as usize;
            let vs = u32::from_le_bytes([file[e + 8], file[e + 9], file[e + 10], file[e + 11]]) as usize;
            s.rva as usize >= va && (s.rva as usize) < va + vs.max(1)
        });
        let mut named = false;
        let mut covering_flags: Option<u32> = None;
        if let Some(k) = covering {
            let e = sec_tab + k * 40;
            // a packed section often has no name left; give it the one its
            // position earns rather than carrying the blank through
            named = file[e..e + 8].iter().any(|b| *b != 0 && *b != b' ');
            if named {
                out[at..at + 8].copy_from_slice(&file[e..e + 8]);
            }
            let ch = u32::from_le_bytes([file[e + 36], file[e + 37], file[e + 38], file[e + 39]]);
            covering_flags = Some(ch);
            put32(&mut out, at + 36, ch);
        }
        // A section the packer split out of one executable original section is
        // code, and it has to stay executable: the original entry point lands in
        // one of the later pieces, not in the first. A name is only a label, so
        // an unnamed piece keeps its covering section's flags instead of being
        // demoted to data.
        let holds_entry = entry >= s.rva && (entry - s.rva) < s.len as u32;
        if !named {
            let name: &[u8] = if i == 0 || holds_entry { b".text\0\0\0" } else { b".data\0\0\0" };
            out[at..at + 8].copy_from_slice(name);
            let flags = covering_flags.unwrap_or(if i == 0 { 0x6000_0020 } else { 0xC000_0040 });
            put32(&mut out, at + 36, flags);
        }
        if holds_entry {
            let ch = u32::from_le_bytes([out[at + 36], out[at + 37], out[at + 38], out[at + 39]]);
            put32(&mut out, at + 36, ch | 0x2000_0020);
        }
        put32(&mut out, at + 8, s.vsz);
        put32(&mut out, at + 12, s.rva);
        put32(&mut out, at + 16, *raw_size as u32);
        put32(&mut out, at + 20, *raw_at as u32);
        let from = s.rva as usize;
        out[*raw_at..*raw_at + *len].copy_from_slice(&d.image[from..from + *len]);
    }
    let size_of_image = secs
        .iter()
        .map(|s| align(s.rva as usize + s.vsz as usize, sect_align))
        .max()
        .unwrap_or(sect_align);
    put32(&mut out, opt + 56, size_of_image as u32);
    put32(&mut out, opt + 16, entry);
    Ok(PetiteRebuild { bytes: out, entry_rva: entry, entry_confirmed: recovered.is_some(), sections: secs.len() })
}

#[cfg(test)]
mod rebuild_tests {
    use super::*;

    /// A 32-bit PE header with one section and nothing else, enough to rebuild
    /// around without a real file.
    fn header() -> Vec<u8> {
        let mut h = vec![0u8; 0x400];
        h[0..2].copy_from_slice(b"MZ");
        h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        h[0x80..0x84].copy_from_slice(b"PE\0\0");
        h[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes()); // machine i386
        h[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // sections
        h[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes()); // optional header size
        let opt = 0x98;
        h[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
        h[opt + 16..opt + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // entry
        h[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section align
        h[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        h
    }

    fn decode_with_one_section() -> PetiteDecode {
        let mut image = vec![0u8; 0x2000];
        image[0x1000..0x1004].copy_from_slice(&[0x55, 0x8b, 0xec, 0xc3]);
        PetiteDecode {
            table_at: 0,
            sections: vec![PetiteSection { rva: 0x1000, len: 4, vsz: 0x1000 }],
            image,
            stored_blocks: 0,
            tail_at: 0,
            calls_inside: 0,
            calls_outside: 0,
            shape: crate::code_shape::CodeShape { instructions: 0, covered: 0, total: 0, calls_on_boundary: 0, calls: 0, entropy: 0.0 },
        }
    }

    #[test]
    fn a_decoded_section_becomes_a_pe_that_parses() {
        let file = header();
        let d = decode_with_one_section();
        let r = rebuild(&file, &d).unwrap();
        let p = crate::pe_info::parse(r.bytes.clone()).expect("the rebuilt image parses");
        assert_eq!(p.sections.len(), 1);
        assert_eq!(p.sections[0].virtual_address, 0x1000);
        assert_eq!(p.sections[0].virtual_size, 0x1000);
        assert_eq!(r.entry_rva, 0x1000);
        assert!(!r.entry_confirmed, "the entry is a placement, not a recovered value");
        let raw = p.sections[0].raw_offset as usize;
        assert_eq!(&r.bytes[raw..raw + 4], &[0x55, 0x8b, 0xec, 0xc3]);
        assert_eq!(p.headers.size_of_image, 0x2000);
    }

    #[test]
    fn a_file_that_is_not_a_pe_is_refused() {
        let d = decode_with_one_section();
        let e = rebuild(&vec![0u8; 0x400], &d).unwrap_err();
        assert!(e.contains("no PE header"), "{e}");
    }

    #[test]
    fn a_decode_with_no_sections_is_refused() {
        let mut d = decode_with_one_section();
        d.sections.clear();
        let e = rebuild(&header(), &d).unwrap_err();
        assert!(e.contains("between one and 96"), "{e}");
    }
}


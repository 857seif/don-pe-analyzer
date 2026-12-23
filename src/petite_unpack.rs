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
        let start = out.len() as i64 + backbytes;
        // The read may land anywhere in the image, but not before its start; a
        // read past what the image holds is caught byte by byte below.
        let abs_start = start + dest as i64;
        if abs_start < 0 {
            return Err(format!("Petite: a back-reference of {backbytes} reaches outside the image"));
        }
        // A match that runs past the length the record declares copies only the
        // bytes that length still needs: the reference implementation writes the
        // whole match into the image, so the bytes inside the declared length are
        // the same either way and the ones past it are not this stream's output.
        let n = (backsize as usize).min(size);
        for i in 0..n {
            let at = start as usize + i;
            let v = if at < out.len() {
                out[at]
            } else {
                let abs = dest + at;
                match image.get(abs) {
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
    let last = p.sections.last().ok_or_else(|| "Petite: the file has no sections".to_string())?;
    let table_at = last.virtual_address as usize + 0x1b8;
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
    let (inside, outside) = count_calls(&image, &sections);
    Ok(PetiteDecode { table_at, sections, image, stored_blocks, tail_at, calls_inside: inside, calls_outside: outside })
}

/// Count `E8`/`E9` rel32 targets that land inside a decoded section.
///
/// Only the lowest-RVA decoded section is scanned: that is the original code
/// section, and the others are resources and data, where a byte that happens to
/// be `E8` is not an instruction and counting it would drown the measurement in
/// noise. Targets are checked against every decoded section, because code calls
/// into the ones after it.
fn count_calls(image: &[u8], sections: &[PetiteSection]) -> (usize, usize) {
    let (mut inside, mut outside) = (0usize, 0usize);
    for s in sections.iter().min_by_key(|s| s.rva) {
        let start = s.rva as usize;
        let end = start + s.len;
        let mut i = start;
        while i + 5 <= end {
            let op = image[i];
            if op == 0xe8 || op == 0xe9 {
                let rel = i32::from_le_bytes([image[i + 1], image[i + 2], image[i + 3], image[i + 4]]);
                let target = i as i64 + 5 + rel as i64;
                let lands = sections
                    .iter()
                    .any(|t| target >= t.rva as i64 && target < t.rva as i64 + t.len as i64);
                if lands {
                    inside += 1;
                } else {
                    outside += 1;
                }
                i += 5;
            } else {
                i += 1;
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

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
//! destination and length. `locate` finds the same stream in a file nothing has been run on: the entry's
//! `mov eax, <handler>` gives the handler, the parameter block sits 0x24 bytes
//! before it, and the block names the stream and the decompressor. On the sample
//! that is handler 0xd6fec, block at file 0x4ddc8, stream at 0x4d154, and 5908
//! bytes out. What is not done: rebuilding the PE, and the second stage that the
//! decoded blob runs - so nothing here is wired to a file path or claimed as an
//! unpack. The transcription is kept because every branch of it is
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

/// Where a PECompact 2 file keeps its loader, its parameter block and its stream.
#[derive(Debug, Clone, PartialEq)]
pub struct PeCompactLayout {
    /// the exception handler the entry point registers, which is where the
    /// loader's own code starts
    pub handler_rva: u32,
    /// the parameter block, 0x24 bytes before the handler
    pub params_at: usize,
    /// the compressed stream, as an RVA and as a file offset
    pub stream_rva: u32,
    pub stream_at: usize,
    /// the decompressor the loader calls
    pub decompressor_rva: u32,
    /// the image base the parameter block carries
    pub image_base: u32,
}

fn rd32(b: &[u8], at: usize) -> Result<u32, String> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "PECompact: a header field runs past the end of the file".to_string())
}

/// Find the loader, the parameter block and the stream without running anything.
///
/// PECompact 2's entry point is `mov eax, <handler>` followed by the SEH prologue
/// and a deliberate fault, and the handler sits at the end of the last section's
/// raw data with the loader's 0x24-byte parameter block immediately before it.
/// The block names the stream and the decompressor, so a file that matches that
/// shape can be read without guessing at any offset.
pub fn locate(file: &[u8]) -> Result<PeCompactLayout, String> {
    let p = crate::pe_info::parse(file.to_vec()).map_err(|e| format!("PECompact: the file does not parse as a PE: {e}"))?;
    let lfanew = rd32(file, 0x3c)? as usize;
    let opt = lfanew + 24;
    let entry_rva = p.headers.entry_rva;
    let sec = p
        .sections
        .iter()
        .find(|s| entry_rva >= s.virtual_address && entry_rva < s.virtual_address + s.virtual_size.max(s.raw_size))
        .ok_or_else(|| "PECompact: the entry point is not inside any section".to_string())?;
    let entry_at = sec.raw_offset as usize + (entry_rva - sec.virtual_address) as usize;
    if file.get(entry_at) != Some(&0xb8) {
        return Err("PECompact: the entry point does not start with the loader's mov eax, handler".into());
    }
    let header_base = rd32(file, opt + 28)?;
    let handler = rd32(file, entry_at + 1)?;
    if handler == 0 {
        return Err("PECompact: the entry point registers no handler".into());
    }
    // the entry pushes the handler as an address, so a value at or above the
    // image base is one
    let handler_rva = if handler >= header_base { handler - header_base } else { handler };
    let handler_at = map_rva(&p, file, handler_rva)?;
    if handler_at < 0x24 {
        return Err("PECompact: the handler is too close to the start of the file to have a parameter block before it".into());
    }
    let params_at = handler_at - 0x24;
    let stream_rva = rd32(file, params_at)?;
    let decompressor_rva = rd32(file, params_at + 0x0c)?;
    let image_base = rd32(file, params_at + 0x18)?;
    let stream_at = map_rva(&p, file, stream_rva)?;
    if decompressor_rva == 0 {
        return Err("PECompact: the parameter block names no decompressor".into());
    }
    let _ = opt;
    Ok(PeCompactLayout { handler_rva, params_at, stream_rva, stream_at, decompressor_rva, image_base })
}

fn map_rva(p: &crate::pe_info::Parsed, file: &[u8], rva: u32) -> Result<usize, String> {
    let s = p
        .sections
        .iter()
        .find(|s| rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size.max(s.raw_size))
        .ok_or_else(|| format!("PECompact: RVA {rva:#x} is not inside any section"))?;
    let at = s.raw_offset as usize + (rva - s.virtual_address) as usize;
    if at >= file.len() {
        return Err(format!("PECompact: RVA {rva:#x} is past the end of the file"));
    }
    Ok(at)
}

/// Locate and decode a PECompact 2 file's stream, without running anything.
pub fn decode_pe(file: &[u8]) -> Result<(PeCompactLayout, Vec<u8>), String> {
    let layout = locate(file)?;
    let out = inflate(&file[layout.stream_at..])?;
    if out.is_empty() {
        return Err("PECompact: the stream decoded to nothing".into());
    }
    Ok((layout, out))
}

/// One entry of the second stage's record table.
///
/// The record is 0x1c bytes: a destination RVA, the RVA the data comes from, a
/// size, a word of flags, a word the relocation patch lists hand to the routine
/// at 0xc9d, a second size the stored copy subtracts from the first, and one
/// more dword the records in hand do not use. `0x10` marks a section that was
/// stored rather than decoded, `0x2` a section that is moved, `0x8` one the
/// rel32 pass walks and `0x200` a list of RVAs to patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage2Record {
    pub dest: u32,
    pub source: u32,
    pub size: u32,
    pub flags: u16,
    pub param: u16,
    pub size2: u32,
}

impl Stage2Record {
    /// A section that was stored rather than decoded: it is moved into the image.
    pub fn is_stored(&self) -> bool {
        self.flags & 0x10 != 0
    }
    /// A section that is moved from one RVA to another.
    pub fn is_moved(&self) -> bool {
        self.flags & 0x2 != 0
    }
    /// A range the rel32 rewrite walks.
    pub fn is_relocated(&self) -> bool {
        self.flags & 0x8 != 0
    }
    /// A list of RVAs that each get `param` written into them as a word.
    pub fn is_patch_list(&self) -> bool {
        self.flags & 0x200 != 0
    }
}

/// What the second stage's own header says, and the records it drives the image
/// with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2 {
    /// where the header starts in the blob
    pub header_at: usize,
    /// where the stage's own code starts, which is four bytes after the length
    /// field that measures the header and the records
    pub entry_at: usize,
    pub image_base: u32,
    pub entry_rva: u32,
    /// the size the stage asks the allocator for
    pub alloc: u32,
    pub records: Vec<Stage2Record>,
}

/// Read the second stage out of the blob the loader decodes.
///
/// The stage finds itself with a call to the next instruction and then subtracts
/// a constant from `ebp`, so its prologue is `push ebx / push edi / push esi /
/// push ebp / call $+5 / pop ebp / sub ebp, imm32`. That prologue is what
/// locates it here; the four bytes before it hold the distance back to the
/// header, which is the same read the stage makes. Nothing is executed.
pub fn stage2(blob: &[u8]) -> Result<Stage2, String> {
    const PROLOGUE: [u8; 12] = [0x53, 0x57, 0x56, 0x55, 0xe8, 0, 0, 0, 0, 0x5d, 0x81, 0xed];
    let entry_at = blob
        .windows(PROLOGUE.len())
        .position(|w| w == PROLOGUE)
        .ok_or("PECompact: the blob carries no second stage - the call-to-next-instruction prologue is not in it")?;
    if entry_at < 4 {
        return Err("PECompact: the second stage sits too close to the start of the blob".into());
    }
    let back = u32::from_le_bytes([blob[entry_at - 4], blob[entry_at - 3], blob[entry_at - 2], blob[entry_at - 1]]);
    let header_at = (entry_at as i64) - 4 - i64::from(back);
    if header_at < 0 {
        return Err("PECompact: the second stage's length field points before the blob".into());
    }
    let header_at = header_at as usize;
    let rd = |at: usize| -> Result<u32, String> {
        blob.get(at..at + 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
            .ok_or_else(|| "PECompact: a second-stage header field runs past the end of the blob".to_string())
    };
    let rdw = |at: usize| -> Result<u16, String> {
        blob.get(at..at + 2)
            .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
            .ok_or_else(|| "PECompact: a second-stage record field runs past the end of the blob".to_string())
    };
    let image_base = rd(header_at + 8)?;
    let entry_rva = rd(header_at + 0xc)?;
    let alloc = rd(header_at + 0x2c)?;
    let count = rd(header_at + 0x3c)? as usize;
    if count == 0 || count > 64 {
        return Err(format!("PECompact: the second stage declares {count} records, which is not a table this format defines"));
    }
    let table = header_at + 0x50;
    let end = table + count * 0x1c;
    if end != entry_at - 4 {
        return Err(format!(
            "PECompact: {count} records of 0x1c from {table:#x} end at {end:#x}, not at the stage's own length field at {:#x}",
            entry_at - 4
        ));
    }
    let mut records = Vec::with_capacity(count);
    for i in 0..count {
        let at = table + i * 0x1c;
        records.push(Stage2Record {
            dest: rd(at)?,
            source: rd(at + 4)?,
            size: rd(at + 8)?,
            flags: rdw(at + 0x10)?,
            param: rdw(at + 0x12)?,
            size2: rd(at + 0x14)?,
        });
    }
    Ok(Stage2 { header_at, entry_at, image_base, entry_rva, alloc, records })
}

/// Build the image the second stage builds, from the records it carries.
///
/// The stage walks its records in order: a moved section is copied from its
/// source RVA to its destination RVA through the allocation it asked for, and its
/// source is zeroed; a stored section is copied from its source for `size -
/// size2` bytes; a patch list has `param` written as a word into every RVA of a
/// zero-terminated list. Nothing here decodes anything - the section the records
/// do not carry is `.text`, which the third stage produces - so this is the image
/// before that decode, and the caller decides what to do with it.
///
/// `image` is indexed by RVA and has to be as large as the highest destination
/// the records name, so the caller places the packed sections at their RVAs
/// first, exactly as the loader does. The allocation the stage asks for is not
/// that image: it is a staging buffer the moves copy through, which is why it can
/// be smaller than the image the destinations live in.
pub fn build_image(blob: &[u8], image: &mut [u8]) -> Result<(), String> {
    let s = stage2(blob)?;
    if image.is_empty() {
        return Err("PECompact: there is no image to build into".into());
    }
    let rd = |image: &[u8], at: usize| -> Result<u32, String> {
        image
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| "PECompact: a record points outside the image".to_string())
    };
    for r in &s.records {
        if r.is_moved() {
            let (from, to, n) = (r.source as usize, r.dest as usize, r.size as usize);
            if n == 0 {
                continue;
            }
            if from + n > image.len() || to + n > image.len() {
                return Err("PECompact: a moved section reaches outside the image".into());
            }
            let tmp = image[from..from + n].to_vec();
            image[to..to + n].copy_from_slice(&tmp);
            image[from..from + n].fill(0);
        } else if r.is_stored() {
            let (from, to) = (r.source as usize, r.dest as usize);
            let n = (r.size.saturating_sub(r.size2)) as usize;
            if n == 0 {
                continue;
            }
            if from + n > image.len() || to + n > image.len() {
                return Err("PECompact: a stored section reaches outside the image".into());
            }
            let tmp = image[from..from + n].to_vec();
            image[to..to + n].copy_from_slice(&tmp);
        } else if r.is_patch_list() {
            let mut at = r.dest as usize;
            loop {
                let rva = rd(image, at)? as usize;
                at += 4;
                if rva == 0 {
                    break;
                }
                // the stage adds its image base because it holds addresses; this
                // image is indexed by RVA, so the entry is already the index
                let target = rva;
                if target + 2 > image.len() {
                    return Err("PECompact: a patch list names an RVA outside the image".into());
                }
                image[target..target + 2].copy_from_slice(&r.param.to_le_bytes());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod build_tests {
    use super::*;

    /// The same synthetic blob `stage2_tests` lays out, with records that move,
    /// store and patch.
    fn blob() -> Vec<u8> {
        super::stage2_tests::blob_with_alloc(
            &[
                (0x200, 0x100, 8, 0x0002, 0, 0),
                (0x300, 0x400, 8, 0x0010, 0, 3),
                (0x500, 0, 0, 0x0200, 0x1234, 0),
            ],
            0x1000,
        )
    }

    #[test]
    fn a_moved_section_lands_at_its_destination_and_its_source_is_cleared() {
        let mut image = vec![0u8; 0x1000];
        image[0x100..0x108].copy_from_slice(b"abcdefgh");
        image[0x400..0x408].copy_from_slice(b"STORED!!");
        build_image(&blob(), &mut image).unwrap();
        assert_eq!(&image[0x200..0x208], b"abcdefgh");
        assert!(image[0x100..0x108].iter().all(|b| *b == 0));
        // stored: size 8 minus size2 3 leaves five bytes
        assert_eq!(&image[0x300..0x305], b"STORE");
    }

    #[test]
    fn a_patch_list_writes_its_word_into_every_rva_it_names() {
        let mut image = vec![0u8; 0x1000];
        // the list is at RVA 0x500, image base 0, naming 0x600 and ending at 0
        image[0x500..0x504].copy_from_slice(&0x600u32.to_le_bytes());
        image[0x504..0x508].copy_from_slice(&0u32.to_le_bytes());
        build_image(&blob(), &mut image).unwrap();
        assert_eq!(u16::from_le_bytes([image[0x600], image[0x601]]), 0x1234);
    }

    #[test]
    fn an_image_too_small_for_a_destination_is_refused() {
        let mut image = vec![0u8; 0x100];
        let e = build_image(&blob(), &mut image).unwrap_err();
        assert!(e.contains("reaches outside the image"), "{e}");
    }
}

#[cfg(test)]
mod stage2_tests {
    use super::*;

    /// A blob with a header, `n` records and the stage's own prologue, laid out
    /// the way the loader builds one.
    pub(super) fn blob_with(records: &[(u32, u32, u32, u16, u16, u32)]) -> Vec<u8> {
        blob_with_alloc(records, 0xa8087)
    }

    /// The same, with the allocation the stage asks for given explicitly.
    pub(super) fn blob_with_alloc(records: &[(u32, u32, u32, u16, u16, u32)], alloc: u32) -> Vec<u8> {
        let header_at = 0x100usize;
        let table = header_at + 0x50;
        let end = table + records.len() * 0x1c;
        let entry_at = end + 4;
        let mut b = vec![0u8; entry_at + 0x40];
        b[header_at + 8..header_at + 12].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        b[header_at + 0xc..header_at + 0x10].copy_from_slice(&0x12d6cu32.to_le_bytes());
        b[header_at + 0x2c..header_at + 0x30].copy_from_slice(&alloc.to_le_bytes());
        b[header_at + 0x3c..header_at + 0x40].copy_from_slice(&(records.len() as u32).to_le_bytes());
        for (i, (dest, source, size, flags, param, size2)) in records.iter().enumerate() {
            let at = table + i * 0x1c;
            b[at..at + 4].copy_from_slice(&dest.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&source.to_le_bytes());
            b[at + 8..at + 12].copy_from_slice(&size.to_le_bytes());
            b[at + 0x10..at + 0x12].copy_from_slice(&flags.to_le_bytes());
            b[at + 0x12..at + 0x14].copy_from_slice(&param.to_le_bytes());
            b[at + 0x14..at + 0x18].copy_from_slice(&size2.to_le_bytes());
        }
        b[entry_at - 4..entry_at].copy_from_slice(&((entry_at - 4 - header_at) as u32).to_le_bytes());
        b[entry_at..entry_at + 12].copy_from_slice(&[0x53, 0x57, 0x56, 0x55, 0xe8, 0, 0, 0, 0, 0x5d, 0x81, 0xed]);
        b
    }

    #[test]
    fn the_records_are_read_from_the_header_the_stage_finds_itself_with() {
        let blob = blob_with(&[
            (0xbc000, 0xa454b, 0x3b3c, 0x0002, 0, 0xac4e_cd9f),
            (0x1000, 0x1000, 0x369c9, 0x0010, 0, 0),
            (0xd5f2f, 0, 0, 0x0200, 0xb6e9, 0),
        ]);
        let s = stage2(&blob).unwrap();
        assert_eq!(s.header_at, 0x100);
        assert_eq!(s.image_base, 0x0100_0000);
        assert_eq!(s.entry_rva, 0x12d6c);
        assert_eq!(s.alloc, 0xa8087);
        assert_eq!(s.records.len(), 3);
        assert_eq!(s.records[0].dest, 0xbc000);
        assert_eq!(s.records[0].source, 0xa454b);
        assert_eq!(s.records[0].size, 0x3b3c);
        assert!(s.records[0].is_moved() && !s.records[0].is_stored());
        assert!(s.records[1].is_stored());
        assert!(s.records[2].is_patch_list());
        assert_eq!(s.records[2].param, 0xb6e9);
    }

    #[test]
    fn a_blob_without_the_stage_prologue_is_refused() {
        let e = stage2(&vec![0x90u8; 0x200]).unwrap_err();
        assert!(e.contains("no second stage"), "{e}");
    }

    #[test]
    fn a_record_count_that_does_not_reach_the_stages_length_field_is_refused() {
        let mut blob = blob_with(&[(0x1000, 0x1000, 0x100, 0x10, 0, 0), (0x2000, 0x2000, 0x100, 0x10, 0, 0)]);
        // claim three records where two are laid out
        blob[0x100 + 0x3c..0x100 + 0x40].copy_from_slice(&3u32.to_le_bytes());
        let e = stage2(&blob).unwrap_err();
        assert!(e.contains("records of 0x1c"), "{e}");
    }
}

#[cfg(test)]
mod locate_tests {
    use super::*;

    #[test]
    fn a_file_that_is_not_a_pe_is_refused() {
        let e = locate(&vec![0u8; 0x400]).unwrap_err();
        assert!(e.contains("does not parse"), "{e}");
    }

    #[test]
    fn a_pe_whose_entry_is_not_the_loader_is_refused() {
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
        let e = locate(&file).unwrap_err();
        assert!(e.contains("mov eax") || e.contains("handler") || e.contains("not inside any section"), "{e}");
    }
}

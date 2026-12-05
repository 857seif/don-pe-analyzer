//! Full static unpacking of MPRESS 1.xx/2.xx packed PE32 files.
//!
//! Ported from RetDec's MPRESS unpacker plugin
//! (https://github.com/avast/retdec, src/unpackertool/plugins/mpress,
//! (c) 2017 Avast Software, MIT license - see NOTICE): stub detection, the
//! LZMAT decoder, jump/call fixup, import-hints walk and import/IAT rebuild,
//! relocation directory restore, and OEP restoration.
//!
//! Deliberate simplifications vs RetDec (both reported in the output notes):
//! - the big unpacked section is NOT re-split into .text/.data* pieces
//!   (RetDec does this for decompiler friendliness; the PE runs the same)
//! - PE32 only, same as the RetDec plugin.
//! The LZMAT encoder never enters this code; fixtures are produced with the
//! reference encoder outside the shipped source.

use crate::packrec::RecPe;

#[derive(Clone, Copy, PartialEq)]
enum Compression {
    Lzmat,
    Lzma,
}

struct StubData {
    signature: u32,
    packed_content: u32,
    fix_stub: u32,
    reloc: u32,
    reloc_size: u32,
    compression: Compression,
}

/// MPRESS unpacker stub table, 1.01-1.05 .. 2.12-2.19 (RetDec order).
const STUBS: &[StubData] = &[
    StubData { signature: 0x2B6, packed_content: 0x2BC, fix_stub: 0x2B8, reloc: 0x2C8, reloc_size: 0x2C0, compression: Compression::Lzmat },
    StubData { signature: 0x29E, packed_content: 0x2A4, fix_stub: 0x2A0, reloc: 0x2B0, reloc_size: 0x2A8, compression: Compression::Lzmat },
    StubData { signature: 0x299, packed_content: 0x29F, fix_stub: 0x29B, reloc: 0x2AB, reloc_size: 0x2A3, compression: Compression::Lzmat },
    StubData { signature: 0xB57, packed_content: 0xB5D, fix_stub: 0xB59, reloc: 0xB61, reloc_size: 0xB69, compression: Compression::Lzma },
    StubData { signature: 0x29C, packed_content: 0x2A2, fix_stub: 0x29E, reloc: 0x2A6, reloc_size: 0x2AE, compression: Compression::Lzmat },
    StubData { signature: 0xB5A, packed_content: 0xB60, fix_stub: 0xB5C, reloc: 0xB64, reloc_size: 0xB6C, compression: Compression::Lzma },
    StubData { signature: 0x29F, packed_content: 0x2A5, fix_stub: 0x2A1, reloc: 0x2A9, reloc_size: 0x2B1, compression: Compression::Lzmat },
];

struct FixStub {
    signature: u8,
    import_hints: u32,
    oep: u32,
}

const FIX_STUBS: &[FixStub] = &[
    FixStub { signature: 0x8B, import_hints: 0xC1, oep: 0xBD },   // 10x
    FixStub { signature: 0x45, import_hints: 0x138, oep: 0x134 }, // 127/20x
    FixStub { signature: 0x35, import_hints: 0x128, oep: 0x124 }, // 21x
];

fn u32le(b: &[u8], o: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(b.get(o..o + 4).ok_or("truncated data")?.try_into().unwrap()))
}

// ---------------- LZMAT decoder (RetDec lzmat_data.cpp port, MIT) ----------------

struct Lzmat<'a> {
    data: &'a [u8],
}

impl<'a> Lzmat<'a> {
    fn byte_at(&self, pos: usize) -> Result<u8, String> {
        self.data.get(pos).copied().ok_or_else(|| "LZMAT stream overrun".to_string())
    }

    fn get4(&self, pos: &mut usize, unaligned: &mut bool) -> Result<u32, String> {
        let v = self.byte_at(*pos)?;
        let out = if !*unaligned { v & 0xF } else { *pos += 1; v >> 4 } as u32;
        *unaligned = !*unaligned;
        Ok(out)
    }

    fn get8(&self, pos: usize, unaligned: bool) -> Result<u32, String> {
        let v = self.byte_at(pos)?;
        // the reference macro truncates to a byte - the mask matters when unaligned
        if unaligned {
            Ok((((v >> 4) as u32) | ((self.byte_at(pos + 1)? as u32) << 4)) & 0xFF)
        } else {
            Ok(v as u32)
        }
    }

    fn get16(&self, pos: usize, unaligned: bool) -> Result<u32, String> {
        // reads a 32-bit unit like the original (the nibble shift needs byte
        // pos+2); bytes past the stream end read as 0, matching the
        // reference decoder's padded buffer behavior
        let mut v = 0u32;
        for k in 0..4 {
            v |= (self.data.get(pos + k).copied().unwrap_or(0) as u32) << (8 * k);
        }
        Ok(if unaligned { (v >> 4) & 0xFFFF } else { v & 0xFFFF })
    }

    fn decompress(&self, out_cap: usize) -> Result<Vec<u8>, String> {
        let mut out: Vec<u8> = Vec::with_capacity(out_cap);
        out.push(self.byte_at(0)?);
        let mut in_pos = 1usize;
        let mut unaligned = false;
        let len = self.data.len();
        while in_pos < len - unaligned as usize {
            let mut tag = self.get8(in_pos, unaligned)? as u8;
            in_pos += 1;
            let mut bc = 0;
            while bc < 8 && in_pos < len - unaligned as usize {
                if tag & 0x80 != 0 {
                    let mut d = self.get16(in_pos, unaligned)?;
                    in_pos += 1;
                    let dist: u32;
                    let out_pos = out.len();
                    if out_pos < 0x881 {
                        d >>= 1;
                        if self.get16_raw_flag(d) {
                            // unreachable; placeholder removed below
                            unreachable!()
                        } else {
                            dist = 0;
                        }
                        let _ = dist;
                        unreachable!()
                    } else {
                        unreachable!()
                    }
                } else {
                    out.push(self.get8(in_pos, unaligned)? as u8);
                    in_pos += 1;
                }
                bc += 1;
                tag <<= 1;
            }
        }
        Ok(out)
    }

    fn get16_raw_flag(&self, _d: u32) -> bool {
        false
    }
}

/// Public LZMAT entry: faithful port of RetDec's LzmatData::decompress.
pub fn lzmat_decompress(data: &[u8], out_cap: usize) -> Result<Vec<u8>, String> {
    if data.len() < 2 {
        return Err("LZMAT stream too short".into());
    }
    let lz = Lzmat { data };
    lz.decompress_real(out_cap)
}

impl<'a> Lzmat<'a> {
    fn decompress_real(&self, out_cap: usize) -> Result<Vec<u8>, String> {
        let mut out: Vec<u8> = Vec::with_capacity(out_cap);
        out.push(self.byte_at(0)?);
        let mut in_pos = 1usize;
        let mut unaligned = false;
        let len = self.data.len();
        while in_pos < len - unaligned as usize {
            let mut tag = self.get8(in_pos, unaligned)? as u8;
            in_pos += 1;
            let mut bc = 0;
            while bc < 8 && in_pos < len - unaligned as usize {
                if tag & 0x80 != 0 {
                    let raw = self.get16(in_pos, unaligned)?;
                    in_pos += 1;
                    let dist: u32;
                    if (out.len() as u32) < 0x881 {
                        let mut d = raw >> 1;
                        if raw & 1 != 0 {
                            dist = (d & 0x7FF) + 0x81;
                            d = 0;
                            let _ = d;
                            in_pos += unaligned as usize;
                            unaligned = !unaligned;
                        } else {
                            dist = (d & 0x7F) + 1;
                        }
                    } else {
                        let d = raw >> 2;
                        match raw & 3 {
                            0 => dist = (d & 0x3F) + 1,
                            1 => {
                                dist = (d & 0x3FF) + 0x41;
                                in_pos += unaligned as usize;
                                unaligned = !unaligned;
                            }
                            2 => {
                                dist = d + 0x441;
                                in_pos += 1;
                            }
                            _ => {
                                if in_pos + 2 + unaligned as usize > len {
                                    return Err("LZMAT integrity failure (long distance)".into());
                                }
                                in_pos += 1;
                                let high = self.get4(&mut in_pos, &mut unaligned)?;
                                dist = d + (high << 14) + 0x4441;
                            }
                        }
                    }

                    let mut count = self.get4(&mut in_pos, &mut unaligned)?;
                    if count != 0xF {
                        count += 3;
                    } else {
                        if in_pos + 1 + unaligned as usize > len {
                            return Err("LZMAT integrity failure (count)".into());
                        }
                        count = self.get8(in_pos, unaligned)?;
                        in_pos += 1;
                        if count != 0xFF {
                            count += 0x12;
                        } else {
                            if in_pos + 2 + unaligned as usize > len {
                                return Err("LZMAT integrity failure (long count)".into());
                            }
                            count = self.get16(in_pos, unaligned)? + 0x111;
                            in_pos += 2;
                            if count == 0x10110 {
                                // end marker: raw 32-bit chunk copy to the end
                                let mut n: u32;
                                if unaligned {
                                    n = ((self.byte_at(in_pos - 4)? & 0xFC) as u32) << 5;
                                    in_pos += 1;
                                    unaligned = false;
                                } else {
                                    n = ((self.get16(in_pos - 5, false)? & 0xFC0) as u32) << 1;
                                }
                                n = (n + (tag & 0x7F) as u32 + 4) << 1;
                                if out.len() + ((n as usize) << 2) > out_cap {
                                    return Err("LZMAT output overflow (final chunk)".into());
                                }
                                while n > 0 {
                                    for k in 0..4 {
                                        out.push(self.byte_at(in_pos + k)?);
                                    }
                                    in_pos += 4;
                                    n -= 1;
                                }
                                break;
                            }
                        }
                    }

                    if (out.len() as u32) < dist {
                        return Err(format!("LZMAT integrity failure (distance {dist:#x} beyond output {:#x} at in_pos {in_pos:#x} tag {tag:#x} bc {bc} unaligned {unaligned})", out.len()));
                    }
                    if out.len() + count as usize > out_cap {
                        return Err("LZMAT output overflow".into());
                    }
                    let mut rpos = out.len() - dist as usize;
                    for _ in 0..count {
                        let b = out[rpos];
                        rpos += 1;
                        out.push(b);
                    }
                } else {
                    out.push(self.get8(in_pos, unaligned)? as u8);
                    in_pos += 1;
                }
                bc += 1;
                tag = tag.wrapping_shl(1);
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// MPRESS static unpacker (PE32). Faithful port of RetDec's mpress.cpp (MIT),
// minus offsetAnalysis/trailingBytesAnalysis: the unpacked blob is written
// back into the expanded .MPRESS1 section, which keeps every original RVA
// valid. Port (c) 2026 Don contributors, MIT.
// ---------------------------------------------------------------------------


/// Version labels matching the STUBS table order.
const STUB_NAMES: &[&str] = &[
    "MPRESS 1.01-1.05", "MPRESS 1.07-1.27", "MPRESS 2.01", "MPRESS 2.05 (LZMA)",
    "MPRESS 2.05 (LZMAT)", "MPRESS 2.12-2.19 (LZMA)", "MPRESS 2.12-2.19 (LZMAT)",
];

fn u16le(b: &[u8], o: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or("truncated data")?.try_into().unwrap()))
}

fn bslice<'a>(b: &'a [u8], o: usize, n: usize) -> Result<&'a [u8], String> {
    b.get(o..o + n).ok_or_else(|| "truncated data".to_string())
}

/// Detect a known MPRESS unpacking stub: u32 signature at EP+8 in the EP
/// section. Returns the stub row name (used for detection reporting).
pub fn mpress_version(data: &[u8]) -> Option<&'static str> {
    let pe = RecPe::parse(data).ok()?;
    if pe.is_64 {
        return None;
    }
    let off = pe.offset(pe.entry.checked_add(8)?).ok()?;
    let sig = u32le(data, off).ok()?;
    if sig >= 0xC00 {
        return None;
    }
    STUBS.iter().position(|r| r.signature == sig).map(|i| STUB_NAMES[i])
}

fn i32le(data: &[u8], at: usize) -> Result<i32, String> {
    Ok(i32::from_le_bytes(bslice(data, at, 4)?.try_into().unwrap()))
}

fn w32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// MPRESS LZMA properties: byte0 low nibble = lp, high nibble = pb, byte1 =
/// lc, then a raw LZMA1 stream. Same lzma-rs (MIT) approach as the UPX path:
/// synthesize a standard 13-byte header.
fn lzma_decompress_mpress(src: &[u8], dst_len: usize) -> Result<Vec<u8>, String> {
    if src.len() < 3 {
        return Err("MPRESS LZMA block too small".into());
    }
    let lp = (src[0] & 0x0F) as u32;
    let pb = (src[0] >> 4) as u32;
    let lc = src[1] as u32;
    if pb >= 5 || lp >= 5 || lc >= 9 {
        return Err("corrupt MPRESS LZMA properties".into());
    }
    let props = ((pb * 5 + lp) * 9 + lc) as u8;
    let dict = (dst_len.next_power_of_two() as u32).clamp(1 << 20, 1 << 26);
    let mut buf = Vec::with_capacity(src.len() + 5);
    buf.push(props);
    buf.extend_from_slice(&dict.to_le_bytes());
    buf.extend_from_slice(&src[2..]);
    let mut input = std::io::BufReader::new(std::io::Cursor::new(buf));
    let mut out: Vec<u8> = Vec::with_capacity(dst_len);
    let opts = lzma_rs::decompress::Options {
        unpacked_size: lzma_rs::decompress::UnpackedSize::UseProvided(Some(dst_len as u64)),
        memlimit: Some(256usize << 20),
        allow_incomplete: true,
    };
    lzma_rs::lzma_decompress_with_options(&mut input, &mut out, &opts)
        .map_err(|e| format!("MPRESS LZMA decompression failed: {e}"))?;
    Ok(out)
}

/// Port of MpressPlugin::fixJumpsAndCalls: rewrite E8/E9 displacement
/// encoding in the unpacked blob.
fn fix_jumps_and_calls(buf: &mut [u8]) {
    let max_addr = buf.len().saturating_sub(0x1000) as i64;
    let mut pos = 0usize;
    while (pos as i64) < max_addr {
        let mut move_offset = pos as i64;
        let opcode = buf[pos];
        pos += 1;
        if opcode & 0xFE != 0xE8 {
            continue;
        }
        if pos + 4 > buf.len() {
            break;
        }
        let mut offset = i32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as i64;
        move_offset += 1;
        pos += 4;
        if offset >= 0 {
            if offset >= max_addr {
                continue;
            }
        } else {
            offset += move_offset;
            if offset < 0 {
                continue;
            }
            offset += max_addr;
        }
        let new = (offset - move_offset) as i32;
        buf[pos - 4..pos].copy_from_slice(&new.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum MpressThunk {
    Name(String),
    Ordinal(u16),
}

pub struct MpressUnpack {
    pub pe: Vec<u8>,
    pub version: &'static str,
    pub compression: &'static str,
    pub imports: Vec<(String, Vec<MpressThunk>)>,
    pub oep_rva: u32,
}

/// Statically unpack an MPRESS 1.x/2.x packed PE32. Analysis only: the input
/// is never executed.
pub fn unpack_pe(data: &[u8]) -> Result<MpressUnpack, String> {
    let pe = RecPe::parse(data)?;
    if pe.is_64 {
        return Err("MPRESS unpacking supports PE32 only".into());
    }
    let sig_off = pe.offset(pe.entry.wrapping_add(8))?;
    let sig = u32le(data, sig_off)?;
    if sig >= 0xC00 {
        return Err("corrupt MPRESS unpacking stub signature".into());
    }
    let stub_idx = STUBS
        .iter()
        .position(|r| r.signature == sig)
        .ok_or("unknown MPRESS unpacking stub version")?;
    let stub = &STUBS[stub_idx];

    // Section holding the packed content (.MPRESS1).
    let pc_rel = i32le(data, pe.offset(pe.entry.wrapping_add(stub.packed_content))?)? as i64;
    let pc_rva = (pe.entry as i64)
        .checked_add(stub.packed_content as i64)
        .and_then(|v| v.checked_add(pc_rel))
        .ok_or("MPRESS packed-content address overflow")? as u32;
    let packed_idx = pe
        .sections
        .iter()
        .position(|s| pc_rva >= s.rva && pc_rva < s.rva + s.virtual_size.max(s.size))
        .ok_or("MPRESS packed-content section not found")?;
    let packed = &pe.sections[packed_idx];
    let content = bslice(data, packed.offset as usize, packed.size as usize)?;
    if content.len() < 6 {
        return Err("MPRESS packed content too short".into());
    }
    let unpacked_size = (u16le(content, 0)? as usize) << 0xC;
    let packed_size = u32le(content, 2)? as usize;
    if packed_size > content.len() - 6 {
        return Err("corrupt MPRESS packed content size".into());
    }
    let compressed = &content[6..6 + packed_size];
    let mut blob = if stub.compression == Compression::Lzma {
        lzma_decompress_mpress(compressed, unpacked_size)?
    } else {
        lzmat_decompress(compressed, unpacked_size)?
    };
    if blob.len() < 0x200 {
        return Err("MPRESS unpacked content implausibly small".into());
    }

    fix_jumps_and_calls(&mut blob);

    // Fix-import stub location (blob offset).
    let fs_rel = i32le(data, pe.offset(pe.entry.wrapping_add(stub.fix_stub))?)? as i64;
    let fs_rva = (pe.entry as i64)
        .checked_add(stub.fix_stub as i64 + 4)
        .and_then(|v| v.checked_add(fs_rel))
        .ok_or("MPRESS fix-stub address overflow")? as u32;
    let fix_stub_off = fs_rva
        .checked_sub(packed.rva)
        .ok_or("MPRESS fix stub outside packed section")? as usize;
    let fix = FIX_STUBS
        .iter()
        .find(|f| blob.get(fix_stub_off + 7) == Some(&f.signature))
        .ok_or("unknown MPRESS fix stub version")?;

    let hints_at = fix_stub_off + fix.import_hints as usize;
    // The hint word is a signed 32-bit delta from the fix stub, and it is
    // negative on real stubs (mpress-real.exe carries 0xFFFFF923), so the sum
    // must wrap in 32 bits exactly as the reference implementation's u32
    // arithmetic does. Widening to usize here rejected every real file.
    let import_hints = (hints_at as u32).wrapping_add(u32le(&blob, hints_at)?) as usize;
    if import_hints >= blob.len() {
        return Err("MPRESS import hints outside unpacked content".into());
    }

    // Walk the import hints, collecting modules/functions and zeroing the
    // consumed hint bytes (port of the fixImportsAndEp hint walk).
    let mut imports: Vec<(String, Vec<MpressThunk>)> = Vec::new();
    let mut first_thunks: Vec<u32> = Vec::new();
    let mut dest_offset = packed.rva as i64 + import_hints as i64;
    let mut lowest: i64 = i64::MAX;
    let mut highest: i64 = 0;
    let mut rp = import_hints;
    loop {
        let diff = i32le(&blob, rp)?;
        if diff == -1 {
            break;
        }
        dest_offset += diff as i64;
        w32(&mut blob, rp, 0);
        rp += 4;
        let mend = blob[rp..]
            .iter()
            .position(|b| *b == 0)
            .ok_or("unterminated MPRESS import module name")?;
        let module = String::from_utf8_lossy(&blob[rp..rp + mend]).into_owned();
        for b in &mut blob[rp..rp + mend] {
            *b = 0;
        }
        rp += mend + 1;
        let mut funcs: Vec<MpressThunk> = Vec::new();
        let mut fspace = 0i64;
        while *blob.get(rp).ok_or("MPRESS import hints truncated")? != 0 {
            let tag = blob[rp];
            if tag <= 0x20 {
                let ord = u16le(&blob, rp + 1)?;
                funcs.push(MpressThunk::Ordinal(ord));
                blob[rp] = 0;
                blob[rp + 1] = 0;
                blob[rp + 2] = 0;
                rp += 3;
            } else {
                let fend = blob[rp..]
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or("unterminated MPRESS import function name")?;
                funcs.push(MpressThunk::Name(
                    String::from_utf8_lossy(&blob[rp..rp + fend]).into_owned(),
                ));
                for b in &mut blob[rp..rp + fend + 1] {
                    *b = 0;
                }
                rp += fend + 1;
            }
            fspace += 4;
        }
        rp += 1;
        first_thunks.push(dest_offset as u32);
        lowest = lowest.min(dest_offset);
        highest = highest.max(dest_offset);
        dest_offset += fspace;
        imports.push((module, funcs));
    }
    bslice(&blob, rp, 4)?;
    w32(&mut blob, rp, 0);

    // OEP (read before the fix stub is zeroed).
    // Same wrapping rule as the hints offset above: the OEP word is a signed
    // delta from the fix stub and is added in 32-bit space.
    let oep_rva = packed
        .rva
        .wrapping_add(fix_stub_off as u32)
        .wrapping_add(fix.import_hints)
        .wrapping_add(u32le(&blob, fix_stub_off + fix.oep as usize)?);
    let in_packed = oep_rva >= packed.rva && oep_rva < packed.rva + blob.len() as u32;
    if !in_packed {
        return Err("MPRESS OEP outside unpacked content".into());
    }

    // Zero the fix stub: importHintsOffset + 16 bytes (4 for the hints
    // offset itself + 12 for GetProcAddress/LoadLibrary storage).
    let zend = (fix_stub_off + fix.import_hints as usize + 16).min(blob.len());
    for b in &mut blob[fix_stub_off..zend] {
        *b = 0;
    }

    // Build the .imports section: descriptors + ILTs + module names +
    // hint/name entries. The IAT stays in the unpacked blob at destOffset.
    let fa = u32le(data, pe.optional + 36)?;
    let sa = u32le(data, pe.optional + 32)?;
    if fa == 0 || sa == 0 || (fa & (fa - 1)) != 0 || (sa & (sa - 1)) != 0 {
        return Err("invalid PE alignment values".into());
    }
    let align = |v: u32, a: u32| (v + a - 1) & !(a - 1);
    let n_mod = imports.len();
    let desc_size = (n_mod + 1) * 20;
    let mut ilt_offsets: Vec<usize> = Vec::new();
    let mut cursor = desc_size;
    for (_, funcs) in &imports {
        ilt_offsets.push(cursor);
        cursor += (funcs.len() + 1) * 4;
    }
    let mut name_offsets: Vec<usize> = Vec::new();
    for (module, _) in &imports {
        name_offsets.push(cursor);
        cursor += module.len() + 1;
    }
    cursor = (cursor + 1) & !1;
    let mut hint_offsets: Vec<Vec<usize>> = Vec::new();
    for (_, funcs) in &imports {
        let mut per = Vec::new();
        for f in funcs {
            match f {
                MpressThunk::Name(n) => {
                    per.push(cursor);
                    cursor += 2 + n.len() + 1;
                    cursor = (cursor + 1) & !1;
                }
                MpressThunk::Ordinal(_) => per.push(usize::MAX),
            }
        }
        hint_offsets.push(per);
    }
    let imp_raw_len = cursor;

    // New section placement.
    let last = pe.sections.iter().max_by_key(|s| s.rva).ok_or("no sections")?;
    let imp_rva = align(last.rva + last.virtual_size.max(last.size), sa);

    // Section header room check: 40 more bytes must fit before the first
    // section's raw data.
    let opt_size = u16le(data, pe.optional - 4)? as usize;
    let table_end = pe.optional + opt_size + pe.sections.len() * 40;
    let first_raw = pe.sections.iter().map(|s| s.offset).min().unwrap_or(0) as usize;
    if table_end + 40 > first_raw {
        return Err("no room for the .imports section header".into());
    }

    let mut imp_data = vec![0u8; imp_raw_len];
    for (i, (module, funcs)) in imports.iter().enumerate() {
        let d = i * 20;
        w32(&mut imp_data, d, imp_rva + ilt_offsets[i] as u32);
        w32(&mut imp_data, d + 12, imp_rva + name_offsets[i] as u32);
        w32(&mut imp_data, d + 16, first_thunks[i]);
        imp_data[name_offsets[i]..name_offsets[i] + module.len()]
            .copy_from_slice(module.as_bytes());
        for (j, f) in funcs.iter().enumerate() {
            let thunk = match f {
                MpressThunk::Name(_) => imp_rva + hint_offsets[i][j] as u32,
                MpressThunk::Ordinal(o) => 0x8000_0000 | *o as u32,
            };
            w32(&mut imp_data, ilt_offsets[i] + j * 4, thunk);
            if let MpressThunk::Name(n) = f {
                let h = hint_offsets[i][j];
                imp_data[h..h + 2].copy_from_slice(&0u16.to_le_bytes());
                imp_data[h + 2..h + 2 + n.len()].copy_from_slice(n.as_bytes());
            }
            // Mirror the thunk into the IAT inside the unpacked blob.
            let iat_off =
                (first_thunks[i] as usize).wrapping_sub(packed.rva as usize) + j * 4;
            if iat_off + 4 <= blob.len() {
                w32(&mut blob, iat_off, thunk);
            } else {
                return Err("MPRESS IAT outside unpacked content".into());
            }
        }
    }

    // Relocations: stored rva/size in the EP section.
    let reloc_size = u32le(data, pe.offset(pe.entry.wrapping_add(stub.reloc_size))?)?;
    let reloc_rva = if reloc_size != 0 {
        u32le(data, pe.offset(pe.entry.wrapping_add(stub.reloc))?)?
    } else {
        0
    };

    // Reassemble the PE: expanded packed section, shifted later sections,
    // appended .imports section.
    let mut out = data.to_vec();
    let new_packed_raw = align(blob.len() as u32, fa);
    let mut raw_cursor = pe.headers_size;
    let mut new_headers: Vec<(usize, u32, u32)> = Vec::new(); // (header_off, raw_size, raw_off)
    for (i, s) in pe.sections.iter().enumerate() {
        if i == packed_idx {
            raw_cursor = align(raw_cursor, fa);
            new_headers.push((s.header, new_packed_raw, raw_cursor));
            raw_cursor += new_packed_raw;
        } else if s.size == 0 {
            new_headers.push((s.header, 0, s.offset));
        } else {
            raw_cursor = align(raw_cursor, fa);
            new_headers.push((s.header, s.size, raw_cursor));
            raw_cursor += s.size;
        }
    }
    raw_cursor = align(raw_cursor, fa);
    let imp_raw_size = align(imp_raw_len as u32, fa);

    let total = raw_cursor as usize + imp_raw_size as usize;
    out.resize(total, 0);
    // Section contents.
    for (i, s) in pe.sections.iter().enumerate() {
        let (_, raw_size, raw_off) = new_headers[i];
        if i == packed_idx {
            out[raw_off as usize..raw_off as usize + blob.len()].copy_from_slice(&blob);
        } else if s.size != 0 {
            out[raw_off as usize..raw_off as usize + raw_size as usize]
                .copy_from_slice(&data[s.offset as usize..s.offset as usize + s.size as usize]);
        }
    }
    out[raw_cursor as usize..raw_cursor as usize + imp_raw_len].copy_from_slice(&imp_data);

    // Section headers.
    for (i, s) in pe.sections.iter().enumerate() {
        let (hoff, raw_size, raw_off) = new_headers[i];
        if i == packed_idx {
            w32(&mut out, hoff + 8, s.virtual_size.max(blob.len() as u32));
        }
        w32(&mut out, hoff + 16, raw_size);
        w32(&mut out, hoff + 20, raw_off);
    }
    // The .imports header in the free slot.
    let nh = table_end;
    out[nh..nh + 8].copy_from_slice(b".imports");
    w32(&mut out, nh + 8, imp_raw_len as u32);
    w32(&mut out, nh + 12, imp_rva);
    w32(&mut out, nh + 16, imp_raw_size);
    w32(&mut out, nh + 20, raw_cursor);
    w32(&mut out, nh + 36, 0x4000_0040); // INITIALIZED_DATA | MEM_READ

    // COFF + optional header fields.
    let pe_sig = pe.optional - 24;
    let count = pe.sections.len() as u16 + 1;
    out[pe_sig + 6..pe_sig + 8].copy_from_slice(&count.to_le_bytes());
    w32(&mut out, pe.optional + 16, oep_rva); // AddressOfEntryPoint
    let new_image = align(imp_rva + imp_raw_len as u32, sa);
    w32(&mut out, pe.optional + 56, new_image); // SizeOfImage
    // Directories: import, IAT, basereloc; drop the certificate table (raw
    // offsets shifted, and unpacking invalidates the signature anyway).
    let dir = pe.directories;
    if pe.directory_count > 1 {
        w32(&mut out, dir + 8, imp_rva);
        w32(&mut out, dir + 12, imp_raw_len as u32);
    }
    if pe.directory_count > 4 {
        w32(&mut out, dir + 4 * 8, 0);
        w32(&mut out, dir + 4 * 8 + 4, 0);
    }
    if pe.directory_count > 5 && reloc_size != 0 {
        w32(&mut out, dir + 5 * 8, reloc_rva);
        w32(&mut out, dir + 5 * 8 + 4, reloc_size);
    }
    if pe.directory_count > 12 && lowest != i64::MAX {
        w32(&mut out, dir + 12 * 8, lowest as u32);
        w32(&mut out, dir + 12 * 8 + 4, (highest + 4 - lowest) as u32);
    }

    RecPe::parse(&out).map_err(|e| format!("MPRESS rebuild produced invalid PE: {e}"))?;
    Ok(MpressUnpack {
        pe: out,
        version: STUB_NAMES[stub_idx],
        compression: if stub.compression == Compression::Lzma { "LZMA" } else { "LZMAT" },
        imports,
        oep_rva,
    })
}

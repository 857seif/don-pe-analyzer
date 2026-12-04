//! Native static unpacking of UPX-compressed PE files.
//!
//! This file is a Rust port of code from UPX <https://github.com/upx/upx>
//! and the UCL data compression library <http://www.oberhumer.com/opensource/ucl/>:
//!   - the NRV2B/NRV2D/NRV2E decompressors below are ported from UCL
//!     src/n2b_d.c, src/n2d_d.c, src/n2e_d.c and src/getbit.h,
//!   - the PackHeader layout and the PE unpack flow follow UPX
//!     src/packhead.cpp and src/pefile.cpp,
//!   - the calltrick unfilter follows UPX src/filter/cto.h.
//!
//! Copyright (C) 1996-2025 Markus Franz Xaver Johannes Oberhumer
//! Copyright (C) 1996-2025 Laszlo Molnar
//!
//! This file is free software; you can redistribute it and/or modify it
//! under the terms of the GNU General Public License as published by the
//! Free Software Foundation; either version 2 of the License, or (at your
//! option) any later version. See the LICENSE file (GPL-2.0-or-later).
//!
//! Honest scope: the rebuilt output restores the original PE headers and
//! all decompressed sections so the file can be parsed, disassembled and
//! scanned. Import tables, relocations and resources are NOT rebuilt (UPX
//! stores them in its own packed info stream), so the output is an
//! analysis dump, not a runnable program. Nothing is ever executed.

const UPX_MAGIC: [u8; 4] = *b"UPX!";

// UPX method ids (UPX src/conf.h)
const M_NRV2B_LE32: u8 = 2;
const M_NRV2B_8: u8 = 3;
const M_NRV2B_LE16: u8 = 4;
const M_NRV2D_LE32: u8 = 5;
const M_NRV2D_8: u8 = 6;
const M_NRV2D_LE16: u8 = 7;
const M_NRV2E_LE32: u8 = 8;
const M_NRV2E_8: u8 = 9;
const M_NRV2E_LE16: u8 = 10;
const M_LZMA: u8 = 14;

pub fn method_name(m: u8) -> String {
    match m {
        M_NRV2B_LE32 => "NRV2B/LE32".into(),
        M_NRV2B_8 => "NRV2B/8".into(),
        M_NRV2B_LE16 => "NRV2B/LE16".into(),
        M_NRV2D_LE32 => "NRV2D/LE32".into(),
        M_NRV2D_8 => "NRV2D/8".into(),
        M_NRV2D_LE16 => "NRV2D/LE16".into(),
        M_NRV2E_LE32 => "NRV2E/LE32".into(),
        M_NRV2E_8 => "NRV2E/8".into(),
        M_NRV2E_LE16 => "NRV2E/LE16".into(),
        M_LZMA => "LZMA".into(),
        other => format!("unknown method {other}"),
    }
}

/// Standard Adler-32 (init 1), as used by UPX for its data checksums.
pub fn adler32(buf: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in buf.chunks(5552) {
        for &x in chunk {
            a = (a + x as u32) % 65521;
            b = (b + a) % 65521;
        }
    }
    (b << 16) | a
}

#[derive(Debug, Clone)]
pub struct PackHeader {
    pub version: u8,
    pub format: u8,
    pub method: u8,
    pub level: u8,
    pub u_adler: u32,
    pub c_adler: u32,
    pub u_len: u32,
    pub c_len: u32,
    pub u_file_size: u32,
    pub filter: u8,
    pub filter_cto: u8,
    /// file offset of the "UPX!" magic
    pub magic_off: usize,
    /// header size in bytes (compressed data starts at magic_off + hdr_size)
    pub hdr_size: usize,
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Find and decode a UPX PackHeader anywhere in the file (UPX src/packhead.cpp
/// decodePackHeaderFromBuf, generalized to scan the whole file).
pub fn find_pack_header(bytes: &[u8]) -> Option<PackHeader> {
    let mut at = 0usize;
    while at + 36 <= bytes.len() {
        let Some(rel) = bytes[at..].windows(4).position(|w| w == UPX_MAGIC) else { return None };
        let off = at + rel;
        if let Some(ph) = decode_pack_header(bytes, off) {
            return Some(ph);
        }
        at = off + 4;
    }
    None
}

/// True when a UPX PackHeader sits in the file, intact or recoverable from its
/// fields alone. Field screens only: nothing is decompressed, so this is cheap
/// enough to gate routing on.
pub fn has_pack_header(bytes: &[u8]) -> bool {
    find_pack_header(bytes).is_some() || !scrambled_pack_header_candidates(bytes).is_empty()
}

fn decode_pack_header(bytes: &[u8], off: usize) -> Option<PackHeader> {
    let p = &bytes[off..];
    if p.len() < 32 {
        return None;
    }
    let (version, format, method, level) = (p[4], p[5], p[6], p[7]);
    // format: 1..=UPX_F_W64PE_ARM64EC (small) or 129+; we only handle PE (<128)
    if !(1..=40).contains(&format) || version < 10 || version > 30 {
        return None;
    }
    let (u_adler, c_adler, u_len, c_len, u_file_size, filter, filter_cto) = (
        le32(p, 8),
        le32(p, 12),
        le32(p, 16),
        le32(p, 20),
        le32(p, 24),
        p[28],
        p[29],
    );
    // header checksum: sum of bytes after the magic over hdr_size-1-4 bytes, mod 251
    let hdr_size = 32usize;
    let sum: u32 = p[4..hdr_size - 1].iter().map(|&x| x as u32).sum();
    if (sum % 251) as u8 != p[hdr_size - 1] {
        return None;
    }
    if c_len < 2 || u_len < 2 || u_len > 1 << 31 || c_len > 1 << 31 {
        return None;
    }
    // compressed data must fit in the file
    if off + hdr_size + c_len as usize > bytes.len() {
        return None;
    }
    Some(PackHeader { version, format, method, level, u_adler, c_adler, u_len, c_len, u_file_size, filter, filter_cto, magic_off: off, hdr_size })
}

/// Bit readers: UCL getbit.h. The same NRV core is fed bits 8, 16 or 32 at a time.
enum Bits<'a> {
    B8 { src: &'a [u8], ilen: usize, bb: u32 },
    LE16 { src: &'a [u8], ilen: usize, bb: u32 },
    LE32 { src: &'a [u8], ilen: usize, bb: u32, bc: u32 },
}

impl<'a> Bits<'a> {
    #[inline]
    fn getbit(&mut self) -> u32 {
        match self {
            Bits::B8 { src, ilen, bb } => {
                if *bb & 0x7f != 0 {
                    *bb = bb.wrapping_mul(2);
                } else {
                    let b = if *ilen < src.len() { src[*ilen] } else { 0 };
                    *ilen += 1;
                    *bb = b as u32 * 2 + 1;
                }
                (*bb >> 8) & 1
            }
            Bits::LE16 { src, ilen, bb } => {
                *bb = bb.wrapping_mul(2);
                if *bb & 0xffff != 0 {
                    (*bb >> 16) & 1
                } else {
                    let lo = if *ilen < src.len() { src[*ilen] } else { 0 } as u32;
                    let hi = if *ilen + 1 < src.len() { src[*ilen + 1] } else { 0 } as u32;
                    *ilen += 2;
                    *bb = (lo + hi * 256) * 2 + 1;
                    (*bb >> 16) & 1
                }
            }
            Bits::LE32 { src, ilen, bb, bc } => {
                if *bc > 0 {
                    *bc -= 1;
                    (*bb >> *bc) & 1
                } else {
                    *bc = 31;
                    let mut v = 0u32;
                    for i in 0..4 {
                        if *ilen + i < src.len() {
                            v |= (src[*ilen + i] as u32) << (8 * i);
                        }
                    }
                    *ilen += 4;
                    *bb = v;
                    (*bb >> 31) & 1
                }
            }
        }
    }
    #[inline]
    fn byte(&mut self) -> Option<u32> {
        let (src, ilen) = match self {
            Bits::B8 { src, ilen, .. } | Bits::LE16 { src, ilen, .. } | Bits::LE32 { src, ilen, .. } => (src, ilen),
        };
        let b = *src.get(*ilen)? as u32;
        *ilen += 1;
        Some(b)
    }
}

/// NRV2B/2D/2E decompression, ported from UCL n2b_d.c / n2d_d.c / n2e_d.c
/// (safe variants). `method` selects the algorithm and bit width.
pub fn nrv_decompress(method: u8, src: &[u8], dst_len: usize) -> Result<Vec<u8>, String> {
    let kind = match method {
        M_NRV2B_LE32 | M_NRV2B_8 | M_NRV2B_LE16 => 0,
        M_NRV2D_LE32 | M_NRV2D_8 | M_NRV2D_LE16 => 1,
        M_NRV2E_LE32 | M_NRV2E_8 | M_NRV2E_LE16 => 2,
        m => return Err(format!("unsupported UPX method {}", method_name(m))),
    };
    let mut bits = match method {
        M_NRV2B_8 | M_NRV2D_8 | M_NRV2E_8 => Bits::B8 { src, ilen: 0, bb: 0 },
        M_NRV2B_LE16 | M_NRV2D_LE16 | M_NRV2E_LE16 => Bits::LE16 { src, ilen: 0, bb: 0 },
        _ => Bits::LE32 { src, ilen: 0, bb: 0, bc: 0 },
    };
    let mut dst: Vec<u8> = Vec::with_capacity(dst_len);
    let mut last_m_off: u32 = 1;
    loop {
        while bits.getbit() == 1 {
            let Some(b) = bits.byte() else { return Err("input overrun in literal".into()) };
            if dst.len() >= dst_len {
                return Err("output overrun in literal".into());
            }
            dst.push(b as u8);
        }
        let mut m_off: u32 = 1;
        let mut m_len: u32;
        if kind == 0 {
            // NRV2B
            loop {
                m_off = m_off * 2 + bits.getbit();
                if m_off > 0xffffff + 3 {
                    return Err("lookbehind overrun".into());
                }
                if bits.getbit() == 1 {
                    break;
                }
            }
            if m_off == 2 {
                m_off = last_m_off;
            } else {
                let Some(b) = bits.byte() else { return Err("input overrun".into()) };
                m_off = (m_off - 3) * 256 + b;
                if m_off == 0xffffffff {
                    break;
                }
                m_off += 1;
                last_m_off = m_off;
            }
            m_len = bits.getbit();
            m_len = m_len * 2 + bits.getbit();
            if m_len == 0 {
                m_len += 1;
                loop {
                    m_len = m_len * 2 + bits.getbit();
                    if bits.getbit() == 1 {
                        break;
                    }
                }
                m_len += 2;
            }
            m_len += (m_off > 0xd00) as u32;
        } else {
            // NRV2D / NRV2E share the offset decoding
            loop {
                m_off = m_off * 2 + bits.getbit();
                if m_off > 0xffffff + 3 {
                    return Err("lookbehind overrun".into());
                }
                if bits.getbit() == 1 {
                    break;
                }
                m_off = (m_off - 1) * 2 + bits.getbit();
            }
            if m_off == 2 {
                m_off = last_m_off;
                m_len = bits.getbit();
            } else {
                let Some(b) = bits.byte() else { return Err("input overrun".into()) };
                m_off = (m_off - 3) * 256 + b;
                if m_off == 0xffffffff {
                    break;
                }
                m_len = !m_off & 1;
                m_off >>= 1;
                m_off += 1;
                last_m_off = m_off;
            }
            if kind == 1 {
                // NRV2D
                m_len = m_len * 2 + bits.getbit();
                if m_len == 0 {
                    m_len += 1;
                    loop {
                        m_len = m_len * 2 + bits.getbit();
                        if bits.getbit() == 1 {
                            break;
                        }
                    }
                    m_len += 2;
                }
            } else {
                // NRV2E
                if m_len != 0 {
                    m_len = 1 + bits.getbit();
                } else if bits.getbit() == 1 {
                    m_len = 3 + bits.getbit();
                } else {
                    m_len += 1;
                    loop {
                        m_len = m_len * 2 + bits.getbit();
                        if bits.getbit() == 1 {
                            break;
                        }
                    }
                    m_len += 3;
                }
            }
            m_len += (m_off > 0x500) as u32;
        }
        let m_off = m_off as usize;
        let m_len = m_len as usize;
        if m_off > dst.len() {
            return Err("lookbehind before output start".into());
        }
        // copy m_len + 1 bytes from dst[olen - m_off]
        let mut pos = dst.len() - m_off;
        for _ in 0..=m_len {
            if dst.len() >= dst_len {
                return Err("output overrun".into());
            }
            let b = dst[pos];
            dst.push(b);
            pos += 1;
        }
    }
    Ok(dst)
}

/// Undo the UPX calltrick filters 0x26 / 0x46 (cto32/ctoj e8+e9) and 0x49
/// (ctok: e8/e9 plus 0f 8x jcc), bswap-le variants, in place.
/// Ported from UPX src/filter/cto.h, ctoj.h and ctok.h.
/// `addvalue` is oh.codebase - rvamin.
pub fn unfilter_cto32_e8e9(buf: &mut [u8], addvalue: u32, cto: u8, with_jcc: bool) -> usize {
    let size5 = buf.len().saturating_sub(5);
    let cto32 = (cto as u32) << 24;
    let mut calls = 0usize;
    let mut lastcall = 0usize;
    let mut ic = 0usize;
    while ic < size5 {
        let is_call = buf[ic] == 0xe8 || buf[ic] == 0xe9;
        let is_jcc = with_jcc && lastcall != ic && ic > 0 && buf[ic - 1] == 0x0f && (0x80..=0x8f).contains(&buf[ic]);
        if is_call || is_jcc {
            if buf[ic + 1] == cto {
                let jc = u32::from_be_bytes([buf[ic + 1], buf[ic + 2], buf[ic + 3], buf[ic + 4]]);
                let w = jc.wrapping_sub(ic as u32).wrapping_sub(1).wrapping_sub(addvalue).wrapping_sub(cto32);
                buf[ic + 1..ic + 5].copy_from_slice(&w.to_le_bytes());
                calls += 1;
                ic += 4;
                lastcall = ic + 1;
            }
        }
        ic += 1;
    }
    calls
}

pub struct UpxUnpack {
    pub pe: Vec<u8>,
    pub summary: String,
}

/// UPX LZMA blocks: 2 property bytes (UPX src/compress/compress_lzma.cpp:
/// pb = b0 & 7, lp = b1 >> 4, lc = b1 & 15, b0 >> 3 == lc + lp) followed by a
/// raw LZMA1 stream. Decoded with the lzma-rs crate (MIT): a standard
/// 13-byte LZMA header is synthesized from the properties, the unpacked size
/// comes from the PackHeader.
pub fn lzma_decompress(src: &[u8], dst_len: usize) -> Result<Vec<u8>, String> {
    if src.len() < 3 {
        return Err("LZMA block too small".into());
    }
    let pb = (src[0] & 7) as u32;
    let lp = (src[1] >> 4) as u32;
    let lc = (src[1] & 15) as u32;
    if pb >= 5 || lp >= 5 || lc >= 9 || (src[0] >> 3) as u32 != lc + lp {
        return Err("corrupt LZMA properties".into());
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
        .map_err(|e| format!("LZMA decompression failed: {e}"))?;
    Ok(out)
}

/// Compression methods Don decodes natively.
fn known_method(m: u8) -> bool {
    matches!(m, M_NRV2B_LE32..=M_NRV2E_LE16 | M_LZMA)
}

/// Scrambled-UPX PackHeader candidates (UPX$HIT / UPX PRIME style scramblers
/// destroy the "UPX!" magic and often rename the UPX0/UPX1 sections; the stub
/// reads the header from a fixed offset, so every field after the magic stays
/// intact). Every file offset is screened with cheap field rules and then the
/// standard PackHeader validation (field ranges + header checksum, which does
/// not cover the magic). A candidate is NOT trusted from structure alone: the
/// caller proves it by decompressing the block and requiring the adler32 of
/// the unpacked data to match u_adler - a random window survives that with
/// probability ~2^-32. Capped at 8 candidates; a window whose magic is intact
/// is the unmodified header and belongs to the fast path.
pub fn scrambled_pack_header_candidates(bytes: &[u8]) -> Vec<PackHeader> {
    let mut out = Vec::new();
    if bytes.len() < 36 {
        return out;
    }
    for off in 0..=bytes.len() - 32 {
        let p = &bytes[off..];
        if p[..4] == UPX_MAGIC || !(10..=30).contains(&p[4]) || !(1..=40).contains(&p[5]) || !known_method(p[6]) {
            continue;
        }
        if let Some(ph) = decode_pack_header(bytes, off) {
            out.push(ph);
            if out.len() >= 8 {
                break;
            }
        }
    }
    out
}

/// Statically unpack a UPX-compressed PE: locate the PackHeader, decompress
/// the block, undo the calltrick filter, and rebuild headers + sections.
pub fn unpack_pe(bytes: &[u8]) -> Result<UpxUnpack, String> {
    if let Some(ph) = find_pack_header(bytes) {
        return unpack_with_ph(bytes, ph, false);
    }
    // Scrambled UPX: the magic was destroyed. Validate each structural
    // candidate by a full decode with strict adler32 proof before trusting it.
    for ph in scrambled_pack_header_candidates(bytes) {
        if let Ok(mut u) = unpack_with_ph(bytes, ph.clone(), true) {
            u.summary = format!(
                "scrambled UPX PackHeader recovered (magic destroyed; header at file offset {:#x}, proven by adler32 of the decompressed data). {}",
                ph.magic_off, u.summary
            );
            return Ok(u);
        }
    }
    for ph in altered_pack_header_candidates(bytes) {
        if let Ok(mut u) = unpack_with_ph(bytes, ph.clone(), true) {
            u.summary = format!(
                "UPX PackHeader with altered fields recovered (header at file offset {:#x}, version, format, method and checksum bytes ignored, proven by adler32 of the decompressed data). {}",
                ph.magic_off, u.summary
            );
            return Ok(u);
        }
    }
    Err("no valid UPX PackHeader found (not UPX, or a modified/protected stub)".into())
}

fn altered_pack_header_candidates(bytes: &[u8]) -> Vec<PackHeader> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 32 <= bytes.len() && out.len() < 24 {
        let Some(rel) = bytes[at..].windows(4).position(|w| w == UPX_MAGIC) else { break };
        let off = at + rel;
        at = off + 1;
        if off + 32 > bytes.len() {
            break;
        }
        let p = &bytes[off..];
        let (u_adler, c_adler, u_len, c_len, u_file_size) = (le32(p, 8), le32(p, 12), le32(p, 16), le32(p, 20), le32(p, 24));
        if c_len < 2 || u_len < 2 || u_len > 1 << 31 || c_len > u_len.saturating_mul(2).max(1 << 16) || off + 32 + c_len as usize > bytes.len() {
            continue;
        }
        for method in (M_NRV2B_LE32..=M_NRV2E_LE16).chain(std::iter::once(M_LZMA)) {
            if !known_method(method) {
                continue;
            }
            out.push(PackHeader {
                version: p[4],
                format: p[5],
                method,
                level: p[7],
                u_adler,
                c_adler,
                u_len,
                c_len,
                u_file_size,
                filter: p[28],
                filter_cto: p[29],
                magic_off: off,
                hdr_size: 32,
            });
        }
    }
    out
}

fn unpack_with_ph(bytes: &[u8], ph: PackHeader, strict: bool) -> Result<UpxUnpack, String> {
    let cdata = &bytes[ph.magic_off + ph.hdr_size..ph.magic_off + ph.hdr_size + ph.c_len as usize];
    let c_ok = adler32(cdata) == ph.c_adler;
    let mut obuf = if ph.method == M_LZMA {
        lzma_decompress(cdata, ph.u_len as usize)?
    } else {
        nrv_decompress(ph.method, cdata, ph.u_len as usize)
            .map_err(|e| format!("{} decompression failed: {e}", method_name(ph.method)))?
    };
    if obuf.len() != ph.u_len as usize {
        return Err(format!("decompressed {} bytes, PackHeader says {}", obuf.len(), ph.u_len));
    }
    let u_ok = adler32(&obuf) == ph.u_adler;
    if strict && !(c_ok && u_ok) {
        return Err("scrambled-PackHeader candidate failed the adler32 proof".into());
    }

    // extra_info trailer: original PE header + section table (UPX pefile.cpp unpack0)
    if ph.u_len < 4 {
        return Err("decompressed block too small".into());
    }
    let skip = le32(&obuf, ph.u_len as usize - 4) as usize;
    if skip + 28 > obuf.len() || &obuf[skip..skip + 4] != b"PE\0\0" {
        return Err("original PE header trailer not found in decompressed data".into());
    }
    let opt_size = u16::from_le_bytes([obuf[skip + 24 - 4], obuf[skip + 24 - 3]]) as usize; // coff: size_of_optional_header at +16
    let num_sec = u16::from_le_bytes([obuf[skip + 6], obuf[skip + 7]]) as usize;
    let opt_off = skip + 24;
    let opt_magic = u16::from_le_bytes([obuf[opt_off], obuf[opt_off + 1]]);
    let hdr_size = 24 + opt_size;
    let sec_off = skip + hdr_size;
    if sec_off + num_sec * 40 > obuf.len() {
        return Err("section table trailer out of range".into());
    }
    let (filealign, codebase, size_of_code, entry_rva, image_base);
    match opt_magic {
        0x10b | 0x20b => {
            filealign = le32(&obuf, opt_off + 36);
            codebase = le32(&obuf, opt_off + 20);
            size_of_code = le32(&obuf, opt_off + 4);
            entry_rva = le32(&obuf, opt_off + 16);
            image_base = if opt_magic == 0x10b { le32(&obuf, opt_off + 28) as u64 } else { u64::from_le_bytes(obuf[opt_off + 24..opt_off + 32].try_into().unwrap()) };
        }
        m => return Err(format!("bad optional-header magic {m:#x} in trailer")),
    }
    let _ = image_base;
    let sections: Vec<(String, u32, u32, u32, u32)> = (0..num_sec)
        .map(|i| {
            let s = &obuf[sec_off + i * 40..sec_off + i * 40 + 40];
            let name = String::from_utf8_lossy(&s[..8]).trim_end_matches('\0').to_string();
            let vsize = le32(s, 8);
            let vaddr = le32(s, 12);
            let raw_size = le32(s, 16);
            let raw_ptr = le32(s, 20);
            (name, vsize, vaddr, raw_size, raw_ptr)
        })
        .collect();
    let Some(rvamin) = sections.first().map(|s| s.2) else { return Err("no sections in trailer".into()) };

    // unfilter the code region
    let mut unfixed = 0usize;
    let mut notes: Vec<String> = vec![];
    if ph.filter == 0x26 || ph.filter == 0x46 || ph.filter == 0x49 {
        let start = (codebase.saturating_sub(rvamin)) as usize;
        let end = (start + size_of_code as usize).min(obuf.len()).min(skip);
        if end > start {
            unfixed = unfilter_cto32_e8e9(&mut obuf[start..end], codebase - rvamin, ph.filter_cto, ph.filter == 0x49);
        }
    } else if ph.filter != 0 {
        notes.push(format!("calltrick filter {:#x} not undone (0x26/0x46/0x49 supported); relative call/jump targets in code are converted", ph.filter));
    }

    // ---- rebuild imports, relocations and resources (UPX pefile.cpp ----
    // ---- rebuildImports/rebuildRelocs/rebuildResources ports) ----
    let mut oh = obuf[skip..skip + hdr_size].to_vec();
    let mut ei = sec_off + num_sec * 40; // extra_info stream cursor inside obuf
    let pk = packed_info(bytes)?;
    let dd = |idx: usize| -> (u32, u32) {
        let base = if opt_magic == 0x10b { 24 + 96 } else { 24 + 112 };
        (le32(&oh, base + idx * 8), le32(&oh, base + idx * 8 + 4))
    };
    let oh_import = dd(1);
    let oh_resource = dd(2);
    let oh_reloc = dd(5);
    let oh_export = dd(0);
    let mut rebuilt: Vec<String> = vec![];

    // imports (needs the packed file's uncompressed section with the saved
    // import descriptors, isection[2])
    if oh_import.0 != 0 && oh_import.1 > 20 {
        if pk.sections.len() > 2 {
            let (i2va, i2off, i2sz) = pk.sections[2];
            let isec2 = &bytes[i2off as usize..(i2off + i2sz) as usize];
            let eib: [u8; 8] = obuf[ei..ei + 8].try_into().unwrap();
            let n = rebuild_imports(&mut obuf, rvamin, eib, opt_magic == 0x20b, oh_import, pk.import.0, isec2, i2va)?;
            ei += 8;
            rebuilt.push(format!("{n} DLL import(s) rebuilt"));
        } else {
            notes.push("import rebuild skipped: packed file has no third section holding the saved import data".into());
        }
    }

    // relocations
    let stripped = pk.flags & 1 != 0; // IMAGE_FILE_RELOCS_STRIPPED in the packed header
    if stripped {
        let cf = u16::from_le_bytes([oh[22], oh[23]]) | 1;
        oh[22..24].copy_from_slice(&cf.to_le_bytes());
        let base = if opt_magic == 0x10b { 24 + 96 } else { 24 + 112 };
        oh[base + 5 * 8..base + 5 * 8 + 8].fill(0);
    } else if oh_reloc.0 != 0 && oh_reloc.1 != 0 {
        if oh_reloc.1 == 8 {
            let at = (oh_reloc.0 - rvamin) as usize;
            if at + 8 <= obuf.len() {
                obuf[at..at + 8].copy_from_slice(b"\0\0\0\0\x08\0\0\0");
            }
        } else {
            let eib: [u8; 5] = obuf[ei..ei + 5].try_into().unwrap();
            let (used, newsz, n) = rebuild_relocs(&mut obuf, rvamin, eib, opt_magic == 0x20b, image_base, oh_reloc)?;
            ei += used;
            if let Some(sz) = newsz {
                let base = if opt_magic == 0x10b { 24 + 96 } else { 24 + 112 };
                oh[base + 5 * 8 + 4..base + 5 * 8 + 8].copy_from_slice(&sz.to_le_bytes());
            }
            rebuilt.push(format!("{n} relocation(s) rebuilt"));
        }
    }

    // resources (tree kept uncompressed in the packed file's last section)
    if oh_resource.1 != 0 && pk.resource.1 != 0 && !pk.sections.is_empty() {
        let last = pk.sections[pk.sections.len() - 1];
        let ibuf = &bytes[last.1 as usize..(last.1 + last.2) as usize];
        let eib: [u8; 2] = obuf[ei..ei + 2].try_into().unwrap();
        let n = rebuild_resources(&mut obuf, rvamin, eib, oh_resource, pk.resource.0, ibuf, last.0)?;
        ei += 2;
        rebuilt.push(format!("{n} resource blob(s) rebuilt"));
    }
    let _ = ei;

    // exports (kept uncompressed in the packed file, rebuilt at the original RVA)
    if oh_export.1 != 0 && oh_export.0 != pk.export.0 && pk.export.1 != 0 {
        match rebuild_exports(&mut obuf, rvamin, &pk, bytes, pk.export, oh_export) {
            Ok(n) => rebuilt.push(format!("{n} export(s) rebuilt")),
            Err(e) => notes.push(format!("export rebuild failed: {e}")),
        }
    }

    // rebuild: minimal DOS header + original PE header + section table + section data
    let first_raw = sections.iter().map(|s| s.4).filter(|&r| r != 0).min().unwrap_or(0x400) as usize;
    let mut out = vec![0u8; first_raw.max(0x40 + hdr_size + num_sec * 40)];
    out[0] = b'M';
    out[1] = b'Z';
    out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew
    out[0x40..0x40 + hdr_size].copy_from_slice(&oh);
    out[0x40 + hdr_size..0x40 + hdr_size + num_sec * 40].copy_from_slice(&obuf[sec_off..sec_off + num_sec * 40]);
    let mut restored = 0usize;
    let mut missing: Vec<String> = vec![];
    for (name, vsize, vaddr, raw_size, raw_ptr) in &sections {
        if *raw_ptr == 0 || *raw_size == 0 {
            continue;
        }
        let want = (*raw_size as usize).max((*vsize as usize).min(*raw_size as usize));
        let img_off = (*vaddr - rvamin) as usize;
        let avail = want.min(skip.saturating_sub(img_off));
        if avail == 0 {
            missing.push(name.clone());
            continue;
        }
        let need = *raw_ptr as usize + avail;
        if out.len() < need {
            out.resize(need, 0);
        }
        out[*raw_ptr as usize..need].copy_from_slice(&obuf[img_off..img_off + avail]);
        restored += 1;
    }
    let _ = filealign;

    // overlay: bytes beyond the packed file's last section are preserved as-is
    let ov_start = (((pk.sections.last().map(|s| s.1 + s.2).unwrap_or(0) as usize) + pk.filealign as usize - 1) / pk.filealign.max(1) as usize) * pk.filealign.max(1) as usize;
    if ov_start < bytes.len() {
        out.extend_from_slice(&bytes[ov_start..]);
    }

    let mut summary = format!(
        "UPX {} ({}) unpacked natively: {} -> {} bytes, compressed-data checksum {}, decompressed checksum {}",
        ph.version, method_name(ph.method), ph.c_len, ph.u_len,
        if c_ok { "OK" } else { "MISMATCH (dump may be corrupt)" },
        if u_ok { "OK" } else { "not verified (filter applied before checksum)" },
    );
    if ph.filter == 0x26 || ph.filter == 0x46 || ph.filter == 0x49 {
        summary.push_str(&format!(", calltrick filter {:#x} undone ({unfixed} calls)", ph.filter));
    }
    summary.push_str(&format!(". Restored {restored}/{num_sec} sections, entry RVA {entry_rva:#x}"));
    for r in &rebuilt {
        summary.push_str(", ");
        summary.push_str(r);
    }
    if rebuilt.iter().any(|r| r.contains("import")) {
        summary.push_str(". The rebuilt PE is structurally valid (imports/relocs restored); Don still never executes it");
    }
    if !missing.is_empty() {
        notes.push(format!("section(s) not inside the compressed image and left empty: {}", missing.join(", ")));
    }
    for n in notes {
        summary.push_str(&format!(". {n}"));
    }
    Ok(UpxUnpack { pe: out, summary })
}

// ===== rebuilt-PE (structurally valid) helpers (ported from UPX src/pefile.cpp) =====

struct PackedInfo {
    sections: Vec<(u32, u32, u32)>, // (vaddr, raw_off, raw_size)
    flags: u16,
    import: (u32, u32),
    resource: (u32, u32),
    export: (u32, u32),
    filealign: u32,
}

/// Zero one entry of the optional header's data directory in place. A packed
/// image keeps the original directory RVAs while the data they point at is
/// compressed away, so a strict PE parse can fail on an RVA no section maps.
fn clear_data_directory(bytes: &mut [u8], index: usize) -> bool {
    let Some(lfanew) = bytes.get(0x3c..0x40) else { return false };
    let pe = u32::from_le_bytes(lfanew.try_into().unwrap()) as usize;
    let Some(opt) = pe.checked_add(24) else { return false };
    let Some(magic) = bytes.get(opt..opt + 2) else { return false };
    let dd = match u16::from_le_bytes(magic.try_into().unwrap()) {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return false,
    };
    let at = dd + index * 8;
    match bytes.get_mut(at..at + 8) {
        Some(s) => {
            s.fill(0);
            true
        }
        None => false,
    }
}

fn packed_info(bytes: &[u8]) -> Result<PackedInfo, String> {
    let mut patched: Option<Vec<u8>> = None;
    let mut first = String::new();
    loop {
        let src: &[u8] = match &patched {
            Some(v) => v,
            None => bytes,
        };
        match goblin::pe::PE::parse(src) {
            Ok(pe) => return packed_info_of(&pe),
            Err(e) => {
                if patched.is_some() {
                    return Err(format!("packed PE parse failed: {first}; with the exception directory cleared: {e}"));
                }
                first = e.to_string();
                let mut copy = bytes.to_vec();
                if !clear_data_directory(&mut copy, 3) {
                    return Err(format!("packed PE parse failed: {first}"));
                }
                patched = Some(copy);
            }
        }
    }
}

fn packed_info_of(pe: &goblin::pe::PE<'_>) -> Result<PackedInfo, String> {
    let ohdr = pe.header.optional_header.as_ref().ok_or("packed PE has no optional header")?;
    let dd = &ohdr.data_directories;
    let addr_size = |d: Option<&goblin::pe::data_directories::DataDirectory>| d.map(|d| (d.virtual_address, d.size)).unwrap_or((0, 0));
    Ok(PackedInfo {
        sections: pe.sections.iter().map(|s| (s.virtual_address, s.pointer_to_raw_data, s.size_of_raw_data)).collect(),
        flags: pe.header.coff_header.characteristics,
        import: addr_size(dd.get_import_table()),
        resource: addr_size(dd.get_resource_table()),
        export: addr_size(dd.get_export_table()),
        filealign: ohdr.windows_fields.file_alignment,
    })
}

fn cstr_len(b: &[u8], off: usize) -> Result<usize, String> {
    b.get(off..).and_then(|s| s.iter().position(|&c| c == 0)).map(|p| p + 1).ok_or_else(|| "unterminated string in UPX import data".to_string())
}

fn get_u8(b: &[u8], off: usize) -> Result<u8, String> {
    b.get(off).copied().ok_or_else(|| "UPX import/reloc stream out of range".to_string())
}

fn le32_at(b: &[u8], off: usize) -> Result<u32, String> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap())).ok_or_else(|| "UPX info stream out of range".to_string())
}

// pefile.cpp rebuildImports: descriptor records + names restored into the
// unpacked image. Returns the number of DLL descriptors written.
#[allow(clippy::too_many_arguments)]
/// Port of UPX's PeFile::Export (convert+build) and rebuildExports from
/// pefile.cpp (UPX 5.0.2, GPL-2.0+). The export directory survives packing
/// uncompressed inside the packed file; it is relocated to the original
/// export RVA and its internal pointers are rewritten for the new layout.
fn rebuild_exports(
    obuf: &mut [u8],
    rvamin: u32,
    pk: &PackedInfo,
    bytes: &[u8],
    id: (u32, u32),
    od: (u32, u32),
) -> Result<u32, String> {
    // map a packed-image RVA into the packed file's bytes (via section table)
    let slice = |rva: u32, len: usize| -> Result<&[u8], String> {
        for &(va, off, sz) in &pk.sections {
            if rva >= va && (rva - va) as usize + len <= sz as usize {
                let start = (off + (rva - va)) as usize;
                return bytes.get(start..start + len).ok_or_else(|| "export data out of file".to_string());
            }
        }
        Err(format!("export RVA {rva:#x} not covered by any packed section"))
    };
    let cstr = |rva: u32| -> Result<Vec<u8>, String> {
        for &(va, off, sz) in &pk.sections {
            if rva >= va && (rva - va) < sz {
                let start = (off + (rva - va)) as usize;
                let end = (off + sz) as usize;
                let region = bytes.get(start..end).ok_or_else(|| "export string out of file".to_string())?;
                let nul = region.iter().position(|&c| c == 0).ok_or_else(|| "unterminated export string".to_string())?;
                return Ok(region[..nul].to_vec());
            }
        }
        Err(format!("export string RVA {rva:#x} not covered by any packed section"))
    };

    let dir = slice(id.0, 40)?;
    let g = |o: usize| u32::from_le_bytes(dir[o..o + 4].try_into().unwrap());
    let (ed_name, n_funcs, n_names) = (g(12), g(20), g(24));
    let (addr_tab, name_ptrs, ord_tab) = (g(28), g(32), g(36));
    if n_funcs > 1_000_000 || n_names > 1_000_000 {
        return Err(format!("export directory too big: functions={n_funcs:#x} names={n_names:#x}"));
    }
    let ename = cstr(ed_name)?;
    let fptrs = slice(addr_tab, n_funcs as usize * 4)?.to_vec();
    let mut names: Vec<Vec<u8>> = Vec::with_capacity(n_names as usize);
    for i in 0..n_names as usize {
        let p = u32::from_le_bytes(slice(name_ptrs, (i + 1) * 4)?[i * 4..i * 4 + 4].try_into().unwrap());
        names.push(cstr(p)?);
    }
    // forwarders: function pointers that point back into the export directory
    let mut fwd: Vec<Option<Vec<u8>>> = Vec::with_capacity(n_funcs as usize);
    for i in 0..n_funcs as usize {
        let fp = u32::from_le_bytes(fptrs[i * 4..i * 4 + 4].try_into().unwrap());
        if fp >= id.0 && fp < id.0 + id.1 {
            fwd.push(Some(cstr(fp)?));
        } else {
            fwd.push(None);
        }
    }
    let ords = slice(ord_tab, n_names as usize * 2)?.to_vec();

    // build the new table at the original RVA: dir | fptrs | namep | ords | ename | names | forwarders
    let nf = n_funcs as usize;
    let nn = n_names as usize;
    let head = 40 + nf * 4 + nn * 4 + nn * 2;
    let mut blob = vec![0u8; head];
    blob[0..40].copy_from_slice(dir);
    fn put(blob: &mut [u8], off: usize, v: u32) {
        blob[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    put(&mut blob, 28, od.0 + 40);                              // addrtable
    put(&mut blob, 32, od.0 + (40 + nf * 4) as u32);            // nameptrtable
    put(&mut blob, 36, od.0 + (40 + nf * 4 + nn * 4) as u32);   // ordinaltable
    put(&mut blob, 12, od.0 + head as u32);                     // name
    blob[40..40 + nf * 4].copy_from_slice(&fptrs);
    blob[40 + nf * 4 + nn * 4..head].copy_from_slice(&ords);
    let mut cur = head;
    blob.extend_from_slice(&ename);
    blob.push(0);
    cur += ename.len() + 1;
    for (i, n) in names.iter().enumerate() {
        put(&mut blob, 40 + nf * 4 + i * 4, od.0 + cur as u32);
        blob.extend_from_slice(n);
        blob.push(0);
        cur += n.len() + 1;
    }
    for (i, f) in fwd.iter().enumerate() {
        if let Some(fstr) = f {
            put(&mut blob, 40 + i * 4, od.0 + cur as u32);
            blob.extend_from_slice(fstr);
            blob.push(0);
            cur += fstr.len() + 1;
        }
    }
    while blob.len() % 4 != 0 {
        blob.push(0);
    }

    let at = (od.0 - rvamin) as usize;
    if at + blob.len() > obuf.len() {
        return Err("rebuilt export table does not fit at the original RVA".into());
    }
    obuf[at..at + blob.len()].copy_from_slice(&blob);
    Ok(n_names)
}

fn rebuild_imports(
    obuf: &mut [u8],
    rvamin: u32,
    ei: [u8; 8],
    pe64: bool,
    oh_import: (u32, u32),
    pk_import_rva: u32,
    isec2: &[u8],
    isec2_vaddr: u32,
) -> Result<usize, String> {
    let imdata_off = u32::from_le_bytes(ei[0..4].try_into().unwrap()) as usize;
    let inamespos = u32::from_le_bytes(ei[4..8].try_into().unwrap());
    let imdata = obuf.get(imdata_off..).ok_or("import info stream offset out of range")?.to_vec();
    let iarea_off = pk_import_rva.checked_sub(isec2_vaddr).ok_or("packed import dir outside its section")? as usize;
    let iarea = isec2.get(iarea_off..).ok_or("packed import dir outside its section")?;

    // pass 1: total bytes needed for DLL names (aligned)
    let mut sdllnames = 0usize;
    let mut p = 0usize;
    while le32_at(&imdata, p)? != 0 {
        let dname_off = le32_at(&imdata, p)? as usize;
        let dlen = cstr_len(iarea, dname_off)?;
        sdllnames += dlen + 1;
        p += 8;
        while get_u8(&imdata, p)? != 0 {
            match imdata[p] {
                0x01 => { p += 1 + cstr_len(&imdata, p + 1)?; }
                0xff => { p += 3; }
                _ => { p += 5; }
            }
        }
        p += 1; // separator zero before the next record
    }

    let img_len = obuf.len();
    let at = |rva: u32, need: usize| -> Result<usize, String> {
        let o = rva.checked_sub(rvamin).ok_or("UPX rebuild RVA below image base")? as usize;
        if o + need > img_len { return Err("UPX rebuild target outside image".into()); }
        Ok(o)
    };

    sdllnames = (sdllnames + 1) & !1;
    let mut im = at(oh_import.0, 20)?;
    let mut dllnames = if inamespos != 0 { Some(at(inamespos, sdllnames)?) } else { None };
    let importednames_start = dllnames.map(|d| d + rvamin as usize).unwrap_or(0) + sdllnames;
    let mut importednames = importednames_start;
    let mut ndll = 0usize;
    p = 0;
    while le32_at(&imdata, p)? != 0 {
        let dname_off = le32_at(&imdata, p)? as usize;
        let iatoffs = le32_at(&imdata, p + 4)?.wrapping_add(rvamin);
        let dlen = cstr_len(iarea, dname_off)?;
        // descriptor: OriginalFirstThunk(0) TimeDateStamp(4) Chain(8) Name(12) FirstThunk(16)
        if let Some(d) = dllnames {
            obuf[d..d + dlen].copy_from_slice(&iarea[dname_off..dname_off + dlen]);
            obuf[im + 12..im + 16].copy_from_slice(&((d as u32 + rvamin).to_le_bytes()));
            dllnames = Some(d + dlen + 1);
        } else {
            // no names area: keep the descriptor's original Name RVA and
            // write the DLL name where it points (UPX omemcpy(Obuf + im->dllname))
            let orig = le32_at(obuf, im + 12)?;
            let d = at(orig, dlen)?;
            obuf[d..d + dlen].copy_from_slice(&iarea[dname_off..dname_off + dlen]);
        }
        obuf[im + 16..im + 20].copy_from_slice(&iatoffs.to_le_bytes());
        let mut newiat = at(iatoffs, 4)?;
        p += 8;
        while get_u8(&imdata, p)? != 0 {
            match imdata[p] {
                0x01 => {
                    // by name: 2 hint bytes + name string
                    let nlen = cstr_len(&imdata, p + 1)?;
                    let tsz = if pe64 { 8 } else { 4 };
                    if inamespos != 0 {
                        if (importednames - importednames_start) & 1 == 1 { importednames -= 1; }
                        let dst = importednames.checked_sub(rvamin as usize).ok_or("import names above image")?;
                        if dst + 2 + nlen > img_len { return Err("import names outside image".into()); }
                        obuf[dst] = 0;
                        obuf[dst + 1] = 0;
                        obuf[dst + 2..dst + 2 + nlen].copy_from_slice(&imdata[p + 1..p + 1 + nlen]);
                        let rva = (importednames as u32).to_le_bytes();
                        obuf[newiat..newiat + 4].copy_from_slice(&rva);
                        if pe64 { obuf[newiat + 4..newiat + 8].fill(0); }
                        importednames += 2 + nlen;
                    } else {
                        // the original thunk already points at the name slot:
                        // write the string there, after its 2 hint bytes
                        // (UPX omemmove(Obuf + (*newiat + 2), p, ilen))
                        let target = if pe64 {
                            u64::from_le_bytes(obuf[newiat..newiat + 8].try_into().unwrap())
                        } else {
                            u32::from_le_bytes(obuf[newiat..newiat + 4].try_into().unwrap()) as u64
                        };
                        let dst = (target as usize).checked_sub(rvamin as usize).and_then(|o| o.checked_add(2)).ok_or("import name target outside image")?;
                        if dst + nlen > img_len { return Err("import name target outside image".into()); }
                        obuf[dst..dst + nlen].copy_from_slice(&imdata[p + 1..p + 1 + nlen]);
                    }
                    newiat += tsz;
                    p += 1 + nlen;
                }
                0xff => {
                    let ord = u16::from_le_bytes([imdata[p + 1], imdata[p + 2]]) as u64;
                    let v = ord | if pe64 { 1u64 << 63 } else { 1u64 << 31 };
                    if pe64 {
                        obuf[newiat..newiat + 8].copy_from_slice(&v.to_le_bytes());
                        newiat += 8;
                    } else {
                        obuf[newiat..newiat + 4].copy_from_slice(&(v as u32).to_le_bytes());
                        newiat += 4;
                    }
                    p += 3;
                }
                _ => {
                    // plain offset into the saved thunk area
                    let src = le32_at(&imdata, p + 1)? as usize;
                    let sz = if pe64 { 8 } else { 4 };
                    let thunk = iarea.get(src..src + sz).ok_or("saved thunk out of range")?;
                    obuf[newiat..newiat + sz].copy_from_slice(thunk);
                    newiat += sz;
                    p += 5;
                }
            }
        }
        // terminating zero thunk
        let sz = if pe64 { 8 } else { 4 };
        obuf[newiat..newiat + sz].fill(0);
        im += 20;
        ndll += 1;
        p += 1; // separator zero before the next record
    }
    Ok(ndll)
}

// pefile.cpp unoptimizeReloc: delta-decode the fixup stream. Returns the
// decoded offsets and bytes consumed including the end marker.
fn unoptimize_reloc(input: &[u8]) -> Result<(Vec<u32>, usize), String> {
    let mut offs: Vec<u32> = vec![];
    let mut pc: u32 = 0u32.wrapping_sub(4);
    let mut i = 0usize;
    loop {
        let b = *input.get(i).ok_or("reloc stream unterminated")?;
        if b == 0 {
            i += 1;
            break;
        }
        let delta: u32 = if b < 0xf0 {
            i += 1;
            b as u32
        } else {
            let hi = (b as u32 & 0x0f) << 16;
            let lo16 = u16::from_le_bytes([*input.get(i + 1).ok_or("reloc stream truncated")?, *input.get(i + 2).ok_or("reloc stream truncated")?]) as u32;
            let v = hi | lo16;
            i += 3;
            if v != 0 {
                v
            } else {
                let v = le32_at(input, i)?;
                i += 4;
                v
            }
        };
        pc = pc.wrapping_add(delta);
        offs.push(pc);
    }
    Ok((offs, i))
}

// pefile.cpp rebuildRelocs + Reloc::finish. Returns (extra_info bytes used,
// new .reloc section size, entry count).
fn rebuild_relocs(
    obuf: &mut [u8],
    rvamin: u32,
    ei: [u8; 5],
    pe64: bool,
    image_base: u64,
    oh_reloc: (u32, u32),
) -> Result<(usize, Option<u32>, usize), String> {
    let orig_crelocs = u32::from_le_bytes(ei[0..4].try_into().unwrap()) as usize;
    let big = ei[4];
    let rdata = obuf.get(orig_crelocs..).ok_or("reloc info stream out of range")?.to_vec();
    let (offs, used) = unoptimize_reloc(&rdata)?;
    if offs.iter().any(|&o| o as usize + 4 > orig_crelocs) {
        return Err("bad relocation offset in UPX stream".into());
    }
    let mut relocs: Vec<(u32, u8)> = vec![]; // (rva, type) types: LOW=2 HIGH=1 HIGHLOW=3 DIR64=10

    // 16-bit relocation lists follow the fixup stream
    let mut q = used;
    if big & 6 != 0 {
        let first_type = if big & 4 != 0 { 2u8 } else { 1u8 };
        while le32_at(&rdata, q)? != 0 {
            relocs.push((le32_at(&rdata, q)?.wrapping_add(rvamin), first_type));
            q += 4;
        }
        if big & 6 == 6 {
            q += 4;
            while le32_at(&rdata, q)? != 0 {
                relocs.push((le32_at(&rdata, q)?.wrapping_add(rvamin), 1));
                q += 4;
            }
        }
    }

    // 32/64-bit fixups: byteswap the stored value, then re-base
    let sz = if pe64 { 8usize } else { 4 };
    for &o in &offs {
        let o = o as usize;
        let cell = obuf.get_mut(o..o + sz).ok_or("reloc target outside image")?;
        cell.reverse();
        if pe64 {
            let v = u64::from_le_bytes(cell.try_into().unwrap()).wrapping_add(image_base).wrapping_add(rvamin as u64);
            cell.copy_from_slice(&v.to_le_bytes());
        } else {
            let v = u32::from_le_bytes(cell.try_into().unwrap()).wrapping_add(image_base as u32).wrapping_add(rvamin);
            cell.copy_from_slice(&v.to_le_bytes());
        }
        relocs.push(((o as u32).wrapping_add(rvamin), if pe64 { 10 } else { 3 }));
    }

    // Reloc::finish: sort, group per 4 KiB page, emit blocks
    relocs.sort();
    let mut out: Vec<u8> = vec![];
    let mut i = 0usize;
    while i < relocs.len() {
        let page = relocs[i].0 & !0xfff;
        let mut j = i;
        while j < relocs.len() && relocs[j].0 & !0xfff == page {
            j += 1;
        }
        let n = j - i;
        let size = (8 + 2 * n + 3) & !3;
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&(size as u32).to_le_bytes());
        for &(pos, ty) in &relocs[i..j] {
            let e = ((ty as u16) << 12) | ((pos - page) as u16);
            out.extend_from_slice(&e.to_le_bytes());
        }
        while out.len() % 4 != 0 {
            out.push(0);
        }
        i = j;
    }

    let dst = (oh_reloc.0 - rvamin) as usize;
    if dst + out.len() > obuf.len() {
        return Err("rebuilt .reloc larger than its reserved space".into());
    }
    obuf[dst..dst + out.len()].copy_from_slice(&out);
    Ok((5, Some(out.len() as u32), relocs.len()))
}

// ----- resources (pefile.cpp Resource tree convert/build) -----

enum RNode {
    Branch { id: u32, name: Option<Vec<u8>>, header: [u8; 16], children: Vec<RNode> },
    Leaf { id: u32, name: Option<Vec<u8>>, data: [u32; 4], newoffset: u32 },
}

impl RNode {
    fn id(&self) -> u32 {
        match self {
            RNode::Branch { id, .. } => *id,
            RNode::Leaf { id, .. } => *id,
        }
    }
    fn name(&self) -> &Option<Vec<u8>> {
        match self {
            RNode::Branch { name, .. } => name,
            RNode::Leaf { name, .. } => name,
        }
    }
    fn dsize(&self) -> usize {
        match self {
            RNode::Branch { children, .. } => 16 + 8 * children.len() + children.iter().map(RNode::dsize).sum::<usize>(),
            RNode::Leaf { .. } => 16,
        }
    }
    fn ssize(&self) -> usize {
        let own = self.name().as_ref().map(|n| 2 + n.len()).unwrap_or(0);
        let kids = match self {
            RNode::Branch { children, .. } => children.iter().map(RNode::ssize).sum(),
            RNode::Leaf { .. } => 0,
        };
        own + kids
    }
}

fn res_convert(buf: &[u8], off: usize, level: u32) -> Result<RNode, String> {
    let hdr = buf.get(off..off + 16).ok_or("resource dir out of range")?;
    let ic = u16::from_le_bytes([hdr[12], hdr[13]]) as usize + u16::from_le_bytes([hdr[14], hdr[15]]) as usize;
    let read_name = |tnl: u32| -> Result<(u32, Option<Vec<u8>>), String> {
        if tnl & 0x8000_0000 != 0 {
            let so = (tnl & 0x7fff_ffff) as usize;
            let len = u16::from_le_bytes([*buf.get(so).ok_or("resource name out of range")?, *buf.get(so + 1).ok_or("resource name out of range")?]) as usize;
            let chars = buf.get(so + 2..so + 2 + len * 2).ok_or("resource name out of range")?.to_vec();
            Ok((0, Some(chars)))
        } else {
            Ok((tnl & 0xffff, None))
        }
    };
    let mut children = vec![];
    for i in 0..ic {
        let e = off + 16 + i * 8;
        let tnl = le32_at(buf, e)?;
        let child = le32_at(buf, e + 4)?;
        let (id, name) = read_name(tnl)?;
        if child & 0x8000_0000 != 0 {
            if level >= 2 {
                return Err("resource tree deeper than 3 levels".into());
            }
            let mut node = res_convert(buf, (child & 0x7fff_ffff) as usize, level + 1)?;
            match &mut node {
                RNode::Branch { id: i2, name: n2, .. } => { *i2 = id; *n2 = name; }
                _ => unreachable!(),
            }
            children.push(node);
        } else {
            if level != 2 {
                return Err("resource data entry above level 3".into());
            }
            let d = buf.get(child as usize..child as usize + 16).ok_or("resource data entry out of range")?;
            let data = [le32(d, 0), le32(d, 4), le32(d, 8), le32(d, 12)];
            children.push(RNode::Leaf { id, name, data, newoffset: 0 });
        }
    }
    Ok(RNode::Branch { id: 0, name: None, header: hdr.try_into().unwrap(), children })
}

fn res_build(node: &RNode, out: &mut Vec<u8>, dsize: usize, bpos: &mut usize, spos: &mut usize) {
    match node {
        RNode::Leaf { data, newoffset, .. } => {
            // the name (if any) is emitted by the parent branch's entry loop
            let mut e = [0u8; 16];
            e[0..4].copy_from_slice(&newoffset.to_le_bytes());
            e[4..8].copy_from_slice(&data[1].to_le_bytes());
            e[8..12].copy_from_slice(&data[2].to_le_bytes());
            e[12..16].copy_from_slice(&data[3].to_le_bytes());
            out[*bpos..*bpos + 16].copy_from_slice(&e);
            *bpos += 16;
        }
        RNode::Branch { id, header, children, .. } => {
            let my = *bpos;
            *bpos += 16 + 8 * children.len();
            let named = children.iter().filter(|c| c.name().is_some()).count() as u16;
            let ident = children.len() as u16 - named;
            out[my..my + 16].copy_from_slice(header); // keep characteristics/timestamp/versions
            out[my + 12..my + 14].copy_from_slice(&named.to_le_bytes());
            out[my + 14..my + 16].copy_from_slice(&ident.to_le_bytes());
            for (k, c) in children.iter().enumerate() {
                let e = my + 16 + k * 8;
                let tnl = if let Some(n) = c.name() {
                    let mut w = vec![0u8; 2 + n.len()];
                    w[0..2].copy_from_slice(&((n.len() / 2) as u16).to_le_bytes());
                    w[2..].copy_from_slice(n);
                    out[*spos..*spos + w.len()].copy_from_slice(&w);
                    let v = (*spos + 0x8000_0000) as u32;
                    *spos += w.len();
                    v
                } else {
                    c.id()
                };
                let cpos = *bpos;
                let child = match c {
                    RNode::Branch { .. } => (cpos + 0x8000_0000) as u32,
                    RNode::Leaf { .. } => cpos as u32,
                };
                out[e..e + 4].copy_from_slice(&tnl.to_le_bytes());
                out[e + 4..e + 8].copy_from_slice(&child.to_le_bytes());
                res_build(c, out, dsize, bpos, spos);
            }
            let _ = id;
            let _ = dsize;
        }
    }
}

// pefile.cpp rebuildResources: copy each saved blob back to its original
// offset and re-emit the resource directory tree. Returns blobs rebuilt.
fn rebuild_resources(
    obuf: &mut [u8],
    rvamin: u32,
    ei: [u8; 2],
    oh_resource: (u32, u32),
    pk_resource_rva: u32,
    ibuf: &[u8],
    last_vaddr: u32,
) -> Result<usize, String> {
    let icondir_count = u16::from_le_bytes(ei);
    let tree_off = pk_resource_rva.checked_sub(last_vaddr).ok_or("resource tree outside last section")? as usize;
    let mut root = res_convert(ibuf, tree_off, 0)?;
    let dsize = root.dsize();
    let dirsize = (dsize + root.ssize() + 3) & !3;

    // copy blobs back
    let mut copied = 0usize;
    let mut icon_done = false;
    let mut walk = |node: &mut RNode, itype: u32, copied: &mut usize, icon_done: &mut bool| -> Result<(), String> {
        if let RNode::Leaf { data, newoffset, .. } = node {
            let offs = data[0];
            if offs > pk_resource_rva {
                let tbl = (offs - 4).checked_sub(last_vaddr).ok_or("resource offset table out of range")? as usize;
                let origoffs = le32_at(ibuf, tbl)?;
                let size = data[1] as usize;
                let asz = (size + 3) & !3;
                let src = (offs - last_vaddr) as usize;
                let dst = (origoffs - rvamin) as usize;
                let blob = ibuf.get(src..src + asz).ok_or("resource blob out of range")?.to_vec();
                if dst + asz > obuf.len() {
                    return Err("resource blob target outside image".into());
                }
                obuf[dst..dst + asz].copy_from_slice(&blob);
                *newoffset = origoffs;
                if icondir_count != 0 && itype == 14 && !*icon_done {
                    obuf[dst + 4..dst + 6].copy_from_slice(&icondir_count.to_le_bytes());
                    *icon_done = true;
                }
                *copied += 1;
            }
        }
        Ok(())
    };
    fn walk_tree(node: &mut RNode, itype: u32, f: &mut impl FnMut(&mut RNode, u32) -> Result<(), String>) -> Result<(), String> {
        match node {
            RNode::Branch { id, children, .. } => {
                for c in children {
                    walk_tree(c, *id, f)?;
                }
            }
            leaf => f(leaf, itype)?,
        }
        Ok(())
    }
    walk_tree(&mut root, 0, &mut |n, t| walk(n, t, &mut copied, &mut icon_done))?;

    // re-emit the directory tree (only if the slot is still empty)
    let dst = (oh_resource.0 - rvamin) as usize;
    if dst + 16 > obuf.len() {
        return Err("resource dir target outside image".into());
    }
    if le32(obuf, dst + 12) == 0 {
        if dst + dirsize > obuf.len() {
            return Err("rebuilt resource tree larger than its reserved space".into());
        }
        let mut tree = vec![0u8; dirsize];
        let mut bpos = 0usize;
        let mut spos = dsize;
        res_build(&root, &mut tree, dsize, &mut bpos, &mut spos);
        obuf[dst..dst + dirsize].copy_from_slice(&tree);
    }
    Ok(copied)
}


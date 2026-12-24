//! Static packer recovery engine: OEP restoration, import repair, ASPack
//! block decoding and aPLib/AP32 payload decoding.
//!
//! Adapted from orcastor/unpack (https://github.com/orcastor/unpack),
//! Copyright (c) 2024 orca-zhang, MIT license (see NOTICE). The ASPack block
//! codec is the legacy literal/back-reference layout documented there; the
//! aPLib decoder is a bounds-checked port of the same source.
//!
//! Honest capability levels:
//! - ASPack (legacy block-table layouts 2.12/2.42/OTHER): block decode + OEP
//!   restore + import repair = structurally valid static recovery.
//! - Other detected packers (FSG, Petite, PECompact, NSPack, MPRESS, ...):
//!   OEP candidate + import table location are reported, but the code stream
//!   is NOT decoded here - the output is a structural repair only, and Don
//!   says so.

fn bytes(data: &[u8], offset: usize, size: usize) -> Result<&[u8], String> {
    offset
        .checked_add(size)
        .and_then(|end| data.get(offset..end))
        .ok_or_else(|| "truncated executable".to_string())
}

fn u16le(data: &[u8], offset: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(bytes(data, offset, 2)?.try_into().unwrap()))
}

fn u32le(data: &[u8], offset: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(bytes(data, offset, 4)?.try_into().unwrap()))
}

fn put32(data: &mut [u8], offset: usize, value: u32) -> Result<(), String> {
    let end = offset.checked_add(4).ok_or("offset overflow")?;
    data.get_mut(offset..end)
        .ok_or_else(|| "truncated PE field".to_string())?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RecSection {
    pub name: String,
    pub virtual_size: u32,
    pub rva: u32,
    pub size: u32,
    pub offset: u32,
    pub flags: u32,
    pub header: usize,
}

#[derive(Debug, Clone)]
pub struct RecPe {
    pub optional: usize,
    pub entry: u32,
    pub image_base: u64,
    pub headers_size: u32,
    pub directories: usize,
    pub directory_count: usize,
    pub is_64: bool,
    pub sections: Vec<RecSection>,
}

/// Known packed-storage section names (never a valid OEP target).
pub const PACKED_SECTIONS: &[&str] = &[
    ".aspack", ".adata", ".MPRESS", ".MPRESS1", ".MPRESS2", "MPRESS1", "MPRESS2",
    ".petite", "petite", "PETITE", ".pespin", "pespin", ".pec", ".PEC", ".pec2",
    ".nsp0", ".nsp1", ".upx0", ".upx1", "UPX0", "UPX1", ".themida", ".vmp0",
    ".vmp1", ".enigma1", ".enigma2", "MEW", ".yP", ".yC", ".pelock", "PELOCKnt",
    ".armadil", ".EPACK", "EPACK", ".pebundl",
    // Families the stub-location work touched: FSG, WinUpack and kkrunchy
    // store code in sections named after themselves, and an OEP landing in
    // one of those was previously accepted as valid.
    ".fsg", "fsg!", "FSG", ".upack", ".bydwing", ".rick", "kkrunchy",
];

impl RecPe {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if bytes(data, 0, 2)? != b"MZ" {
            return Err("missing DOS signature".into());
        }
        let pe = u32le(data, 0x3c)? as usize;
        if bytes(data, pe, 24)?.get(..4) != Some(b"PE\0\0") {
            return Err("missing PE signature".into());
        }
        let count = u16le(data, pe + 6)? as usize;
        if count == 0 || count > 96 {
            return Err("invalid PE section count".into());
        }
        let optional_size = u16le(data, pe + 20)? as usize;
        let optional = pe + 24;
        bytes(data, optional, optional_size)?;
        let is_64 = match u16le(data, optional)? {
            0x10b => false,
            0x20b => true,
            _ => return Err("unsupported PE optional header".into()),
        };
        let base_size = if is_64 { 112 } else { 96 };
        if optional_size < base_size {
            return Err("short PE optional header".into());
        }
        let directory_count = u32le(data, optional + base_size - 4)? as usize;
        if directory_count > optional_size.saturating_sub(base_size) / 8 {
            return Err("PE directories exceed optional header".into());
        }
        let image_base = if is_64 {
            u64::from_le_bytes(bytes(data, optional + 24, 8)?.try_into().unwrap())
        } else {
            u32le(data, optional + 28)? as u64
        };
        let mut sections = Vec::with_capacity(count);
        let table = optional + optional_size;
        bytes(data, table, count * 40)?;
        for i in 0..count {
            let header = table + i * 40;
            let name = bytes(data, header, 8)?;
            let name =
                String::from_utf8_lossy(&name[..name.iter().position(|b| *b == 0).unwrap_or(8)])
                    .into_owned();
            let section = RecSection {
                name,
                virtual_size: u32le(data, header + 8)?,
                rva: u32le(data, header + 12)?,
                size: u32le(data, header + 16)?,
                offset: u32le(data, header + 20)?,
                flags: u32le(data, header + 36)?,
                header,
            };
            section
                .rva
                .checked_add(section.virtual_size.max(section.size))
                .ok_or_else(|| "PE section RVA overflow".to_string())?;
            if section.size != 0 {
                bytes(data, section.offset as usize, section.size as usize)?;
            }
            sections.push(section);
        }
        let headers_size = u32le(data, optional + 60)?;
        if (headers_size as usize) < table + count * 40 || headers_size as usize > data.len() {
            return Err("invalid PE header size".into());
        }
        Ok(Self {
            optional,
            entry: u32le(data, optional + 16)?,
            image_base,
            headers_size,
            directories: optional + base_size,
            directory_count,
            is_64,
            sections,
        })
    }

    pub fn section_at(&self, rva: u32) -> Option<&RecSection> {
        self.sections
            .iter()
            .find(|s| rva >= s.rva && rva - s.rva < s.virtual_size.max(s.size))
    }

    pub fn offset(&self, rva: u32) -> Result<usize, String> {
        if rva < self.headers_size {
            return Ok(rva as usize);
        }
        let s = self.section_at(rva).ok_or("RVA outside PE sections")?;
        let delta = rva - s.rva;
        if delta >= s.size {
            return Err("RVA has no file-backed data".into());
        }
        Ok(s.offset as usize + delta as usize)
    }

    pub fn entry_code<'a>(&self, data: &'a [u8]) -> Result<&'a [u8], String> {
        let offset = self.offset(self.entry)?;
        let section = self
            .section_at(self.entry)
            .ok_or("entry point outside sections")?;
        // Scan the whole stub section, not an arbitrary 8 KiB window. Real
        // stubs are bigger than that: the ASPack samples in hand run 0x2400 to
        // 0x2c00 bytes, so a transfer shape living in the last quarter of the
        // stub was invisible to every caller. The bound is the section's own
        // file extent, capped at 64 KiB so a section that happens to hold a
        // whole image cannot turn a scan into a walk of the file.
        let cap = offset.saturating_add(64 * 1024);
        let end = (section.offset as usize + section.size as usize).min(cap).min(data.len());
        data.get(offset..end).ok_or_else(|| "invalid entry point".to_string())
    }

    pub fn valid_oep(&self, value: u32) -> bool {
        value != self.entry
            && self.section_at(value).is_some_and(|s| {
                self.section_at(self.entry)
                    .is_none_or(|stub| stub.header != s.header)
                    && !PACKED_SECTIONS.contains(&s.name.as_str())
                    && (s.flags & 0x2000_0020 != 0
                        || s.name.eq_ignore_ascii_case("code")
                        || s.name == ".text")
            })
            && self.offset(value).is_ok()
    }

    /// RVA of the unpacker stub for files whose header entry point cannot be
    /// trusted. Packed files routinely carry a meaningless AddressOfEntryPoint
    /// (the ASPack samples in this repo hold 0x9010b while their last section
    /// ends at 0x57000), and every step that starts from it - entry_code,
    /// find_oep, the ASPack layout markers - then reads nothing.
    ///
    /// Order: a packed-storage section that holds file data, because that is
    /// where these stubs live; then the section the header entry point claims
    /// when it claims one at all; then the first executable section that
    /// contains the `push imm32; ret` transfer find_oep looks for.
    pub fn stub_rva(&self, data: &[u8]) -> Option<u32> {
        let holds_data = |s: &RecSection| s.size >= 16 && self.offset(s.rva).is_ok();
        if let Some(s) = self
            .sections
            .iter()
            .find(|s| PACKED_SECTIONS.contains(&s.name.as_str()) && holds_data(s))
        {
            return Some(s.rva);
        }
        if let Some(s) = self.section_at(self.entry) {
            return Some(s.rva);
        }
        self.sections
            .iter()
            .filter(|s| s.flags & 0x2000_0000 != 0 && holds_data(s))
            .find(|s| {
                let start = s.offset as usize;
                let end = (start + s.size as usize).min(start + 8192).min(data.len());
                data.get(start..end).is_some_and(|code| {
                    code.windows(6).any(|w| w[0] == 0x68 && w[5] == 0xc3)
                })
            })
            .map(|s| s.rva)
    }

    /// Code of the located stub, with the RVA it was read from. Falls back to
    /// the header entry point when that one is usable.
    pub fn stub_code<'a>(&self, data: &'a [u8]) -> Result<(&'a [u8], u32), String> {
        if let Ok(code) = self.entry_code(data) {
            return Ok((code, self.entry));
        }
        let rva = self
            .stub_rva(data)
            .ok_or("no entry point and no stub section to read")?;
        let section = self.section_at(rva).ok_or("stub RVA outside sections")?;
        let start = section.offset as usize;
        let end = (start + section.size as usize).min(start + 8192).min(data.len());
        let code = data.get(start..end).ok_or("stub section has no file data")?;
        Ok((code, rva))
    }
}

/// The `mov eax, <stub section VA> ; push <original entry VA>` transfer that
/// Petite 2.2 stubs open with, read at one offset. The push installs the
/// original entry as the stub's own exception handler, which is where the stub
/// returns once the sections are decoded, so the immediate is the original
/// entry VA. Three structural checks keep it from firing on a file that merely
/// looks like this: the first immediate has to name the section the stub itself
/// lives in, the pushed value has to land in a different section that comes
/// before it, and that section has to be executable code. The target is checked
/// against the section's claimed size rather than its file-backed size, because
/// the original entry sits in the part of the section the stub has not written
/// yet.
fn mov_eax_push_oep(code: &[u8], i: usize, pe: &RecPe, base_rva: u32) -> Option<u32> {
    if code.get(i) != Some(&0xb8) || code.get(i + 5) != Some(&0x68) {
        return None;
    }
    let stub_va = u64::from(u32le(code, i + 1).ok()?);
    let entry_va = u64::from(u32le(code, i + 6).ok()?);
    let stub = pe.section_at(base_rva)?;
    if stub_va != pe.image_base + u64::from(stub.rva) {
        return None;
    }
    let rva = u32::try_from(entry_va.checked_sub(pe.image_base)?).ok()?;
    let target = pe.section_at(rva)?;
    if target.header == stub.header || target.rva >= stub.rva || rva == pe.entry {
        return None;
    }
    let code_section = target.flags & 0x2000_0020 != 0;
    if !code_section || PACKED_SECTIONS.contains(&target.name.as_str()) {
        return None;
    }
    if rva - target.rva >= target.virtual_size.max(target.size) {
        return None;
    }
    Some(rva)
}

/// The `mov eax, imm32 ; push eax ; add eax, [ebp+...]` transfer, read at one
/// offset. Returns the immediate, which is the original entry RVA. Kept as its
/// own shape so it can be tested without a PE around it: find_oep still applies
/// valid_oep to whatever this returns.
pub fn imm_add_at(code: &[u8], i: usize) -> Option<u32> {
    if code.get(i) != Some(&0xb8)
        || code.get(i + 5) != Some(&0x50)
        || code.get(i + 6) != Some(&0x03)
        || code.get(i + 7) != Some(&0x85)
    {
        return None;
    }
    u32le(code, i + 1).ok()
}

/// Locate the original entry point: a `push imm32; ret` pair holding an RVA
/// (optionally image-base absolute), or a relative tail jump out of the stub.
pub fn find_oep(code: &[u8], pe: &RecPe) -> Option<u32> {
    find_oep_from(code, pe, pe.entry)
}

/// Same search, but with the address `code` was read from given explicitly.
/// The header entry point is not trustworthy in a packed file: ASPack samples
/// carry values like 0x9010b while their last section ends at 0x57000, so a
/// relative jump resolved from `pe.entry` points nowhere. Callers that located
/// the stub by section pass that RVA here instead.
pub fn find_oep_from(code: &[u8], pe: &RecPe, base_rva: u32) -> Option<u32> {
    for i in 0..code.len().saturating_sub(4) {
        let Ok(immediate) = u32le(code, i + 1) else { continue };
        if code[i] == 0x68 && code.get(i + 5) == Some(&0xc3) {
            let rva = u64::from(immediate)
                .checked_sub(pe.image_base)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(immediate);
            if pe.valid_oep(rva) {
                return Some(rva);
            }
        }
        // Third transfer shape, the one ASPack 2.1x stubs use:
        // mov eax, imm32 ; push eax ; add eax, [ebp+...] - the immediate is the
        // original entry RVA. The push/ret and jmp shapes above fire on 0 of 22
        // real samples; this one fires on every ASPack sample measured.
        if let Some(imm) = imm_add_at(code, i) {
            if pe.valid_oep(imm) {
                return Some(imm);
            }
        }
        // Fourth transfer shape, the one Petite 2.2 stubs use:
        // mov eax, <VA of the section the stub lives in> ; push <original entry VA>.
        // The push installs the original entry as the stub's own exception
        // handler, which is where the stub returns once the sections are
        // decoded. Two structural checks keep it from firing by accident: the
        // first immediate has to name the stub's own section, and the pushed
        // value has to land in an earlier section that is executable code.
        if let Some(oep) = mov_eax_push_oep(code, i, pe, base_rva) {
            return Some(oep);
        }
        if code[i] == 0xe9 {
            let target = i64::from(base_rva) + i as i64 + 5 + i64::from(immediate as i32);
            if let Ok(rva) = u32::try_from(target) {
                if pe.valid_oep(rva) {
                    return Some(rva);
                }
            }
        }
    }
    None
}

/// Scan section contents for a plausible import descriptor table
/// (name pointers to ASCII "*.dll" strings) and point the import data
/// directory at it. Returns Some((rva, size)) when repaired.
pub fn repair_imports(data: &mut [u8], pe: &RecPe) -> Result<Option<(u32, u32)>, String> {
    if pe.directory_count <= 1 {
        return Ok(None);
    }
    let current = u32le(data, pe.directories + 8)?;
    if current != 0 && valid_imports(data, pe, current).is_some() {
        return Ok(Some((current, valid_imports(data, pe, current).unwrap())));
    }
    for s in &pe.sections {
        if s.size < 40 {
            continue;
        }
        for delta in (0..(s.size as usize).saturating_sub(39)).step_by(4) {
            let rva = s.rva + delta as u32;
            if let Some(size) = valid_imports(data, pe, rva) {
                put32(data, pe.directories + 8, rva)?;
                put32(data, pe.directories + 12, size)?;
                return Ok(Some((rva, size)));
            }
        }
    }
    Ok(None)
}

fn valid_imports(data: &[u8], pe: &RecPe, rva: u32) -> Option<u32> {
    let start = pe.offset(rva).ok()?;
    for i in 0..256 {
        let p = start + i * 20;
        let descriptor = data.get(p..p + 20)?;
        if descriptor.iter().all(|b| *b == 0) {
            return (i > 0).then_some(((i + 1) * 20) as u32);
        }
        let name = pe.offset(u32le(data, p + 12).ok()?).ok()?;
        let suffix = data.get(name..)?;
        let end = suffix.iter().take(256).position(|b| *b == 0)?;
        let name = suffix.get(..end)?;
        if name.len() < 5
            || !name.is_ascii()
            || !name[name.len() - 4..].eq_ignore_ascii_case(b".dll")
        {
            return None;
        }
        pe.offset(u32le(data, p + 16).ok()?).ok()?;
    }
    None
}

/// ASPack legacy literal/back-reference block codec (ported from
/// orcastor/unpack, MIT). Malformed streams are hard errors.
pub fn legacy_lz(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(expected.min(65536));
    let (mut pos, mut bits, mut remaining) = (0usize, 0u8, 0u8);
    fn bit(input: &[u8], pos: &mut usize, bits: &mut u8, remaining: &mut u8) -> Result<u8, String> {
        if *remaining == 0 {
            *bits = *input.get(*pos).ok_or("truncated compressed bitstream")?;
            *pos += 1;
            *remaining = 8;
        }
        *remaining -= 1;
        Ok((*bits >> *remaining) & 1)
    }
    while output.len() < expected {
        if bit(input, &mut pos, &mut bits, &mut remaining)? == 1 {
            output.push(*input.get(pos).ok_or("truncated compressed literal")?);
            pos += 1;
        } else {
            let raw = u16le(input, pos)? as i16;
            pos += 2;
            let distance = -i32::from(raw);
            let length = (bit(input, &mut pos, &mut bits, &mut remaining)? as usize) * 2
                + bit(input, &mut pos, &mut bits, &mut remaining)? as usize
                + 2;
            if distance <= 0 || distance as usize > output.len() || length > expected - output.len()
            {
                return Err("invalid compressed back-reference".into());
            }
            for _ in 0..length {
                output.push(output[output.len() - distance as usize]);
            }
        }
    }
    Ok(output)
}

/// ASPack stub layouts (ported from orcastor/unpack, MIT): signature marker
/// offsets, OEP storage offsets, and optional block-table offsets.
#[derive(Debug, Clone, Copy)]
pub struct AspackLayout {
    pub id: u32,
    pub name: &'static str,
    pub signature: usize,
    pub oep: usize,
    pub blocks: Option<usize>,
}

pub const ASPACK_LAYOUTS: &[AspackLayout] = &[
    AspackLayout { id: 1, name: "2.1 layout", signature: 0x4fd, oep: 0x4f4, blocks: None },
    AspackLayout { id: 2, name: "2.12 layout", signature: 0x3b9, oep: 0x748, blocks: Some(0x57c) },
    AspackLayout { id: 3, name: "OTHER (0x41f) layout", signature: 0x41f, oep: 0x7a4, blocks: Some(0x5d8) },
    AspackLayout { id: 4, name: "2.42 layout", signature: 0x42b, oep: 0x7b0, blocks: Some(0x5e4) },
];

pub fn aspack_identify(code: &[u8]) -> Result<Option<&'static AspackLayout>, String> {
    const MARKER: &[u8] = b"\x68\0\0\0\0\xc3";
    // The layout offsets were measured from the stub entry point. When the stub
    // is located by section instead, the entry sits up to a couple of bytes
    // further in, so the marker can appear at offset-2..=offset+2.
    let mut candidates = ASPACK_LAYOUTS.iter().filter(|layout| {
        (-2i32..=2).any(|d| {
            let at = layout.signature as i32 + d;
            at >= 0 && code.get(at as usize..at as usize + 6) == Some(MARKER)
        })
    });
    let found = candidates.next();
    if candidates.next().is_some() {
        return Err("ambiguous ASPack version markers".into());
    }
    Ok(found)
}

/// One object of an ASPack LZX-era stub table: where the unpacked section
/// goes, how big it is once decoded, and the flags to give its section header.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AspackObject {
    pub va: u32,
    pub size: u32,
    pub flags: u32,
}

/// Read the object table an ASPack 2.1x stub keeps at `at`.
///
/// Real files carry 12-byte records - (va, size, flags), terminated by a zero
/// va - and no count, while the legacy block path in recover_aspack_blocks
/// expects a count followed by 16-byte records. Reading the first record's va
/// as a count is what made every real ASPack 2.12 file fail with an
/// unsupported-count error. Returns Ok(None) when the bytes are not shaped
/// like the record table, so the caller can fall back to the legacy layout.
pub fn aspack_object_table(code: &[u8], at: usize) -> Result<Option<Vec<AspackObject>>, String> {
    let mut objects: Vec<AspackObject> = Vec::new();
    let mut last_va = 0u32;
    for i in 0..64 {
        let p = at + i * 12;
        let Some(rec) = code.get(p..p + 12) else { break };
        let va = u32::from_le_bytes(rec[0..4].try_into().unwrap());
        let size = u32::from_le_bytes(rec[4..8].try_into().unwrap());
        let flags = u32::from_le_bytes(rec[8..12].try_into().unwrap());
        if va == 0 {
            break;
        }
        // A record must describe a mapped, non-empty object in ascending order,
        // and its flags must look like section characteristics (never zero, no
        // bits outside the low word's image flags).
        // Section characteristics: content bits (0x20..0x0200_0000) and memory
        // bits (0x2000_0000..0x8000_0000) are expected, the alignment field
        // (0x0000_FF00) is zero in every real ASPack record.
        let flags_sane = flags & 0x0000_ff00 == 0 && flags & 0xe200_00e0 != 0;
        if size == 0 || size > 256 * 1024 * 1024 || va <= last_va || !flags_sane {
            return Ok(None);
        }
        last_va = va;
        objects.push(AspackObject { va, size, flags });
    }
    if objects.len() < 2 {
        return Ok(None);
    }
    Ok(Some(objects))
}

/// How far the stub entry the layouts were measured from sits inside `code`.
/// Zero for a stub read from the entry point, +1 or so when the stub was
/// located by section instead; the marker's real offset is the layout's
/// offset shifted by this amount.
pub fn aspack_marker_delta(code: &[u8], layout: &AspackLayout) -> i32 {
    const MARKER: &[u8] = b"\x68\0\0\0\0\xc3";
    for d in 0i32..=2 {
        let at = layout.signature as i32 + d;
        if at >= 0 && code.get(at as usize..at as usize + 6) == Some(MARKER) {
            return d;
        }
    }
    0
}

/// Full static recovery attempt for a detected packer. Returns
/// (output bytes, report lines, fully_decoded).
pub fn recover(
    data: &[u8],
    packer: &str,
    aspack_version: u32,
    max_size: usize,
) -> Result<(Vec<u8>, Vec<String>, bool), String> {
    let pe = RecPe::parse(data)?;
    let (code, code_rva) = pe.stub_code(data)?;
    let mut notes = Vec::new();
    if code_rva != pe.entry {
        notes.push(format!(
            "header entry point {:#x} is not usable (no section holds it); stub located at RVA {code_rva:#x}",
            pe.entry
        ));
    }
    let mut decoded = false;

    let oep = if packer == "ASPack" {
        let layout = ASPACK_LAYOUTS
            .iter()
            .find(|l| l.id == aspack_version)
            .ok_or("unknown ASPack recovery layout")?;
        let offset = (layout.oep as i32 + aspack_marker_delta(code, layout)) as usize;
        // The layout's OEP slot is right for the versions it was measured on and
        // holds a pointer (0xb956d18b on the 2.12 samples in hand) on the ones it
        // was not. Fall through to the transfer shapes rather than declaring the
        // file unpackable on the strength of one bad dword.
        u32le(code, offset)
            .ok()
            .filter(|oep| pe.valid_oep(*oep))
            .or_else(|| find_oep_from(code, &pe, code_rva))
    } else {
        find_oep_from(code, &pe, code_rva)
    }
    .ok_or_else(|| format!("{packer}: no verifiable original entry point"))?;
    notes.push(format!("original entry point restored: RVA {oep:#x}"));

    let mut output = data.to_vec();
    if packer == "ASPack" {
        let n = recover_aspack_blocks(data, &mut output, &pe, code, aspack_version, max_size)?;
        if n > 0 {
            decoded = true;
            notes.push(format!("{n} ASPack compressed block(s) decoded in place"));
        }
    }
    put32(&mut output, pe.optional + 16, oep)?;
    if let Some((rva, size)) = repair_imports(&mut output, &pe)? {
        notes.push(format!("import directory repaired: RVA {rva:#x} size {size:#x}"));
    }
    for s in &pe.sections {
        let flags = if s.name.eq_ignore_ascii_case("code") || s.name == ".text" {
            s.flags | 0x6000_0020
        } else {
            s.flags | 0x4000_0000
        };
        put32(&mut output, s.header + 36, flags)?;
    }
    // the old checksum is invalid after any repair; zero is legal for user PE files
    put32(&mut output, pe.optional + 64, 0)?;
    RecPe::parse(&output)?;
    Ok((output, notes, decoded))
}

fn recover_aspack_blocks(
    data: &[u8],
    output: &mut Vec<u8>,
    pe: &RecPe,
    code: &[u8],
    version: u32,
    max_size: usize,
) -> Result<usize, String> {
    let layout = ASPACK_LAYOUTS
        .iter()
        .find(|l| l.id == version)
        .ok_or("unknown ASPack recovery layout")?;
    let Some(table) = layout.blocks else { return Ok(0) };
    let section = pe
        .sections
        .iter()
        .find(|s| s.name == ".aspack")
        .ok_or("missing ASPack section")?;
    let compressed = bytes(data, section.offset as usize, section.size as usize)?;
    // The layout offsets were measured from the stub entry point, and `code`
    // starts there, which is one byte into the section on real files (entry
    // 0x4c001 in a section at 0x4c000). The table therefore sits `delta` bytes
    // earlier in `code` than in the section.
    // The layout's offsets are not all measured from the same origin on real
    // files: its signature offset matches from the stub entry point, while its
    // blocks offset matches from the section start, one byte earlier here. Try
    // both alignments and keep whichever reads as a record table.
    let mut found = None;
    for d in 0..=2usize {
        let at = table.saturating_sub(d);
        if let Some(objects) = aspack_object_table(code, at)? {
            found = Some((at, objects));
            break;
        }
    }
    // The record table comes first: reading its first va as a block count is
    // what broke this path on real files. The LZX codec is the one that
    // applies to those, and it is not this function.
    if let Some((at, objects)) = found {
        return Err(format!(
            "ASPack {}: the stub carries the LZX object table ({} objects at stub+{at:#x}), not the legacy block table this decoder reads",
            layout.name,
            objects.len()
        ));
    }
    let count = u32le(code, table)? as usize;
    if count == 0 {
        return Ok(0);
    }
    if count > 1000 {
        return Err(format!("ASPack {}: unsupported block table count", layout.name));
    }
    bytes(code, table + 4, count * 16)?;
    let mut decoded_total = 0usize;
    for i in 0..count {
        let p = table + 4 + i * 16;
        let destination = u32le(code, p)?;
        let size = u32le(code, p + 4)? as usize;
        let unpacked_size = u32le(code, p + 8)? as usize;
        let source = u32le(code, p + 12)?;
        if unpacked_size == 0 || unpacked_size > max_size {
            return Err("ASPack block size exceeds limit".into());
        }
        decoded_total = decoded_total
            .checked_add(unpacked_size)
            .filter(|v| *v <= max_size)
            .ok_or("ASPack total decompression exceeds limit")?;
        let target = pe
            .section_at(destination)
            .ok_or("ASPack block destination outside sections")?;
        let delta = destination - target.rva;
        if delta >= target.size || unpacked_size > (target.size - delta) as usize {
            return Err("ASPack block exceeds file-backed destination section".into());
        }
        let source = source.checked_sub(section.rva).unwrap_or(source) as usize;
        let input = bytes(compressed, source, size)?;
        let unpacked = legacy_lz(input, unpacked_size)?;
        let offset = pe.offset(destination)?;
        let end = offset
            .checked_add(unpacked.len())
            .filter(|v| *v <= max_size)
            .ok_or("ASPack output exceeds limit")?;
        if output.len() < end {
            output.resize(end, 0);
        }
        output[offset..end].copy_from_slice(&unpacked);
    }
    Ok(count)
}

// ---- aPLib (ported from orcastor/unpack aplib.rs, MIT) ----

pub struct AplibHeader {
    pub header_size: usize,
    pub packed_size: usize,
    pub unpacked_size: usize,
    packed_crc: u32,
    unpacked_crc: u32,
}

impl AplibHeader {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.get(..4) != Some(b"AP32") {
            return Err("missing AP32 signature".into());
        }
        let header = Self {
            header_size: u32le(data, 4)? as usize,
            packed_size: u32le(data, 8)? as usize,
            packed_crc: u32le(data, 12)?,
            unpacked_size: u32le(data, 16)? as usize,
            unpacked_crc: u32le(data, 20)?,
        };
        if header.header_size < 24 || header.packed_size == 0 || header.unpacked_size == 0 {
            return Err("invalid AP32 sizes".into());
        }
        let end = header
            .header_size
            .checked_add(header.packed_size)
            .ok_or("AP32 size overflow")?;
        if end != data.len() {
            return Err("AP32 packed size does not match container".into());
        }
        Ok(header)
    }
}

pub fn aplib_unpack_container(data: &[u8], max_size: usize) -> Result<Vec<u8>, String> {
    let header = AplibHeader::parse(data)?;
    if header.unpacked_size > max_size {
        return Err("AP32 output exceeds size limit".into());
    }
    let packed = &data[header.header_size..];
    if crc32(packed) != header.packed_crc {
        return Err("AP32 packed CRC mismatch".into());
    }
    let output = aplib_decompress(packed, header.unpacked_size)?;
    if output.len() != header.unpacked_size {
        return Err("AP32 unpacked size mismatch".into());
    }
    if crc32(&output) != header.unpacked_crc {
        return Err("AP32 unpacked CRC mismatch".into());
    }
    Ok(output)
}

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    tag: u8,
    left: u8,
}

impl Bits<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let value = *self.data.get(self.pos).ok_or("truncated aPLib stream")?;
        self.pos += 1;
        Ok(value)
    }
    fn bit(&mut self) -> Result<u8, String> {
        if self.left == 0 {
            self.tag = self.byte()?;
            self.left = 8;
        }
        self.left -= 1;
        Ok((self.tag >> self.left) & 1)
    }
    fn gamma(&mut self) -> Result<usize, String> {
        let mut value = 1usize;
        loop {
            value = value
                .checked_mul(2)
                .and_then(|v| v.checked_add(self.bit().ok()? as usize))
                .ok_or("invalid aPLib gamma code")?;
            if self.bit()? == 0 {
                return Ok(value);
            }
        }
    }
}

fn copy_match(output: &mut Vec<u8>, offset: usize, length: usize, limit: usize) -> Result<(), String> {
    if offset == 0 || offset > output.len() {
        return Err("invalid aPLib match offset".into());
    }
    if length > limit.saturating_sub(output.len()) {
        return Err("aPLib output exceeds size limit".into());
    }
    for _ in 0..length {
        output.push(output[output.len() - offset]);
    }
    Ok(())
}

/// Decode a raw aPLib stream, requiring an explicit end marker.
pub fn aplib_decompress(data: &[u8], max_size: usize) -> Result<Vec<u8>, String> {
    aplib_decode(data, max_size, None)
}

/// Decode an aPLib stream whose output length the caller already knows.
///
/// PECompact stores the compressed *length of an object*, not the length of
/// its aPLib stream, so the end marker is followed by bytes that belong to the
/// next object in the same buffer. The strict decoder above refuses that
/// ("trailing aPLib data") and throws away a complete output. This variant
/// stops as soon as `expected` bytes are written and accepts a source stream
/// that is not consumed to the last byte only in that case. Any other length
/// ends the same way the strict path ends, so a stream that decodes short is
/// still a failure and is never reported as success.
pub fn aplib_decompress_exact(data: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    if expected == 0 || expected > 1024 * 1024 * 1024 {
        return Err("invalid aPLib expected length".into());
    }
    aplib_decode(data, expected, Some(expected))
}

fn aplib_decode(data: &[u8], max_size: usize, expected: Option<usize>) -> Result<Vec<u8>, String> {
    if max_size == 0 || max_size > 1024 * 1024 * 1024 {
        return Err("invalid aPLib output limit".into());
    }
    let mut bits = Bits { data, pos: 0, tag: 0, left: 0 };
    let mut output = Vec::with_capacity(max_size.min(65536));
    output.push(bits.byte()?);
    let (mut last_offset, mut was_match) = (0usize, false);
    loop {
        // With a known output length the decode ends the moment that many
        // bytes exist; the source is not required to be consumed, because the
        // bytes behind the end marker belong to the next object. Overshooting
        // is an error, not a trim: a stream that decodes longer than the
        // length the caller declared is a stream we do not understand.
        if let Some(n) = expected {
            if output.len() == n {
                return Ok(output);
            }
            if output.len() > n {
                return Err("aPLib output exceeds the expected length".into());
            }
        }
        if bits.bit()? == 0 {
            if output.len() >= max_size {
                return Err("aPLib output exceeds size limit".into());
            }
            output.push(bits.byte()?);
            was_match = false;
        } else if bits.bit()? == 0 {
            let high = bits.gamma()?;
            let (offset, length) = if !was_match && high == 2 {
                (last_offset, bits.gamma()?)
            } else {
                let high = high
                    .checked_sub(if was_match { 2 } else { 3 })
                    .ok_or("invalid aPLib match code")?;
                let offset = high
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(bits.byte().ok()? as usize))
                    .ok_or("aPLib offset overflow")?;
                let adjustment = usize::from(offset >= 32000)
                    + usize::from(offset >= 1280)
                    + if offset < 128 { 2 } else { 0 };
                let length = bits
                    .gamma()?
                    .checked_add(adjustment)
                    .ok_or("aPLib match length overflow")?;
                last_offset = offset;
                (offset, length)
            };
            copy_match(&mut output, offset, length, max_size)?;
            was_match = true;
        } else if bits.bit()? == 0 {
            let code = bits.byte()?;
            let offset = (code >> 1) as usize;
            if offset == 0 {
                if bits.pos != data.len() {
                    return Err("trailing aPLib data".into());
                }
                return Ok(output);
            }
            copy_match(&mut output, offset, 2 + (code & 1) as usize, max_size)?;
            last_offset = offset;
            was_match = true;
        } else {
            let mut offset = 0usize;
            for _ in 0..4 {
                offset = offset * 2 + bits.bit()? as usize;
            }
            if offset == 0 {
                if output.len() >= max_size {
                    return Err("aPLib output exceeds size limit".into());
                }
                output.push(0);
            } else {
                copy_match(&mut output, offset, 1, max_size)?;
            }
            was_match = false;
        }
    }
}

/// CRC-32 (IEEE), table-driven; replaces the crc32fast dependency.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

//! Static unpacking of ASPack 2.1x (the LZX object layout), on our own code.
//!
//! The pieces already in the tree are the LZX stream codec
//! (src/aspack_lzx.rs, ported from pedump's lzxdec.c, MIT) and the object
//! table reader (packrec::aspack_object_table). This module is the machine
//! that connects them: it finds the table, decodes every object, restores the
//! E8/E9 call operands, rebuilds the image and refuses to call the result an
//! unpack unless the image re-parses, the entry point lands in an executable
//! section, and the call targets inside the decoded code actually resolve.
//!
//! Reference for the shape of the pipeline: pedump's lib/pedump/unpacker/
//! aspack.rb (MIT). Deliberate differences, both reported in the output:
//! - no stub decryption stage: the ASPack samples measured here carry a plain
//!   stub, so a stub that does not match any shape here is refused rather than
//!   guessed at;
//! - the E8/E9 comparison byte is not taken from a stub pattern, because the
//!   pattern does not match on these files. It is established by fit and then
//!   proven by the containment check, which is a check that fails loudly.
//!
//! Analysis only; the input is never executed.

use crate::aspack_lzx::aspack_lzx_decompress;
use crate::packrec::{aspack_object_table, AspackObject, RecPe};

/// What the caller gets back. `containment` is (targets inside an object,
/// E8/E9 operands that matched the comparison byte) and is the evidence the
/// fixup was right rather than merely plausible.
pub struct AspackUnpack {
    pub pe: Vec<u8>,
    pub objects: usize,
    pub oep_rva: u32,
    pub fixed_calls: usize,
    pub containment: (usize, usize),
    pub notes: Vec<String>,
}

/// Offsets the object table has been seen at, relative to the stub section.
const TABLE_OFFSETS: [usize; 3] = [0x5d8, 0x5d7, 0x5d9];

/// Read the object table at whichever alignment the file uses. The layout's
/// signature offset is measured from the stub entry point while its blocks
/// offset is measured from the section start, so a single fixed offset
/// misaligns the records by a byte on real files.
fn object_table(code: &[u8]) -> Result<Vec<AspackObject>, String> {
    for at in TABLE_OFFSETS {
        if let Some(objects) = aspack_object_table(code, at)? {
            return Ok(objects);
        }
    }
    Err("ASPack: no object table at any known alignment (the stub may be encrypted, which this decoder does not attempt)".into())
}

/// The original entry point, from the `mov eax, imm32 ; push eax ; add eax,
/// [ebp+..]` transfer every measured ASPack 2.1x stub carries.
fn oep_from_stub(code: &[u8], pe: &RecPe) -> Result<u32, String> {
    for i in 0..code.len().saturating_sub(8) {
        if let Some(imm) = crate::packrec::imm_add_at(code, i) {
            if pe.valid_oep(imm) {
                return Ok(imm);
            }
        }
    }
    Err("ASPack: no entry-point transfer in the stub".into())
}

/// Restore one E8/E9 operand. The stub stored `(target - base - 5) << 8 | cmp`
/// in the operand, so the original relative displacement is the operand shifted
/// right by 8, taken from the section base. `cmp` is the low byte the stub left
/// behind; operands whose low byte differs are data, not calls, and are left
/// alone.
fn fix_call(operand: u32, base: u32, cmp: u8) -> Option<u32> {
    if (operand & 0xff) as u8 != cmp {
        return None;
    }
    let target = base.wrapping_add(5).wrapping_add(operand >> 8);
    Some(target)
}

/// Count how many restored call targets land inside one of the decoded
/// objects. This is the check that separates a correct fixup from a plausible
/// one: with the right comparison byte the fraction is ~100%, with the wrong
/// one it collapses to a few percent.
fn containment(decoded: &[(u32, u32, Vec<u8>)], base: u32, cmp: u8) -> (usize, usize) {
    let inside = |t: u32| {
        decoded
            .iter()
            .any(|(va, size, _)| t >= *va && t < va.wrapping_add(*size))
    };
    let (mut total, mut ok) = (0, 0);
    for (va, _, bytes) in decoded {
        // Only the object the base belongs to is searched for calls; the base
        // is that object's RVA.
        if *va != base {
            continue;
        }
        for i in 0..bytes.len().saturating_sub(5) {
            if bytes[i] != 0xe8 && bytes[i] != 0xe9 {
                continue;
            }
            let operand = u32::from_le_bytes(bytes[i + 1..i + 5].try_into().unwrap());
            if let Some(t) = fix_call(operand, base, cmp) {
                total += 1;
                if inside(t) {
                    ok += 1;
                }
            }
        }
    }
    (ok, total)
}

/// Statically unpack an ASPack 2.1x packed PE32. Analysis only.
pub fn unpack_pe(data: &[u8]) -> Result<AspackUnpack, String> {
    let pe = RecPe::parse(data)?;
    if pe.is_64 {
        return Err("ASPack unpacking supports PE32 only".into());
    }
    let stub = pe
        .sections
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(".aspack"))
        .ok_or("ASPack: no .aspack section")?;
    let code = data
        .get(stub.offset as usize..(stub.offset + stub.size) as usize)
        .ok_or("ASPack: stub section has no file data")?;

    let objects = object_table(code)?;
    let oep_rva = oep_from_stub(code, &pe)?;
    let mut notes = Vec::new();

    // Decode every object over its packed range. The range runs to the next
    // object's file offset; the last one runs to the stub. An object that does
    // not decode is taken as stored raw when the packed range already holds at
    // least its declared size - that is how resources come out of these files,
    // verified on a real sample whose packed resource bytes are a valid
    // IMAGE_RESOURCE_DIRECTORY in place.
    let mut decoded: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        let start = pe.offset(obj.va)?;
        let end = match objects.get(i + 1) {
            Some(next) => pe.offset(next.va)?,
            None => stub.offset as usize,
        };
        let range = data
            .get(start..end)
            .ok_or_else(|| format!("ASPack: object {} has no packed data", obj.va))?;
        match aspack_lzx_decompress(range, obj.size as usize) {
            Ok(bytes) => decoded.push((obj.va, obj.size, bytes)),
            Err(e) if range.len() >= obj.size as usize => {
                notes.push(format!(
                    "object at RVA {:#x} ({:#x} bytes) taken as stored raw: the LZX decoder rejected it ({e}) and the packed range already holds that many bytes",
                    obj.va, obj.size
                ));
                decoded.push((obj.va, obj.size, range[..obj.size as usize].to_vec()));
            }
            Err(e) => return Err(format!("ASPack: object at RVA {:#x} did not decode ({e})", obj.va)),
        }
    }

    // E8/E9 fixup on the object holding the entry point. The comparison byte is
    // established by fit and then proven by containment: a wrong byte cannot
    // reach the threshold, so this is a gate rather than a guess.
    let base = pe.section_at(oep_rva).map(|s| s.rva).unwrap_or(oep_rva);
    let mut best: Option<(u8, usize, usize)> = None;
    for cmp in 0u16..=255 {
        let (ok, total) = containment(&decoded, base, cmp as u8);
        if total >= 16 && best.map(|(_, b, _)| ok * 100 / total.max(1) > b * 100 / total.max(1)).unwrap_or(true) {
            best = Some((cmp as u8, ok, total));
        }
    }
    let Some((cmp, ok, total)) = best else {
        return Err("ASPack: no call operands in the decoded code, so the E8/E9 fixup cannot be established".into());
    };
    if total == 0 || ok * 100 < total * 99 {
        return Err(format!(
            "ASPack: the E8/E9 fixup could not be established - best comparison byte {cmp:#04x} resolves only {ok} of {total} call targets inside the image"
        ));
    }
    let mut fixed_calls = 0usize;
    for (va, _, bytes) in decoded.iter_mut() {
        if *va != base {
            continue;
        }
        for i in 0..bytes.len().saturating_sub(5) {
            if bytes[i] != 0xe8 && bytes[i] != 0xe9 {
                continue;
            }
            let operand = u32::from_le_bytes(bytes[i + 1..i + 5].try_into().unwrap());
            let Some(target) = fix_call(operand, base, cmp) else { continue };
            let rel = target.wrapping_sub(base.wrapping_add(i as u32).wrapping_add(5));
            bytes[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            fixed_calls += 1;
        }
    }
    notes.push(format!(
        "E8/E9 fixup: comparison byte {cmp:#04x}, {fixed_calls} call operand(s) restored, {ok} of {total} targets land inside the image"
    ));

    // Rebuild: headers, then every object at its own raw offset, with the
    // section headers updated to match.
    let file_align = u32::from_le_bytes(
        data.get(pe.optional + 36..pe.optional + 40)
            .ok_or("ASPack: truncated optional header")?
            .try_into()
            .unwrap(),
    );
    let align = |v: u32| (v + file_align - 1) & !(file_align - 1);
    let mut out = data[..pe.headers_size as usize].to_vec();
    let mut layout: Vec<(usize, u32)> = Vec::new(); // (object index, raw offset)
    for (i, (_, size, bytes)) in decoded.iter().enumerate() {
        let off = align(out.len() as u32);
        out.resize(off as usize, 0);
        out.extend_from_slice(bytes);
        layout.push((i, off));
        if out.len() as u32 - off != *size {
            return Err("ASPack: object size mismatch while rebuilding".into());
        }
    }
    // Point each section header at the object that covers its RVA.
    for s in &pe.sections {
        let hit = decoded
            .iter()
            .position(|(va, size, _)| *va >= s.rva && *va < s.rva + size.max(&s.size));
        let Some(idx) = hit else { continue };
        let (va, size, _) = &decoded[idx];
        let off = layout[idx].1;
        put32(&mut out, s.header + 8, *size)?;
        put32(&mut out, s.header + 12, *va)?;
        put32(&mut out, s.header + 16, *size)?;
        put32(&mut out, s.header + 20, off)?;
    }
    // Entry point, and a checksum that is no longer valid.
    put32(&mut out, pe.optional + 16, oep_rva)?;
    put32(&mut out, pe.optional + 64, 0)?;

    // The packed header's import directory points at the packed layout, which
    // no longer exists. Look for a descriptor chain in the decoded sections and
    // point the directory at it when one is found; say so when none is.
    let rebuilt = RecPe::parse(&out)?;
    match crate::packrec::repair_imports(&mut out, &rebuilt) {
        Ok(Some((rva, size))) => notes.push(format!(
            "import directory repaired: RVA {rva:#x}, {size:#x} bytes"
        )),
        Ok(None) => notes.push(
            "import directory NOT rebuilt: no descriptor chain in the decoded sections, so the import list shown for this file is not the program's own"
                .to_string(),
        ),
        Err(e) => notes.push(format!("import directory NOT rebuilt ({e})")),
    }

    // Gate: the rebuilt file must parse, the entry point must sit in an
    // executable section, and that section must not be the stub.
    let check = RecPe::parse(&out).map_err(|e| format!("ASPack: rebuilt image does not parse ({e})"))?;
    let ep_sec = check
        .section_at(oep_rva)
        .ok_or("ASPack: entry point does not land in any section after the rebuild")?;
    if ep_sec.flags & 0x2000_0000 == 0 {
        return Err("ASPack: entry point lands in a section that is not executable".into());
    }
    if ep_sec.name.eq_ignore_ascii_case(".aspack") {
        return Err("ASPack: entry point still points into the stub".into());
    }

    Ok(AspackUnpack {
        pe: out,
        objects: decoded.len(),
        oep_rva,
        fixed_calls,
        containment: (ok, total),
        notes,
    })
}

fn put32(buf: &mut [u8], at: usize, value: u32) -> Result<(), String> {
    let end = at.checked_add(4).ok_or("ASPack: header offset overflow")?;
    buf.get_mut(at..end)
        .ok_or("ASPack: truncated header while rebuilding")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

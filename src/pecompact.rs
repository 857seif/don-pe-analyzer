//! PECompact2: the part that decodes statically, and the part that does not.
//!
//! The entry point does not run the unpacker. It installs the unpacker as the
//! SEH handler and then faults on purpose:
//!
//! ```text
//! mov eax,<handler VA> ; push eax ; push dword [fs:0] ; mov [fs:0],esp
//! xor eax,eax ; mov [eax],ecx
//! ```
//!
//! The `mov [eax],ecx` with `eax` zero is the transfer: the program faults and
//! the handler runs, so there is no code path from the entry point to the
//! payload to walk. A static reader has to recognise the shape and read the
//! handler's own data instead.
//!
//! The handler keeps a 9-dword descriptor table immediately before its code:
//!
//! ```text
//! +0x00 packed source RVA      +0x04 decompressed length
//! +0x08 stage-2 entry offset   +0x0C aPLib decoder RVA
//! +0x10 VirtualAlloc slot      +0x14 VirtualFree slot
//! +0x18 image base             +0x1C, +0x20 two call slots
//! ```
//!
//! Stage 1 is aPLib and it decodes exactly `+0x04` bytes. What comes out is not
//! an image: it is a second-stage stub with a header of its own (`'P'`, version
//! 1.0, image base, packed entry RVA, its own offset at +0x30, the record count
//! at +0x3C and a table of 0x14-byte records at +0x50).
//!
//! `+0x34` is the RVA of the payload's **import descriptor table**, not a decode
//! table. It is not in the file: it lands in the virtual-but-not-raw part of
//! `.text` (0x227d0 on pecompact_cmd.exe, 0x23420 on pecompact_du.exe) and it
//! is written at run time by generated code running out of a separate
//! allocation, one byte at a time - measured in the emulator's write log, which
//! shows the stores into 0x4ad227d0 coming from RIP 0x5000828 inside a block at
//! 0x5000000 that does not exist on disk. The 0x14-byte records match what the
//! run leaves there: {thunk-list RVA, 0xffffffff, 0xffffffff, DLL-name RVA,
//! RVA}, four of them plus an all-zero terminator, naming WINBAND.dll,
//! KERNEL32.dll, ntdll.dll and msvcrt.dll, with hint/name arrays behind them.
//! The count this module reads at +0x3C (5 on cmd, 6 on du) is that count
//! including the terminator.
//!
//! That is why this module stops where it does. It reports the decoded stage 1
//! and says the payload needs the emulator. It never produces an image and
//! never reports an unpack.
//!
//! Measured on packing-box/docker-packing-box tests/samples/packed/PECompact/:
//! pecompact_cmd.exe (sha256 4b9cefc4...c943) and pecompact_du.exe (sha256
//! 13f5f953...b4). Both stage-2 stubs are byte-identical, so everything above
//! is one stub described twice.

use crate::packrec::{aplib_decompress_exact, RecPe};

/// What stage 1 gives us, and the facts that say stage 2 cannot follow.
#[derive(Debug, Clone, PartialEq)]
pub struct Stage1 {
    /// Bytes the handler's aPLib stream decodes to (its table's +0x04).
    pub stage1_len: usize,
    /// Offset of the stage-2 entry inside the decoded blob (the table's +0x08).
    pub stage2_entry: usize,
    /// Length of the stage-2 header: the stub computes it as the dword before
    /// the entry plus four, and the header names its own start at +0x30.
    pub header_len: usize,
    pub image_base: u32,
    /// Import descriptors the stage-2 header declares (+0x3C), including the
    /// all-zero terminator. Five on cmd and six on du is four and five real
    /// descriptors plus that terminator.
    pub import_records: u32,
    /// RVA of the payload's import descriptor table (+0x34); see
    /// `table_in_file`. This is an import table, not a decode table.
    pub table_rva: u32,
    /// RVA of the stub's own aPLib depacker, the header's +0x14 field.
    pub depacker_rva: u32,
    /// Whether that RVA falls inside a section's raw data. False on both real
    /// samples, and that is the whole reason the import table cannot be read
    /// here: it is built at run time by generated code.
    pub table_in_file: bool,
}

fn rva_to_offset(pe: &RecPe, rva: u32) -> Option<usize> {
    pe.sections
        .iter()
        .find(|s| rva >= s.rva && rva < s.rva + s.size.max(s.virtual_size))
        .map(|s| (s.offset + (rva - s.rva)) as usize)
}

fn in_raw(pe: &RecPe, rva: u32) -> bool {
    pe.sections.iter().any(|s| rva >= s.rva && rva < s.rva + s.size)
}

fn dword(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

/// The PECompact2 SEH-entry loader, recognised at the entry point. Returns the
/// handler VA the stub installs.
///
/// The handler must land inside a mapped section, and the section is not
/// assumed: on pecompact_cmd.exe it sits in `.rsrc` and on pecompact_du.exe in
/// `.text`. Anyone changing this to look in a fixed section will break one of
/// them.
pub fn seh_handler_va(data: &[u8], pe: &RecPe) -> Option<u32> {
    let off = rva_to_offset(pe, pe.entry)?;
    let e = data.get(off..off + 24)?;
    if e[0] != 0xb8 || e[5] != 0x50 {
        return None;
    }
    if &e[6..13] != b"\x64\xff\x35\x00\x00\x00\x00" || &e[13..20] != b"\x64\x89\x25\x00\x00\x00\x00" {
        return None;
    }
    if &e[20..24] != b"\x33\xc0\x89\x08" {
        return None;
    }
    let handler = u32::from_le_bytes(e[1..5].try_into().unwrap());
    let rva = handler.checked_sub(u32::try_from(pe.image_base).ok()?)?;
    rva_to_offset(pe, rva)?;
    Some(handler)
}

/// Decode stage 1 and report what the stub says about the rest.
///
/// Errors mean the file is not this shape, or the shape's own numbers do not
/// agree with each other. Every check here can fail: the descriptor table's
/// image base must match the header's, the source and decoder RVAs must map,
/// the stream must decode to exactly the length the table declares, the stage-2
/// header must carry its magic where its own length field says it is, and that
/// length must agree with the distance the stub computes. A stream that decodes
/// short or long is an error, never a trimmed result.
pub fn analyse(data: &[u8]) -> Result<Stage1, String> {
    let pe = RecPe::parse(data)?;
    let handler_va = seh_handler_va(data, &pe).ok_or("entry is not the PECompact2 SEH-entry loader")?;
    let image_base = u32::try_from(pe.image_base).map_err(|_| "image base does not fit in 32 bits")?;
    let handler_rva = handler_va
        .checked_sub(image_base)
        .ok_or("handler VA is below the image base")?;
    let handler_off = rva_to_offset(&pe, handler_rva).ok_or("handler VA is not inside a section")?;
    if handler_off < 0x24 {
        return Err("descriptor table would start before the file".into());
    }

    let mut table = [0u32; 9];
    for (i, slot) in table.iter_mut().enumerate() {
        let at = handler_off - 0x24 + i * 4;
        *slot = dword(data, at).ok_or("descriptor table runs past the end of the file")?;
    }
    let (source_rva, size, dst_off, decoder_rva) = (table[0], table[1], table[2], table[3]);
    if table[6] != image_base {
        return Err(format!(
            "descriptor table says image base {:#x}, the header says {image_base:#x}",
            table[6]
        ));
    }
    if size == 0 || size > 16 * 1024 * 1024 {
        return Err(format!("descriptor table declares an implausible length {size:#x}"));
    }
    if rva_to_offset(&pe, decoder_rva).is_none() {
        return Err(format!("decoder RVA {decoder_rva:#x} is not inside a section"));
    }
    let src = rva_to_offset(&pe, source_rva)
        .ok_or_else(|| format!("packed source RVA {source_rva:#x} is not inside a section"))?;
    let stream = data.get(src..).ok_or("packed source starts past the end of the file")?;
    let blob = aplib_decompress_exact(stream, size as usize)?;

    let entry_off = dst_off as usize;
    if entry_off < 4 || entry_off >= blob.len() {
        return Err(format!(
            "stage-2 entry offset {entry_off:#x} is outside the {:#x}-byte blob",
            blob.len()
        ));
    }
    let back = dword(&blob, entry_off - 4).ok_or("stage-2 length field is outside the blob")? as usize;
    let header_start = entry_off
        .checked_sub(back + 4)
        .ok_or("stage-2 header length points before the blob")?;
    if blob.get(header_start..header_start + 4) != Some(&0x0001_0050u32.to_le_bytes()) {
        return Err(format!(
            "no stage-2 header magic at {header_start:#x}, where the entry's length field points"
        ));
    }
    // The header names its own offset at +0x30 (0x900 in cmd, 0x884 in du) and
    // the length comes from the stub's arithmetic: the dword before the entry
    // is the header length minus four. Both have to agree with where the magic
    // actually is, or this is not the structure we think we are reading.
    let header_off = dword(&blob, header_start + 0x30).ok_or("stage-2 header is truncated")?;
    let import_records = dword(&blob, header_start + 0x3C).ok_or("stage-2 header is truncated")?;
    let table_rva = dword(&blob, header_start + 0x34).ok_or("stage-2 header is truncated")?;
    if header_off as usize != header_start {
        return Err(format!(
            "stage-2 header says it starts at {header_off:#x}, the stub computes {header_start:#x}"
        ));
    }
    let header_len = entry_off - header_start;
    if import_records == 0 || import_records > 4096 {
        return Err(format!(
            "stage-2 header declares {import_records} import descriptors"
        ));
    }

    Ok(Stage1 {
        stage1_len: blob.len(),
        stage2_entry: entry_off,
        depacker_rva: decoder_rva,
        header_len: header_len as usize,
        image_base,
        import_records,
        table_rva,
        table_in_file: in_raw(&pe, table_rva),
    })
}

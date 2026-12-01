//! Static unpacking for open/documented formats only.
//! UPX: decoded natively in Rust (GPL module src/gpl/upx.rs, ported from
//! UPX/UCL: NRV2B/2D/2E decompression, PackHeader parsing, calltrick
//! unfilter, PE header/section rebuild). The official `upx -d` binary is the
//! fallback for LZMA-compressed or exotic files (DON_UPX overrides the path).
//! Other classic packers go through src/packrec.rs (MIT-adapted from
//! orcastor/unpack): ASPack gets block decode + OEP restore + import repair;
//! FSG/Petite/PECompact/NsPack/MPRESS and friends get OEP restoration and
//! import repair with the code stream still packed (Don says so plainly).
//! VM-based commercial protectors (Themida, VMProtect, Denuvo, HWID
//! licensing) are detected but NOT unpacked here.
use crate::config;
use crate::packers;
use crate::pe_info::Parsed;
use anyhow::{bail, Result};

fn looks_upx(p: &Parsed) -> bool {
    let names: Vec<String> = p.sections.iter().map(|s| s.name.to_lowercase()).collect();
    if names.iter().any(|n| n.starts_with("upx")) {
        return true;
    }
    packers::detect(p).iter().any(|h| h.name.contains("UPX"))
}

/// Generic sandbox unpacking: run the packing stub inside the CPU interpreter
/// (never on the host), stop shortly after the first write-then-execute jump
/// (the original-entry-point heuristic) and dump the live image regions.
///
/// Honest limits: this is a memory snapshot in mapped layout, not a rebuilt PE;
/// imports are not fixed and the file will usually not run. 64-bit samples only
/// (the interpreter models x86-64). Commercial VM-based protectors will not
/// reach a clean OEP within the step budget - that is reported, not hidden.
pub fn unpack_emu(path: &str, output: Option<&str>, max_steps: u64) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let p = crate::pe_info::parse(bytes)?;
    if p.headers.bits != 64 {
        bail!("emulator-assisted unpacking is 64-bit only (interpreter limit); for 32-bit packed files use stream carving or the DIE/packers identification");
    }
    let base = p.headers.image_base;
    let spans: Vec<(u64, u64)> = std::iter::once((base, 0x400u64))
        .chain(p.sections.iter().map(|s| (base + s.virtual_address as u64, s.virtual_size.max(s.raw_size) as u64)))
        .collect();
    let e = crate::emu::Emu::load(&p, max_steps).map_err(|e| anyhow::anyhow!(e))?;
    let (report, dump, oep) = e.run_and_dump(&spans);
    let Some(dump) = dump else {
        bail!("no write-then-execute behavior observed in {} steps ({}); the stub did not unpack in the sandbox. Stop reason: {}", report.steps, report.unsupported.first().cloned().unwrap_or_else(|| "n/a".into()), report.stop_reason);
    };
    let out_path = match output {
        Some(o) => o.to_string(),
        None => format!("{path}.unpacked.bin"),
    };
    std::fs::write(&out_path, &dump)?;
    Ok(format!("{out_path} ({} bytes, OEP candidate {}{}, {} steps: {})",
        dump.len(),
        oep.map(|v| format!("{v:#x}")).unwrap_or_else(|| "unknown".into()),
        oep.map(|v| if (base..base + p.headers.size_of_image as u64).contains(&v) { format!(", RVA {:#x}", v - base) } else { String::new() }).unwrap_or_default(),
        report.steps, report.stop_reason))
}

pub fn unpack(path: &str, output: Option<&str>) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let p = crate::pe_info::parse(bytes.clone())?;
    // Scramblers (UPX$HIT / UPX PRIME family) rename the UPX sections and
    // destroy the PackHeader magic: when neither names nor signatures match,
    // route by a structurally recovered PackHeader. `gpl::upx::unpack_pe`
    // proves the candidate by full decode before any output is produced.
    if !looks_upx(&p) && crate::gpl::upx::scrambled_pack_header_candidates(&bytes).is_empty() {
        return unpack_other(path, &bytes, &p, output);
    }
    let out_path = match output {
        Some(o) => o.to_string(),
        None => format!("{path}.unpacked"),
    };
    // Native first: Don decodes NRV2B/2D/2E itself (GPL module src/gpl/upx.rs,
    // ported from UPX/UCL). The official `upx -d` remains the fallback for
    // methods the native decoder does not cover (LZMA) or exotic variants.
    match crate::gpl::upx::unpack_pe(&bytes) {
        Ok(u) => {
            std::fs::write(&out_path, &u.pe)?;
            // sanity: the rebuilt dump must parse as PE
            let parse_note = match crate::pe_info::parse(u.pe) {
                Ok(_) => "rebuilt PE parses cleanly".to_string(),
                Err(e) => format!("warning: rebuilt dump does not fully parse as PE ({e}); raw sections are still in the file for carving"),
            };
            return Ok(format!("{out_path}: {}. {parse_note}", u.summary));
        }
        Err(native_err) => {
            let Some(upx) = config::find_upx() else {
                bail!("native unpack failed ({native_err}) and the `upx` binary was not found - set its path in the GUI Settings tab, set DON_UPX, or install upx");
            };
            let status = std::process::Command::new(upx)
                .args(["-d", "-o", &out_path, path])
                .output()?;
            if !status.status.success() {
                bail!("native unpack failed ({native_err}); upx -d failed: {}", String::from_utf8_lossy(&status.stderr));
            }
            let out_bytes = std::fs::read(&out_path)?;
            crate::pe_info::parse(out_bytes)?;
            Ok(format!("{out_path} (via official upx -d; native path: {native_err})"))
        }
    }
}

/// Non-UPX packer path: static recovery via src/packrec.rs (ported from
/// orcastor/unpack, MIT). Full decode only where a public codec exists
/// (ASPack legacy block layouts today); otherwise OEP + imports are restored
/// and the output is labeled a structural recovery, never "unpacked".
fn unpack_other(path: &str, bytes: &[u8], p: &crate::pe_info::Parsed, output: Option<&str>) -> Result<String> {
    let hits = crate::packers::detect(p);
    let Some(hit) = hits.iter().find(|h| h.kind == "packer" || h.kind == "protector") else {
        bail!("no known packer detected (try `unpack --emu` for generic sandbox unpacking. VM-based commercial protectors are not unpacked)");
    };
    let name = hit.name.clone();
    let engine = match name.as_str() {
        n if n.contains("ASPack") => "ASPack",
        n if n.contains("FSG") => "FSG",
        n if n.contains("Petite") => "Petite",
        n if n.contains("PECompact") => "PECompact",
        n if n.contains("NsPack") => "NSPack",
        n if n.contains("MPRESS") => "MPRESS",
        n if n.contains("WinUpack") => "WinUpack",
        n if n.contains("MEW") => "MEW",
        n if n.contains("kkrunchy") => "kkrunchy",
        n => bail!("{n} is detected but has no public static unpack method Don can use (try `unpack --emu` for a sandbox dump)"),
    };
    // ASPack: pin the stub layout from the version markers in the entry code
    let mut version = 0u32;
    if engine == "ASPack" {
        let rp = crate::packrec::RecPe::parse(bytes).map_err(|e| anyhow::anyhow!(e))?;
        let code = rp.entry_code(bytes).map_err(|e| anyhow::anyhow!(e))?;
        match crate::packrec::aspack_identify(code).map_err(|e| anyhow::anyhow!(e))? {
            Some(l) => version = l.id,
            None => bail!("ASPack detected but the stub matches no known recovery layout (2.1/2.12/2.42)"),
        }
    }
    let out_path = match output {
        Some(o) => o.to_string(),
        None => format!("{path}.recovered"),
    };
    // MPRESS: full static unpack (RetDec MIT port): LZMAT/LZMA decode, E8/E9
    // fixup, import-hints rebuild with IAT, OEP and reloc restore. Falls back
    // to structural recovery when the stub matches no known version.
    if engine == "MPRESS" {
        match crate::mpress::unpack_pe(bytes) {
            Ok(r) => {
                std::fs::write(&out_path, &r.pe)?;
                let parse_note = match crate::pe_info::parse(r.pe.clone()) {
                    Ok(_) => "unpacked PE parses cleanly".to_string(),
                    Err(e) => format!("warning: unpacked file does not fully parse as PE ({e})"),
                };
                let imps: usize = r.imports.iter().map(|(_, f)| f.len()).sum();
                return Ok(format!(
                    "{out_path}: {} statically unpacked ({} decode, jumps/calls fixed, {} imports in {} modules rebuilt, OEP restored to {:#x}). The unpacked section keeps the .MPRESS1 layout (no .text/.data re-split). {parse_note}",
                    r.version, r.compression, imps, r.imports.len(), r.oep_rva
                ));
            }
            Err(e) => {
                eprintln!("note: full MPRESS unpack unavailable ({e}); falling back to structural recovery");
            }
        }
    }
    match crate::packrec::recover(bytes, engine, version, 256 * 1024 * 1024) {
        Ok((out, notes, decoded)) => {
            std::fs::write(&out_path, &out)?;
            let parse_note = match crate::pe_info::parse(out.clone()) {
                Ok(_) => "recovered PE parses cleanly".to_string(),
                Err(e) => format!("warning: recovered file does not fully parse as PE ({e})"),
            };
            let level = if decoded {
                format!("{engine} statically recovered (compressed blocks decoded, entry point and imports restored)")
            } else {
                format!("STRUCTURAL RECOVERY ONLY: entry point and import table restored, but the code sections are still {engine}-packed - no public static codec is ported for this packer yet. The recovered file is for analysis, not execution. For a dumped image, `unpack --emu` runs the stub in Don's CPU interpreter")
            };
            Ok(format!("{out_path}: {level}. {}. {parse_note}", notes.join("; ")))
        }
        Err(e) => {
            bail!("{engine} recovery failed ({e}). Try `unpack --emu` for generic sandbox unpacking")
        }
    }
}

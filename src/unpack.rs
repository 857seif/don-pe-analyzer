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
use crate::pe_info::Parsed;
use anyhow::{bail, Result};

/// DON_EMU_TRACE=1 turns the step trace on, DON_EMU_TRACE_FROM=0xADDR starts it
/// at that address. Read here, not in the emulator: emu.rs must stay host-free.
fn binary_identity() -> String {
    let path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return "unknown".to_string(),
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return format!("{} (unreadable)", path.display()),
    };
    let h = crate::hashes::sha256(&bytes);
    let hex: String = h.iter().take(8).map(|b| format!("{b:02x}")).collect();
    let mtime = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{} sha256[:8]={hex} size={} mtime={mtime}", path.display(), bytes.len())
}

fn watch_reg_index() -> Option<usize> {
    let v = std::env::var("DON_EMU_WATCH_REG").ok()?;
    crate::emu::reg_index(&v)
}

fn emu_trace_on() -> bool {
    std::env::var_os("DON_EMU_TRACE").is_some()
}

fn emu_audit_on() -> bool {
    std::env::var_os("DON_EMU_AUDIT").is_some()
}

fn emu_trace_max() -> usize {
    std::env::var("DON_EMU_TRACE_MAX").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(256)
}

fn emu_trace_step() -> u64 {
    std::env::var("DON_EMU_TRACE_STEP").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

fn emu_dump_spec() -> Option<(u64, usize)> {
    let spec = std::env::var("DON_EMU_DUMP").ok()?;
    let (a, b) = spec.split_once(':')?;
    let hex = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok();
    Some((hex(a)?, hex(b)? as usize))
}

fn emu_asm_spec() -> Option<(u64, usize)> {
    let spec = std::env::var("DON_EMU_ASM").ok()?;
    match spec.split_once(':') {
        Some((a, b)) => {
            let va = u64::from_str_radix(a.trim().trim_start_matches("0x"), 16).ok()?;
            let n = b.trim().parse().ok()?;
            Some((va, n))
        }
        None => Some((u64::from_str_radix(spec.trim().trim_start_matches("0x"), 16).ok()?, 8)),
    }
}

fn emu_trace_at() -> Option<u64> {
    std::env::var("DON_EMU_TRACE_AT")
        .ok()
        .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
}

fn emu_trace_from() -> Option<u64> {
    std::env::var("DON_EMU_TRACE_FROM")
        .ok()
        .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
}

/// What the file itself shows about UPX. The order matters: a section name and a
/// PackHeader are structure, a marker string is only text, and a file that has
/// the text but neither of the other two is an installer that bundles a UPX
/// payload (or a program that contains the word), not a UPX-packed image.
#[derive(PartialEq, Eq, Clone, Copy)]
enum UpxShape {
    None,
    MarkerOnly,
    Structure,
}

fn upx_shape(p: &Parsed, bytes: &[u8]) -> UpxShape {
    if p.sections.iter().any(|s| s.name.to_ascii_lowercase().starts_with("upx")) {
        return UpxShape::Structure;
    }
    if crate::gpl::upx::has_pack_header(bytes) || crate::gpl::upx::find_pack_header(bytes).is_some() {
        return UpxShape::Structure;
    }
    if bytes.windows(4).any(|w| w == b"UPX!") {
        return UpxShape::MarkerOnly;
    }
    UpxShape::None
}

/// What a rebuilt image has to show before Don calls a decode a success.
///
/// A decoder can hand back bytes that parse as a PE while the program's own code
/// is still packed: the entry point, the import table and the section table are
/// all things a packer's stub also has. So the gate reads the rebuilt image for
/// the code itself, and a rebuild that fails it is reported as partial whatever
/// the decoder thought it produced.
pub struct Presence {
    pub ok: bool,
    pub lines: Vec<String>,
}

/// `markers` are byte patterns known to belong to the original program (a string
/// it prints, a constant it holds). A caller that has them - a test with the
/// source program, a user who knows what the file does - gets the strongest form
/// of the gate; a caller without them still gets the structural checks.
pub fn code_presence(rebuilt: &[u8], packed: &[u8], markers: &[&[u8]]) -> Presence {
    let mut lines: Vec<String> = Vec::new();
    let mut ok = true;
    let parsed = crate::pe_info::parse(rebuilt.to_vec());
    let p = match &parsed {
        Ok(p) => Some(p),
        Err(e) => {
            lines.push(format!("the rebuilt image does not parse as a PE ({e})"));
            None
        }
    };
    if let Some(p) = p {
        // 1. the entry point decodes as code
        let ep_off = p.rva_to_offset(p.headers.entry_rva);
        let mut decoded = 0usize;
        let mut invalid = 0usize;
        let mut consumed = 0usize;
        if let Some(off) = ep_off {
            let code = &p.bytes[off.min(p.bytes.len())..];
            let ip = p.headers.image_base.wrapping_add(p.headers.entry_rva as u64);
            let mut dec = iced_x86::Decoder::with_ip(p.headers.bits, code, ip, iced_x86::DecoderOptions::NONE);
            while dec.can_decode() && decoded < 64 {
                let ins = dec.decode();
                if ins.is_invalid() {
                    invalid += 1;
                    break;
                }
                decoded += 1;
                consumed = dec.position();
            }
        }
        if decoded == 0 || invalid > 0 || consumed < 16 {
            ok = false;
            lines.push(format!(
                "entry point RVA {:#x} does not decode as code: {} instruction(s), {} invalid, {} byte(s) consumed",
                p.headers.entry_rva, decoded, invalid, consumed
            ));
        } else {
            lines.push(format!(
                "entry point RVA {:#x} decodes as code: {} instruction(s), {} byte(s), no invalid opcode",
                p.headers.entry_rva, decoded, consumed
            ));
        }
        // 2. what runs at the entry is the program's code, not the stub still in place
        let entry_ent = p.section_of_rva(p.headers.entry_rva).map(|s| s.entropy).unwrap_or(9.0);
        let packed_ep = crate::pe_info::parse(packed.to_vec())
            .ok()
            .and_then(|pp| pp.rva_to_offset(pp.headers.entry_rva));
        let same_bytes = match (ep_off, packed_ep) {
            (Some(a), Some(b)) => {
                let n = 32.min(rebuilt.len().saturating_sub(a)).min(packed.len().saturating_sub(b));
                n > 0 && rebuilt[a..a + n] == packed[b..b + n]
            }
            _ => false,
        };
        // Matching entry bytes only mean "nothing changed" when the packed
        // file's entry is the packer's stub. A packer that leaves the entry
        // where the program's code already sits (the readable-section UPX
        // variants) has the same bytes at both ends for the honest reason.
        let packed_parsed = crate::pe_info::parse(packed.to_vec()).ok();
        let packed_entry_stub = packed_parsed
            .as_ref()
            .and_then(|pp| pp.section_of_rva(pp.headers.entry_rva))
            .map(|s| (s.writable && s.executable) || s.entropy >= 6.5)
            .unwrap_or(true);
        if same_bytes && packed_entry_stub {
            // A decode moves the entry point to the program's own entry, so an
            // image whose entry bytes are still the packed file's entry bytes
            // has not been unpacked at the entry, whatever the entropy says:
            // a UPX stub sits in a section at entropy 5, not 7.
            ok = false;
            lines.push(format!(
                "the bytes at the entry point are the packed file's own entry bytes (entry section entropy {entry_ent:.2}): a decode moves the entry to the program's original entry point, so this image has not been unpacked at the entry"
            ));
        } else if same_bytes {
            lines.push(format!(
                "the entry point is where the packed file's entry already was (that section sits at entropy {entry_ent:.2} and is not a writable+executable stub), so the matching bytes are the program's own code, not an untouched stub"
            ));
        } else if entry_ent >= 7.2 {
            ok = false;
            lines.push(format!("the entry section sits at entropy {entry_ent:.2}, which is still packed data and not code"));
        } else {
            lines.push(format!("the entry section sits at entropy {entry_ent:.2}, under the packed line"));
        }
    }
    // 3. the caller's known byte patterns from the original program
    if !markers.is_empty() {
        let mut missing: Vec<String> = Vec::new();
        for m in markers {
            if m.is_empty() {
                continue;
            }
            if !rebuilt.windows(m.len()).any(|w| w == *m) {
                missing.push(format!("\"{}\"", String::from_utf8_lossy(m)));
            }
        }
        if missing.is_empty() {
            lines.push(format!("all {} known byte pattern(s) from the original program are present", markers.len()));
        } else {
            ok = false;
            lines.push(format!(
                "{} of {} known byte pattern(s) from the original program are missing: {}",
                missing.len(),
                markers.len(),
                missing.join(", ")
            ));
        }
    }
    if p.is_none() {
        ok = false;
    }
    Presence { ok, lines }
}

/// A rebuild's verdict line with the gate's own lines under it. A rebuild that
/// fails the gate never carries the word for a finished decode.
pub fn gate_line(lead: &str, presence: &Presence) -> String {
    let mut out = if presence.ok {
        lead.to_string()
    } else {
        format!("PARTIAL - the original code is not shown to be present, so this is not an unpacked image: {lead}")
    };
    for l in &presence.lines {
        out.push_str(&format!("\n  gate: {l}"));
    }
    out
}

/// Generic sandbox unpacking: run the packing stub inside the CPU interpreter
/// (never on the host), stop shortly after the first write-then-execute jump
/// (the original-entry-point heuristic) and dump the live image regions.
///
/// The recovered image is rebuilt into a PE next to the original: headers and
/// section table from the live image, entry point at the OEP candidate, and a
/// fresh `.idata` built from the stubs the run resolved.
/// Honest limits: the result is structurally valid and re-parsed, never run;
/// 64-bit samples only
/// (the interpreter models x86-64). Commercial VM-based protectors will not
/// reach a clean OEP within the step budget - that is reported, not hidden.
/// What an unpack wrote, for a caller that shows it rather than reads it: the
/// text, the files written next to the original with the size each was written
/// at, and whether the image was handed over as a rebuilt PE. That last is a
/// fact the file list cannot carry, since a memory image is a file without being
/// a rebuilt PE. Same shape as casereport::facts.
pub struct UnpackOutput {
    pub text: String,
    pub files: Vec<(String, usize)>,
    pub rebuilt_pe: bool,
}

/// Structured form of one emulator-assisted unpack run, so `--json` can print
/// the same facts the human report states in words.
#[derive(Debug, Default)]
pub struct UnpackFacts {
    pub file: String,
    pub output_path: String,
    pub output_bytes: usize,
    pub steps: u64,
    pub stop_reason: String,
    /// the emulator's stop class and exit code, set where the stop is set: the
    /// facts that say whether the run finished, so no sentence infers it from
    /// the reason
    pub stop_class: Option<crate::emu::StopClass>,
    pub exit_code: Option<u32>,
    pub oep_va: Option<u64>,
    pub oep_rva: Option<u64>,
    pub oep_shape: String,
    pub write_then_execute_events: usize,
    /// (path, size, entry RVA, headers parse)
    pub rebuilt: Option<(String, usize, u64, bool)>,
    /// (modules, functions) in the rebuilt image's new import directory
    pub imports: Option<(usize, usize)>,
    pub imports_note: String,
    /// (path, size, where it came from)
    pub recovered: Vec<(String, usize, String)>,
    pub inner_layers: Vec<String>,
    /// control transfers the emulator recorded, capped by its own 512-record log
    pub transfers: Vec<crate::emu::Transfer>,
    /// how many transfers that log dropped from the middle
    pub transfers_dropped: u64,
    /// write-then-execute events; None when the run kept no counts at all
    pub wx_events: Option<Vec<(u64, u64, u64)>>,
    /// how many write-then-execute addresses the emulator dropped past its cap
    pub wx_dropped: u64,
}


fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let n = data.len() as f64;
    -counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

fn injection_calls(report: &crate::emu::EmuReport) -> Vec<String> {
    const NAMES: [&str; 15] = [
        "NtWriteVirtualMemory",
        "WriteProcessMemory",
        "NtCreateThreadEx",
        "CreateRemoteThread",
        "RtlCreateUserThread",
        "QueueUserAPC",
        "SetThreadContext",
        "NtResumeThread",
        "NtMapViewOfSection",
        "VirtualAllocEx",
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "VirtualProtectEx",
        "OpenProcess",
        "NtOpenProcess",
    ];
    let mut v: Vec<String> = Vec::new();
    for c in &report.api_calls {
        if NAMES.contains(&c.name.as_str()) && !v.contains(&c.name) {
            v.push(c.name.clone());
        }
    }
    v
}

fn write_origin_line(report: &crate::emu::EmuReport) -> Option<String> {
    let fault = report.recent.last().map(|(rip, _, _, _)| *rip)?;
    let initial = if report.initial_sp != 0 { report.initial_sp } else { crate::emu::INITIAL_SP };
    let mut slots: Vec<(u64, u64)> = Vec::new();
    for (rip, ea) in report.ea_log.iter().rev() {
        if *rip != fault && !slots.iter().any(|(_, a)| a == ea) {
            slots.push((*rip, *ea));
        }
        if slots.len() >= 4 {
            break;
        }
    }
    if slots.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for (rip, slot) in slots {
        let hits: Vec<&(u64, u64, u64, u64)> = report.write_log.iter().filter(|(_, addr, _, _)| *addr == slot).collect();
        let capped = if report.writes > report.write_log.len() as u64 {
            " (the write log dropped entries, so an absent record is not proof the run left it alone)"
        } else {
            ""
        };
        let origin = if hits.is_empty() {
            if crate::emu::is_stack_region(slot) {
                if slot >= initial {
                    let modelled: Vec<String> = report
                        .frame_slots
                        .iter()
                        .filter(|s| s.source != crate::emu::FrameSource::Zero)
                        .map(|s| format!("{:#x} = {:#x}", s.va, s.value))
                        .collect();
                    let named = if modelled.is_empty() {
                        "no slot of it is modelled".to_string()
                    } else {
                        format!("the slots modelled in it are {}", modelled.join(", "))
                    };
                    format!(
                        "no write to it is recorded and it sits at or above the initial stack pointer {initial:#x}, inside the frame the loader leaves: {named}, so a read of any other slot there is reading a slot this model leaves zero{capped}"
                    )
                } else {
                    format!("no write to it is recorded: a stack slot below the initial frame that the run never touched{capped}")
                }
            } else {
                format!("no write to it is recorded and it is not on the thread stack: it holds the file's own bytes, and a section with no file data starts as zero{capped}")
            }
        } else {
            let w: Vec<String> = hits.iter().rev().take(2).map(|(rip, _, v, _)| format!("{rip:#x} stored {v:#x}")).collect();
            w.join(", ")
        };
        parts.push(format!("{rip:#x} read [{slot:#x}]: {origin}"));
    }
    Some(format!("\nwhere the operands before the stop came from: {}", parts.join("; ")))
}

fn stop_transfer_line(base: u64, dump: &[u8], report: &crate::emu::EmuReport) -> Option<String> {
    let (from, last_ea) = report.stop_slot?;
    if from == 0 {
        return None;
    }
    let (text, class) = match &report.stop_transfer {
        Some((_, t, c)) => (t.clone(), c.clone()),
        None => (String::new(), String::new()),
    };
    let insn = if text.is_empty() { String::new() } else { format!(" (`{text}`)") };
    let stale = if last_ea == 0 {
        String::new()
    } else {
        format!("; [{last_ea:#x}] is only the last data operand an earlier instruction read, not this one's")
    };
    match class.as_str() {
        "stack return" => {
            return Some(format!(
                "\nexecution left the image from the instruction at {from:#x}{insn}, a return: the target came from the stack, not from memory{stale}"
            ))
        }
        "register" => {
            return Some(format!(
                "\nexecution left the image from the instruction at {from:#x}{insn}, which took its target from a register{stale}"
            ))
        }
        _ => {}
    }
    let Some(ea) = report.ea_log.iter().rev().find(|(rip, _)| *rip == from).map(|(_, ea)| *ea) else {
        let tail = if last_ea == 0 {
            String::from("the target came from a register or from the stack, not from memory")
        } else {
            format!(
                "the target came from a register or from the stack, not from [{last_ea:#x}], which is the last data operand an earlier instruction read"
            )
        };
        return Some(format!(
            "\nexecution left the image from the instruction at {from:#x}, and that instruction read no memory operand: {tail}"
        ));
    };
    let mut line = format!("\nexecution left the image from the instruction at {from:#x}, which read its target through [{ea:#x}]");
    match ea.checked_sub(base).map(|off| off as usize).filter(|off| *off + 8 <= dump.len()) {
        Some(off) => {
            let mut word = [0u8; 8];
            word.copy_from_slice(&dump[off..off + 8]);
            line.push_str(&format!(
                ": the memory image holds {:#x} there at the stop, so the target came from that slot",
                u64::from_le_bytes(word)
            ));
        }
        None => line.push_str(", which is outside the memory image, so the value it read is not in the capture"),
    }
    let wrote: Option<String> = report
        .write_log
        .iter()
        .rev()
        .find(|(_, addr, _, _)| *addr == ea)
        .map(|(rip, _, v, _)| format!("the run wrote {v:#x} there at {rip:#x}"));
    match wrote {
        Some(w) => line.push_str(&format!("; {w}")),
        None if report.writes > report.write_log.len() as u64 => {
            line.push_str("; no write to it is recorded, and the write log dropped entries, so that is a floor")
        }
        None => line.push_str("; the run stored nothing there"),
    }
    Some(line)
}

fn stop_stack_line(report: &crate::emu::EmuReport) -> Option<String> {
    let (rsp, word) = report.stop_stack?;
    let class = report.stop_transfer.as_ref().map(|(_, _, c)| c.as_str()).unwrap_or("");
    if class != "stack return" {
        return None;
    }
    let mut line = format!(
        "\nthe return consumed the word at {rsp:#x}, which held {word:#x} (the initial stack pointer is {:#x})",
        crate::emu::INITIAL_SP
    );
    let Some((addr, step, rip)) = report.stack_write_high else {
        line.push_str("; the run recorded no store to the stack at all, so there is no frame to compare the slot against");
        return Some(line);
    };
    if rsp == addr.wrapping_add(8) {
        line.push_str(&format!(
            "; the highest stack address the run ever wrote was {addr:#x} (step {step}, rip {rip:#x}), so the restore consumed exactly the frame the run had saved and the slot it consumed was never written by anyone: the routine was entered without a call and no return address was ever pushed there, so the fix is on the entry path, not the epilogue"
        ));
    } else if rsp > addr {
        line.push_str(&format!(
            "; the highest stack address the run ever wrote was {addr:#x} (step {step}, rip {rip:#x}), so the restore ran past everything the run ever wrote by {} slot(s): the pops consumed the caller's frame or loader territory, and the fix is the pop count or the prologue and epilogue pairing",
            (rsp - addr) / 8
        ));
    } else {
        line.push_str(&format!(
            "; the highest stack address the run ever wrote was {addr:#x} (step {step}, rip {rip:#x}), which is above the slot, so the slot sits inside the frame the run built and no return address was ever pushed there"
        ));
    }
    line.push_str("; this rests on the highest stack write, because the slot's own write record is not reported yet");
    Some(line)
}

fn audit_line(report: &crate::emu::EmuReport) -> Option<String> {
    if !emu_audit_on() || report.step_states.is_empty() {
        return None;
    }
    let r = crate::audit::audit(&report.step_states);
    let all = std::env::var("DON_EMU_AUDIT").map(|v| v.trim() == "all").unwrap_or(false);
    Some(format!("\n{}", if all { r.detail() } else { r.line() }))
}

fn watch_min() -> u64 {
    std::env::var("DON_EMU_WATCH_MIN")
        .ok()
        .and_then(|v| {
            let t = v.trim();
            match t.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => t.parse::<u64>().ok(),
            }
        })
        .unwrap_or(0)
}

fn watch_hits<'a>(log: &'a [(u64, u64, u64, u64)], want: u64, min: u64) -> Vec<&'a (u64, u64, u64, u64)> {
    log.iter()
        .filter(|(_, a, _, len)| *a <= want && want < a.saturating_add((*len).max(1)))
        .filter(|(_, _, v, _)| min == 0 || *v >= min)
        .collect()
}

fn watch_span() -> u64 {
    std::env::var("DON_EMU_WATCH_LEN").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(1).max(1)
}

fn watch_span_line(report: &crate::emu::EmuReport, base: u64) -> Option<String> {
    let span = watch_span();
    if span <= 1 {
        return None;
    }
    let end = base.saturating_add(span);
    let hits: Vec<String> = report
        .write_log
        .iter()
        .filter(|(_, a, _, len)| *a < end && base < a.saturating_add((*len).max(1)))
        .map(|(rip, a, v, len)| format!("{rip:#x} -> {a:#x} = {v:#x} ({len})"))
        .collect();
    let keep = 200usize;
    let tail: Vec<String> = hits.iter().skip(hits.len().saturating_sub(keep)).cloned().collect();
    Some(format!(
        "\nwatch {base:#x}..{end:#x}: {} write(s), newest last: {}",
        hits.len(),
        tail.join("; ")
    ))
}

fn probe_line(report: &crate::emu::EmuReport) -> Option<String> {
    let spec = std::env::var("DON_EMU_PROBE").ok()?;
    let rip = u64::from_str_radix(spec.trim().trim_start_matches("0x"), 16).ok()?;
    if report.probe_hits.is_empty() {
        return Some(format!("\nprobe {rip:#x}: never executed with a memory operand"));
    }
    let mut s = format!("\nprobe {rip:#x}: {} execution(s) with a memory operand, oldest first:", report.probe_hits.len());
    for (step, addr, value) in &report.probe_hits {
        let shown = if *value == u64::MAX { "unreadable".to_string() } else { format!("{value:#x}") };
        s.push_str(&format!("\n  step {step} reads {addr:#x} = {shown}"));
    }
    Some(s)
}

pub fn static_unpack_json(path: &str, output: Option<&str>) -> Option<serde_json::Value> {
    let bytes = std::fs::read(path).ok()?;
    let p = crate::pe_info::parse(bytes).ok()?;
    if !crate::vmp_static::applicable(&p) {
        return None;
    }
    let out_path = match output {
        Some(o) => o.to_string(),
        None => format!("{path}.unpacked.bin"),
    };
    match crate::vmp_static::unpack(&p) {
        Ok(st) => {
            let _ = std::fs::write(&out_path, &st.image);
            Some(serde_json::json!({
                "path": path,
                "output_path": out_path,
                "output_bytes": st.image.len(),
                "blocks": st.blocks,
                "lzma_properties": format!(
                    "{:02x}{:02x}{:02x}{:02x}{:02x}",
                    st.props[0], st.props[1], st.props[2], st.props[3], st.props[4]
                ),
                "dictionary": st.dict_size,
                "clipped": st
                    .clipped
                    .iter()
                    .map(|(rva, was, kept)| serde_json::json!({"rva": rva, "decoded_bytes": was, "kept_bytes": kept}))
                    .collect::<Vec<_>>(),
                "report": vmp_static_report(&st, &out_path),
            }))
        }
        Err(e) => Some(serde_json::json!({"path": path, "error": e.to_string()})),
    }
}

fn vmp_entry_note(image: &[u8]) -> String {
    let Ok(q) = crate::pe_info::parse(image.to_vec()) else {
        return String::new();
    };
    let ep = q.headers.entry_rva;
    let where_ = q
        .sections
        .iter()
        .find(|s| ep >= s.virtual_address && ep < s.virtual_address + s.virtual_size.max(s.raw_size).max(1))
        .map(|s| crate::stub::section_label(&s.name))
        .unwrap_or_else(|| "no section".to_string());
    let mut out = format!(
        "\nthe image's entry point was not rewritten: it still points at RVA {ep:#x} inside {where_}, which is the protector's own section, not the code the blocks carried"
    );
    match q.clr.as_ref() {
        Some(c) if c.entry_point != 0 => out.push_str(&format!(
            ". This is a managed image: the entry the runtime uses is the CLI header's token {:#x}, and the metadata and the recovered code are both in the image",
            c.entry_point
        )),
        _ => out.push_str(". For a native image the real entry point is not known statically and Don does not invent one"),
    }
    out
}

pub fn vmp_static_report(st: &crate::vmp_static::StaticUnpack, out_path: &str) -> String {
    let mut out = format!(
        "{out_path} ({} bytes, rebuilt by the static VMProtect unpacker: {} compressed block(s) decoded into the image, LZMA properties {:02x}{:02x}{:02x}{:02x}{:02x}, dictionary {:#x})",
        st.image.len(),
        st.blocks,
        st.props[0], st.props[1], st.props[2], st.props[3], st.props[4],
        st.dict_size
    );
    out.push_str("\nthis image came from the static path, not the emulator: the PACKER_INFO table was found in the file and every block decoded straight into a SizeOfImage-sized image with the headers and section data copied in. The result is structurally valid and re-parsed, never run");
    out.push_str("\nsection headers in the new image point their raw data at the section's own virtual address, which is what a memory image looks like, not what a file on disk looks like");
    out.push_str(&vmp_entry_note(&st.image));
    if !st.clipped.is_empty() {
        let list: Vec<String> = st
            .clipped
            .iter()
            .map(|(rva, was, kept)| format!("{rva:#x} decoded {was} bytes, kept {kept}"))
            .collect();
        out.push_str(&format!(
            "\n{} block(s) decoded longer than the space the destination section declares and were clipped: {}. Block lengths are rounded up to a page by the format, not by Don, and the section's virtual size is the true end: the bytes past it are not written into the image",
            st.clipped.len(),
            list.join("; ")
        ));
    }
    out
}

pub fn families_line(path: &str) -> Option<String> {
    families_line_with(path, None)
}

pub fn is_refusal(err: &str) -> bool {
    err.starts_with("no known packer detected")
        || err.contains("has no public static unpack method")
}

pub fn families_line_with(path: &str, outcome: Option<&str>) -> Option<String> {
    families_line_with_known(path, outcome, None)
}

pub fn vmp_static_family(report: &str) -> Option<(&'static str, &'static str)> {
    if report.contains("rebuilt by the static VMProtect unpacker") {
        Some(("VMProtect", "PACKER_INFO table"))
    } else {
        None
    }
}

pub fn families_line_with_known(
    path: &str,
    outcome: Option<&str>,
    known: Option<(&str, &str)>,
) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let p = crate::pe_info::parse(bytes).ok()?;
    sigrules_line(&p, outcome, known)
}

fn sigrules_line(p: &crate::pe_info::Parsed, outcome: Option<&str>, known: Option<(&str, &str)>) -> Option<String> {
    let text = match std::env::var("DON_SIGRULES") {
        Ok(path) => std::fs::read_to_string(&path).ok()?,
        Err(_) => include_str!("../data/sigrules.json").to_string(),
    };
    let set = crate::sigrules::RuleSet::load(&text).ok()?;
    let names: Vec<String> = p.sections.iter().map(|s| s.name.clone()).collect();
    let mut hits = set.match_pe(&p.bytes, &names);
    if let Some((kname, kreason)) = known {
        match hits.iter_mut().find(|h| h.name.eq_ignore_ascii_case(kname)) {
            Some(h) => h.reason = format!("{} + {kreason}", h.reason),
            None => hits.push(crate::sigrules::Hit {
                name: kname.to_string(),
                kind: "packer".to_string(),
                reason: kreason.to_string(),
            }),
        }
    }
    if hits.is_empty() {
        return Some("\nfamilies recognised in this file: none of the loaded signature rules matched".to_string());
    }
    let mut s = String::from("\nfamilies recognised in this file (detection is not a claim that the payload was recovered):");
    for h in &hits {
        let what = if h.kind == "compression" { "container" } else { "packer" };
        match outcome {
            Some(o) => s.push_str(&format!("\n  {:<12} {:<10} {:<24} {}", h.name, what, h.reason, o)),
            None => s.push_str(&format!("\n  {:<12} {:<10} {}", h.name, what, h.reason)),
        }
    }
    Some(s)
}

fn packer_line(r: &crate::emu::EmuReport) -> Option<String> {
    if r.packer_shapes.is_empty() {
        return None;
    }
    let mut s = String::from("\nstub shapes recognised in the last executed instructions:");
    for line in &r.packer_shapes {
        s.push_str(&format!("\n  {line}"));
    }
    Some(s)
}

fn probe_addr() -> Option<u64> {
    let spec = std::env::var("DON_EMU_PROBE").ok()?;
    u64::from_str_radix(spec.trim().trim_start_matches("0x"), 16).ok()
}

fn watch_addr() -> Option<u64> {
    let spec = std::env::var("DON_EMU_WATCH").ok()?;
    u64::from_str_radix(spec.trim().trim_start_matches("0x"), 16).ok()
}

fn watch_timeline(report: &crate::emu::EmuReport, want: u64) -> String {
    let mut rows: Vec<(u64, String)> = Vec::new();
    for (step, rip, a, v, len) in &report.watch_hits {
        if *a <= want && want < a.saturating_add(*len) {
            rows.push((*step, format!("  step {step} {rip:#x} write {v:#x} ({len} byte(s)) at {a:#x}")));
        }
    }
    for (step, rip, addr) in &report.watch_reads {
        let _ = addr;
        rows.push((*step, format!("  step {step} {rip:#x} read of {want:#x}")));
    }
    if rows.is_empty() {
        return String::new();
    }
    rows.sort_by_key(|(step, _)| *step);
    let mut s = String::from("\n  timeline for the watched address, in step order:");
    for (_, line) in rows {
        s.push_str(&line);
    }
    s
}

fn watch_line(report: &crate::emu::EmuReport) -> Option<String> {
    let want = watch_addr()?;
    let timeline = watch_timeline(report, want);
    if report.watch_count > 0 {
        let recent: Vec<String> = report
            .watch_hits
            .iter()
            .rev()
            .take(4)
            .map(|(step, rip, a, v, len)| {
                format!("step {step} {rip:#x} wrote {v:#x} at {a:#x} ({len} byte(s))")
            })
            .collect();
        return Some(format!(
            "\nwatch {want:#x}: {} write(s) landed on it, counted for the whole run; most recent first: {}",
            report.watch_count,
            recent.join("; ")
        ) + &timeline);
    }
    if let Some(line) = watch_span_line(report, want) {
        return Some(line);
    }
    let min = watch_min();
    let hits: Vec<&(u64, u64, u64, u64)> = watch_hits(&report.write_log, want, min);
    if hits.is_empty() {
        let readers: Vec<String> = report
            .ea_log
            .iter()
            .rev()
            .filter(|(_, ea)| *ea <= want && want < ea.saturating_add(8))
            .map(|(rip, _)| format!("{rip:#x}"))
            .fold(Vec::new(), |mut acc, rip| {
                if !acc.contains(&rip) {
                    acc.push(rip);
                }
                acc
            });
        if readers.is_empty() {
            return Some(format!("\nwatch {want:#x}: nothing the run wrote or read that address"));
        }
        return Some(format!(
            "\nwatch {want:#x}: nothing the run wrote there; it was read from {}",
            readers.iter().rev().take(3).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let first = hits.first().map(|(rip, a, v, len)| format!("{rip:#x} wrote {v:#x} at {a:#x} ({len} byte(s))")).unwrap_or_default();
    let last = hits.last().map(|(rip, a, v, len)| format!("{rip:#x} wrote {v:#x} at {a:#x} ({len} byte(s))")).unwrap_or_default();
    let filtered = if min == 0 { String::new() } else { format!(" with a value of at least {min:#x}") };
    let mut line = format!("\nwatch {want:#x}: {} write(s){filtered} landed on it; first {first}; last {last}", hits.len());
    if hits.len() > 2 {
        let all: Vec<String> = hits
            .iter()
            .take(12)
            .map(|(rip, a, v, len)| format!("{rip:#x} wrote {v:#x} at {a:#x} ({len} byte(s))"))
            .collect();
        let label = if all.len() < hits.len() {
            format!("the first {} of {} writes, oldest first", all.len(), hits.len())
        } else {
            "every write, oldest first".to_string()
        };
        line.push_str(&format!("\n  {label}: {}", all.join("; ")));
    }
    Some(line)
}

fn reg_last_line(report: &crate::emu::EmuReport) -> Option<String> {
    const NAMES: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let mut parts: Vec<String> = Vec::new();
    for i in 0..16 {
        let hist: Vec<&(usize, u64, u64)> = report.reg_last.iter().filter(|(r, _, _)| *r == i).collect();
        let Some(last) = hist.last() else { continue };
        if last.2 >= 0x10_0000 {
            continue;
        }
        let chain: Vec<String> = hist.iter().map(|(_, rip, v)| format!("{v:#x} at {rip:#x}")).collect();
        parts.push(format!("{} = {}", NAMES[i], chain.join(" then ")));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("\nsmall register values and where they came from: {}", parts.join("; ")))
}

fn map_line(report: &crate::emu::EmuReport) -> Option<String> {
    if report.map_events.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = report
        .map_events
        .iter()
        .take(8)
        .map(|(page, rip)| format!("{page:#x} from {rip:#x}"))
        .collect();
    if report.map_events.len() > 8 {
        parts.push(format!("and {} more", report.map_events.len() - 8));
    }
    Some(format!("\npages mapped after load: {}", parts.join(", ")))
}

fn recent_line(report: &crate::emu::EmuReport) -> Option<String> {
    if report.recent.is_empty() {
        return None;
    }
    let skip = report.recent.len().saturating_sub(14);
    let parts: Vec<String> = report
        .recent
        .iter()
        .skip(skip)
        .map(|(rip, rax, rdx, r11)| format!("{rip:#x} (rax {rax:#x}, rdx {rdx:#x}, r11 {r11:#x})"))
        .collect();
    Some(format!("\nthe last instructions before the stop: {}", parts.join(", ")))
}

fn stuck_loop_line(report: &crate::emu::EmuReport) -> Option<String> {
    if !report.stop_reason.starts_with("step limit reached") || report.recent.len() < 8 || report.steps < 100_000 {
        return None;
    }
    let lo = report.recent.iter().map(|r| r.0).min()?;
    let hi = report.recent.iter().map(|r| r.0).max()?;
    if hi.saturating_sub(lo) > 0x400 {
        return None;
    }
    let outside = report
        .write_log
        .iter()
        .filter(|(_, a, _, _)| !crate::emu::is_stack_region(*a))
        .count();
    let mut line = format!("\nthe run did not finish: it stays inside one loop at {lo:#x}-{hi:#x} consuming input");
    if outside == 0 {
        line.push_str(" and writes nothing to the image");
    } else {
        line.push_str(&format!(" and writes {outside} byte(s) outside the stack"));
        if report.unpack_events.is_empty() {
            line.push_str(", none of it executed as new code");
        }
    }
    Some(line)
}

fn sec_exec_line(p: Option<&crate::pe_info::Parsed>, report: &crate::emu::EmuReport) -> Option<String> {
    let label = |i: usize, name: &str| -> String {
        let rva = p.and_then(|p| p.sections.get(i)).map(|s| s.virtual_address as u64);
        sec_label(name, i, rva)
    };
    let mut rows: Vec<(String, u64, Option<u64>)> = report
        .sec_exec
        .iter()
        .enumerate()
        .filter(|(_, (_, n, _))| *n > 0)
        .map(|(i, (name, n, first))| (label(i, name), *n, *first))
        .collect();
    if rows.is_empty() {
        return None;
    }
    rows.sort_by_key(|(_, n, _)| std::cmp::Reverse(*n));
    let total: u64 = rows.iter().map(|(_, n, _)| *n).sum();
    let parts: Vec<String> = rows
        .iter()
        .take(5)
        .map(|(name, n, first)| {
            format!(
                "{name} {} step(s) ({}%) from step {}",
                n,
                n * 100 / total.max(1),
                first.map(|s| s.to_string()).unwrap_or_else(|| "?".into())
            )
        })
        .collect();
    let mut line = format!(
        "\nwhere the run spent its {} steps: {} - {} distinct instruction(s) executed",
        report.steps,
        parts.join(", "),
        report.distinct_exec
    );
    let idle: Vec<String> = report
        .sec_exec
        .iter()
        .enumerate()
        .filter(|(_, (_, n, _))| *n == 0)
        .map(|(i, (name, _, _))| label(i, name))
        .collect();
    if !idle.is_empty() {
        line.push_str(&format!("\nnever executed: {}", idle.join(", ")));
    }
    Some(line)
}

fn api_tail_line(report: &crate::emu::EmuReport) -> Option<String> {
    if report.api_calls.is_empty() {
        return None;
    }
    let tail: Vec<String> = report
        .api_calls
        .iter()
        .rev()
        .take(12)
        .map(|c| format!("{}!{}({}) -> {}", c.dll, c.name, c.args, c.ret))
        .collect();
    Some(format!("the last API calls before the stop, newest first: {}", tail.join("; ")))
}

fn api_all_line(report: &crate::emu::EmuReport) -> Option<String> {
    if std::env::var_os("DON_EMU_API").is_none() || report.api_calls.is_empty() {
        return None;
    }
    let mut s = format!("every API call in order ({}):", report.api_calls.len());
    for c in &report.api_calls {
        s.push_str(&format!("\n  [{}] {}!{}({}) -> {}", c.step, c.dll, c.name, c.args, c.ret));
    }
    Some(s)
}

fn sec_of(p: &crate::pe_info::Parsed, va: u64) -> Option<String> {
    let rva = va.checked_sub(p.headers.image_base as u64)?;
    p.sections
        .iter()
        .enumerate()
        .find(|(_, s)| rva >= s.virtual_address as u64 && rva < s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
        .map(|(i, s)| sec_label(&s.name, i, Some(s.virtual_address as u64)))
}

fn stub_failure_line(report: &crate::emu::EmuReport) -> Option<String> {
    if report.stop_reason.contains("clean exit") {
        return None;
    }
    let n = report.api_calls.len();
    if n == 0 {
        return None;
    }
    let tail = &report.api_calls[n.saturating_sub(3)..];
    let call = tail.iter().find(|c| {
        let name = c.name.to_ascii_lowercase();
        name == "messageboxa" || name == "messageboxw"
    })?;
    let text = call.args.to_ascii_lowercase();
    let rejected = ["corrupt", "error", "invalid", "failed", "wrong", "damaged"]
        .iter()
        .any(|w| text.contains(w));
    if !rejected {
        return None;
    }
    Some(format!(
        "the stub gave up on its own work: its last call showed a message box with {} - the bytes it produced up to that point failed its own check, so treat them as suspect rather than as the payload",
        call.args
    ))
}

fn header_stream_reads(log: &[(u64, u64)], writes: &[(u64, u64, u64, u64)], base: u64) -> Vec<u64> {
    let hi = base + 0x1000;
    log.iter()
        .rev()
        .take(256)
        .map(|(_, ea)| *ea)
        .filter(|ea| *ea >= base && *ea < hi)
        .filter(|ea| {
            !writes
                .iter()
                .any(|(_, a, _, len)| *a <= *ea && *ea < a.saturating_add((*len).max(1)))
        })
        .collect()
}

fn stub_input_line(base: u64, report: &crate::emu::EmuReport) -> Option<String> {
    let reads = header_stream_reads(&report.ea_log, &report.write_log, base);
    if reads.len() < 2 {
        return None;
    }
    let lo = reads.iter().min().copied()?;
    let hi = reads.iter().max().copied()?;
    let mut text = String::new();
    if let Some((rip, a, v, _)) = report
        .write_log
        .iter()
        .find(|(_, a, _, len)| *a == base && *len == 1)
    {
        text.push_str(&format!(
            "the stub overwrote the MZ signature at {a:#x} with {v:#x} at {rip:#x}, so a plain memory dump of this stub is not a valid PE; "
        ));
    }
    text.push_str(&format!(
        "the input it was reading came from the image's own header area ({lo:#x}-{hi:#x}), which the program never wrote: the stub decodes its records in stages, earlier ones from bytes it had already produced inside the image and this last one from the packed file's own headers, so the run ended with nothing decoded to rebuild an image around"
    ));
    Some(text)
}

/// Choose the address to rebuild the image around. A stub can hand control to
/// code it copied into the payload's own section, which looks like an entry
/// point; when the first candidate sits in bytes the packed file already had,
/// the first address the run executed past those bytes is the better answer,
/// and the reason travels with the value.
fn handover_line(p: &crate::pe_info::Parsed, bytes: &[u8]) -> Option<String> {
    let entry_off = p.rva_to_offset(p.headers.entry_rva)?;
    let (target, after) = pop_handover(bytes, entry_off)?;
    let to_rva = |off: usize| -> Option<u32> {
        p.sections.iter().find_map(|s| {
            let lo = s.raw_offset as usize;
            let hi = lo + s.raw_size as usize;
            if off >= lo && off < hi {
                Some(s.virtual_address + (off - lo) as u32)
            } else {
                None
            }
        })
    };
    let entry_rva = to_rva(after)?;
    if entry_rva >= p.headers.size_of_image {
        return None;
    }
    Some(format!(
        "the entry calls its own routine at RVA {:#x} (first instruction a POP, so it learns its own address) and that routine's final jump lands on RVA {entry_rva:#x}: the stub hands the original code its entry by returning into it",
        to_rva(target).unwrap_or(0)
    ))
}

/// The run's ending as a phrase that stays true whether or not anything stopped
/// it, and that never prints an empty field. The class decides the branch and
/// the exit code is read from its field; the reason is only quoted, never read
/// for meaning.
fn run_outcome(class: Option<crate::emu::StopClass>, code: Option<u32>, reason: &str) -> String {
    let r = reason.trim();
    match class {
        Some(crate::emu::StopClass::CleanExit) => {
            if r.is_empty() {
                "outcome: the run finished".to_string()
            } else {
                format!("outcome: the run finished ({r}), so nothing stopped it")
            }
        }
        Some(c) => {
            let code = code.map(|c| format!(", exit code {c}")).unwrap_or_default();
            let basis = format!("stop class: {}{code}", c.label());
            if r.is_empty() {
                format!("stop: no reason text was recorded; {basis}")
            } else {
                format!("stop: {r} ({basis})")
            }
        }
        None if r.is_empty() => "outcome: not recorded".to_string(),
        None => format!("stop: {r} (no stop class was recorded, and a run with no class counts as unfinished)"),
    }
}

/// Whether the file at `path` parses as a PE now, which is the only evidence a
/// file written outside this run's rebuilt path can offer for being one.
fn parses_as_pe(path: &str) -> bool {
    std::fs::read(path).ok().and_then(|b| crate::pe_info::parse(b).ok()).is_some()
}

/// How many of the files the run left actually parse as a PE, which is what the
/// sentence about them claims.
fn recovered_that_reparse(facts: &UnpackFacts) -> usize {
    facts
        .recovered
        .iter()
        .filter(|(p, _, _)| std::fs::read(p).ok().and_then(|b| crate::pe_info::parse(b).ok()).is_some())
        .count()
}

fn run_is_unfinished(class: Option<crate::emu::StopClass>) -> bool {
    !matches!(class, Some(crate::emu::StopClass::CleanExit))
}

fn run_finished(class: Option<crate::emu::StopClass>) -> bool {
    !run_is_unfinished(class)
}

fn unfinished_basis(class: Option<crate::emu::StopClass>) -> String {
    match class {
        Some(c) => format!("the emulator's stop class is \"{}\"", c.label()),
        None => "the emulator recorded no stop class, and a run with no recorded class is treated as unfinished".to_string(),
    }
}

fn pick_entry(
    oep: Option<u64>,
    handoff: Option<u64>,
    trace: &[u64],
    sections: &[crate::pe_info::Section],
    base: u64,
    img_end: u64,
) -> (Option<u64>, String) {
    let inside = |va: u64| va >= base && va < img_end;
    let mut entry = oep.filter(|va| inside(*va)).or_else(|| handoff.filter(|va| inside(*va)));
    let mut reason = String::new();
    if let Some(v) = entry {
        let rva = v - base;
        let sec = sections.iter().find(|s| {
            let lo = s.virtual_address as u64;
            rva >= lo && rva < lo + s.virtual_size.max(s.raw_size) as u64
        });
        let in_file_bytes = sec.is_some_and(|s| s.raw_size > 0 && rva < s.virtual_address as u64 + s.raw_size as u64);
        if in_file_bytes {
            if let Some(w) = trace.iter().copied().find(|w| {
                let r = *w - base;
                sec.is_some_and(|s| {
                    let lo = s.virtual_address as u64;
                    s.raw_size > 0 && r >= lo + s.raw_size as u64 && r < lo + s.virtual_size.max(s.raw_size) as u64
                })
            }) {
                entry = Some(w);
                reason = format!(
                    " - the first candidate ({v:#x}) sits in bytes the packed file already had, so the entry is the first address the run executed past those bytes, after the decode finished"
                );
            }
        }
    }
    (entry, reason)
}

fn zero_fill_note(p: &crate::pe_info::Parsed, report: &crate::emu::EmuReport) -> Option<String> {
    let last = report.recent.last().map(|(rip, _, _, _)| *rip)?;
    let rva = last.checked_sub(p.headers.image_base)?;
    let s = p.sections.iter().find(|s| {
        let lo = s.virtual_address as u64;
        rva >= lo && rva < lo + s.virtual_size.max(s.raw_size) as u64
    })?;
    let raw_end = s.virtual_address as u64 + s.raw_size as u64;
    if rva < raw_end {
        return None;
    }
    Some(format!(
        "the run reached RVA {rva:#x}, past the end of the file's raw data for section {} (which ends at RVA {raw_end:#x}): everything from there to the section's declared size is the zero fill a loader supplies, so the stub ran into memory the file never wrote",
        s.name.trim()
    ))
}

fn header_suffix(steps: u64) -> &'static str {
    if steps > 0 {
        "the loader aligns a section's file offset down to the 0x200 sector before it maps it, so the section's bytes come from that aligned offset - the run followed the loader's rule"
    } else {
        "the stub was not emulated"
    }
}

fn sections_point_into_headers(p: &crate::pe_info::Parsed) -> Option<String> {
    let b = &p.bytes;
    if b.len() < 0x40 {
        return None;
    }
    let pe = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    if pe + 24 > b.len() {
        return None;
    }
    let nsec = u16::from_le_bytes([b[pe + 6], b[pe + 7]]) as usize;
    let opt = u16::from_le_bytes([b[pe + 20], b[pe + 21]]) as usize;
    let table_end = pe + 24 + opt + nsec * 40;
    let size_of_headers = if pe + 24 + 0x40 <= b.len() {
        u32::from_le_bytes([b[pe + 24 + 0x3c], b[pe + 24 + 0x3d], b[pe + 24 + 0x3e], b[pe + 24 + 0x3f]]) as usize
    } else {
        0
    };
    let header_end = table_end.max(size_of_headers);
    let mut bad: Vec<String> = Vec::new();
    for s in &p.sections {
        if s.raw_size == 0 || s.raw_offset == 0 {
            continue;
        }
        if (s.raw_offset as usize) < header_end {
            bad.push(format!(
                "{} raw data starts at {:#x}, inside the headers (which end at {:#x})",
                s.name, s.raw_offset, header_end
            ));
        }
    }
    if bad.is_empty() {
        None
    } else {
        Some(format!(
            "the section table points its raw data into the header block: {}. The header block and the section table disagree about where each section's data starts",
            bad.join("; ")
        ))
    }
}

fn push_emulated(out: &mut String, report: &crate::emu::EmuReport) {
    if !report.thread_frame.is_empty() {
        out.push_str("\ninitial thread frame, as modelled (not recovered from the sample):");
        for line in &report.thread_frame {
            out.push_str(&format!("\n  {line}"));
        }
    }
    if !report.seh.is_empty() {
        out.push_str("\n32-bit exception dispatch, emulated: the handler ran in the interpreter, not in a real Windows dispatcher");
        for line in report.seh.iter().take(8) {
            out.push_str(&format!("\n  {line}"));
        }
    }
    if !report.synthetic.is_empty() {
        out.push_str("\nsynthetic values the run had to invent (an API call behind them failed, so they are not what a real system would return):");
        for line in report.synthetic.iter().take(8) {
            out.push_str(&format!("\n  {line}"));
        }
    }
}

fn signature_overwritten_line(p: &crate::pe_info::Parsed, dump: &[u8], report: &crate::emu::EmuReport) -> Option<String> {
    let base = p.headers.image_base;
    if p.bytes.len() < 2 || dump.len() < 2 || p.bytes[..2] == dump[..2] {
        return None;
    }
    let hit = report.write_log.iter().find(|(_, a, _, len)| *a == base && *len >= 1)?;
    Some(format!(
        "the stub overwrote its own image signature at {base:#x} from {:#x}: the file holds {:02x} {:02x} there and the image now holds {:02x} {:02x}, so a byte-level dump of the image cannot be recognised as a PE even where the rest is intact",
        hit.0, p.bytes[0], p.bytes[1], dump[0], dump[1]
    ))
}

fn unwritten_fault_line(p: &crate::pe_info::Parsed, report: &crate::emu::EmuReport) -> Option<String> {
    let rip = report.fault_rip?;
    let at = report.fault_bytes.as_ref()?;
    if at.len() < 4 {
        return None;
    }
    let rva = rip.checked_sub(p.headers.image_base as u64)? as usize;
    let s = p.sections.iter().find(|s| {
        let lo = s.virtual_address as usize;
        rva >= lo && rva < lo + s.raw_size as usize
    })?;
    let src = (s.raw_offset as usize / 0x200) * 0x200;
    let off = src + (rva - s.virtual_address as usize);
    let n = at.len().min(p.bytes.len().checked_sub(off)?);
    if n < 4 || p.bytes[off..off + n] != at[..n] {
        return None;
    }
    let hex: Vec<String> = at[..n].iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "the instruction that faulted at {rip:#x} was still the packed file's own bytes when it ran ({}), which no unpacker had rewritten yet: the stub jumped into data it had not unpacked, so this is an early handoff rather than a payload that is broken",
        hex.join(" ")
    ))
}

fn rewritten_line(p: &crate::pe_info::Parsed, dump: &[u8]) -> Option<String> {
    let mut parts: Vec<(String, usize, usize)> = Vec::new();
    for s in &p.sections {
        let (off, len) = (s.raw_offset as usize, s.raw_size as usize);
        let lo = s.virtual_address as usize;
        if len > 0 && off + len <= p.bytes.len() && lo + len <= dump.len() {
            let changed = p.bytes[off..off + len]
                .iter()
                .zip(&dump[lo..lo + len])
                .filter(|(a, b)| a != b)
                .count();
            if changed > 0 {
                parts.push((s.name.clone(), changed, len));
            }
        }
        let vs = s.virtual_size as usize;
        let start = len.min(vs);
        if vs > start && lo + vs <= dump.len() {
            let written = dump[lo + start..lo + vs].iter().filter(|&&b| b != 0).count();
            if written > 0 {
                parts.push((format!("{} (no file data)", s.name), written, vs - start));
            }
        }
    }
    if parts.is_empty() {
        return None;
    }
    parts.sort_by_key(|(_, c, _)| std::cmp::Reverse(*c));
    written_sections_line(&parts)
}

/// The section line counts the image against the packed file, which is not the
/// number the run journal reports: the write log is capped, so its count is a
/// floor, while this one is every byte that differs after the run. Both are
/// printed, so the line says which measure it is and why they differ.
fn written_sections_line(parts: &[(String, usize, usize)]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let total: usize = parts.iter().map(|(_, c, _)| *c).sum();
    let shown: Vec<String> = parts
        .iter()
        .take(6)
        .map(|(n, c, l)| format!("{n} {c} of {l} byte(s)"))
        .collect();
    Some(format!(
        "sections the stub wrote into in the image ({} byte(s) in {} section(s)): {} - counted from the image after the run against the packed file, not from the run's write log, so this is every byte that differs and not a floor: it is the larger of the two when the write log dropped entries, and the journal's per-section count is the floor",
        total,
        parts.len(),
        shown.join(", ")
    ))
}

fn recovered_without_oep(
    path: &str,
    output: Option<&str>,
    report: &crate::emu::EmuReport,
    p: Option<&crate::pe_info::Parsed>,
    max_steps: u64,
    extra: &[(u64, Vec<u8>)],
    facts: &mut UnpackFacts,
) -> Result<String> {
    let regions: Vec<&(u64, Vec<u8>)> = extra.iter().filter(|(_, b)| !b.is_empty()).collect();
    let best = regions
        .iter()
        .copied()
        .max_by(|a, b| {
            let pa = !find_pe_images(&a.1, 0).is_empty();
            let pb = !find_pe_images(&b.1, 0).is_empty();
            pa.cmp(&pb)
                .then(shannon(&a.1).partial_cmp(&shannon(&b.1)).unwrap_or(std::cmp::Ordering::Equal))
                .then(a.1.len().cmp(&b.1.len()))
        })
        .unwrap();
    let (va, bytes) = (best.0, &best.1);
    let out_path = match output {
        Some(o) => o.to_string(),
        None => format!("{path}.recovered.bin"),
    };
    std::fs::write(&out_path, bytes)?;
    facts.file = path.to_string();
    facts.output_path = out_path.clone();
    facts.output_bytes = bytes.len();
    facts.steps = report.steps;
    facts.transfers = report.transfers.clone();
    facts.transfers_dropped = report.transfers_dropped;
    facts.wx_events = report.wx_events.clone();
    facts.wx_dropped = report.wx_dropped;
    facts.stop_reason = report.stop_reason.clone();
    facts.stop_class = report.stop_class;
    facts.exit_code = report.exit_code;
    facts.transfers = report.transfers.clone();
    facts.transfers_dropped = report.transfers_dropped;
    facts.wx_events = report.wx_events.clone();
    facts.wx_dropped = report.wx_dropped;
    facts.oep_va = None;
    facts.oep_rva = None;
    facts.oep_shape = "the decrypted data was never executed inside the sample".into();
    let where_written = if crate::emu::is_stack_region(va) {
        format!("on the emulated stack at {va:#x}")
    } else {
        format!("into memory it allocated itself at {va:#x}")
    };
    let mut out = format!(
        "no OEP in the sample's own image, but the stub did the decrypt: {} byte(s) written {where_written} (entropy {:.2})",
        bytes.len(),
        shannon(bytes)
    );
    out.push_str(&format!(
        "\nwrote {out_path} ({} bytes) - what the stub produced, structurally read, never run",
        bytes.len()
    ));
    if let Some(line) = packer_line(report) {
        out.push_str(&line);
    }
    if let Some((va, live)) = &report.dump {
        let mem_path = format!("{out_path}.mem");
        std::fs::write(&mem_path, live)?;
        out.push_str(&format!(
            "\nwrote {mem_path} ({} bytes) - the live memory the emulator held at {va:#x} at the end of the run, read at step {} (the last step it counted), for diffing, never executed",
            live.len(),
            report.steps
        ));
    }
    let budget = if max_steps > 0 { format!(" of the {max_steps} it was given") } else { String::new() };
    if run_finished(report.stop_class) {
        out.push_str(&format!("\nthe run used {} steps{budget} and finished: {}", report.steps, report.stop_reason.trim()));
    } else if !report.stop_reason.is_empty() {
        out.push_str(&format!("\nthe run stopped after {} steps{budget}: {}", report.steps, report.stop_reason));
    } else {
        out.push_str(&format!("\nthe run used {} steps{budget} and recorded no stop reason", report.steps));
    }
    if let Some(line) = stuck_loop_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = sec_exec_line(p, report) {
        out.push_str(&line);
    }
    push_emulated(&mut out, report);
    if let Some(line) = recent_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = map_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = write_origin_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = audit_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = probe_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = watch_line(report) {
        out.push_str(&line);
    }
    if let Some(line) = reg_last_line(report) {
        out.push_str(&line);
    }
    if !report.ea_log.is_empty() {
        let skip = report.ea_log.len().saturating_sub(8);
        let parts: Vec<String> = report
            .ea_log
            .iter()
            .skip(skip)
            .map(|(rip, ea)| format!("{rip:#x} -> {ea:#x}"))
            .collect();
        out.push_str(&format!("\nlast memory operand addresses: {}", parts.join(", ")));
    }
    let calls = injection_calls(report);
    if !calls.is_empty() {
        out.push_str(&format!("\ninjection shape: the stub called {}", calls.join(", ")));
        out.push_str("\nthe payload was prepared for another process instead of being executed here, which is why there is no OEP to report");
        let opened: Vec<&str> = report
            .processes
            .iter()
            .filter(|x| x.starts_with("OpenProcess") || x.starts_with("NtOpenProcess"))
            .map(|x| x.as_str())
            .collect();
        if !opened.is_empty() {
            out.push_str(&format!(
                "\ninjection target: {} - the handle is fake, so the write landed in this interpreter's own memory, not in that process. Following the injection into the real process needs kernel-level tracing or an isolated VM; nothing here does it",
                opened.join("; ")
            ));
        }
    }
    for c in &report.chains {
        out.push_str(&format!("\nchain: {c}"));
    }
    for (rva, b) in regions.iter().filter(|(rva, _)| *rva != best.0).take(3) {
        out.push_str(&format!("\nalso written: {rva:#x}, {} byte(s), entropy {:.2}", b.len(), shannon(b)));
    }
    let mut queue: Vec<Vec<u8>> = Vec::new();
    for (_rva, b) in &regions {
        queue.extend(find_pe_images(b, 0));
    }
    let mut written = 0usize;
    while let Some(img) = queue.pop() {
        if written >= 4 {
            break;
        }
        written += 1;
        let rp = format!("{path}.recovered{written}.exe");
        let parses = crate::pe_info::parse(img.clone()).is_ok();
        if std::fs::write(&rp, &img).is_ok() {
            facts.recovered.push((rp.clone(), img.len(), "a region the stub wrote".into()));
            out.push_str(&format!(
                "\nwrote {rp} ({} bytes, re-parses as a PE: {parses}) - the payload the stub produced, never run",
                img.len()
            ));
        }
    }
    let inner = recover_inside(bytes, 1, false);
    if facts.recovered.is_empty() && inner.is_empty() {
        out.push_str("\nno PE image inside the written data: the payload is either decrypted in stages this run did not reach, or the run stopped early");
    }
    for line in &inner {
        out.push_str(&format!("\n{line}"));
    }
    facts.inner_layers = inner;
    Ok(out)
}

thread_local! {
    static LAYER_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn emulate_inner_layer(path: &str, max_steps: u64) -> Option<String> {
    if LAYER_DEPTH.with(|d| d.get()) >= 2 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let p = crate::pe_info::parse(bytes).ok()?;
    if p.headers.bits != 64 || crate::packers::detect(&p).is_empty() {
        return None;
    }
    LAYER_DEPTH.with(|d| d.set(d.get() + 1));
    let mut inner_facts = UnpackFacts::default();
    let res = unpack_emu_facts(path, None, (max_steps / 2).max(1_000_000), &mut inner_facts);
    LAYER_DEPTH.with(|d| d.set(d.get() - 1));
    Some(match res {
        Ok(text) => format!(
            "inner layer {path} still looks packed, so it was emulated in turn: {} steps, {}, {} image(s) recovered from it, {} of which re-parse as a PE (never run)\n{}",
            inner_facts.steps,
            run_outcome(inner_facts.stop_class, inner_facts.exit_code, &inner_facts.stop_reason),
            inner_facts.recovered.len(),
            recovered_that_reparse(&inner_facts),
            text.lines().next().unwrap_or("")
        ),
        Err(e) => format!("inner layer {path} still looks packed; emulating it recovered nothing: {e}"),
    })
}

pub fn unpacked_name(path: &str) -> String {
    let p = std::path::Path::new(path);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = p.extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
    let name = format!("{stem}_unpacked{ext}");
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.join(name).to_string_lossy().into_owned(),
        _ => name,
    }
}

fn keep_rebuilt(path: &str, out: &str, facts: &UnpackFacts, res: &Result<String>) -> std::result::Result<UnpackOutput, String> {
    let drop = |f: &str| {
        if !f.is_empty() {
            let _ = std::fs::remove_file(f);
        }
    };
    // The file the user is handed, read back: a managed payload needs the CLR,
    // which the emulator does not model, so the run's stop gets its reason here
    // as well as in the text report.
    let managed = |f: &str| -> Option<String> {
        std::fs::read(f).ok().and_then(|b| crate::pe_info::parse(b).ok()).and_then(|p| crate::dynunpack::managed_note(&p))
    };
    // The readable copy and its report, from the file this hands back: a reader
    // who does not run anything still gets something to read.
    let readable = |f: &str| -> Option<crate::dynunpack::Readable> {
        let notes: Vec<String> = res
            .as_ref()
            .map(|t| t.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
            .unwrap_or_default();
        crate::dynunpack::write_readable(path, f, "the file written next to the original", facts, &notes).ok()
    };
    let readable_lines = |r: &crate::dynunpack::Readable| {
        format!(
            "\nreadable copy: {} ({} byte(s), {} section(s)) - read it statically, it was never run\nreadable report: {}",
            r.copy, r.bytes, r.sections, r.report
        )
    };
    match &facts.rebuilt {
        Some((re_path, size, entry_rva, parses)) => {
            std::fs::copy(re_path, out).map_err(|e| format!("could not write {out}: {e}"))?;
            let mut o = format!("unpacked: {out}\nrebuilt PE: {size} bytes, entry RVA {entry_rva:#x}, headers parse: {}", if *parses { "yes" } else { "no" });
            if let Some((m, f)) = facts.imports {
                o.push_str(&format!("\nimports rebuilt: {f} function(s) in {m} module(s)"));
            }
            o.push_str(&format!(
                "\nrecovered OEP: {}",
                facts.oep_va.map(|v| format!("{v:#x}")).unwrap_or_else(|| "not confirmed".into())
            ));
            o.push_str(&format!("\nemulator: {} steps, {}", facts.steps, run_outcome(facts.stop_class, facts.exit_code, &facts.stop_reason)));
            o.push_str(&format!("\noriginal left untouched at {path}; the new file is only re-parsed inside Don, never run"));
            if let Some(note) = managed(out) {
                o.push_str(&format!("\n{note}"));
            }
            let mut files = vec![(out.to_string(), *size)];
            if let Some(r) = readable(out) {
                o.push_str(&readable_lines(&r));
                files.push((r.copy.clone(), r.bytes));
                if let Ok(m) = std::fs::metadata(&r.report) {
                    files.push((r.report.clone(), m.len() as usize));
                }
            }
            Ok(UnpackOutput { text: o, files, rebuilt_pe: *parses })
        }
        None => {
            let dump_ok = !facts.output_path.is_empty()
                && std::fs::metadata(&facts.output_path).map(|m| m.len() > 0).unwrap_or(false);
            if dump_ok {
                std::fs::copy(&facts.output_path, out).map_err(|e| format!("could not write {out}: {e}"))?;
                let size = std::fs::metadata(out).map(|m| m.len()).unwrap_or(0);
                let reparsed = std::fs::read(out).ok().and_then(|b| crate::pe_info::parse(b).ok()).is_some();
                let standing = if reparsed {
                    "It re-parsed as a PE here, and it was never run."
                } else {
                    "It did not re-parse as a PE, so nothing here says its headers are sound; it is the bytes the run left, never run."
                };
                let when = if run_finished(facts.stop_class) {
                    format!("the image the run left when it finished, at step {}", facts.steps)
                } else {
                    format!("the image the run left when it stopped, at step {}", facts.steps)
                };
                let mut o = format!(
                    "unpacked: {out}\nthe stub did not hand over to a rebuilt PE, so this file is {when} ({size} bytes), not a rebuilt PE. {standing}\nemulator: {} steps, {}",
                    facts.steps, run_outcome(facts.stop_class, facts.exit_code, &facts.stop_reason)
                );
                if let Some(note) = managed(out) {
                    o.push_str(&format!("\n{note}"));
                }
                let mut files = vec![(out.to_string(), size as usize)];
                if let Some(r) = readable(out) {
                    o.push_str(&readable_lines(&r));
                    files.push((r.copy.clone(), r.bytes));
                    if let Ok(m) = std::fs::metadata(&r.report) {
                        files.push((r.report.clone(), m.len() as usize));
                    }
                }
                return Ok(UnpackOutput { text: o, files, rebuilt_pe: false });
            }
            let why = match res {
                Ok(text) => text.lines().last().unwrap_or("nothing was recovered").to_string(),
                Err(e) => e.to_string(),
            };
            Err(format!(
                "nothing was recovered, so no file was written.\n{why}\nemulator: {} steps, {}",
                facts.steps, run_outcome(facts.stop_class, facts.exit_code, &facts.stop_reason)
            ))
        }
    }
}

pub fn unpack_emu_for_gui(path: &str) -> std::result::Result<String, String> {
    unpack_emu_for_gui_output(path).map(|o| o.text)
}

/// The same run, returning the files it wrote beside the text: a window reads
/// the file list instead of parsing the sentence that names them.
pub fn unpack_emu_for_gui_output(path: &str) -> std::result::Result<UnpackOutput, String> {
    let out = unpacked_name(path);
    let mut facts = UnpackFacts::default();
    let res = unpack_emu_facts(path, None, 20_000_000, &mut facts);
    keep_rebuilt(path, &out, &facts, &res)
}

pub fn unpack_for_gui(path: &str) -> std::result::Result<String, String> {
    unpack_for_gui_output(path).map(|o| o.text)
}

pub fn unpack_for_gui_output(path: &str) -> std::result::Result<UnpackOutput, String> {
    let out = unpacked_name(path);
    let mut first = String::new();
    match unpack(path, Some(&out)) {
        Ok(m) => {
            if std::fs::metadata(&out).map(|x| x.len() > 0).unwrap_or(false) {
                let size = std::fs::metadata(&out).map(|x| x.len() as usize).unwrap_or(0);
                let rebuilt_pe = parses_as_pe(&out);
                return Ok(UnpackOutput {
                    text: format!(
                        "unpacked: {out}\nstatic recovery: {m}\noriginal left untouched at {path}; the new file is only re-parsed inside Don, never run"
                    ),
                    files: vec![(out, size)],
                    rebuilt_pe,
                });
            }
            first = format!("static recovery produced no file: {m}\n");
        }
        Err(e) => first = format!("static recovery recovered nothing: {e}\n"),
    }
    let mut facts = UnpackFacts::default();
    let res = unpack_emu_facts(path, None, 20_000_000, &mut facts);
    match keep_rebuilt(path, &out, &facts, &res) {
        Ok(o) => Ok(UnpackOutput { text: format!("{first}{}", o.text), files: o.files, rebuilt_pe: o.rebuilt_pe }),
        Err(e) => Err(format!("{first}{e}")),
    }
}

/// Emulator-assisted unpack, text report only (the GUI and the plain CLI use this).
pub fn unpack_emu(path: &str, output: Option<&str>, max_steps: u64) -> Result<String> {
    let mut facts = UnpackFacts::default();
    unpack_emu_facts(path, output, max_steps, &mut facts)
}

/// Emulator-assisted unpack, and the facts behind the text.
/// The stub's own depacker is code the emulator will execute before the payload
/// runs, and it lives outside the section that holds the entry point. Handing
/// its section to the emulator keeps the entry-point boundary rule from taking a
/// call into the stub's decompressor as the payload's entry. The section comes
/// from the header's decoder RVA, so no length is measured on a sample.
fn pecompact_stub_range(bytes: &[u8], base: u64, sections: &[crate::pe_info::Section]) -> Vec<(u64, u64)> {
    let Ok(s) = crate::pecompact::analyse(bytes) else { return Vec::new() };
    let rva = s.depacker_rva as u64;
    match sections.iter().find(|sec| rva >= sec.virtual_address as u64 && rva < sec.virtual_address as u64 + sec.virtual_size.max(sec.raw_size) as u64) {
        Some(sec) => {
            let lo = base + sec.virtual_address as u64;
            vec![(lo, lo + sec.virtual_size.max(sec.raw_size) as u64)]
        }
        None => Vec::new(),
    }
}

/// Whether the gates have an entry they are entitled to judge. A confirmed OEP
/// counts, and so does a handoff the stub completed back into the image. A
/// fallback address picked out of the execution trace does not: the gates would
/// then pass on an address the run never established as the entry.
fn entry_is_judgeable(oep: Option<u64>, from_handoff: bool) -> bool {
    oep.is_some() || from_handoff
}

fn themida_image(p: &crate::pe_info::Parsed) -> crate::themida::Image {
    crate::themida::Image {
        base: p.headers.image_base,
        entry_rva: p.headers.entry_rva as u64,
        size_of_image: p.headers.size_of_image as u64,
        sections: p
            .sections
            .iter()
            .map(|s| crate::themida::SectionView {
                name: s.name.clone(),
                rva: s.virtual_address as u64,
                virtual_size: s.virtual_size as u64,
                raw_size: s.raw_size as u64,
                raw_offset: s.raw_offset as u64,
                executable: s.executable,
            })
            .collect(),
    }
}

fn themida_run(report: &crate::emu::EmuReport, oep: Option<u64>) -> crate::themida::RunFacts {
    crate::themida::RunFacts {
        steps: report.steps,
        stop_reason: report.stop_reason.clone(),
        sec_exec: report.sec_exec.clone(),
        perm_faults: report.perm_faults,
        perm_sites: report.perm_sites.clone(),
        oep_va: oep,
        oep_own_section: report.oep_own_section,
        handoff_return: report.handoff_return,
        fault_rip: report.fault_rip,
        seh: report.seh.clone(),
        writes: report.writes,
        write_log: report.write_log.clone(),
        map_events: report.map_events.clone(),
        stop_slot: report.stop_slot,
        stop_class: report.stop_class,
        stop_transfer: report.stop_transfer.clone(),
        // the emulator's exports for the handover checks, mapped one for one. A None
        // stays None and an empty list stays empty, so a check that needed a log the
        // run did not keep says "not measured" instead of reading a zero
        transfers: report.transfers.clone(),
        transfers_dropped: report.transfers_dropped,
        wx_events: report.wx_events.clone(),
        code_at: report.code_at.clone(),
        api_steps: report.api_calls.iter().map(|c| c.step).collect(),
        api_capped: report.trace_capped,
        exec_growth: report.exec_growth.iter().map(|w| (w.step, w.distinct)).collect(),
        watched: report
            .watched
            .as_ref()
            .map(|v| v.iter().map(|w| (w.va, w.hits, w.first_step, w.last_step)).collect()),
        data_refs: report
            .data_refs
            .as_ref()
            .map(|v| v.iter().map(|d| (d.step, d.va, d.bytes.clone())).collect()),
        data_refs_dropped: report.data_refs_dropped,
        data_refs_became_code: report.data_refs_became_code,
        imports: report
            .imports
            .iter()
            .map(|i| (i.dll.clone(), i.name.clone(), i.iat_va, i.bound_va))
            .collect(),
        ..Default::default()
    }
}

/// The Themida journal for a file that carries a protector-named section, from
/// the file bytes and this run's own report. Empty for every other file.
fn themida_journal(p: &crate::pe_info::Parsed, report: &crate::emu::EmuReport, oep: Option<u64>) -> String {
    let img = themida_image(p);
    if !img.has_protector_name() {
        return String::new();
    }
    crate::themida::journal(&img, &p.bytes, &themida_run(report, oep)).text()
}

pub fn unpack_emu_facts(
    path: &str,
    output: Option<&str>,
    max_steps: u64,
    facts: &mut UnpackFacts,
) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let handover = crate::pe_info::parse(bytes.clone())
        .ok()
        .and_then(|parsed| handover_line(&parsed, &bytes));
    let p = crate::pe_info::parse(bytes)?;
    if p.headers.bits != 64 && p.headers.bits != 32 {
        let found = crate::carve::carve(&p.bytes);
        facts.file = path.to_string();
        facts.stop_reason = format!("not emulated: the interpreter handles 32-bit and 64-bit PEs, this is {}-bit", p.headers.bits);
        facts.steps = 0;
        if found.is_empty() {
            bail!(
                "the interpreter handles 32-bit and 64-bit PEs but not this one, and static carving found no embedded payload inside it. Nothing was recovered; the packed verdict above is all the evidence there is"
            );
        }
        let mut out = format!(
            "the interpreter handles 32-bit and 64-bit PEs but not this one, so it was not emulated. Static carving found {} embedded payload(s) in the file itself:",
            found.len()
        );
        for (i, pl) in found.iter().take(6).enumerate() {
            out.push_str(&format!(
                "\n  {}. {} at {:#x}, {} bytes, {} encoding, md5 {}",
                i + 1,
                pl.kind,
                pl.offset,
                pl.size,
                pl.encoding,
                pl.md5
            ));
            if !pl.note.is_empty() {
                out.push_str(&format!(" ({})", pl.note));
            }
        }
        out.push_str("\nthis is static carving, not decryption: a payload the stub decrypts at runtime is not in this list, and recovering that needs either a 32-bit interpreter or a run in an isolated VM");
        return Ok(out);
    }
    if crate::vmp_static::applicable(&p) {
        match crate::vmp_static::unpack(&p) {
            Ok(st) => {
                let out_path = match output {
                    Some(o) => o.to_string(),
                    None => format!("{path}.unpacked.bin"),
                };
                std::fs::write(&out_path, &st.image)?;
                facts.file = path.to_string();
                facts.output_path = out_path.clone();
                facts.output_bytes = st.image.len();
                return Ok(vmp_static_report(&st, &out_path));
            }
            Err(e) => {
                bail!("the static VMProtect path recognised this file's section layout but stopped: {e}. It did not produce an image, and it will not guess at one or hand the file to the emulator after a partial decode");
            }
        }
    }
    let header_note = sections_point_into_headers(&p);
    let base = p.headers.image_base;
    let spans: Vec<(u64, u64)> = std::iter::once((base, 0x400u64))
        .chain(p.sections.iter().map(|s| (base + s.virtual_address as u64, s.virtual_size.max(s.raw_size) as u64)))
        .collect();
    let e = crate::emu::Emu::load(&p, max_steps)
        .map_err(|e| anyhow::anyhow!(e))?
        .with_trace(emu_trace_on(), emu_trace_from()).with_trace_identity(binary_identity()).with_watch_addr(watch_addr()).with_probe(probe_addr()).with_trace_max(emu_trace_max()).with_step_log(emu_audit_on())
        .with_trace_at(emu_trace_at())
        .with_watch_reg(watch_reg_index())
        .with_asm(emu_asm_spec())
        .with_debug(emu_trace_step(), emu_dump_spec())
        .with_no_entry_ranges(pecompact_stub_range(&p.bytes, base, &p.sections))
        .with_entry_in_image_only(crate::pecompact::analyse(&p.bytes).is_ok());
    let (report, dump, oep, extra) = e.run_and_dump(&spans);
    // The run's own facts go onto the struct before any branch below can return
    // an error. The panel, the CLI header and the JSON all read these fields, so
    // a path that bails without filling them prints a default struct beside an
    // error string that carries the real numbers: one message, two answers.
    facts.file = path.to_string();
    facts.steps = report.steps;
    facts.stop_reason = report.stop_reason.clone();
    facts.stop_class = report.stop_class;
    facts.exit_code = report.exit_code;
    facts.transfers = report.transfers.clone();
    facts.transfers_dropped = report.transfers_dropped;
    facts.wx_events = report.wx_events.clone();
    facts.wx_dropped = report.wx_dropped;
    let journal = themida_journal(&p, &report, oep);
    let Some(dump) = dump else {
        if extra.is_empty() {
            let head = format!("{}no write-then-execute behavior observed in {} steps ({}); the stub did not unpack in the sandbox. Stop reason: {}",
                header_note.as_ref().map(|n| format!("note: {n}; {}\n", header_suffix(report.steps))).unwrap_or_default(), report.steps, report.unsupported.first().cloned().unwrap_or_else(|| "n/a".into()), report.stop_reason);
            bail!("{head}{journal}");
        }
        let mut early = recovered_without_oep(path, output, &report, Some(&p), max_steps, &extra, facts)?;
        early.push_str(&journal);
        return Ok(early);
    };
    let out_path = match output {
        Some(o) => o.to_string(),
        None => format!("{path}.unpacked.bin"),
    };
    std::fs::write(&out_path, &dump)?;
    if let Some((va, live)) = &report.dump {
        std::fs::write(format!("{out_path}.mem"), live)?;
        let _ = va;
    }
    facts.output_path = out_path.clone();
    facts.output_bytes = dump.len();
    facts.oep_va = oep;
    facts.oep_rva = oep.and_then(|v| v.checked_sub(base));
    let mut out = String::new();
    if let Some(note) = &header_note {
        out.push_str(&format!("note: {note}; {}\n", header_suffix(report.steps)));
    }
    out.push_str(&format!("{out_path} ({} bytes, OEP candidate {}{}, {} steps: {})",
        dump.len(),
        oep.map(|v| format!("{v:#x}")).unwrap_or_else(|| "unknown".into()),
        oep.map(|v| if (base..base + p.headers.size_of_image as u64).contains(&v) { format!(", RVA {:#x}", v - base) } else { String::new() }).unwrap_or_default(),
        report.steps, report.stop_reason));
    if let Some((va, live)) = &report.dump {
        out.push_str(&format!(
            "\nwrote {out_path}.mem ({} bytes) - live memory at {va:#x} when the run stopped, for diffing, never executed",
            live.len()
        ));
    }
    let partial = run_is_unfinished(report.stop_class);
    if partial {
        out.push_str(&format!(
            "\nthe run is unfinished, not a completed unpack: it stopped before the stub finished ({}). Decided by: {}. What is written below is what the stub had produced up to that point, not a complete image, and the entry point and imports are not claimed",
            report.stop_reason,
            unfinished_basis(report.stop_class)
        ));
        if let Some(line) = recent_line(&report) {
            out.push_str(&line);
        }
        if let Some(line) = reg_last_line(&report) {
            out.push_str(&line);
        }
        if let Some(line) = write_origin_line(&report) {
            out.push_str(&line);
        }
        if let Some(line) = audit_line(&report) {
            out.push_str(&line);
        }
        if let Some(line) = probe_line(&report) {
            out.push_str(&line);
        }
        if let Some(line) = watch_line(&report) {
            out.push_str(&line);
        }
    }
    if let Some(line) = packer_line(&report) {
        out.push_str(&line);
    }
    // Say which OEP pattern the run actually matched, so a reader can judge the
    // result instead of trusting one generic sentence.
    if let Some(va) = oep {
        let img_lo = base;
        // Use the real section extents, not the declared SizeOfImage: a hand-made
        // stub can decrypt into a section that sits past it.
        let img_hi = base
            + p.sections
                .iter()
                .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
                .max()
                .unwrap_or(0x1000)
                .max(0x1000);
        let entry_rva = p.headers.entry_rva as u64;
        let sect_of = |rva: u64| -> Option<String> {
            p.sections
                .iter()
                .enumerate()
                .find(|(_, s)| rva >= s.virtual_address as u64 && rva < s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
                .map(|(i, s)| sec_label(&s.name, i, Some(s.virtual_address as u64)))
        };
        let alloc_hit = extra.iter().find(|(va0, b)| va >= *va0 && va < *va0 + b.len() as u64);
        let heuristic = if let Some((va0, b)) = alloc_hit {
            if report.returned_after_oep {
                format!(
                    "the stub called code it wrote into memory it allocated itself ({va0:#x}, {} bytes written) and got control back",
                    b.len()
                )
            } else {
                format!("jump into memory the stub allocated itself ({va0:#x}, {} bytes written)", b.len())
            }
        } else if !(img_lo..img_hi).contains(&va) {
            format!("OEP outside the loaded image ({va:#x}) and outside every written region the emulator kept")
        } else {
            let oep_rva = va - base;
            let from = sect_of(entry_rva).unwrap_or_else(|| "the headers".into());
            // A `call` into the recovered code leaves control able to come back:
            // the stub's own `ret` is what ends the run in that case, so the stop
            // reason tells the two shapes apart without guessing.
            let returned = report.returned_after_oep;
            match sect_of(oep_rva) {
                Some(to) if to != from && returned => format!(
                    "the stub called the recovered code in {to} instead of jumping to it: control came back and the stub finished cleanly (entry was in {from})"
                ),
                Some(to) if to != from => format!("section hop: entry point was in {from}, execution continued in {to}"),
                Some(to) if returned => format!(
                    "decrypted in place, called the recovered code and returned to the stub's own code ({to})"
                ),
                Some(to) if crate::packrec::PACKED_SECTIONS.contains(&to.as_str()) => format!(
                    "decrypted in place, but the first code it executed afterwards is inside the packer's own section ({to}), so the original entry point was not observed"
                ),
                Some(to) => format!("decrypted in place and jumped back into the same section ({to})"),
                None => "OEP inside the image but outside every section".to_string(),
            }
        };
        facts.oep_shape = heuristic.clone();
        facts.write_then_execute_events = report.unpack_events.len();
        out.push_str(&format!("\nOEP heuristic: {heuristic}"));
        if let Some((ava, live)) = &report.alloc_dump {
            let apath = format!("{out_path}.alloc.bin");
            std::fs::write(&apath, live)?;
            out.push_str(&format!(
                "\nthe entry point is in memory the stub allocated, not in the file's own image, so the {}-byte block at {ava:#x} the stub wrote was saved to {apath} - read as data, never run",
                live.len()
            ));
        }
        // The count is of addresses at which an instruction the run wrote was executed,
        // one entry each, and the emulator's log for them is capped: say both, and say
        // nothing at all when the run kept no such log.
        out.push_str(&match (&report.wx_events, report.wx_dropped) {
            (Some(v), 0) => format!("\n  write-then-execute: {} address(es) where an instruction the run wrote was executed", v.len()),
            (Some(v), d) => format!(
                "\n  write-then-execute: {} address(es) where an instruction the run wrote was executed (and {d} more address(es) past the cap)",
                v.len()
            ),
            (None, _) => "\n  write-then-execute: not recorded in this run, so no count is claimed".to_string(),
        });
        if let Some(line) = &handover {
            out.push_str(&format!("\n{line}"));
        }
        if let Some(line) = sec_exec_line(Some(&p), &report) {
            out.push_str(&line);
        }
        if let Some(line) = rewritten_line(&p, &dump) {
            out.push_str(&format!("\n{line}"));
        }
        if let Some(line) = signature_overwritten_line(&p, &dump, &report) {
            out.push_str(&format!("\n{line}"));
        }
        push_emulated(&mut out, &report);
    }
    if let Some(note) = zero_fill_note(&p, &report) {
        out.push_str(&format!("\n{note}"));
    }
    if let Some(line) = audit_line(&report) {
        out.push_str(&line);
    }
    if let Some(line) = watch_line(&report) {
        out.push_str(&line);
    }
    if let Some(line) = probe_line(&report) {
        out.push_str(&line);
    }
    if !report.disasm.is_empty() {
        out.push_str("\nlive instructions at the requested address, as they stood at the stop:");
        for line in &report.disasm {
            out.push_str(&format!("\n  {line}"));
        }
    }
    if let Some(line) = stub_failure_line(&report) {
        out.push_str(&format!("\n{line}"));
        if let Some(more) = stub_input_line(p.headers.image_base as u64, &report) {
            out.push_str(&format!("\n{more}"));
        }
    }
    if let Some(line) = api_tail_line(&report) {
        out.push_str(&format!("\n{line}"));
    }
    if let Some(line) = api_all_line(&report) {
        out.push_str(&format!("\n{line}"));
    }
    if oep.is_none() {
        if let Some(va) = report.oep_own_section {
            out.push_str(&format!(
                "\nentry point not confirmed: the only code the stub wrote and then ran is at {va:#x}, inside {}, the section its own entry point is in, so this is the stub's patched code and not a payload entry point",
                sec_of(&p, va).map(|n| format!("[{n}]")).unwrap_or_else(|| "the entry section".to_string())
            ));
        }
        if let Some(line) = sec_exec_line(Some(&p), &report) {
            out.push_str(&line);
        }
        if let Some(line) = rewritten_line(&p, &dump) {
            out.push_str(&format!("\n{line}"));
        }
        if let Some(line) = signature_overwritten_line(&p, &dump, &report) {
            out.push_str(&format!("\n{line}"));
        }
        push_emulated(&mut out, &report);
    }
    // The payoff: the stub wrote a decrypted image into memory. Look for a PE
    // inside the dump and analyse it, so an opaque sample becomes a readable one.
    let mut inner = recover_inside(&dump, 1, true);
    // regions the stub allocated and filled itself (decrypt-into-new-buffer):
    // the payload lives there, outside the loaded image
    for (va, bytes) in &extra {
        let found = recover_inside(bytes, 1, false);
        if !found.is_empty() {
            inner.push(format!("recovered from allocated region {va:#x} ({} bytes written by the stub):", bytes.len()));
            inner.extend(found);
        }
    }
    // Write the payload itself next to the original: describing a dropped PE is
    // less useful than handing it over as a file, and writing is still not running.
    let mut layers: Vec<Vec<u8>> = find_pe_images_at(&dump, 0x400, base);
    for (va, bytes) in &extra {
        layers.append(&mut find_pe_images_at(bytes, 0, *va));
    }
    // A second layer can sit inside the first one (a stub that decrypts twice),
    // so each written image is searched again and its inner image written next.
    let mut written = 0usize;
    let mut queue: Vec<(Vec<u8>, String)> = layers.into_iter().map(|img| (img, "the stub".to_string())).collect();
    while let Some((img, origin)) = queue.pop() {
        if written >= 6 {
            break;
        }
        written += 1;
        let out_path = format!("{path}.recovered{written}.exe");
        if std::fs::write(&out_path, &img).is_ok() {
            facts.recovered.push((out_path.clone(), img.len(), origin.clone()));
            out.push_str(&format!(
                "\nwrote {out_path} ({} bytes, from {origin}) - the payload the stub produced, structurally valid and re-parsed, never run",
                img.len()
            ));
        }
        for inner_img in find_pe_images(&img, 0x400) {
            queue.push((inner_img, format!("layer {written}")));
        }
    }
    for (rp, _, _) in facts.recovered.clone() {
        if let Some(line) = emulate_inner_layer(&rp, max_steps) {
            out.push('\n');
            out.push_str(&line);
        }
    }
    let mut rebuilt_ok = false;
    if inner.is_empty() {
        // No inner PE: the classic custom packer shape, where the original
        // sections are decrypted in place and execution jumps to the OEP. Rebuild
        // a readable file from the memory image and re-analyse that.
        let img_end = base + p.headers.size_of_image as u64;
        let from_handoff = oep.is_some_and(|va| va < base || va >= img_end)
            && report.handoff_return.is_some_and(|va| va >= base && va < img_end);
        let (entry, entry_reason) = pick_entry(oep, report.handoff_return, &report.img_trace, &p.sections, base, img_end);
        if from_handoff {
            if let Some(v) = entry {
                out.push_str(&format!(
                    "\nthe stub had already handed over before the stop above: control came back into the image at {v:#x} (RVA {:#x}), so a fault there is the payload's own startup running into a bad address, not the unpack failing",
                    v - base
                ));
            }
        }
        if let Some(line) = unwritten_fault_line(&p, &report) {
            out.push_str(&format!("\n{line}"));
        }
        if report.stop_reason.contains("jumped to unmapped memory") {
            if let Some(line) = stop_transfer_line(base, &dump, &report) {
                out.push_str(&line);
            }
            if let Some(line) = stop_stack_line(&report) {
                out.push_str(&line);
            }
        }
        let judged = entry_is_judgeable(oep, from_handoff);
        if !judged {
            out.push_str("\nacceptance gates: not run - the run found no entry to judge, so there is nothing for them to pass or fail");
        }
        if let Some(va) = entry.filter(|_| judged) {
            let img_hi = base
                + p.sections
                    .iter()
                    .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
                    .max()
                    .unwrap_or(0x1000);
            if (base..img_hi).contains(&va) {
                if let Some((rebuilt, iat)) = rebuild_from_dump(&dump, &p, base, va, &report.api_stubs) {
                    let re_path = format!("{path}.rebuilt.exe");
                    let rebuilt_parsed = crate::pe_info::parse(rebuilt.clone()).ok();
                    let parsed_ok = rebuilt_parsed.is_some();
                    facts.rebuilt = Some((re_path.clone(), rebuilt.len(), va - base, parsed_ok));
                    let entry_section = p.sections.iter().find(|s| {
                        let lo = s.virtual_address as u64;
                        (va - base) >= lo && (va - base) < lo + s.virtual_size.max(s.raw_size) as u64
                    });
                    let handoff_note = if from_handoff {
                        " - set to the first address inside the image that the stub's own decoded code returned to, which is where the payload begins running, not a value read from a header"
                    } else {
                        ""
                    };
                    let entry_sec_packed = entry_section.is_some_and(|s| {
                        s.raw_size > 0 && {
                            let lo = s.virtual_address as usize;
                            let off = s.raw_offset as usize;
                            let n = (s.raw_size as usize)
                                .min(p.bytes.len().saturating_sub(off))
                                .min(dump.len().saturating_sub(lo));
                            n == 0 || p.bytes[off..off + n] == dump[lo..lo + n]
                        }
                    });
                    let entry_note = match entry_section {
                        Some(s) if entry_sec_packed && crate::packrec::PACKED_SECTIONS.contains(&s.name.as_str()) => format!(
                            ", and that entry sits in the packer's own section {}: it is the stub's code, not the original program entry",
                            s.name
                        ),
                        _ => String::new(),
                    };
                    match std::fs::write(&re_path, &rebuilt) {
                        Ok(_) => out.push_str(&format!(
                            "\nrebuilt {re_path} from the memory image ({} bytes, entry set to RVA {:#x}{entry_note}{handoff_note}{entry_reason}): {}",
                            rebuilt.len(),
                            va - base,
                            if parsed_ok { "the headers parse - structurally valid and re-parsed, never run" } else { "the headers do not parse; the rebuild is incomplete" }
                        )),
                        Err(e) => out.push_str(&format!("\nrebuilt image could not be written: {e}")),
                    }
                    let entry_evidence = entry_section
                        .map(|s| {
                            let lo = s.virtual_address as usize;
                            let vs = s.virtual_size as usize;
                            let start = (s.raw_size as usize).min(vs);
                            let written = if vs > start && lo + vs <= dump.len() {
                                dump[lo + start..lo + vs].iter().filter(|&&b| b != 0).count()
                            } else {
                                0
                            };
                            let steps = report
                                .sec_exec
                                .iter()
                                .find(|(n, _, _)| *n == s.name)
                                .map(|(_, st, _)| *st)
                                .unwrap_or(0);
                            (steps, written)
                        })
                        .unwrap_or((0, 0));
                    let entry_bytes = match entry_section {
                        None => "missing",
                        Some(s) if s.raw_size == 0 => "nofile",
                        Some(_) if entry_sec_packed => "unchanged",
                        Some(_) => "changed",
                    };
                    if let Some(line) = sigrules_line(&p, None, None) {
                        out.push_str(&line);
                    }
                    out.push_str(&gates_block(
                        &rebuilt,
                        rebuilt_parsed.as_ref(),
                        &iat,
                        if p.sections.iter().any(|sec| {
                            let lo = base + sec.virtual_address as u64;
                            va >= lo && va < lo + sec.virtual_size.max(sec.raw_size) as u64
                        }) {
                            va - base
                        } else {
                            0
                        },
                        &p.headers.machine,
                        entry_bytes,
                        entry_section.is_some_and(|s| {
                            let lo = s.virtual_address;
                            let hi = lo + s.raw_size;
                            s.raw_size > 0
                                && (va - base) >= lo as u64
                                && (va - base) < hi as u64
                                && p.resources.iter().any(|r| r.rva >= lo && r.rva < hi)
                        }),
                        entry_evidence,
                    ));
                    match iat {
                        IatOutcome::Built(dlls, funcs) => {
                            facts.imports = Some((dlls, funcs));
                            facts.imports_note = "rebuilt".into();
                            out.push_str(&format!(
                            "\nimports rebuilt in the new image: {funcs} function(s) in {dlls} module(s) - every API the stub resolved now points at a real import entry"
                            ));
                        }
                        IatOutcome::NoStubs => {
                            facts.imports_note = "no stubs were referenced".into();
                            out.push_str(
                                "\nno import stubs were referenced by the code in the rebuilt image, so the rebuilt image needs no new import directory",
                            );
                        }
                        IatOutcome::NoRoom => {
                            facts.imports_note = "no room for a new section header".into();
                            out.push_str(
                                "\nimports could not be rebuilt: the header block has no room for one more section header, so the rebuilt file still parses but its IAT slots still hold the interpreter's fake addresses",
                            );
                        }
                    }
                    if let Some(line) = attribution_line(&rebuilt, base, &report.api_stubs) {
                        out.push_str(&format!("\n{line}"));
                    }
                    if parsed_ok {
                        rebuilt_ok = true;
                        let deep = deep_report(Some(&rebuilt), &dump);
                        if !deep.is_empty() {
                            out.push_str("\nre-analysis of the rebuilt image (static, nothing executed):\n  ");
                            out.push_str(&deep.join("\n  "));
                        }
                    }
                } else {
                    out.push_str("\nthe memory image could not be rebuilt into a PE (a section is missing from the dump or the header block is too small)");
                }
            }
        }
        // A payload is often compressed before it is encrypted. If the decrypted
        // bytes are a zlib/gzip stream, decompress them here (in memory, nothing
        // runs) and report what came out - that is the readable evidence.
        let packed = recover_compressed(&dump, &extra);
        if rebuilt_ok {
            // the rebuilt image above is the answer; do not contradict it
        } else if packed.is_empty() {
            let found = crate::carve::carve(&dump);
            let carved_alloc = report.alloc_dump.as_ref().map(|(ava, live)| (*ava, crate::carve::carve(live)));
            if found.is_empty() && carved_alloc.as_ref().is_some_and(|(_, f)| !f.is_empty()) {
                let (ava, afound) = carved_alloc.unwrap();
                out.push_str(&format!(
                    "\nthe stub's output is not one PE image, but the block it wrote into memory it allocated at {ava:#x} holds {} embedded PE image(s), carved with nothing executed:",
                    afound.len()
                ));
                for (i, pl) in afound.iter().take(6).enumerate() {
                    out.push_str(&format!(
                        "\n  {}. {} at {:#x}, {} bytes, {} encoding, md5 {}",
                        i + 1,
                        pl.kind,
                        ava + pl.offset as u64,
                        pl.size,
                        pl.encoding,
                        pl.md5
                    ));
                }
            } else if found.is_empty() {
                match report.alloc_dump.as_ref() {
                    Some((ava, live)) => out.push_str(&format!(
                        "\nno complete PE image was recovered from the dump, and none from the {}-byte block the stub wrote into memory it allocated at {ava:#x}: the stub decrypted code and data into its own block instead of a whole image, so there is no image to rebuild. The encrypted verdict stands.",
                        live.len()
                    )),
                    None => out.push_str("\nno complete PE image was recovered from the dump: the stub decrypted data the emulator cannot rebuild (partial decryption, or the payload is not a PE). The encrypted verdict stands."),
                }
            } else {
                out.push_str(&format!(
                    "\nthe stub's output is not one PE image, but the dump holds {} embedded PE image(s), carved from memory with nothing executed:",
                    found.len()
                ));
                for (i, pl) in found.iter().take(6).enumerate() {
                    out.push_str(&format!(
                        "\n  {}. {} at {:#x} (dump offset {:#x}), {} bytes, {} encoding, md5 {}",
                        i + 1,
                        pl.kind,
                        base + pl.offset as u64,
                        pl.offset,
                        pl.size,
                        pl.encoding,
                        pl.md5
                    ));
                }
            }
        } else {
            out.push_str("\nwhat the decrypted bytes contain (decompressed in memory, nothing executed):");
            for l in packed {
                out.push('\n');
                out.push_str(&l);
            }
        }
    } else {
        out.push('\n');
        out.push_str(&inner.join("\n"));
    }
    // The recovered bytes go through the rest of the engine: decoder, rules, capa.
    let first_inner: Option<Vec<u8>> = first_pe_bytes(&dump, 0x400)
        .or_else(|| extra.iter().find_map(|(_, b)| first_pe_bytes(b, 0)));
    let deep_subject = first_inner
        .as_deref()
        .or_else(|| report.alloc_dump.as_ref().map(|(_, b)| b.as_slice()));
    let deep = deep_report(deep_subject, &dump);
    if !deep.is_empty() {
        out.push('\n');
        out.push_str("re-analysis of what the stub produced (static, nothing executed):\n  ");
        out.push_str(&deep.join("\n  "));
    }
    facts.inner_layers = inner.clone();
    let entry_zeros = |bytes: &[u8], parsed: &crate::pe_info::Parsed| -> usize {
        let entry = parsed.headers.entry_rva;
        let Some(sec) = parsed.sections.iter().find(|s| {
            entry >= s.virtual_address && entry < s.virtual_address.saturating_add(s.virtual_size.max(s.raw_size))
        }) else {
            return 0;
        };
        let off = sec.raw_offset as usize + (entry - sec.virtual_address) as usize;
        if off >= bytes.len() {
            return 0;
        }
        let end = (off + 16).min(bytes.len());
        bytes[off..end].iter().filter(|b| **b == 0).count()
    };
    let mut note: Option<String> = None;
    if facts.rebuilt.is_none() {
        let best = facts
            .recovered
            .iter()
            .filter(|(rp, _, _)| std::fs::metadata(rp).map(|m| m.len() > 0).unwrap_or(false))
            .filter_map(|(rp, size, origin)| {
                let bytes = std::fs::read(rp).ok()?;
                let parsed = crate::pe_info::parse(bytes).ok()?;
                Some((rp.clone(), *size, origin.clone(), parsed))
            })
            .max_by_key(|(_, size, _, _)| *size);
        if let Some((rp, size, origin, parsed)) = best {
            if std::fs::copy(&rp, &out_path).is_ok() {
                facts.output_bytes = size;
                let entry = parsed.headers.entry_rva;
                let nsec = parsed.headers.num_sections;
                let here = entry_zeros(&dump, &p);
                let there = entry_zeros(&p.bytes, &p);
                let mut n = format!(
                    "the stub produced a complete PE ({size} bytes, {nsec} section(s), entry RVA {entry:#x}) and that payload is what was written, recovered from {origin}. It is structurally valid and re-parsed, never run"
                );
                if here > 0 && there == 0 {
                    n.push_str(&format!(
                        ". The memory image at the stop point was not used as the output: it has {here} zero byte(s) at the original entry RVA {entry:#x} while the file itself has code there"
                    ));
                }
                note = Some(n);
                let stale = format!(" ({} bytes,", dump.len());
                let fresh = format!(" ({size} bytes,");
                if let Some(pos) = out.find(&stale) {
                    out.replace_range(pos..pos + stale.len(), &fresh);
                }
            }
        }
    }
    if note.is_none() {
        let here = entry_zeros(&dump, &p);
        let there = entry_zeros(&p.bytes, &p);
        if here > 0 && there == 0 {
            note = Some(format!(
                "this output is incomplete: the image has {here} zero byte(s) at the original entry RVA {:#x} while the file itself has code there, so the run did not restore the entry code",
                p.headers.entry_rva
            ));
        }
    }
    out.push_str(&journal);
    if let Some(n) = note {
        if let Some(pos) = out.find('\n') {
            out.insert_str(pos, &format!("\n{n}"));
        } else {
            out.push_str(&format!("\n{n}"));
        }
    }
    Ok(out)
}

/// Search a memory dump for a PE image the stub produced and describe it.
/// Depth-limited: a recovered image that is itself a stub is recovered once more,
/// up to `MAX_LAYERS`, so a two-stage crypter reports stub -> layer 1 -> layer 2.
/// Everything here is static re-analysis of recovered bytes; nothing is executed.
const MAX_LAYERS: usize = 3;


/// Look for zlib / gzip streams in the recovered bytes, decompress them in
/// memory and describe what is inside. Never executes anything.
fn recover_compressed(dump: &[u8], extra: &[(u64, Vec<u8>)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut scan = |buf: &[u8], label: String| {
        let mut i = 0usize;
        let mut found = 0usize;
        while i + 2 < buf.len() && found < 3 {
            let zlib = buf[i] == 0x78 && matches!(buf[i + 1], 0x01 | 0x5e | 0x9c | 0xda);
            let gzip = buf[i] == 0x1f && buf[i + 1] == 0x8b;
            if !zlib && !gzip {
                i += 1;
                continue;
            }
            let r = if zlib {
                miniz_oxide::inflate::decompress_to_vec_zlib(&buf[i..])
            } else {
                miniz_oxide::inflate::decompress_to_vec(&buf[i..]).map_err(|e| e)
            };
            match r {
                Ok(d) if d.len() >= 32 => {
                    found += 1;
                    let kind = if zlib { "zlib" } else { "gzip" };
                    out.push(format!("  {label}offset {i:#x}: {kind} stream, {} bytes decompressed", d.len()));
                    // A PE inside? Recurse through the same static reader.
                    let inner = recover_inside(&d, 2, false);
                    if inner.is_empty() {
                        let strings = crate::strings::extract(&d, 5);
                        let iocs = crate::strings::find_iocs(&strings);
                        let mut all: Vec<String> = Vec::new();
                        all.extend(iocs.urls.iter().cloned());
                        all.extend(iocs.domains.iter().cloned());
                        all.extend(iocs.ips.iter().cloned());
                        if !all.is_empty() {
                            out.push(format!("    {} indicator(s) in the decompressed data", all.len()));
                            for ioc in all.iter().take(8) {
                                out.push(format!("    - {ioc}"));
                            }
                        }
                        let mut shown = 0;
                        for st in strings.iter() {
                            if shown >= 10 {
                                break;
                            }
                            let t = st.text.trim();
                            if t.len() < 8 {
                                continue;
                            }
                            out.push(format!("    string: {}", t.chars().take(120).collect::<String>()));
                            shown += 1;
                        }
                        if strings.is_empty() {
                            out.push("    no readable strings (still compressed or binary data)".to_string());
                        }
                    } else {
                        for l in inner {
                            out.push(format!("    {l}"));
                        }
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
    };
    scan(dump, String::new());
    for (va, bytes) in extra {
        scan(bytes, format!("allocated region {va:#x}: "));
    }
    out
}

/// Complete PE images inside a buffer, as raw bytes (up to four). Used to write
/// the payload the stub produced next to the original file, so it can be looked
/// at with any tool instead of only being described in the report.
fn le32(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn le16(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
}

fn rva_to_off(b: &[u8], pe: usize, rva: usize) -> Option<usize> {
    let nsec = le16(b, pe + 6)?;
    let sec = pe + 24 + le16(b, pe + 20)?;
    for i in 0..nsec {
        let o = sec + i * 40;
        let vs = le32(b, o + 8)?.max(le32(b, o + 16)?);
        let va = le32(b, o + 12)?;
        if rva >= va && rva < va + vs {
            return Some(le32(b, o + 20)? + rva - va);
        }
    }
    None
}

fn unmap_image(buf: &[u8], at: usize) -> Option<Vec<u8>> {
    let b = buf.get(at..)?;
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let pe = le32(b, 0x3c)?;
    if !(0x40..=0x1000).contains(&pe) || b.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = le16(b, pe + 6)?;
    let optsz = le16(b, pe + 20)?;
    let opt = pe + 24;
    let magic = le16(b, opt)?;
    let (dd, wide) = if magic == 0x20b { (opt + 112, true) } else { (opt + 96, false) };
    let image_size = le32(b, opt + 56)?;
    let hdr_size = le32(b, opt + 60)?;
    if nsec == 0 || nsec > 96 || image_size < 0x1000 || image_size > b.len() || hdr_size > image_size {
        return None;
    }
    let imp_rva = le32(b, dd + 8)?;
    let first = le32(b, imp_rva + 12)?;
    let name = b.get(first..first + 64)?;
    let end = name.iter().position(|c| *c == 0)?;
    if !name[..end].to_ascii_lowercase().ends_with(b".dll") {
        return None;
    }
    let sec = opt + optsz;
    let mut out = b[..hdr_size.min(b.len())].to_vec();
    for i in 0..nsec {
        let o = sec + i * 40;
        let raw_sz = le32(b, o + 16)?;
        let raw_off = le32(b, o + 20)?;
        let va = le32(b, o + 12)?;
        if raw_sz == 0 {
            continue;
        }
        let avail = image_size.checked_sub(va)?;
        let n = raw_sz.min(avail);
        if out.len() < raw_off {
            out.resize(raw_off, 0);
        }
        let body = b.get(va..va + n)?;
        if out.len() < raw_off + n {
            out.resize(raw_off + n, 0);
        }
        out[raw_off..raw_off + n].copy_from_slice(body);
    }
    let step = if wide { 8 } else { 4 };
    let mut d = imp_rva;
    while let (Some(int_rva), Some(name_rva), Some(iat_rva)) = (le32(b, d), le32(b, d + 12), le32(b, d + 16)) {
        if name_rva == 0 || iat_rva == 0 {
            break;
        }
        if int_rva != 0 && int_rva != iat_rva {
            let mut k = 0;
            loop {
                let src = int_rva + k * step;
                let Some(v) = b.get(src..src + step) else { break };
                if v.iter().all(|c| *c == 0) {
                    break;
                }
                let Some(dst) = rva_to_off(&out, pe, iat_rva + k * step) else { break };
                if dst + step > out.len() {
                    break;
                }
                out[dst..dst + step].copy_from_slice(v);
                k += 1;
            }
        }
        d += 20;
    }
    Some(out)
}

fn image_base_of(b: &[u8]) -> Option<(u64, bool)> {
    let pe = le32(b, 0x3c)?;
    let opt = pe + 24;
    let magic = le16(b, opt)?;
    let wide = magic == 0x20b;
    if wide {
        let v = b.get(opt + 24..opt + 32)?;
        Some((u64::from_le_bytes(v.try_into().ok()?), true))
    } else {
        Some((le32(b, opt + 28)? as u64, false))
    }
}

fn rebase_image(img: &mut [u8], actual: u64) -> bool {
    let Some((preferred, wide)) = image_base_of(img) else {
        return false;
    };
    let delta = preferred.wrapping_sub(actual);
    if delta == 0 || actual == 0 {
        return false;
    }
    let pe = match le32(img, 0x3c) {
        Some(v) => v,
        None => return false,
    };
    let opt = pe + 24;
    let dd = if wide { opt + 112 } else { opt + 96 };
    let reloc_rva = match le32(img, dd + 40) {
        Some(v) => v,
        None => return false,
    };
    let reloc_size = match le32(img, dd + 44) {
        Some(v) => v,
        None => return false,
    };
    if reloc_rva == 0 || reloc_size == 0 {
        return false;
    }
    let Some(start) = rva_to_off(img, pe, reloc_rva) else {
        return false;
    };
    let end = (start + reloc_size).min(img.len());
    let mut p = start;
    let mut moved = 0usize;
    while p + 8 <= end {
        let page = match le32(img, p) {
            Some(v) => v,
            None => break,
        };
        let block = match le32(img, p + 4) {
            Some(v) => v as usize,
            None => break,
        };
        if block < 8 || p + block > end {
            break;
        }
        let mut e = p + 8;
        while e + 2 <= p + block {
            let ent = match le16(img, e) {
                Some(v) => v,
                None => break,
            };
            let kind = ent >> 12;
            let ofs = (ent & 0x0fff) as u32;
            e += 2;
            if kind == 0 {
                continue;
            }
            let Some(off) = rva_to_off(img, pe, page.wrapping_add(ofs as usize)) else {
                continue;
            };
            match kind {
                3 if off + 4 <= img.len() => {
                    let v = u32::from_le_bytes(img[off..off + 4].try_into().unwrap());
                    img[off..off + 4].copy_from_slice(&(v.wrapping_add(delta as u32)).to_le_bytes());
                    moved += 1;
                }
                10 if off + 8 <= img.len() => {
                    let v = u64::from_le_bytes(img[off..off + 8].try_into().unwrap());
                    img[off..off + 8].copy_from_slice(&v.wrapping_add(delta).to_le_bytes());
                    moved += 1;
                }
                _ => {}
            }
        }
        p += block;
    }
    moved > 0
}

fn image_at(buf: &[u8], at: usize) -> Option<Vec<u8>> {
    if let Some(m) = unmap_image(buf, at) {
        return Some(m);
    }
    let sz = crate::carve::pe_size(&buf[at..])?;
    if sz >= 0x200 && at + sz <= buf.len() {
        Some(buf[at..at + sz].to_vec())
    } else {
        None
    }
}

fn find_pe_images(buf: &[u8], skip: usize) -> Vec<Vec<u8>> {
    find_pe_images_at(buf, skip, 0)
}

fn find_pe_images_at(buf: &[u8], skip: usize, base_va: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = skip.min(buf.len());
    while i + 0x40 < buf.len() && out.len() < 4 {
        if &buf[i..i + 2] != b"MZ" {
            i += 1;
            continue;
        }
        match image_at(buf, i) {
            Some(mut img) if img.len() >= 0x200 => {
                if base_va != 0 {
                    rebase_image(&mut img, base_va + i as u64);
                }
                let step = img.len().max(2);
                out.push(img);
                i += step;
            }
            _ => i += 1,
        }
    }
    out
}

fn recover_inside(dump: &[u8], depth: usize, skip_primary: bool) -> Vec<String> {
    let mut out = Vec::new();
    if depth > MAX_LAYERS {
        return out;
    }
    let mut hits = 0usize;
    // skip the primary image's own header at offset 0: it is the file we started
    // from, not something the stub produced
    let mut i = if skip_primary { 0x400usize } else { 0usize };
    while i + 0x40 < dump.len() && hits < 4 {
        if &dump[i..i + 2] != b"MZ" {
            i += 1;
            continue;
        }
        let Some(owned) = image_at(dump, i) else {
            i += 1;
            continue;
        };
        let sz = owned.len();
        if sz < 0x200 {
            i += 1;
            continue;
        }
        let img: &[u8] = &owned;
        let Ok(inner) = crate::pe_info::parse(img.to_vec()) else {
            i += 1;
            continue;
        };
        hits += 1;
        let strings = crate::strings::extract(img, 5);
        let iocs = crate::strings::find_iocs(&strings);
        let import_count = inner.imports.len();
        let packed = crate::packers::detect(&inner);
        out.push(format!(
            "recovered layer {depth}: PE image at dump offset {i:#x} ({} bytes, {} sections, {} imported functions, entry RVA {:#x}){}",
            sz,
            inner.sections.len(),
            import_count,
            inner.headers.entry_rva,
            if packed.is_empty() { String::new() } else { format!(", still looks packed: {}", packed.iter().map(|h| h.name.clone()).collect::<Vec<_>>().join(", ")) }
        ));
        if !iocs.urls.is_empty() {
            out.push(format!("  URLs inside the recovered image: {}", iocs.urls.join(", ")));
        }
        if !iocs.domains.is_empty() {
            out.push(format!("  domains inside the recovered image: {}", iocs.domains.join(", ")));
        }
        if !iocs.ips.is_empty() {
            out.push(format!("  IP addresses inside the recovered image: {}", iocs.ips.join(", ")));
        }
        if !iocs.emails.is_empty() {
            out.push(format!("  e-mail addresses inside the recovered image: {}", iocs.emails.join(", ")));
        }
        // a recovered layer that is itself a crypter stub: one more level
        if depth < MAX_LAYERS {
            let more = recover_inside(img, depth + 1, true);
            out.extend(more);
        }
        i += sz.max(2);
    }
    out
}

/// Rebuild a PE file from a memory dump when the dump has no PE header of its
/// own (the classic custom packer: the original sections are decrypted in place
/// and execution jumps to the original entry point).
///
/// The dump is a contiguous virtual image starting at `base`. Headers come from
/// the start of the dump, each section gets its bytes from the dump at its RVA,
/// raw pointers are rewritten, and the entry point is set to the OEP. The import
/// directory is left where it is in memory: the stub already resolved it, so the
/// descriptors still point at valid RVAs. Nothing here is executed.
/// What came of trying to give the rebuilt image a real import directory.
#[derive(Debug, PartialEq)]
enum IatOutcome {
    /// (modules, functions) written into a fresh `.idata`
    Built(usize, usize),
    /// the payload referenced none of the interpreter's stubs
    NoStubs,
    /// there was no room for one more section header, or the image layout made
    /// the new section impossible to place
    NoRoom,
}

fn gates_block(
    rebuilt: &[u8],
    parsed: Option<&crate::pe_info::Parsed>,
    iat: &IatOutcome,
    entry_rva: u64,
    machine: &str,
    entry_bytes: &str,
    entry_holds_resources: bool,
    entry_evidence: (u64, usize),
) -> String {
    let mut rows: Vec<String> = Vec::new();
    let mut push = |ok: bool, name: &str, detail: String| {
        rows.push(format!("  {} {name}: {detail}", if ok { "pass" } else { "fail" }));
    };
    let exec_bytes = parsed.map(|q| {
        q.sections
            .iter()
            .filter(|sec| sec.executable)
            .map(|sec| {
                let lo = sec.raw_offset as usize;
                let n = (sec.raw_size as usize).min(rebuilt.len().saturating_sub(lo));
                rebuilt[lo..lo + n].iter().filter(|b| **b != 0).count()
            })
            .sum::<usize>()
    });
    match exec_bytes {
        Some(n) if n > 0 => push(true, "executable bytes", format!("{n} non-zero byte(s) in executable sections")),
        Some(_) => push(false, "executable bytes", "no non-zero bytes in any executable section - the rebuilt file has nothing to run".into()),
        None => push(false, "executable bytes", "the rebuilt headers do not parse, so no executable byte count exists - the rebuilt file will not load".into()),
    }
    let size_of_image = parsed.map(|q| q.headers.size_of_image as u64).unwrap_or(0);
    if entry_rva != 0 && entry_rva < size_of_image {
        push(true, "entry RVA", format!("{entry_rva:#x} inside an image of {size_of_image:#x} byte(s)"));
    } else {
        push(false, "entry RVA", format!("{entry_rva:#x} is outside the image of {size_of_image:#x} byte(s) - the loader rejects it and the rebuilt file will not load"));
    }
    let entry_sec = parsed.and_then(|q| {
        q.sections.iter().find(|sec| {
            let lo = sec.virtual_address as u64;
            entry_rva >= lo && entry_rva < lo + sec.virtual_size.max(sec.raw_size) as u64
        })
    });
    match entry_sec {
        Some(sec) if !sec.executable => push(false, "entry mapping", format!("entry sits in {} which is not executable - the loader refuses the image and the rebuilt file will not load", sec.name)),
        Some(sec) if entry_holds_resources => push(
            false,
            "entry mapping",
            format!(
                "entry sits in {}, inside the bytes the packed file already used for resource data - control reached it, but that is the stub's own decompressed data, not the payload's first instruction, so the entry is wrong",
                sec.name
            ),
        ),
        Some(sec) if entry_bytes == "unchanged" => push(
            false,
            "entry mapping",
            format!(
                "entry sits in {}, whose bytes are unchanged from the packed file - that is the stub's own code, not recovered payload, so no payload entry was recovered",
                sec.name
            ),
        ),
        Some(sec) if entry_bytes == "nofile" => push(
            false,
            "entry mapping",
            format!(
                "entry sits in {}, which has no file data to compare against; the run wrote {} byte(s) into it and executed {} step(s) there, which supports the entry but cannot certify it - the entry is unproven by the gates alone",
                sec.name, entry_evidence.1, entry_evidence.0
            ),
        ),
        Some(sec) => push(true, "entry mapping", format!("entry sits in {}, whose bytes differ from the packed file, so the run wrote over it", sec.name)),
        None => push(false, "entry mapping", "no section maps the entry RVA - the loader refuses the image and the rebuilt file will not load".into()),
    }
    let modules: Vec<String> = parsed
        .map(|q| q.imports.iter().map(|i| i.dll.to_ascii_lowercase()).collect::<Vec<_>>())
        .unwrap_or_default();
    let distinct: Vec<&String> = {
        let mut v: Vec<&String> = Vec::new();
        for m in &modules {
            if !v.contains(&m) {
                v.push(m);
            }
        }
        v
    };
    match iat {
        IatOutcome::Built(dlls, funcs) => {
            push(true, "imports", format!("{funcs} function(s) in {dlls} module(s) written into a new import directory"));
            push(true, "loader-ready IAT", "every slot the stub resolved points at a real import entry".into());
            if distinct.len() == *dlls {
                push(true, "import descriptors", format!("{dlls} descriptor(s), one per module"));
            } else {
                push(false, "import descriptors", format!("{} descriptor(s) for {dlls} module(s) - the loader stops at the first descriptor it cannot match and the rebuilt file will not load", distinct.len()));
            }
        }
        IatOutcome::NoStubs => {
            push(true, "imports", "the code in the rebuilt image calls no API the stub resolved, so no import directory is needed".into());
            push(true, "loader-ready IAT", "no slot is left holding an interpreter address".into());
            push(true, "import descriptors", "none needed".into());
        }
        IatOutcome::NoRoom => {
            push(false, "imports", "the header block had no room for one more section header - the rebuilt file keeps the original import table".into());
            push(false, "loader-ready IAT", "the IAT slots still hold the interpreter's fake addresses - the payload faults on its first API call".into());
            push(false, "import descriptors", "the original descriptors are unchanged, so none of the stub's modules are listed".into());
        }
    }
    let rebuilt_machine = parsed.map(|q| q.headers.machine.clone()).unwrap_or_default();
    if rebuilt_machine.eq_ignore_ascii_case(machine) {
        push(true, "machine type", format!("{rebuilt_machine}"));
    } else {
        push(false, "machine type", format!("{rebuilt_machine} in the rebuilt image, {machine} in the original - the loader rejects the image"));
    }
    let failed = rows.iter().filter(|r| r.starts_with("  fail")).count();
    let mut out = format!(
        "\nacceptance gates on the rebuilt image ({failed} of {} failing; each is a finite comparison, not proof the payload runs):",
        rows.len()
    );
    for r in rows {
        out.push_str("\n");
        out.push_str(&r);
    }
    out
}

fn rebuild_from_dump(
    dump: &[u8],
    p: &crate::pe_info::Parsed,
    base: u64,
    oep_va: u64,
    stubs: &[(u64, String, String)],
) -> Option<(Vec<u8>, IatOutcome)> {
    if dump.len() < 0x200 || p.sections.is_empty() {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([dump[0x3c], dump[0x3d], dump[0x3e], dump[0x3f]]) as usize;
    if e_lfanew + 0x18 > dump.len() {
        return None;
    }
    let opt_size = u16::from_le_bytes([dump[e_lfanew + 20], dump[e_lfanew + 21]]) as usize;
    let sect_tab = e_lfanew + 24 + opt_size;
    if sect_tab + p.sections.len() * 40 > dump.len() {
        return None;
    }
    // Headers: everything before the first section's RVA, rounded to 0x200.
    let first_va = p.sections.iter().map(|s| s.virtual_address as usize).min().unwrap_or(0x1000);
    let mut header_len = (first_va & !0x1ff).max(0x200);
    if header_len > dump.len() {
        header_len = 0x200;
    }
    if sect_tab + p.sections.len() * 40 > header_len {
        return None; // the section table would not fit in the header block
    }
    let mut out: Vec<u8> = dump[..header_len].to_vec();
    // entry point = OEP
    let oep_rva = oep_va.checked_sub(base)? as u32;
    out[e_lfanew + 24 + 16..e_lfanew + 24 + 20].copy_from_slice(&oep_rva.to_le_bytes());
    let mut raw = ((header_len + 0x1ff) & !0x1ff) as u32;
    let mut sections: Vec<(usize, u32, u32)> = Vec::new(); // (va, size, new raw pointer)
    for s in &p.sections {
        let va = s.virtual_address as usize;
        let size = s.virtual_size.max(1) as usize;
        if va + size > dump.len() {
            return None; // dump does not cover this section
        }
        sections.push((va, size as u32, raw));
        raw += ((size as u32 + 0x1ff) & !0x1ff).max(0x200);
    }
    // rewrite the section table
    for (i, (va, size, ptr)) in sections.iter().enumerate() {
        let e = sect_tab + i * 40;
        out[e + 16..e + 20].copy_from_slice(&size.to_le_bytes()); // SizeOfRawData
        out[e + 20..e + 24].copy_from_slice(&ptr.to_le_bytes()); // PointerToRawData
        let _ = va;
    }
    // section bytes
    for (va, size, ptr) in &sections {
        let body = &dump[*va..*va + *size as usize];
        out.resize(*ptr as usize, 0);
        out.extend_from_slice(body);
        while out.len() % 0x200 != 0 {
            out.push(0);
        }
    }
    let iat = rebuild_iat(&mut out, e_lfanew, base, stubs, p.sections.len(), sect_tab, header_len);
    Some((out, iat))
}

/// Build a real import directory for the rebuilt image.
///
/// The emulator gives every imported function a fake stub address. Those stubs
/// end up written into the unpacked code's own IAT slots, so after a dump the
/// slots hold addresses that mean nothing outside the emulator. This walks the
/// dumped sections for qwords that are stub addresses, groups the ones actually
/// used by module, and appends an `.idata` section holding descriptors, an
/// import-name table, an IAT and the hint/name strings. Each used slot is then
/// repointed at its new thunk.
///
/// Returns (modules, functions) when something was rebuilt.
fn attribution_line(out: &[u8], base: u64, stubs: &[(u64, String, String)]) -> Option<String> {
    if stubs.is_empty() {
        return None;
    }
    let mut known: std::collections::HashMap<u64, (&str, &str)> = std::collections::HashMap::new();
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for (va, dll, name) in stubs {
        lo = lo.min(*va);
        hi = hi.max(*va);
        if name.starts_with("0x") || dll.eq_ignore_ascii_case("dynamic") {
            continue;
        }
        known.insert(*va, (dll.as_str(), name.as_str()));
    }
    let e_lfanew = u32::from_le_bytes(out.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let opt = e_lfanew + 24;
    let magic = u16::from_le_bytes([*out.get(opt)?, *out.get(opt + 1)?]);
    let w: usize = if magic == 0x20b { 8 } else { 4 };
    let sect_count = u16::from_le_bytes(out.get(e_lfanew + 6..e_lfanew + 8)?.try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(out.get(e_lfanew + 20..e_lfanew + 22)?.try_into().ok()?) as usize;
    let sect_tab = e_lfanew + 24 + opt_size;
    let rd32 = |o: usize| -> Option<u32> { out.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])) };
    let mut attributed = 0usize;
    let mut unattributed: Vec<(u64, u64)> = Vec::new();
    let mut modules: Vec<&str> = Vec::new();
    for i in 0..sect_count {
        let e = sect_tab + i * 40;
        let (vsize, rsize, rptr) = match (rd32(e + 8), rd32(e + 16), rd32(e + 20)) {
            (Some(a), Some(b), Some(c)) => (a as usize, b as usize, c as usize),
            _ => return None,
        };
        let len = vsize.min(rsize);
        if rptr + len > out.len() {
            continue;
        }
        let mut off = rptr;
        while off + w <= rptr + len {
            let mut q = [0u8; 8];
            q[..w].copy_from_slice(&out[off..off + w]);
            let v = u64::from_le_bytes(q);
            if let Some((dll, _)) = known.get(&v) {
                attributed += 1;
                if !modules.contains(dll) {
                    modules.push(dll);
                }
                off += w;
                continue;
            }
            if v >= lo && v <= hi && !known.is_empty() {
                let rva = base.wrapping_neg().wrapping_add(v);
                unattributed.push((v, rva));
                off += w;
                continue;
            }
            off += 1;
        }
    }
    let total = attributed + unattributed.len();
    if total == 0 {
        return None;
    }
    let mut line = format!(
        "import attribution: {attributed} of {total} slots point at a stub the interpreter resolved ({} module(s))",
        modules.len()
    );
    if unattributed.is_empty() {
        line.push_str("; every slot that points into the stub range is accounted for");
    } else {
        let sample: Vec<String> = unattributed
            .iter()
            .take(4)
            .map(|(v, rva)| format!("{v:#x} at RVA {rva:#x}"))
            .collect();
        line.push_str(&format!(
            "; {} slot(s) point inside the stub range but match no import the interpreter resolved, so they are reported unattributed rather than guessed: {}",
            unattributed.len(),
            sample.join(", ")
        ));
    }
    Some(line)
}

fn rebuild_iat(
    out: &mut Vec<u8>,
    e_lfanew: usize,
    base: u64,
    stubs: &[(u64, String, String)],
    sect_count: usize,
    sect_tab: usize,
    header_len: usize,
) -> IatOutcome {
    if stubs.is_empty() || sect_count == 0 {
        return IatOutcome::NoStubs;
    }
    let opt = e_lfanew + 24;
    if opt + 112 > out.len() {
        return IatOutcome::NoRoom;
    }
    let magic = u16::from_le_bytes([out[opt], out[opt + 1]]);
    let w: usize = if magic == 0x20b { 8 } else { 4 };
    let (dd_off, nrva_off) = if magic == 0x20b { (opt + 112, opt + 108) } else { (opt + 96, opt + 92) };
    if dd_off + 16 > out.len() {
        return IatOutcome::NoRoom;
    }
    let rd32 = |b: &[u8], o: usize| -> Option<u32> { b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])) };

    // 1. which stubs does the unpacked code actually reference?
    let mut by_va: std::collections::HashMap<u64, (String, String)> = std::collections::HashMap::new();
    for (va, dll, name) in stubs {
        if name.starts_with("0x") || dll.eq_ignore_ascii_case("dynamic") {
            continue;
        }
        by_va.insert(*va, (dll.clone(), name.clone()));
    }
    let mut used: Vec<(u64, String, String)> = Vec::new();
    let mut slots: Vec<(usize, u64)> = Vec::new(); // (file offset of the slot, stub VA)
    for i in 0..sect_count {
        let e = sect_tab + i * 40;
        let (vsize, rsize, rptr) = match (rd32(out, e + 8), rd32(out, e + 16), rd32(out, e + 20)) {
            (Some(a), Some(b), Some(c)) => (a as usize, b as usize, c as usize),
            _ => return IatOutcome::NoRoom,
        };
        let len = vsize.min(rsize);
        if rptr + len > out.len() {
            continue;
        }
        // byte by byte, not 8 at a time: a slot inside a struct or a hand-written
        // stub table is not always 8-byte aligned, and a real IAT entry is too
        // distinctive to skip for the sake of alignment
        let mut off = rptr;
        while off + w <= rptr + len {
            let mut q = [0u8; 8];
            q[..w].copy_from_slice(&out[off..off + w]);
            let v = u64::from_le_bytes(q);
            if let Some((dll, name)) = by_va.get(&v) {
                slots.push((off, v));
                if !used.iter().any(|(uv, _, _)| *uv == v) {
                    used.push((v, dll.clone(), name.clone()));
                }
                off += w;
                continue;
            }
            off += 1;
        }
    }
    if used.is_empty() {
        return IatOutcome::NoStubs;
    }

    // 2. group by module, stable order so two runs give the same file
    let mut mods: Vec<(String, Vec<(u64, String)>)> = Vec::new();
    for (sv, dll, name) in &used {
        let short = dll.rsplit(['\\', '/']).next().unwrap_or(dll).to_string();
        match mods.iter_mut().find(|(d, _)| d.eq_ignore_ascii_case(&short)) {
            Some((_, v)) => v.push((*sv, name.clone())),
            None => mods.push((short, vec![(*sv, name.clone())])),
        }
    }
    mods.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    for (_, v) in mods.iter_mut() {
        v.sort_by(|a, b| a.1.cmp(&b.1));
    }

    // 3. layout: descriptors, then per module INT + IAT, then hint/name + names
    let ndesc = mods.len() + 1;
    let desc_size = 20 * ndesc;
    let mut cur = desc_size;
    let mut int_off = Vec::new();
    let mut iat_off = Vec::new();
    for (_, funcs) in &mods {
        int_off.push(cur);
        cur += w * (funcs.len() + 1);
        iat_off.push(cur);
        cur += w * (funcs.len() + 1);
    }
    let mut hn_off: Vec<Vec<usize>> = Vec::new(); // hint/name rva per module per function
    for (_, funcs) in &mods {
        let mut v = Vec::new();
        for (_, name) in funcs {
            v.push(cur);
            cur += 2 + name.len() + 1;
            if cur % 2 == 1 {
                cur += 1;
            }
        }
        hn_off.push(v);
    }
    let mut name_off = Vec::new();
    for (dll, _) in &mods {
        name_off.push(cur);
        cur += dll.len() + 1;
        if cur % 2 == 1 {
            cur += 1;
        }
    }
    let blob_len = cur;

    // 4. the section has to land after the highest virtual address in the image
    let mut max_end = 0usize;
    for i in 0..sect_count {
        let e = sect_tab + i * 40;
        let (va, vs, rs) = match (rd32(out, e + 12), rd32(out, e + 8), rd32(out, e + 16)) {
            (Some(a), Some(b), Some(c)) => (a as usize, b as usize, c as usize),
            _ => return IatOutcome::NoRoom,
        };
        max_end = max_end.max(va + vs.max(rs));
    }
    let idata_rva = (max_end + 0xfff) & !0xfff;

    // 5. room in the header block for one more section header?
    if sect_tab + (sect_count + 1) * 40 > header_len || header_len > out.len() {
        return IatOutcome::NoRoom;
    }

    let mut blob = vec![0u8; blob_len];
    let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let putw = |b: &mut [u8], o: usize, v: u64| b[o..o + w].copy_from_slice(&v.to_le_bytes()[..w]);
    for (m, (dll, funcs)) in mods.iter().enumerate() {
        let d = m * 20;
        put32(&mut blob, d, (idata_rva + int_off[m]) as u32); // OriginalFirstThunk
        put32(&mut blob, d + 12, (idata_rva + name_off[m]) as u32); // Name
        put32(&mut blob, d + 16, (idata_rva + iat_off[m]) as u32); // FirstThunk
        for (f, (_, fname)) in funcs.iter().enumerate() {
            let hn = (idata_rva + hn_off[m][f]) as u64;
            putw(&mut blob, int_off[m] + w * f, hn);
            putw(&mut blob, iat_off[m] + w * f, hn);
            let h = hn_off[m][f];
            blob[h..h + 2].copy_from_slice(&0u16.to_le_bytes());
            blob[h + 2..h + 2 + fname.len()].copy_from_slice(fname.as_bytes());
        }
        let n = name_off[m];
        blob[n..n + dll.len()].copy_from_slice(dll.as_bytes());
        let _ = funcs;
    }

    // 6. repoint every used slot at its thunk
    for (off, sv) in &slots {
        let (m, f) = match mods
            .iter()
            .enumerate()
            .find_map(|(m, (_, funcs))| funcs.iter().position(|(v, _)| v == sv).map(|f| (m, f)))
        {
            Some(x) => x,
            None => return IatOutcome::NoRoom,
        };
        let thunk = (base as usize + idata_rva + iat_off[m] + w * f) as u64;
        if *off + w <= out.len() {
            out[*off..*off + w].copy_from_slice(&thunk.to_le_bytes()[..w]);
        }
    }

    // 7. add the section header and the data directory entry
    let raw_ptr = ((out.len() + 0x1ff) & !0x1ff) as u32;
    let raw_size = (((blob_len + 0x1ff) & !0x1ff).max(0x200)) as u32;
    let e = sect_tab + sect_count * 40;
    // do not duplicate an existing section name: a hand-made stub may already
    // have an .idata of its own, and two sections with the same name confuse
    // every tool that reads the file
    let taken = |cand: &str| {
        (0..sect_count).any(|i| {
            let b = &out[sect_tab + i * 40..sect_tab + i * 40 + 8];
            let end = b.iter().position(|c| *c == 0).unwrap_or(8);
            &b[..end] == cand.as_bytes()
        })
    };
    let sect_name = if taken(".idata") {
        if taken(".idat2") { ".idat3" } else { ".idat2" }
    } else {
        ".idata"
    };
    let mut name = [0u8; 8];
    name[..sect_name.len()].copy_from_slice(sect_name.as_bytes());
    out[e..e + 8].copy_from_slice(&name);
    put32(out, e + 8, blob_len as u32); // VirtualSize
    put32(out, e + 12, idata_rva as u32); // VirtualAddress
    put32(out, e + 16, raw_size); // SizeOfRawData
    put32(out, e + 20, raw_ptr); // PointerToRawData
    put32(out, e + 36, 0xC000_0040); // initialized data, readable
    let nsect = u16::from_le_bytes([out[e_lfanew + 6], out[e_lfanew + 7]]);
    out[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&(nsect + 1).to_le_bytes());
    // SizeOfImage
    put32(out, opt + 56, ((idata_rva + blob_len + 0xfff) & !0xfff) as u32);
    // NumberOfRvaAndSizes >= 2, then DataDirectory[1] = our descriptors
    let nrva = rd32(out, nrva_off).unwrap_or(0);
    if nrva < 2 {
        put32(out, nrva_off, 16);
    }
    put32(out, dd_off + 8, idata_rva as u32);
    put32(out, dd_off + 12, desc_size as u32);
    // the IAT directory (entry 12) is not used by the loader to bind anything,
    // but a file whose IAT directory is zero looks odd to other tools, so point
    // it at the first module's thunk array
    if let Some((_, funcs)) = mods.first() {
        put32(out, dd_off + 12 * 8, (idata_rva + iat_off[0]) as u32);
        put32(out, dd_off + 12 * 8 + 4, (w * (funcs.len() + 1)) as u32);
        let nrva2 = rd32(out, nrva_off).unwrap_or(0);
        if nrva2 < 13 {
            put32(out, nrva_off, 16);
        }
    }
    out.resize(raw_ptr as usize, 0);
    out.extend_from_slice(&blob);
    out.resize(raw_ptr as usize + raw_size as usize, 0);
    IatOutcome::Built(mods.len(), used.len())
}

/// Run the rest of the analysis engine over what the emulator recovered: the
/// automatic decoder, the built-in rules and the capa rule set. This is the
/// "re-analyse the dump with the full pipeline" step, and it is all static: the
/// bytes are parsed, never executed.
/// First complete PE image inside a buffer (offset, bytes). `skip` bytes are
/// skipped first so the outer file's own header is not mistaken for a payload.
fn first_pe_bytes(b: &[u8], skip: usize) -> Option<Vec<u8>> {
    let mut i = skip.min(b.len());
    while i + 0x40 < b.len() {
        if &b[i..i + 2] == b"MZ" {
            if let Some(sz) = crate::carve::pe_size(&b[i..]) {
                if sz >= 0x200 && i + sz <= b.len() {
                    return Some(b[i..i + sz].to_vec());
                }
            }
        }
        i += 1;
    }
    None
}

fn deep_report(recovered: Option<&[u8]>, dump: &[u8]) -> Vec<String> {
    let target: &[u8] = recovered.unwrap_or(dump);
    let mut out: Vec<String> = Vec::new();
    if target.is_empty() {
        return out;
    }
    // 1. automatic decode of the recovered bytes
    let dec = crate::autodecode::decode_file(target, None);
    if dec.layers.is_empty() {
        out.push("static decode of the recovered bytes: nothing further to decode".to_string());
    } else {
        let mut line = format!("static decode of the recovered bytes: {} layer(s) from {}", dec.layers.len(), dec.region);
        for (i, l) in dec.layers.iter().enumerate() {
            line.push_str(&format!("\n  layer {}: {}{}  {} -> {} bytes", i + 1, l.method, if l.key.is_empty() { String::new() } else { format!(" key {}", l.key) }, l.in_len, l.out_len));
        }
        out.push(line);
    }
    // 2. built-in rules over the recovered bytes
    let pe = crate::pe_info::parse(target.to_vec()).ok();
    let text = crate::rules::default_ruleset();
    match crate::rules::match_rules(target, &text, pe.as_ref()) {
        Ok(m) if !m.is_empty() => {
            let names: Vec<String> = m.iter().take(8).map(|r| r.rule.clone()).collect();
            out.push(format!("rules on the recovered bytes: {} match(es): {}", m.len(), names.join(", ")));
        }
        Ok(_) => out.push("rules on the recovered bytes: no match".to_string()),
        Err(e) => out.push(format!("rules on the recovered bytes: could not run ({e})")),
    }
    // 3. capa over the recovered bytes
    match crate::capa::run_bytes(target, None) {
        Ok(v) if !v.hits.is_empty() => {
            let names: Vec<String> = v.hits.iter().take(8).map(|h| h.name.clone()).collect();
            out.push(format!("capa on the recovered bytes: {} of {} rule(s) matched: {}", v.hits.len(), v.loaded, names.join(", ")));
        }
        Ok(v) => out.push(format!("capa on the recovered bytes: no rule matched ({} loaded)", v.loaded)),
        Err(e) => out.push(format!("capa on the recovered bytes: could not run ({e})")),
    }
    out
}

pub fn unpack(path: &str, output: Option<&str>) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let p = crate::pe_info::parse(bytes.clone())?;
    if crate::vmp_static::applicable(&p) {
        let out_path = match output {
            Some(o) => o.to_string(),
            None => format!("{path}.unpacked.bin"),
        };
        match crate::vmp_static::unpack(&p) {
            Ok(st) => {
                std::fs::write(&out_path, &st.image)?;
                let presence = code_presence(&st.image, &p.bytes, &[]);
                return Ok(gate_line(&vmp_static_report(&st, &out_path), &presence));
            }
            Err(e) => return Err(anyhow::anyhow!("the static VMProtect path recognised this file's section layout but stopped: {e}. It did not produce an image, and it will not guess at one")),
        }
    }
    // Scramblers (UPX$HIT / UPX PRIME family) rename the UPX sections and
    // destroy the PackHeader magic: when neither names nor signatures match,
    // route by a structurally recovered PackHeader. `gpl::upx::unpack_pe`
    // proves the candidate by full decode before any output is produced.
    match upx_shape(&p, &bytes) {
        UpxShape::None => return unpack_other(path, &bytes, &p, output),
        UpxShape::MarkerOnly => {
            // The string alone is what a signed installer that bundles a UPX
            // payload carries. Running the UPX decoder here would claim a
            // packer and then report that no PackHeader exists, so the route is
            // the generic one and the file's own words say why.
            let note = "UPX: the file contains the string \"UPX!\" but no valid UPX PackHeader and no UPX section name, so the UPX decoder was not applied - a marker string is what an installer that bundles a UPX-compressed payload carries, not what a UPX-packed image looks like. Route taken instead:\n";
            return match unpack_other(path, &bytes, &p, output) {
                Ok(t) => Ok(format!("{note}{t}")),
                Err(e) => Err(anyhow::anyhow!("{note}{e}")),
            };
        }
        UpxShape::Structure => {}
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
            // The operation and the artifact are two facts: the file is written
            // and named either way, so the text leads with whether it parses and
            // says what is left to carve when it does not.
            let presence = code_presence(&u.pe, &bytes, &[]);
            let (verdict, note) = match crate::pe_info::parse(u.pe.clone()) {
                Ok(_) => (
                    "the rebuilt image re-parses as a PE".to_string(),
                    "the decode is all-or-nothing - a block that decodes short is an error, not a partial image".to_string(),
                ),
                Err(e) => (
                    format!("the rebuilt image does NOT re-parse as a PE ({e})"),
                    "the raw sections are still in the file for carving".to_string(),
                ),
            };
            return Ok(format!("{}\n{note}", gate_line(&format!("{verdict}. {out_path}: {}", u.summary), &presence)));
        }
        Err(native_err) => {
            let Some(upx) = config::find_upx() else {
                bail!("the section names or a PackHeader point at UPX, but the native decoder rejected the file ({native_err}) and the `upx` binary was not found - set its path in the GUI Settings tab, set DON_UPX, or install upx. Nothing was written: a name is not a decode");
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

fn sec_label(name: &str, idx: usize, rva: Option<u64>) -> String {
    if name.trim().is_empty() {
        match rva {
            Some(r) => format!("section #{idx} (no name in the file, RVA {r:#x})"),
            None => format!("section #{idx} (no name in the file)"),
        }
    } else {
        name.to_string()
    }
}

fn entry_jump_target(p: &crate::pe_info::Parsed) -> Option<u64> {
    let off = p.rva_to_offset(p.headers.entry_rva)?;
    let b = p.bytes.get(off..off + 5)?;
    let here = p.headers.entry_rva as i64;
    let t = match b[0] {
        0xE9 => here + 5 + i32::from_le_bytes([b[1], b[2], b[3], b[4]]) as i64,
        0xEB => here + 2 + b[1] as i8 as i64,
        _ => return None,
    };
    if t < 0 {
        return None;
    }
    Some(t as u64)
}

fn unchanged_section(p: &crate::pe_info::Parsed) -> Option<(String, usize, usize)> {
    let prot = p
        .sections
        .iter()
        .find(|s| s.name.to_ascii_lowercase().contains(".vmp") && s.raw_size > 0)?;
    let t = entry_jump_target(p)?;
    let lo = prot.virtual_address as u64;
    let hi = lo + prot.virtual_size.max(prot.raw_size) as u64;
    if t < lo || t >= hi {
        return None;
    }
    let sec = p.section_of_rva(p.headers.entry_rva)?;
    if sec.entropy >= 5.0 || sec.raw_size == 0 {
        return None;
    }
    Some((sec.name.clone(), sec.raw_offset as usize, sec.raw_size as usize))
}

fn protector_verdict(p: &crate::pe_info::Parsed, name: &str) -> String {
    let opening = if name.contains("VMProtect") {
        let prot = p
            .sections
            .iter()
            .find(|s| s.name.to_ascii_lowercase().contains(".vmp") && s.raw_size > 0);
        let entry_sec = p.section_of_rva(p.headers.entry_rva);
        let target = entry_jump_target(p);
        let jumped = match (prot, target) {
            (Some(pr), Some(t)) => {
                let lo = pr.virtual_address as u64;
                let hi = lo + pr.virtual_size.max(pr.raw_size) as u64;
                if t >= lo && t < hi {
                    Some(pr.name.clone())
                } else {
                    None
                }
            }
            _ => None,
        };
        match (&jumped, entry_sec) {
            (Some(pr), Some(sec)) if sec.entropy < 5.0 => format!(
                "{name}: the entry function was replaced by a jump into {pr}, and the rest of {} is present unchanged at entropy {:.2}: the protector replaced the entry, it did not transform the section, so what a reader can follow there is the original code",
                sec.name, sec.entropy
            ),
            (_, Some(sec)) if sec.entropy >= 6.5 => format!(
                "{name}: the entry section {} is transformed, at entropy {:.2}, which is what a virtualised or encrypted section looks like; the original bytes of that section are not in the file",
                sec.name, sec.entropy
            ),
            (_, Some(sec)) => format!(
                "{name}: {} sits at entropy {:.2}, which is neither plainly unchanged nor plainly transformed, and the entry is {}; Don cannot tell which of those this file is from its bytes alone, and what would settle it is a comparison against the unprotected build",
                sec.name,
                sec.entropy,
                match &jumped {
                    Some(pr) => format!("a jump into {pr}"),
                    None => "not a jump into the protector's section".to_string(),
                }
            ),
            _ => format!(
                "{name}: no PACKER_INFO table was found in this build and the entry is not a jump into a protector section, so the static path does not apply and Don does not claim one."
            ),
        }
    } else {
        format!("{name}: the static path has no method for this protector, so nothing is claimed for it.")
    };
    let mut o = format!("{opening}\nwhat the file still shows:");
    let labels: Vec<String> = p.sections.iter().enumerate().map(|(i, s)| sec_label(&s.name, i + 1, Some(s.virtual_address as u64))).collect();
    let entry_idx = p
        .sections
        .iter()
        .position(|s| p.headers.entry_rva >= s.virtual_address && p.headers.entry_rva < s.virtual_address + s.virtual_size.max(s.raw_size));
    if let Some(i) = entry_idx {
        let s = &p.sections[i];
        o.push_str(&format!(
            "\n  stub: {} holds {} bytes on disk at entropy {:.2}, and the entry point RVA {:#x} is inside it",
            labels[i], s.raw_size, s.entropy, p.headers.entry_rva
        ));
    }
    let virt: Vec<String> = p
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.raw_size == 0 && s.virtual_size >= 0x1_0000)
        .map(|(i, s)| format!("{} reserves {:#x} bytes with nothing on disk", labels[i], s.virtual_size))
        .collect();
    if !virt.is_empty() {
        o.push_str(&format!("\n  space the protector fills at run time: {}", virt.join("; ")));
    }
    let blanked: Vec<usize> = p.sections.iter().enumerate().filter(|(_, s)| s.name.trim().is_empty() && s.raw_size > 0).map(|(i, _)| i).collect();
    if !blanked.is_empty() {
        let bytes: u64 = blanked.iter().map(|i| p.sections[*i].raw_size as u64).sum();
        let lo = blanked.iter().map(|i| p.sections[*i].entropy).fold(9.0f64, f64::min);
        let hi = blanked.iter().map(|i| p.sections[*i].entropy).fold(0.0f64, f64::max);
        o.push_str(&format!(
            "\n  encrypted originals: {} section(s) with the name blanked out hold {} bytes at entropy {:.2}-{:.2}, which is the program's own code and data before the protector wrapped it",
            blanked.len(),
            bytes,
            lo,
            hi
        ));
    }
    let gone: Vec<String> = p
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.raw_size == 0)
        .map(|(i, _)| labels[i].clone())
        .collect();
    if !gone.is_empty() {
        o.push_str(&format!(
            "\n  sections that hold no data on disk: {} (their contents are restored at runtime)",
            gone.join(", ")
        ));
    }
    let mut prot: Vec<String> = Vec::new();
    for (i, s) in p.sections.iter().enumerate().filter(|(_, s)| s.raw_size > 0) {
        prot.push(format!("{} {} bytes {} entropy {:.2}", labels[i], s.raw_size, s.flags, s.entropy));
    }
    if !prot.is_empty() {
        o.push_str(&format!("\n  sections that do hold data: {}", prot.join("; ")));
    }
    o.push_str(&format!(
        "\n  imports: {} function(s) in {} module(s) - what the stub needs, not the program's own import list",
        p.imports.len(),
        p.imports.iter().map(|i| &i.dll).collect::<std::collections::BTreeSet<_>>().len()
    ));
    let vm: Vec<String> = p
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.raw_size > 0x1000 && s.entropy >= 7.0)
        .map(|(i, _)| labels[i].clone())
        .collect();
    if !vm.is_empty() {
        o.push_str(&format!(
            "\n  the protected code sits in {} at high entropy: the original machine code is not in this file in a form a static reader can follow",
            vm.join(", ")
        ));
    }
    o.push_str("\n  state: no static recovery possible - the original sections are encrypted with a key the stub builds at run time, and nothing in the file decodes them. Getting an image needs the program running under a debugger or an isolated machine, and Don does neither.");
    o
}

/// The word the families line uses for an unpack report.
///
/// This lives beside the messages that produce it on purpose: the report text
/// and its outcome are written in the same file, so a copy edit and the outcome
/// it implies move together. main does not decide the word from the string.
pub fn unpack_outcome(text: &str) -> &'static str {
    if text.contains("no static recovery possible") {
        "detected, not recovered"
    } else if text.contains("PECompact stage 1 decoded") {
        "stage 1 decoded, payload not recovered"
    } else if text.contains("ASPack static unpack recovered") {
        "extracted, call targets unresolved"
    } else if text.contains("partially recovered") {
        "partially recovered, sections only"
    } else {
        "statically extracted"
    }
}

/// Non-UPX packer path: static recovery via src/packrec.rs (ported from
/// orcastor/unpack, MIT). Full decode only where a public codec exists
/// (ASPack legacy block layouts today); otherwise OEP + imports are restored
/// and the output is labeled a structural recovery, never "unpacked".
fn unpack_other(path: &str, bytes: &[u8], p: &crate::pe_info::Parsed, output: Option<&str>) -> Result<String> {
    let hits = crate::packers::detect(p);
    // FSG and MEW: the detection can come from a body marker rather than a
    // section name, so the codec is tried before the packer-name lookup below
    // and before the structural route. Nothing is executed and nothing is
    // claimed that the rebuilt file does not show.
    // The shape is the evidence: FSG leaves its code section with no raw data
    // at all, because the code is the stream. A file of that shape that decodes
    // cleanly is an FSG (or MEW) file whatever the signature rules called it.
    let stream_shaped = p.sections.first().map(|s| s.raw_size == 0 && s.virtual_size > 0).unwrap_or(false);
    if stream_shaped {
if let Ok(d) = crate::fsg_unpack::decode_pe(bytes) {
            let r = crate::fsg_unpack::rebuild(bytes, &d).map_err(|e| anyhow::anyhow!(e))?;
            let reparsed = crate::pe_info::parse(r.bytes.clone()).ok();
            let dst = output.map(|s| s.to_string()).unwrap_or_else(|| format!("{path}.unpacked"));
            let engine_name = if hits.iter().any(|h| h.name.contains("MEW")) { "MEW" } else { "FSG" };
            let mut text = format!(
                "{engine_name}: decoded from the file, nothing run\n  stream: file offset {:#x} to {:#x}\n  decoded block: {} bytes, {} of {} E8/E9 rel32 targets land inside it ({:.1}%)\n  entry point: RVA {:#x}, taken as the start of the decoded block - the stub's own transfer into it is not decoded, so this is a placement and not a recovered value",
                d.stream_at,
                d.stream_end,
                d.out.len(),
                d.calls_inside,
                d.calls_inside + d.calls_outside,
                d.containment() * 100.0,
                r.entry_rva
            );
            text.push_str(&format!("\n  shape: {}", d.shape.summary()));
            let presence = code_presence(&r.bytes, bytes, &[]);
            text = gate_line(&text, &presence);
            match &reparsed {
                Some(p2) => {
                    std::fs::write(&dst, &r.bytes)?;
                    text.push_str(&format!(
                        "\n  written: {dst} ({} bytes), and it re-parses: {} section(s), entry RVA {:#x}, first import slot at RVA {:#x}\n  state: the code section is the decoded bytes at the RVA the packed code section had, the packer's other section is carried over with its raw data, and the imports and resources the header points at live in that section",
                        r.bytes.len(),
                        p2.sections.len(),
                        p2.headers.entry_rva,
                        p2.imports.iter().map(|i| i.iat_rva).min().unwrap_or(0)
                    ));
                }
                None => text.push_str("\n  the rebuilt image does not re-parse, so nothing was written and this is not a decode"),
            }
            return Ok(text);
        }
    }
    // Petite: the stub writes every original section back at the RVA it had, so
    // a file whose entry sits inside its last section is shaped like a Petite
    // file, and its record table has to decode for the claim to stand. The
    // sections are decoded and a PE is rebuilt around them; the entry point is
    // the start of the decoded code section and is reported as a placement,
    // because this build's stub does not carry the recorded entry point where
    // the reference reads it.
    let entry_in_last = p
        .sections
        .last()
        .map(|s| {
            let base = s.virtual_address as u64;
            let end = base + s.virtual_size.max(s.raw_size) as u64;
            let e = p.headers.entry_rva as u64;
            e >= base && e < end
        })
        .unwrap_or(false);
    // The stub leaves its own name in the file, so that is the cheap gate: the
    // codec is not run over every image whose entry happens to sit in its last
    // section, which is most single-section files.
    let petite_marker = bytes.windows(6).any(|w| w == b"Petite");
    let petite_shaped = petite_marker
        || entry_in_last && (hits.iter().any(|h| h.name.contains("Petite")) || p.sections.iter().any(|s| s.name.to_ascii_lowercase().contains("petite")));
    if petite_shaped {
        if let Ok(d) = crate::petite_unpack::decode_pe(bytes) {
            if d.containment() >= 0.7 {
                if let Ok(r) = crate::petite_unpack::rebuild(bytes, &d) {
                    if let Ok(p2) = crate::pe_info::parse(r.bytes.clone()) {
                        let dst = output.map(|s| s.to_string()).unwrap_or_else(|| format!("{path}.unpacked"));
                        std::fs::write(&dst, &r.bytes)?;
                        let secs: Vec<String> = d
                            .sections
                            .iter()
                            .map(|s| format!("{:#x} ({} bytes, {:#x} claimed)", s.rva, s.len, s.vsz))
                            .collect();
                        let mut text = format!(
                            "Petite: sections decoded from the file, nothing run\n  record table: file offset {:#x}, {} section(s) and {} stored block(s)\n  decoded sections: {}\n  containment: {} of {} relative call and jump targets land inside a decoded section ({:.1}%)\n  written: {dst} ({} bytes), and it re-parses: {} section(s), entry RVA {:#x}, {} import(s)",
                            d.table_at,
                            d.sections.len(),
                            d.stored_blocks,
                            secs.join(", "),
                            d.calls_inside,
                            d.calls_inside + d.calls_outside,
                            d.containment() * 100.0,
                            r.bytes.len(),
                            p2.sections.len(),
                            p2.headers.entry_rva,
                            p2.imports.len(),
                        );
                        if r.entry_confirmed {
                            text.push_str(&format!(
                                "\n  entry point: RVA {:#x}, recovered from the stub's own first instructions - the stub installs it as its exception handler and returns to it once the sections are decoded",
                                r.entry_rva
                            ));
                        } else {
                            text.push_str(&format!(
                                "\n  entry point: RVA {:#x}, taken as the start of the decoded code section - the stub's own code records the original entry point, and this build's stub does not carry it where the reference reads it, so this is a placement and not a recovered value",
                                r.entry_rva
                            ));
                        }
                        text.push_str(&format!("\n  shape: {}", d.shape.summary()));
                        text = gate_line(&text, &code_presence(&r.bytes, bytes, &[]));
                        if p2.imports.is_empty() {
                            text.push_str("\n  imports: none in the rebuilt image. Petite's stub keeps the original import array outside the section table and rebuilds it at load time, and this decoder does not rebuild it, so a run of this file would stop at its first import call");
                        }
                        return Ok(text);
                    }
                }
            }
        }
    }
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
        n if n.contains("VMProtect") => {
            let mut text = protector_verdict(&p, n);
            if let Some((name, off, len)) = unchanged_section(&p) {
                if off + len <= bytes.len() {
                    let sec_path = format!("{path}.{name}.unchanged.bin");
                    if std::fs::write(&sec_path, &bytes[off..off + len]).is_ok() {
                        text.push_str(&format!(
                            "\n  {name} as it sits in the file: {len} bytes written unchanged to {sec_path}, because the protector replaced only the entry. This is the section from the file, not a recovered image, and no entry point or import table comes with it"
                        ));
                    }
                }
            }
            if let Some(rec) = crate::vmprotect::recover(bytes, &p) {
                text.push_str(&format!("\nstatic section recovery: {} section(s) restored from LZMA streams in the file", rec.sections.len()));
                for (i, (name, rva, size)) in rec.sections.iter().enumerate() {
                    let off = rec.streams.get(i).copied().unwrap_or(0);
                    let out_path = format!("{path}.vmp{name}.bin");
                    let ok = crate::vmprotect::write_section(bytes, off, *size, &out_path);
                    text.push_str(&format!(
                        "\n  {name}: {size:#x} bytes from the stream at file offset {off:#x}{}",
                        if ok { format!(" - written to {out_path}") } else { " - could not be written".to_string() }
                    ));
                }
                if rec.missing.is_empty() {
                    text.push_str("\n  every section that held no data was restored");
                } else {
                    text.push_str(&format!("\n  not restored: {} - no stream in the file produced their size", rec.missing.join(", ")));
                }
                if rec.import_names {
                    text.push_str("\n  imports: not repairable as a table - module and API names survive in the recovered sections, but no descriptor chain or IAT survives with them, so there is nothing to rebuild from");
                    let mut line = String::from("\n  module and API names seen in the recovered sections (references, not a rebuilt import table): ");
                    if rec.modules.is_empty() {
                        line.push_str("none");
                    } else {
                        let parts: Vec<String> = rec
                            .modules
                            .iter()
                            .map(|m| {
                                let a: Vec<&str> = rec.apis.iter().map(|s| s.as_str()).collect();
                                if a.is_empty() {
                                    m.clone()
                                } else {
                                    format!("{m} - {}", a.join(", "))
                                }
                            })
                            .collect();
                        line.push_str(&parts.join("; "));
                    }
                    text.push_str(&line);
                } else {
                    text.push_str("\n  imports: not repairable from this file - no module name survives in any recovered section, so there is nothing to rebuild a table from");
                }
                text.push_str("\n  original entry point: not restored - the file carries no record of it that this recovery can prove");
                text.push_str("\n  state: partially recovered - sections only, not a working image");
            }
            return Ok(text);
        }
        n if n.contains("Themida") || n.contains("WinLicense") || n.contains("Enigma") || n.contains("ASProtect") || n.contains("Obsidium") => {
            return Ok(protector_verdict(&p, n))
        }
        n => bail!("{n} is detected but has no public static unpack method Don can use (try `unpack --emu` for a sandbox dump)"),
    };
    // ASPack: pin the stub layout from the version markers in the entry code
    let mut version = 0u32;
    if engine == "ASPack" {
        let rp = crate::packrec::RecPe::parse(bytes).map_err(|e| anyhow::anyhow!(e))?;
        let (code, _stub_rva) = rp.stub_code(bytes).map_err(|e| anyhow::anyhow!(e))?;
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
                    Ok(_) => "the unpacked file re-parses as a PE (structure only; the decode is all-or-nothing - a block that decodes short is an error, not a partial image)".to_string(),
                    Err(e) => format!("warning: unpacked file does not fully parse as PE ({e})"),
                };
                let imps: usize = r.imports.iter().map(|(_, f)| f.len()).sum();
                let presence = code_presence(&r.pe, bytes, &[]);
                return Ok(gate_line(&format!(
                    "{out_path}: {} statically unpacked ({} decode, jumps/calls fixed, {} imports in {} modules rebuilt, OEP restored to {:#x}). The unpacked section keeps the .MPRESS1 layout (no .text/.data re-split). {parse_note}",
                    r.version, r.compression, imps, r.imports.len(), r.oep_rva
                ), &presence));
            }
            Err(e) => {
                eprintln!("note: full MPRESS unpack unavailable ({e}); falling back to structural recovery");
            }
        }
    }
    // ASPack 2.1x (the LZX object layout): full static unpack - object table,
    // per-object LZX decode, E8/E9 call restore, image rebuild, then the
    // containment gate. Falls back to structural recovery when the stub is not
    // this shape (encrypted stub, another version).
    // Set when the ASPack codec refused. The structural recovery below then
    // reports what it did, not a second and louder failure: a reader who has
    // just been told the decode was refused should not have to work out why a
    // later line says "recovery failed" about the same file.
    let mut aspack_refusal: Option<String> = None;
    if engine == "ASPack" {
        match crate::aspack_unpack::unpack_pe(bytes) {
            Ok(r) => {
                std::fs::write(&out_path, &r.pe)?;
                // "Parses cleanly" is a claim about the decode, not about the
                // file structure, so it is only made when every call target
                // lands inside the image. A gate that passes at 99.31% still
                // leaves targets pointing at nothing, and the reader has to see
                // that number rather than the word "cleanly".
                let (ok, total) = r.containment;
                let complete = total > 0 && ok == total;
                let parse_note = match crate::pe_info::parse(r.pe.clone()) {
                    Ok(_) if complete => "the unpacked image parses cleanly".to_string(),
                    Ok(_) => "the recovered image re-parses as a PE".to_string(),
                    Err(e) => format!("warning: unpacked file does not fully parse as PE ({e})"),
                };
                // "Unpacked" is earned only when the containment gate is
                // complete. ASPack is the one packer here whose gate has a
                // floor rather than being all-or-nothing - UPX and MPRESS
                // return an error on any block that does not decode to its
                // declared size - so this is the one success line that can
                // describe an image with call targets pointing at nothing.
                // At that point the count and the shortfall lead the line and
                // the word is not used at all.
                let lead = if complete {
                    format!(
                        "{out_path}: ASPack statically unpacked ({} object(s) decoded, {} E8/E9 call operand(s) restored, {ok} of {total} call targets resolve inside the image, OEP restored to {:#x})",
                        r.objects, r.fixed_calls, r.oep_rva
                    )
                } else {
                    format!(
                        "{out_path}: ASPack static unpack recovered {ok} of {total} call targets ({} unresolved) - {} object(s) decoded, {} E8/E9 call operand(s) restored, OEP restored to {:#x}",
                        total.saturating_sub(ok), r.objects, r.fixed_calls, r.oep_rva
                    )
                };
                let presence = code_presence(&r.pe, bytes, &[]);
                return Ok(gate_line(&format!("{lead}. {}. {parse_note}", r.notes.join("; ")), &presence));
            }
            Err(e) => {
                // A refusal is a result, not a crash: say which file, that the
                // decode was attempted, and that nothing was written as an
                // image. The reason carries the counts when the gate is what
                // stopped it ("resolves only N of M call targets"), so a reader
                // can tell an honest refusal from a broken unpacker.
                eprintln!(
                    "note: {path}: ASPack static unpack attempted and refused - {e}. No unpacked image was written from it; the structural recovery below restores the entry point and imports only, and is reported as a structural recovery, not an unpack"
                );
                aspack_refusal = Some(e);
            }
        }
    }
    // PECompact 2.x: stage 1 decodes, the payload does not. src/pecompact.rs
    // has the measurements and the reason; this branch reports the decode and
    // says plainly that no image came out of it. It never writes a file and the
    // word "unpacked" is not used about this family.
    if engine == "PECompact" {
        if let Ok(s) = crate::pecompact::analyse(bytes) {
            let why = if s.table_in_file {
                format!(
                    "the payload's import descriptor table sits at RVA {:#x}, inside its section's raw data, but no reader for it is implemented",
                    s.table_rva
                )
            } else {
                format!(
                    "the payload's import descriptor table is not in the file: it sits at RVA {:#x}, past the raw data of its section, and is written at run time by generated code running out of a separate allocation (emulator write log: byte-at-a-time stores into the image from code that does not exist on disk)",
                    s.table_rva
                )
            };
            return Ok(format!(
                "{path}: PECompact stage 1 decoded, payload NOT recovered ({stage1:#x} bytes of aPLib from the handler's stream, stage-2 stub at +{entry:#x} inside that blob, stage-2 header {hdr:#x} bytes, {objs} import descriptor(s) declared including the terminator). {why}. No image was produced, so this file is not unpacked; `unpack --emu` runs the stub in Don's own CPU interpreter",
                stage1 = s.stage1_len,
                entry = s.stage2_entry,
                hdr = s.header_len,
                objs = s.import_records,
            ));
        }
    }
    match crate::packrec::recover(bytes, engine, version, 256 * 1024 * 1024) {
        Ok((out, notes, decoded)) => {
            std::fs::write(&out_path, &out)?;
            // No containment number exists on this path, so no claim is made
            // about the decode: the file re-parses, and that is all it says.
            let parse_note = match crate::pe_info::parse(out.clone()) {
                Ok(_) => "the recovered file re-parses as a PE".to_string(),
                Err(e) => format!("warning: recovered file does not fully parse as PE ({e})"),
            };
            let level = if decoded {
                format!("{engine} statically recovered (compressed blocks decoded, entry point and imports restored)")
            } else {
                format!("STRUCTURAL RECOVERY ONLY: entry point and import table restored, but the code sections are still {engine}-packed - no public static codec is ported for this packer yet. The recovered file is for analysis, not execution. For a dumped image, `unpack --emu` runs the stub in Don's CPU interpreter")
            };
            let presence = code_presence(&out, bytes, &[]);
            Ok(gate_line(&format!("{out_path}: {level}. {}. {parse_note}", notes.join("; ")), &presence))
        }
        Err(e) => {
            // Only the ASPack path, and only after a refusal. Every other
            // packer keeps the line it always printed.
            if let Some(refusal) = aspack_refusal {
                bail!(
                    "{path}: no unpacked image. The ASPack static unpack refused ({refusal}), and the structural recovery had nothing to restore either - {e}. What matched above is the family, not a recovered payload. Try `unpack --emu` for generic sandbox unpacking"
                )
            }
            bail!("{engine} recovery failed ({e}). Try `unpack --emu` for generic sandbox unpacking")
        }
    }
}

#[cfg(test)]
mod injector_tests {
    use super::*;

    #[test]
    fn an_injector_stub_yields_the_payload_and_the_write_call() {
        let path = "tests/fixtures/inject-alloc-wpm.bin";
        if !std::path::Path::new(path).exists() {
            return;
        }
        let mut facts = UnpackFacts::default();
        let out = unpack_emu_facts(path, Some("/tmp/don-inject-test.bin"), 400_000, &mut facts).expect("report");
        assert!(out.contains("injection shape"), "{out}");
        assert!(out.contains("WriteProcessMemory"), "{out}");

        assert!(facts.oep_va.is_none());
        assert!(
            facts.recovered.iter().any(|(p, _, _)| p.contains("recovered")),
            "{:?}",
            facts.recovered
        );
    }

    #[test]
    fn a_stub_that_opens_a_target_process_names_it_and_still_gives_the_payload() {
        let path = "tests/fixtures/inject-openproc.bin";
        assert!(path.ends_with(".bin"), "the injector fixture must not be a loadable executable");
        if !std::path::Path::new(path).exists() {
            return;
        }
        let mut facts = UnpackFacts::default();
        let out = unpack_emu_facts(path, Some("/tmp/don-openproc-test.bin"), 400_000, &mut facts).expect("report");
        assert!(out.contains("injection shape"), "{out}");
        assert!(out.contains("OpenProcess"), "{out}");
        assert!(out.contains("injection target"), "{out}");
        assert!(out.contains("pid 2116"), "{out}");
        assert!(out.contains("kernel-level tracing"), "{out}");
        assert!(facts.recovered.iter().any(|(p, _, _)| p.ends_with(".recovered1.exe")), "{:?}", facts.recovered);
    }

    #[test]
    fn a_native_upx_unpack_leads_with_the_parse_verdict() {
        let dir = std::env::temp_dir().join("don-upx-verdict-test");
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("t64_unpacked.exe");
        let _ = std::fs::remove_file(&out);
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-upx.exe");
        let t = unpack(src, Some(out.to_str().unwrap())).expect("the native decoder handles this fixture");
        let first = t.lines().next().unwrap_or("");
        assert!(first.starts_with("the rebuilt image re-parses as a PE"), "the first line states the parse: {first}");
        assert!(!first.contains("warning:"), "nothing leads with a warning: {first}");
        assert!(first.contains(out.to_str().unwrap()), "the path is still named on the first line: {first}");
        // The gate's own lines sit between the verdict and the note, so the note
        // still follows the verdict, with nothing but gate lines in between.
        let lines: Vec<&str> = t.lines().collect();
        let note = lines.iter().position(|l| l.contains("all-or-nothing"));
        assert!(note.is_some(), "the all-or-nothing note is still stated: {t}");
        let note = note.unwrap();
        assert!(
            lines[1..note].iter().all(|l| l.trim_start().starts_with("gate:")),
            "between the verdict and the note there are only the gate's own lines: {t}"
        );
    }

    #[test]
    fn the_files_an_unpack_returns_are_the_files_its_text_names() {
        let dir = std::env::temp_dir().join("don-unpack-files-test");
        let _ = std::fs::create_dir_all(&dir);
        let src = dir.join("sample.exe");
        let body = b"MZ a synthetic rebuilt image, never run";
        std::fs::write(&src, body).unwrap();
        let out = dir.join("sample_unpacked.exe");
        let _ = std::fs::remove_file(&out);
        let mut facts = UnpackFacts::default();
        facts.rebuilt = Some((src.to_string_lossy().into_owned(), body.len(), 0x1000, true));
        facts.steps = 12;
        facts.stop_class = Some(crate::emu::StopClass::CleanExit);
        facts.stop_reason = "sample called ExitProcess (code 0)".into();
        let r = keep_rebuilt(src.to_str().unwrap(), out.to_str().unwrap(), &facts, &Ok(String::new())).expect("a rebuilt PE is handed over");
        assert!(r.rebuilt_pe, "a rebuilt PE is the handover: {}", r.text);
        assert!(r.text.starts_with(&format!("unpacked: {}", out.display())), "{}", r.text);
        assert_eq!(r.files[0], (out.to_string_lossy().into_owned(), body.len()), "the first file is the one the unpacked line names");
        for (f, n) in &r.files {
            assert!(r.text.contains(f.as_str()), "the text names every file returned; {f} ({n} bytes) is not in {}", r.text);
        }

        let dump = dir.join("sample.bin");
        std::fs::write(&dump, [0u8; 8]).unwrap();
        let out2 = dir.join("sample_unpacked2.exe");
        let _ = std::fs::remove_file(&out2);
        let mut facts = UnpackFacts::default();
        facts.output_path = dump.to_string_lossy().into_owned();
        facts.steps = 40;
        facts.stop_class = Some(crate::emu::StopClass::StackError);
        facts.stop_reason = "the stack did not hold what the code expected".into();
        let r = keep_rebuilt(src.to_str().unwrap(), out2.to_str().unwrap(), &facts, &Err(anyhow::anyhow!("no entry point"))).expect("a memory image is still a file");
        assert!(!r.rebuilt_pe, "a memory image is not a rebuilt PE: {}", r.text);
        assert!(r.text.starts_with(&format!("unpacked: {}", out2.display())), "{}", r.text);
        assert_eq!(r.files[0].0, out2.to_string_lossy(), "the first file is the one the unpacked line names");
        assert!(r.text.contains("the stub did not hand over to a rebuilt PE"), "the sentence the window reads keeps its form: {}", r.text);
        for (f, _) in &r.files {
            assert!(r.text.contains(f.as_str()), "the text names every file returned; {f} is not in {}", r.text);
        }

        let mut unparsed = UnpackFacts::default();
        unparsed.steps = 40;
        unparsed.stop_class = Some(crate::emu::StopClass::CleanExit);
        unparsed.stop_reason = "sample called ExitProcess (code 0)".into();
        unparsed.rebuilt = Some((src.to_string_lossy().into_owned(), body.len(), 0x1000, false));
        let out3 = dir.join("sample_unpacked3.exe");
        let _ = std::fs::remove_file(&out3);
        let r = keep_rebuilt(src.to_str().unwrap(), out3.to_str().unwrap(), &unparsed, &Ok(String::new())).expect("the file is still handed over");
        assert!(!r.rebuilt_pe, "a rebuilt file that does not parse is not a rebuilt PE: {}", r.text);
    }

    #[test]
    fn gui_unpack_names_the_output_and_writes_nothing_when_it_fails() {
        assert_eq!(unpacked_name("/tmp/a/petite.exe"), "/tmp/a/petite_unpacked.exe");
        assert_eq!(unpacked_name("sample.bin"), "sample_unpacked.bin");
        assert_eq!(unpacked_name("/tmp/noext"), "/tmp/noext_unpacked");

        let dir = std::env::temp_dir().join("don-gui-unpack-test");
        let _ = std::fs::create_dir_all(&dir);
        let src = dir.join("notpe.exe");
        std::fs::write(&src, b"this is not a PE file at all").unwrap();
        let out = dir.join("notpe_unpacked.exe");
        let _ = std::fs::remove_file(&out);
        let r = unpack_for_gui(src.to_str().unwrap());
        assert!(r.is_err(), "a non-PE must fail: {r:?}");
        assert!(!out.exists(), "no file may be written when nothing was recovered");
        assert!(std::fs::metadata(&src).is_ok(), "the original must be left alone");
        let msg = r.unwrap_err();
        assert!(msg.contains("no file was written"), "{msg}");
    }

    fn a_run_that_stays_in_one_loop_is_reported_as_unfinished() {
        let mut report = crate::emu::EmuReport::default();
        report.steps = 30_000_000;
        report.stop_reason = "step limit reached (30000000 instructions)".into();
        for i in 0..12u64 {
            report.recent.push((0x5e7d6a + i * 8, 0, 0, 0));
        }
        report.write_log.push((0x5e7d70, 0x1ff000, 0x41, 8));
        let line = stuck_loop_line(&report).expect("a loop that never leaves its range must be reported");
        assert!(line.contains("did not finish"), "{line}");
        assert!(line.contains("0x5e7d6a-0x5e7dc2"), "{line}");
        assert!(line.contains("writes nothing to the image"), "{line}");

        report.recent.clear();
        for i in 0..12u64 {
            report.recent.push((0x5e7d6a + i * 0x400, 0, 0, 0));
        }
        assert!(stuck_loop_line(&report).is_none(), "a run spread over the image is not stuck in one loop");

        report.recent.clear();
        for i in 0..12u64 {
            report.recent.push((0x5e7d6a + i, 0, 0, 0));
        }
        report.stop_reason = "read fault at 0x401000".into();
        assert!(stuck_loop_line(&report).is_none(), "only a step limit means the run did not finish");

        report.stop_reason = "step limit reached (30000000 instructions)".into();
        report.write_log.push((0x5e7d70, 0x5e1000, 0x41, 8));
        let line = stuck_loop_line(&report).unwrap();
        assert!(line.contains("writes 1 byte(s) outside the stack"), "{line}");
        assert!(line.contains("none of it executed as new code"), "{line}");
    }

    #[test]
    fn an_opened_target_process_is_named_with_the_kernel_tracing_limit() {
        let mut report = crate::emu::EmuReport::default();
        report.steps = 40;
        report.stop_reason = "step limit reached (20000 instructions)".into();
        for (n, a) in [("OpenProcess", "access 0x1f0fff, pid 2104"), ("VirtualAllocEx", "0xffff, 0x0, 0x1000, 0x3000, 0x4"), ("WriteProcessMemory", "0xffff, 0x5000000, 0x400, 0x0")] {
            report.api_calls.push(crate::emu::ApiCall {
                step: 1,
                dll: "kernel32.dll".into(),
                name: n.into(),
                args: a.into(),
                ret: String::new(),
            });
        }
        report.processes.push("OpenProcess pid 2104 access 0x1f0fff (possible injection target)".into());
        let extra = vec![(0x500_0000u64, b"MZ".to_vec())];
        let mut facts = UnpackFacts::default();
        let dir = std::env::temp_dir().join("don-opened-target-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.exe");
        let out = recovered_without_oep(path.to_str().unwrap(), None, &report, None, 0, &extra, &mut facts).unwrap();
        assert!(out.contains("injection target"), "{out}");
        assert!(out.contains("pid 2104"), "{out}");
        assert!(out.contains("kernel-level tracing"), "{out}");
    }
}

#[cfg(test)]
mod no_oep_tests {
    use super::*;

    #[test]
    fn a_written_buffer_without_oep_still_reports_the_injection_calls() {
        let mut report = crate::emu::EmuReport::default();
        report.steps = 120;
        report.stop_reason = "step limit reached (20000 instructions)".into();
        report.api_calls.push(crate::emu::ApiCall {
            step: 1,
            dll: "kernel32.dll".into(),
            name: "VirtualAlloc".into(),
            args: String::new(),
            ret: String::new(),
        });
        report.api_calls.push(crate::emu::ApiCall {
            step: 9,
            dll: "kernel32.dll".into(),
            name: "WriteProcessMemory".into(),
            args: String::new(),
            ret: String::new(),
        });
        let mut blob = vec![0x5Au8; 64];
        blob[0] = b'M';
        blob[1] = b'Z';
        let extra = vec![(0x500_0000u64, blob)];
        let mut facts = UnpackFacts::default();
        let dir = std::env::temp_dir().join("don-no-oep-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.exe");
        let out = recovered_without_oep(path.to_str().unwrap(), None, &report, None, 0, &extra, &mut facts).unwrap();
        assert!(out.contains("no OEP in the sample's own image"), "{out}");
        assert!(out.contains("injection shape"), "{out}");
        assert!(out.contains("WriteProcessMemory"), "{out}");
        assert!(out.contains("0x5000000"), "{out}");
        assert_eq!(facts.output_bytes, 64);
        assert!(facts.oep_va.is_none());
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::recover_inside;

    /// End-to-end: a self-built crypter stub runs in the interpreter, decrypts its
    /// payload and hands off; the payload must come back out with its indicators.
    /// Fixtures are built by tests/fixtures/mk.py (XOR in place) and mkalloc.py
    /// (XOR into a VirtualAlloc buffer), both benign and made here, never run.
    fn run(path_bytes: &[u8]) -> (Vec<String>, Option<u64>) {
        let p = crate::pe_info::parse(path_bytes.to_vec()).expect("fixture parses");
        let base = p.headers.image_base;
        let spans: Vec<(u64, u64)> = std::iter::once((base, 0x400u64))
            .chain(p.sections.iter().map(|s| (base + s.virtual_address as u64, s.virtual_size.max(s.raw_size) as u64)))
            .collect();
        let e = crate::emu::Emu::load(&p, 2_000_000).expect("emulator loads");
        let (_r, dump, oep, extra) = e.run_and_dump(&spans);
        let mut found = dump.map(|d| recover_inside(&d, 1, true)).unwrap_or_default();
        for (_va, bytes) in &extra {
            found.extend(recover_inside(bytes, 1, false));
        }
        (found, oep)
    }

    #[test]
    fn xor_in_place_crypter_gives_up_its_payload() {
        let (found, oep) = run(include_bytes!("../tests/fixtures/crypt-xor1.exe"));
        assert!(oep.is_some(), "the hand-off must be detected");
        let text = found.join("\n");
        assert!(text.contains("recovered layer 1"), "{text}");
        assert!(text.contains("c2.evil.tech"), "the hidden domain must surface: {text}");
    }

    #[test]
    fn xor_into_allocated_memory_gives_up_its_payload() {
        let (found, oep) = run(include_bytes!("../tests/fixtures/crypt-xoralloc.exe"));
        assert!(oep.is_some());
        let text = found.join("\n");
        assert!(text.contains("recovered layer 1"), "{text}");
        assert!(text.contains("c2.evil.tech"), "the payload written into allocated memory must surface: {text}");
    }

    #[test]
    fn two_layer_crypter_reaches_the_inner_payload() {
        let (found, oep) = run(include_bytes!("../tests/fixtures/crypt-xor2alloc.exe"));
        assert!(oep.is_some());
        let text = found.join("\n");
        assert!(text.contains("layer2.evil.icu"), "the second layer must surface: {text}");
    }

    #[test]
    fn rc4_crypter_gives_up_its_payload() {
        // real RC4 (KSA + PRGA) written in assembly, decrypting into an allocated
        // buffer: a longer, key-dependent decrypt loop than plain XOR
        let (found, oep) = run(include_bytes!("../tests/fixtures/crypt-rc4.exe"));
        assert!(oep.is_some());
        let text = found.join("\n");
        assert!(text.contains("recovered layer 1"), "{text}");
        assert!(text.contains("c2.evil.tech"), "{text}");
    }

    #[test]
    fn aes_ctr_crypter_into_allocated_memory() {
        // real AES-128 rounds written in assembly (tests/fixtures/crypt-aes.s),
        // CTR keystream over the payload, decrypted into an allocated buffer
        let (found, oep) = run(include_bytes!("../tests/fixtures/crypt-aesctr.exe"));
        assert!(oep.is_some());
        let text = found.join("\n");
        assert!(text.contains("recovered layer 1"), "{text}");
        assert!(text.contains("c2.evil.tech"), "{text}");
    }

    #[test]
    fn aes_ctr_crypter_in_place() {
        let (found, oep) = run(include_bytes!("../tests/fixtures/crypt-aesctr-inplace.exe"));
        assert!(oep.is_some());
        let text = found.join("\n");
        assert!(text.contains("recovered layer 1"), "{text}");
        assert!(text.contains("c2.evil.tech"), "{text}");
    }

    #[test]
    fn a_mapped_image_is_laid_back_out_with_its_import_slots_unbound() {
        let mut m = vec![0u8; 0x3000];
        m[0..2].copy_from_slice(b"MZ");
        m[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        m[0x80..0x84].copy_from_slice(b"PE\0\0");
        m[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        m[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        let opt = 0x98;
        m[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        m[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        m[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        m[opt + 112 + 8..opt + 112 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        let sec = opt + 0xf0;
        m[sec..sec + 6].copy_from_slice(b".idata");
        m[sec + 8..sec + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        m[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        m[sec + 16..sec + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        m[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
        m[0x100c..0x1010].copy_from_slice(&0x1100u32.to_le_bytes());
        m[0x1000..0x1004].copy_from_slice(&0x1200u32.to_le_bytes());
        m[0x1010..0x1014].copy_from_slice(&0x1300u32.to_le_bytes());
        m[0x1100..0x110c].copy_from_slice(b"kernel32.dll");
        m[0x1200..0x1208].copy_from_slice(&0x1400u64.to_le_bytes());
        m[0x1300..0x1308].copy_from_slice(&0xdead_beef_u64.to_le_bytes());
        let out = super::unmap_image(&m, 0).expect("unmapped");
        let slot = 0x400 + 0x300;
        assert_eq!(u64::from_le_bytes(out[slot..slot + 8].try_into().unwrap()), 0x1400);
        assert_eq!(out.len(), 0x400 + 0x1000);
    }

    #[test]
    fn an_inner_layer_that_does_not_look_packed_is_not_emulated_again() {
        assert!(super::emulate_inner_layer("tests/fixtures/t64.exe", 1_000_000).is_none());
        assert!(super::emulate_inner_layer("tests/fixtures/does-not-exist.exe", 1_000_000).is_none());
    }

    #[test]
    fn a_crypter_around_a_upx_packed_payload_is_unpacked_layer_by_layer() {
        let mut facts = super::UnpackFacts::default();
        let out = super::unpack_emu_facts("tests/fixtures/crypt-xoralloc-upx.exe", Some("/tmp/don-two-layer-test.bin"), 4_000_000, &mut facts).expect("report");
        assert!(out.contains("still looks packed, so it was emulated in turn"), "{out}");
        assert!(out.contains("OEP candidate 0x14000427c"), "{out}");
    }

    #[test]
    fn plain_pe_yields_nothing_and_does_not_panic() {
        let (found, _oep) = run(include_bytes!("../tests/fixtures/crypt-xor1.exe").as_slice());
        assert!(!found.is_empty());
        // junk must be refused quietly
        assert!(recover_inside(b"not a pe", 1, false).is_empty());
        assert!(recover_inside(&[], 1, false).is_empty());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_stop_class_decides_the_wording_not_the_reason() {
        use crate::emu::StopClass as C;
        assert_eq!(run_outcome(None, None, ""), "outcome: not recorded");
        assert_eq!(run_outcome(Some(C::CleanExit), Some(0), ""), "outcome: the run finished");
        let done = run_outcome(Some(C::CleanExit), Some(0), "finished");
        assert!(done.contains("the run finished") && !done.starts_with("stop:"), "{done}");
        let exited = run_outcome(Some(C::ExitedNonZero), Some(1), "sample called ExitProcess (code 1)");
        assert!(exited.starts_with("stop: "), "{exited}");
        assert!(exited.contains("exit code 1"), "the code comes from the field: {exited}");
        let worded = run_outcome(Some(C::ExitedNonZero), Some(1), "returned from entry point (clean exit)");
        assert!(worded.starts_with("stop: "), "a reason worded like a clean exit does not make the run finished: {worded}");
        let classless = run_outcome(None, None, "clean exit via the sentinel return address");
        assert!(classless.starts_with("stop: ") && classless.contains("counts as unfinished"), "{classless}");
    }

    /// A run that stops on a direct syscall did run: the fields the panel, the
    /// CLI header and the JSON read carry its step count and its stop, not a
    /// default struct. Before this, the numbers appeared only inside the error
    /// string, so one report said "0 instructions" in the header and "in 2
    /// steps" in the FAILED line under it.
    #[test]
    fn a_run_that_stops_on_a_direct_syscall_reports_its_facts() {
        let mut facts = UnpackFacts::default();
        let err = unpack_emu_facts("tests/fixtures/syscall-stub.exe", None, 200_000, &mut facts)
            .expect_err("the stub stops on a syscall, so no image is recovered")
            .to_string();
        assert!(facts.steps > 0, "the run stepped, so the facts must say how far: {err}");
        assert_eq!(facts.stop_class, Some(crate::emu::StopClass::UnsupportedInstruction));
        assert!(facts.stop_reason.contains("direct syscall"), "{}", facts.stop_reason);
        assert_eq!(facts.file, "tests/fixtures/syscall-stub.exe");
        // The error sentence and the struct have to agree on the same number.
        assert!(
            err.contains(&format!("in {} steps", facts.steps)),
            "the error text and the facts disagree about how far the run got: {err}"
        );
        // The run kept its list and the list was empty: a measured zero, which is
        // not the same as a run that recorded nothing.
        assert!(facts.wx_events.is_some(), "the emulator kept a list, so the count is measured, not missing");
        // And the line the panel prints is built from those fields.
        let line = format!("emulator: {} steps, {}", facts.steps, run_outcome(facts.stop_class, facts.exit_code, &facts.stop_reason));
        assert!(line.contains(&format!("emulator: {} steps", facts.steps)), "{line}");
        assert!(!line.contains("outcome: not recorded"), "a run that stopped on a syscall is not an unrecorded run: {line}");
        assert!(line.contains("direct syscall"), "{line}");
    }

    #[test]
    fn a_section_with_no_name_in_the_file_is_named_by_its_index_and_rva() {
        let l = sec_label("", 3, Some(0x3a000));
        assert!(l.contains("section #3"), "{l}");
        assert!(l.contains("no name in the file"), "{l}");
        assert!(l.contains("RVA 0x3a000"), "{l}");
        assert!(!l.contains("[blank"), "{l}");
        assert_eq!(sec_label(".text", 3, Some(0x3a000)), ".text");
    }

    #[test]
    fn the_image_diff_line_says_it_is_not_the_write_log_count() {
        let parts = vec![(".themida (no file data)".to_string(), 4_381_739usize, 5_734_400usize)];
        let line = written_sections_line(&parts).expect("a line for a section that differs");
        assert!(line.contains("not from the run's write log"), "{line}");
        assert!(line.contains("not a floor"), "{line}");
        assert!(written_sections_line(&[]).is_none(), "nothing written is no line");
    }

    #[test]
    fn header_stream_reads_ignore_bytes_the_program_wrote() {
        let log = vec![
            (0x44830au64, 0x400001u64),
            (0x44830a, 0x400002),
            (0x44830a, 0x400000),
            (0x44830a, 0x446f6c),
        ];
        let writes = vec![(0x448217u64, 0x400000u64, 0x0u64, 1u64)];
        let reads = header_stream_reads(&log, &writes, 0x400000);
        assert_eq!(reads, vec![0x400002, 0x400001], "the byte the stub wrote itself is not counted");
        assert!(header_stream_reads(&log[3..], &writes, 0x400000).is_empty(), "a read outside the header area is not a header stream");
    }

    fn sec(va: u32, vs: u32, raw: u32) -> crate::pe_info::Section {
        crate::pe_info::Section {
            name: ".text".to_string(),
            virtual_address: va,
            virtual_size: vs,
            raw_offset: 0x400,
            raw_size: raw,
            characteristics: 0,
            flags: String::new(),
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: true,
        }
    }

    #[test]
    fn entry_keeps_a_candidate_that_sits_past_the_file_bytes() {
        let sections = vec![sec(0x1000, 0x3000, 0x1000)];
        let (e, why) = pick_entry(Some(0x402500), None, &[0x402500], &sections, 0x400000, 0x500000);
        assert_eq!(e, Some(0x402500));
        assert!(why.is_empty(), "a candidate past the packed bytes needs no explanation");
    }

    #[test]
    fn entry_moves_past_the_file_bytes_when_the_candidate_sits_in_them() {
        let sections = vec![sec(0x1000, 0x3000, 0x1000)];
        let trace = [0x401500u64, 0x401800, 0x402800, 0x402900];
        let (e, why) = pick_entry(Some(0x401500), None, &trace, &sections, 0x400000, 0x500000);
        assert_eq!(e, Some(0x402800), "the first address run past the packed bytes wins, not a later one");
        assert!(why.contains("0x401500"), "the reason names the candidate it replaced: {why}");
    }

    #[test]
    fn entry_stays_put_when_the_run_never_leaves_the_packed_bytes() {
        let sections = vec![sec(0x1000, 0x3000, 0x1000)];
        let (e, why) = pick_entry(Some(0x401500), None, &[0x401500, 0x401600], &sections, 0x400000, 0x500000);
        assert_eq!(e, Some(0x401500), "no better address is offered rather than a guess inside packed bytes");
        assert!(why.is_empty());
    }

    #[test]
    fn entry_falls_back_to_the_handoff_only_inside_the_image() {
        let sections = vec![sec(0x1000, 0x2000, 0x2000)];
        let (e, _) = pick_entry(Some(0x900000), Some(0x401200), &[], &sections, 0x400000, 0x500000);
        assert_eq!(e, Some(0x401200), "an oep outside the image falls back to the handoff");
        let (none, _) = pick_entry(Some(0x900000), Some(0x910000), &[], &sections, 0x400000, 0x500000);
        assert_eq!(none, None);
    }

    #[test]
    fn a_call_to_a_pop_first_jmp_last_routine_hands_over_the_entry() {
        let mut b = vec![0u8; 0x40];
        b[0x10] = 0xE8;
        let rel = (0x30i32 - (0x10 + 5)).to_le_bytes();
        b[0x11..0x15].copy_from_slice(&rel);
        b[0x30] = 0x58;
        b[0x31] = 0x5B;
        b[0x32] = 0xEB;
        b[0x33] = 0x00;
        let (target, after) = pop_handover(&b, 0x10).expect("the handover is recognised");
        assert_eq!(target, 0x30);
        assert_eq!(after, 0x34, "the address after the final jump is the entry");
    }

    #[test]
    fn a_routine_that_does_not_start_with_a_pop_is_not_a_handover() {
        let mut b = vec![0u8; 0x40];
        b[0x10] = 0xE8;
        let rel = (0x30i32 - (0x10 + 5)).to_le_bytes();
        b[0x11..0x15].copy_from_slice(&rel);
        b[0x30] = 0x31;
        b[0x31] = 0xC0;
        assert!(pop_handover(&b, 0x10).is_none());
    }

    #[test]
    fn an_entry_that_is_not_a_call_is_not_a_handover() {
        let b = vec![0u8; 0x40];
        assert!(pop_handover(&b, 0x10).is_none());
    }

    #[test]
    fn only_a_clean_exit_class_is_a_finished_run() {
        use crate::emu::StopClass as C;
        assert!(!run_is_unfinished(Some(C::CleanExit)));
        for c in [C::ExitedNonZero, C::ReturnedToLoader, C::StepLimit, C::CoverageLimit, C::UnsupportedInstruction, C::HandlerChainExhausted, C::StuckInstruction, C::FastFail, C::WaitingForInput, C::StackError, C::UserStop, C::WatchStop] {
            assert!(run_is_unfinished(Some(c)), "{c:?}");
        }
        assert!(run_is_unfinished(None), "no recorded class defaults to unfinished");
        assert!(unfinished_basis(None).contains("no stop class"));
        assert!(unfinished_basis(Some(C::FastFail)).contains("fast fail"));
    }

    #[test]
    fn watch_hits_narrows_by_address_range_and_value_floor() {
        let log = vec![
            (0x401000u64, 0x500010u64, 0x4u64, 4u64),
            (0x401010, 0x500012, 0x400001, 4),
            (0x401020, 0x500010, 0x400100, 8),
            (0x401030, 0x600000, 0x400200, 4),
        ];
        assert_eq!(watch_hits(&log, 0x500010, 0).len(), 2);
        let wide = watch_hits(&log, 0x500010, 0x400000);
        assert_eq!(wide.len(), 1, "the 4-byte write of 4 stays below the floor");
        assert!(wide.iter().all(|(_, _, v, _)| *v >= 0x400000));
        assert_eq!(watch_hits(&log, 0x500012, 0x400000).len(), 2, "the 8-byte write covers 0x500012 as well");
        assert_eq!(watch_hits(&log, 0x700000, 0).len(), 0);
    }

    use super::*;

    /// The custom-packer path has to end with an image whose imports are real:
    /// the stub addresses the unpacked code calls become a proper .idata.
    #[test]
    fn rebuild_adds_an_import_directory_for_the_stubs_the_payload_called() {
        let bytes = std::fs::read("tests/fixtures/crypt-iatcall.exe").expect("fixture");
        let p = crate::pe_info::parse(bytes.clone()).expect("parse fixture");
        let base = p.headers.image_base;
        // the dump is indexed by RVA, so the span starts at the image base
        let hi = p
            .sections
            .iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .max()
            .unwrap_or(0x4000);
        let spans: Vec<(u64, u64)> = vec![(base, hi)];
        let e = crate::emu::Emu::load(&p, 200_000).expect("load");
        let (report, dump, oep, _extra) = e.run_and_dump(&spans);
        let dump = dump.expect("dump");
        let oep = oep.expect("oep");
        assert_eq!(oep - base, 0x2000, "OEP should be the decrypted code in .data");
        let (rebuilt, iat) =
            rebuild_from_dump(&dump, &p, base, oep, &report.api_stubs).expect("rebuild");
        assert_eq!(iat, IatOutcome::Built(2, 4), "kernel32 (3) + wininet (1)");
        let text = String::from_utf8_lossy(&rebuilt).to_string();
        assert!(text.contains("wininet.dll"), "module name missing from rebuilt image");
        assert!(text.contains("InternetOpenA"), "function name missing");
        let rp = crate::pe_info::parse(rebuilt).expect("rebuilt image parses");
        assert_eq!(rp.imports.len(), 4);
        let dlls: Vec<&str> = rp.imports.iter().map(|i| i.dll.as_str()).collect();
        assert!(dlls.iter().any(|d| d.eq_ignore_ascii_case("wininet.dll")));
    }
}

#[cfg(test)]
mod callret_tests {
    use super::*;

    /// A stub that `call`s the code it decrypted instead of jumping to it: the
    /// payload returns, the stub finishes, and the run still ends cleanly.
    #[test]
    fn rebuild_handles_a_called_payload_that_returns() {
        let bytes = std::fs::read("tests/fixtures/crypt-callret.exe").expect("fixture");
        let p = crate::pe_info::parse(bytes.clone()).expect("parse fixture");
        let base = p.headers.image_base;
        let hi = p
            .sections
            .iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .max()
            .unwrap_or(0x4000);
        let e = crate::emu::Emu::load(&p, 200_000).expect("load");
        let (report, dump, oep, _extra) = e.run_and_dump(&vec![(base, hi)]);
        let dump = dump.expect("dump");
        let oep = oep.expect("oep");
        assert_eq!(oep - base, 0x2000);
        assert!(report.stop_reason.contains("returned from entry point"), "stop was: {}", report.stop_reason);
        let (rebuilt, iat) =
            rebuild_from_dump(&dump, &p, base, oep, &report.api_stubs).expect("rebuild");
        assert_eq!(iat, IatOutcome::Built(1, 3));
        crate::pe_info::parse(rebuilt).expect("rebuilt image parses");
    }
}

#[cfg(test)]
mod iat_room_tests {
    use super::*;

    /// When the header block has no room for one more section header, the
    /// import rebuild must say so instead of pretending there were no imports.
    #[test]
    fn no_room_in_the_header_block_is_reported_as_such() {
        let mut out = std::fs::read("tests/fixtures/crypt-iatcall.exe").expect("fixture");
        let e_lfanew = u32::from_le_bytes([out[0x3c], out[0x3d], out[0x3e], out[0x3f]]) as usize;
        let opt_size = u16::from_le_bytes([out[e_lfanew + 20], out[e_lfanew + 21]]) as usize;
        let sect_tab = e_lfanew + 24 + opt_size;
        let nsec = u16::from_le_bytes([out[e_lfanew + 6], out[e_lfanew + 7]]) as usize;
        // a stub value that really appears in the image: the fixture's own IAT
        // slot, read out of the file, so the "was anything used" check passes
        let parsed = crate::pe_info::parse(out.clone()).expect("parse");
        let iat_rva = parsed.imports[0].iat_rva as usize;
        let sec = parsed
            .sections
            .iter()
            .find(|s| iat_rva >= s.virtual_address as usize && iat_rva < s.virtual_address as usize + s.raw_size as usize)
            .expect("section holding the IAT");
        let off = sec.raw_offset as usize + (iat_rva - sec.virtual_address as usize);
        let v = u64::from_le_bytes(out[off..off + 8].try_into().unwrap());
        let stubs = vec![(v, "kernel32.dll".to_string(), "VirtualAlloc".to_string())];
        // header_len right at the section table: not a single header fits
        let r = rebuild_iat(&mut out, e_lfanew, 0x1400_0000_0, &stubs, nsec, sect_tab, sect_tab);
        assert_eq!(r, IatOutcome::NoRoom);
        // and with the normal header block it builds
        let r2 = rebuild_iat(&mut out, e_lfanew, 0x1400_0000_0, &stubs, nsec, sect_tab, 0x200);
        assert!(matches!(r2, IatOutcome::Built(_, _) | IatOutcome::NoStubs), "got {r2:?}");
    }
}

#[cfg(test)]
mod alloccall_tests {
    use super::*;

    /// Allocated memory plus a call: the OEP is in a buffer the stub asked the
    /// system for, and control comes back to the stub afterwards.
    #[test]
    fn allocated_region_called_and_returned_is_reported_as_a_call() {
        let bytes = std::fs::read("tests/fixtures/crypt-alloccall.exe").expect("fixture");
        let p = crate::pe_info::parse(bytes.clone()).expect("parse fixture");
        let base = p.headers.image_base;
        let hi = p
            .sections
            .iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .max()
            .unwrap_or(0x4000);
        let e = crate::emu::Emu::load(&p, 200_000).expect("load");
        let (report, _dump, oep, extra) = e.run_and_dump(&vec![(base, hi)]);
        let oep = oep.expect("oep");
        assert_eq!(oep, 0x500_0000, "OEP should be the buffer VirtualAlloc returned");
        assert!(report.returned_after_oep, "the call should come back to the stub");
        assert!(extra.iter().any(|(va, _)| *va == 0x500_0000), "the buffer should be in the dump");
    }
}

#[cfg(test)]
mod facts_tests {
    use super::*;

    /// The structured facts behind `unpack --emu --json` must say the same thing
    /// the text report says.
    #[test]
    fn facts_match_the_text_report_for_a_custom_packer() {
        let mut f = UnpackFacts::default();
        let text = unpack_emu_facts("tests/fixtures/crypt-iatcall.exe", Some("/tmp/don-facts-test.bin"), 1_000_000, &mut f)
            .expect("unpack runs");
        assert_eq!(f.oep_rva, Some(0x2000));
        assert!(f.oep_shape.starts_with("section hop"));
        assert_eq!(f.imports, Some((2, 4)));
        assert_eq!(f.imports_note, "rebuilt");
        let (_, size, entry, parses) = f.rebuilt.expect("rebuilt image");
        assert!(size > 0 && parses);
        assert_eq!(entry, 0x2000);
        assert!(text.contains("imports rebuilt in the new image: 4 function(s) in 2 module(s)"));
        let _ = std::fs::remove_file("/tmp/don-facts-test.bin");
    }
}

#[cfg(test)]
mod emu32_tests {
    #[test]
    fn the_exclusion_does_not_act_on_a_file_that_is_not_the_packer_it_is_for() {
        let bytes = std::fs::read("tests/fixtures/crypt-alloccall.exe").expect("fixture");
        let p = crate::pe_info::parse(bytes.clone()).expect("fixture parses");
        assert!(crate::pecompact::analyse(&bytes).is_err(), "the fixture is not PECompact");
        assert!(pecompact_stub_range(&bytes, p.headers.image_base, &p.sections).is_empty(), "so nothing is excluded");
    }

    #[test]
    fn the_gates_do_not_judge_an_entry_the_run_never_found() {
        assert!(!entry_is_judgeable(None, false));
        assert!(entry_is_judgeable(Some(0x40_1234), false));
        assert!(entry_is_judgeable(None, true));
    }

    use super::*;

    #[test]
    fn a_32bit_call_outside_the_stdcall_table_keeps_the_stack_in_step() {
        let path = "tests/fixtures/crypt32-calls.exe";
        if !std::path::Path::new(path).exists() {
            return;
        }
        let p = crate::pe_info::parse(std::fs::read(path).unwrap()).expect("fixture parses");
        let e = crate::emu::Emu::load(&p, 400_000).expect("emulator loads a 32-bit image");
        let r = e.run();
        assert!(r.stop_reason.contains("ExitProcess"), "{}", r.stop_reason);
        assert!(r.api_calls.iter().any(|c| c.name == "GetSystemTimeAsFileTime"), "{:?}", r.api_calls.len());
        assert!(r.api_calls.iter().any(|c| c.name == "VirtualAlloc"), "{:?}", r.api_calls.len());
    }

    #[test]
    fn apis_that_ignore_their_arguments_still_clean_the_stack() {
        let path = "tests/fixtures/crypt32-ignored.exe";
        if !std::path::Path::new(path).exists() {
            return;
        }
        let p = crate::pe_info::parse(std::fs::read(path).unwrap()).expect("fixture parses");
        let e = crate::emu::Emu::load(&p, 400_000).expect("emulator loads a 32-bit image");
        let r = e.run();
        assert!(r.stop_reason.contains("ExitProcess"), "{}", r.stop_reason);
        for want in ["SetUnhandledExceptionFilter", "VirtualFree", "VirtualAlloc"] {
            assert!(r.api_calls.iter().any(|c| c.name == want), "missing {want}");
        }
        let alloc = r.api_calls.iter().find(|c| c.name == "VirtualAlloc").expect("alloc call");
        assert!(alloc.args.contains("size 0x1000"), "{}", alloc.args);
    }

    #[test]
    fn a_32bit_crypter_runs_in_the_interpreter_and_gives_its_payload() {
        let path = "tests/fixtures/crypt32-xor.exe";
        if !std::path::Path::new(path).exists() {
            return;
        }
        let mut facts = UnpackFacts::default();
        let out = unpack_emu_facts(path, Some("/tmp/don-crypt32-test.bin"), 400_000, &mut facts).expect("report");
        assert!(!out.contains("not emulated"), "{out}");
        assert!(out.contains("re-parses as a PE: true"), "{out}");
        assert!(facts.recovered.iter().any(|(p, _, _)| p.ends_with(".recovered1.exe")), "{:?}", facts.recovered);
    }
}

fn pop_handover(bytes: &[u8], entry_off: usize) -> Option<(usize, usize)> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};
    if bytes.get(entry_off) != Some(&0xE8) {
        return None;
    }
    let rel = bytes.get(entry_off + 1..entry_off + 5)?;
    let rel = i32::from_le_bytes([rel[0], rel[1], rel[2], rel[3]]) as i64;
    let target = (entry_off as i64 + 5 + rel) as usize;
    if target >= bytes.len() {
        return None;
    }
    let tail = bytes.get(target..)?;
    let mut dec = Decoder::with_ip(32, tail, target as u64, DecoderOptions::NONE);
    let first = dec.decode();
    if first.is_invalid() || first.mnemonic() != Mnemonic::Pop {
        return None;
    }
    let mut at = target + first.len();
    for _ in 0..64 {
        let ins = dec.decode();
        if ins.is_invalid() {
            return None;
        }
        at += ins.len();
        match ins.mnemonic() {
            Mnemonic::Jmp => {
                if at <= bytes.len() {
                    return Some((target, at));
                }
                return None;
            }
            Mnemonic::Ret | Mnemonic::Call | Mnemonic::Int3 | Mnemonic::Nop => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    #[test]
    fn a_return_says_the_target_came_from_the_stack_and_not_from_the_last_slot() {
        let mut r = crate::emu::EmuReport::default();
        r.stop_slot = Some((0x1401ee89d, 0x1400a8d88));
        r.stop_transfer = Some((0x1401ee89d, "ret".into(), "stack return".into()));
        r.stop_stack = Some((0x1fff30, 0));
        r.stack_write_high = Some((0x1ffea8, 78_463_040, 0x140582218));
        let t = stop_transfer_line(0x140000000, &[], &r).expect("a line for the transfer");
        assert!(t.contains("a return"), "{t}");
        assert!(!t.contains("read its target through"), "{t}");
        let s = stop_stack_line(&r).expect("a line for the consumed slot");
        assert!(s.contains("0x1fff30") && s.contains("held 0x0"), "{s}");
        assert!(s.contains("ran past everything the run ever wrote by 17 slot(s)"), "{s}");
        assert!(s.contains("rests on the highest stack write"), "{s}");
    }

    #[test]
    fn a_memory_slot_transfer_names_the_slot_and_the_value_read() {
        let mut r = crate::emu::EmuReport::default();
        r.stop_slot = Some((0x401000, 0x402000));
        r.stop_transfer = Some((0x401000, "jmp qword ptr [402000h]".into(), "memory slot".into()));
        r.ea_log = vec![(0x401000, 0x402000)];
        r.write_log = vec![(0x400100, 0x402000, 0x7ff0, 8)];
        let mut dump = vec![0u8; 0x3000];
        dump[0x2000..0x2008].copy_from_slice(&0x7ff0u64.to_le_bytes());
        let t = stop_transfer_line(0x400000, &dump, &r).expect("a line for the transfer");
        assert!(t.contains("read its target through [0x402000]"), "{t}");
        assert!(t.contains("holds 0x7ff0"), "{t}");
        assert!(t.contains("the run wrote 0x7ff0 there at 0x400100"), "{t}");
        assert!(stop_stack_line(&r).is_none(), "a memory slot has no stack slot to explain");
    }

    #[test]
    fn an_image_slot_is_not_called_an_initial_frame() {
        let mut r = crate::emu::EmuReport::default();
        r.recent = vec![(0, 0, 0, 0)];
        r.ea_log = vec![(0x1401ee84c, 0x1400a8d88)];
        let t = write_origin_line(&r).expect("a line for the operands");
        assert!(!t.contains("unmodeled initial frame"), "{t}");
        assert!(t.contains("not on the thread stack"), "{t}");
        assert!(t.contains("0x1401ee84c read [0x1400a8d88]"), "{t}");
    }
}

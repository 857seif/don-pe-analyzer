//! Stack-string detection: recovers strings built character-by-character (or in
//! small chunks) by `mov [rsp/rbp+N], imm` writes, FLOSS-style, but purely
//! static - nothing is executed. Heuristic triage aid: ordinary compiler code
//! also builds strings this way, so hits are leads, not proof of hiding.

use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use iced_x86::{MemorySize, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Clone, Debug)]
pub struct StackString {
    /// VA of the first mov that wrote the run
    pub va: String,
    /// start VA of the function containing the writes
    pub function: String,
    pub text: String,
    /// how many mov instructions contributed bytes
    pub writes: usize,
    pub note: String,
}

const MIN_LEN: usize = 6;
const MAX_STRINGS: usize = 128;

fn frame_base(r: Register) -> bool {
    matches!(r, Register::RSP | Register::RBP | Register::ESP | Register::EBP)
}

fn write_width(sz: MemorySize) -> Option<usize> {
    match sz {
        MemorySize::UInt8 | MemorySize::Int8 => Some(1),
        MemorySize::UInt16 | MemorySize::Int16 => Some(2),
        MemorySize::UInt32 | MemorySize::Int32 => Some(4),
        MemorySize::UInt64 | MemorySize::Int64 => Some(8),
        _ => None,
    }
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    let printable = bytes.iter().filter(|&&b| (0x20u8..0x7fu8).contains(&b)).count();
    if printable * 4 < bytes.len() * 3 {
        return false; // < 75% printable
    }
    if !bytes.iter().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let distinct: std::collections::HashSet<u8> = bytes.iter().copied().collect();
    distinct.len() >= 3
}

pub fn scan(p: &Parsed) -> Vec<StackString> {
    let mut out: Vec<StackString> = Vec::new();
    if !p.headers.machine.starts_with("x86") && !p.headers.machine.contains("x64") && !p.headers.machine.contains("AMD64") {
        return out;
    }
    let mut d = Disassembler::new(p);
    let funcs = d.discover(2000);
    let mut seen_texts: std::collections::HashSet<String> = std::collections::HashSet::new();
    for f in &funcs {
        // frame-offset -> (byte, instruction VA, instruction index) of the last write
        let mut bytes: BTreeMap<i64, (u8, u64, u32)> = BTreeMap::new();
        let mut order = 0u32;
        for b in &f.blocks {
            for ins in &b.insns {
                if ins.mnemonic() != Mnemonic::Mov || ins.op_count() < 2 {
                    continue;
                }
                if !matches!(ins.op_kind(0), OpKind::Memory) || !frame_base(ins.memory_base()) {
                    continue;
                }
                let imm = match ins.op_kind(1) {
                    OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64
                    | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => ins.immediate(1),
                    _ => continue,
                };
                let Some(w) = write_width(ins.memory_size()) else { continue };
                let disp = ins.memory_displacement64() as i64;
                order += 1;
                for k in 0..w {
                    let byte = (imm >> (k * 8)) as u8;
                    bytes.insert(disp + k as i64, (byte, ins.ip(), order));
                }
            }
        }
        // contiguous runs of written addresses
        let addrs: Vec<i64> = bytes.keys().copied().collect();
        let mut i = 0;
        while i < addrs.len() {
            let start = addrs[i];
            let mut end = start;
            while i + 1 < addrs.len() && addrs[i + 1] == end + 1 {
                i += 1;
                end = addrs[i];
            }
            let run: Vec<u8> = (start..=end).map(|a| bytes[&a].0).collect();
            // trim trailing NULs (string terminator padding)
            let mut tlen = run.len();
            while tlen > 0 && run[tlen - 1] == 0 {
                tlen -= 1;
            }
            let text_bytes: &[u8] = &run[..tlen];
            if looks_like_text(text_bytes) {
                let text = String::from_utf8_lossy(text_bytes).into_owned();
                if seen_texts.insert(text.clone()) {
                    let (_, ip, _) = bytes[&start];
                    let writes = {
                        let mut ips: Vec<u64> = (start..=end).map(|a| bytes[&a].1).collect();
                        ips.sort_unstable();
                        ips.dedup();
                        ips.len()
                    };
                    out.push(StackString {
                        va: format!("{ip:#x}"),
                        function: format!("{:#x}", f.start),
                        text,
                        writes,
                        note: "built by immediate-to-stack movs - may be ordinary code, not hidden data".into(),
                    });
                    if out.len() >= MAX_STRINGS {
                        return out;
                    }
                }
            }
            i += 1;
        }
    }
    out
}

pub fn print_human(strs: &[StackString]) {
    if strs.is_empty() {
        println!("no stack strings found");
        return;
    }
    println!("(heuristic: strings assembled by immediate-to-stack movs - static only, nothing executed)");
    for s in strs {
        println!("{} fn {} ({} movs): {}", s.va, s.function, s.writes, s.text);
    }
}

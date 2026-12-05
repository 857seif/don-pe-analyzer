//! Stack-string detection: recovers strings built character-by-character (or in
//! small chunks) by writes into the current frame, FLOSS-style, but purely
//! static - nothing is executed. Three shapes are recovered:
//!   - immediate stores: `mov byte|word|dword|qword [rsp+N], imm`
//!   - register stores:  `mov rax, imm64; mov [rsp+N], rax` (and the 32/16/8-bit forms)
//!   - UTF-16 text written two bytes at a time
//! Heuristic triage aid: ordinary compiler code also builds strings this way, so
//! hits are leads, not proof of hiding.

use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use iced_x86::{MemorySize, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Serialize, Clone, Debug)]
pub struct StackString {
    /// VA of the first store that wrote the run
    pub va: String,
    /// start VA of the function containing the writes
    pub function: String,
    pub text: String,
    /// how many store instructions contributed bytes
    pub writes: usize,
    pub note: String,
}

const MIN_LEN: usize = 6;
const MIN_UTF16_BYTES: usize = 10;
const MAX_STRINGS: usize = 128;

fn frame_base(r: Register) -> bool {
    matches!(r, Register::RSP | Register::RBP | Register::ESP | Register::EBP)
}

/// rbp-relative and rsp-relative slots live in different spaces: keep them apart.
fn frame_slot(r: Register) -> u8 {
    if matches!(r, Register::RBP | Register::EBP) {
        1
    } else {
        0
    }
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

fn immediate(i: &iced_x86::Instruction, n: u32) -> Option<u64> {
    match i.op_kind(n) {
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate32to64
        | OpKind::Immediate64 => Some(i.immediate(n)),
        _ => None,
    }
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    let printable = bytes.iter().filter(|&&b| (0x20u8..0x7fu8).contains(&b)).count();
    if printable * 4 < bytes.len() * 3 {
        return false;
    }
    if !bytes.iter().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let distinct: HashSet<u8> = bytes.iter().copied().collect();
    distinct.len() >= 3
}

/// UTF-16LE text: printable low byte, zero high byte, at least three letters.
fn utf16_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < MIN_UTF16_BYTES || bytes.len() % 2 != 0 {
        return None;
    }
    let mut s = String::new();
    let mut letters = 0;
    for ch in bytes.chunks_exact(2) {
        if ch[1] != 0 || !(0x20..0x7f).contains(&ch[0]) {
            return None;
        }
        if ch[0].is_ascii_alphabetic() {
            letters += 1;
        }
        s.push(ch[0] as char);
    }
    if letters < 3 {
        return None;
    }
    Some(s)
}

/// UTF-16 runs end with one or more 00 00 words: trim whole words, not bytes.
fn utf16_candidate(run: &[u8]) -> Option<String> {
    let mut end = run.len();
    while end >= 2 && run[end - 1] == 0 && run[end - 2] == 0 {
        end -= 2;
    }
    utf16_text(&run[..end])
}

fn trim_zeros(run: &[u8]) -> &[u8] {
    let mut tlen = run.len();
    while tlen > 0 && run[tlen - 1] == 0 {
        tlen -= 1;
    }
    &run[..tlen]
}

fn scan_inner(p: &Parsed) -> (Vec<StackString>, usize) {
    let mut out: Vec<StackString> = Vec::new();
    if !p.headers.machine.starts_with("x86") {
        return (out, 0);
    }
    let mut d = Disassembler::new(p);
    let funcs = d.discover(2000);
    let mut seen_texts: HashSet<String> = HashSet::new();
    for f in &funcs {
        // (frame slot, displacement) -> (byte, instruction VA)
        let mut cells: BTreeMap<(u8, i64), (u8, u64)> = BTreeMap::new();
        // registers holding a known immediate, keyed by their full 64-bit form
        let mut regs: HashMap<Register, u64> = HashMap::new();
        for b in &f.blocks {
            for ins in &b.insns {
                let m = ins.mnemonic();
                if matches!(m, Mnemonic::Call) {
                    regs.clear();
                    continue;
                }
                if m == Mnemonic::Mov && ins.op_count() == 2 {
                    let dst_mem = ins.op0_kind() == OpKind::Memory;
                    if dst_mem && frame_base(ins.memory_base()) && ins.memory_index() == Register::None {
                        let slot = frame_slot(ins.memory_base());
                        let disp = ins.memory_displacement64() as i64;
                        let value = match ins.op1_kind() {
                            OpKind::Memory => None,
                            OpKind::Register => regs.get(&ins.op1_register().full_register()).copied(),
                            _ => immediate(ins, 1),
                        };
                        if let (Some(v), Some(w)) = (value, write_width(ins.memory_size())) {
                            for k in 0..w {
                                cells.insert((slot, disp + k as i64), (((v >> (k * 8)) & 0xff) as u8, ins.ip()));
                            }
                        }
                        continue;
                    }
                    if ins.op0_kind() == OpKind::Register {
                        let r = ins.op0_register().full_register();
                        match immediate(ins, 1) {
                            Some(v) => {
                                regs.insert(r, v);
                            }
                            None => {
                                regs.remove(&r);
                            }
                        }
                        continue;
                    }
                    continue;
                }
                if ins.op0_kind() == OpKind::Register {
                    regs.remove(&ins.op0_register().full_register());
                }
            }
        }
        // contiguous runs of written cells, per frame space
        let keys: Vec<(u8, i64)> = cells.keys().copied().collect();
        let mut i = 0;
        while i < keys.len() {
            let (slot, start) = keys[i];
            let mut end = start;
            while i + 1 < keys.len() && keys[i + 1].0 == slot && keys[i + 1].1 == end + 1 {
                i += 1;
                end = keys[i].1;
            }
            let run: Vec<u8> = (start..=end).map(|a| cells[&(slot, a)].0).collect();
            let text_bytes = trim_zeros(&run);
            let found = if looks_like_text(text_bytes) {
                Some((String::from_utf8_lossy(text_bytes).into_owned(), ""))
            } else {
                utf16_candidate(&run).map(|t| (t, " (UTF-16)"))
            };
            if let Some((text, enc)) = found {
                if seen_texts.insert(text.clone()) {
                    let ip = (start..=end).map(|a| cells[&(slot, a)].1).min().unwrap_or(0);
                    let mut ips: Vec<u64> = (start..=end).map(|a| cells[&(slot, a)].1).collect();
                    ips.sort_unstable();
                    ips.dedup();
                    out.push(StackString {
                        va: format!("{ip:#x}"),
                        function: format!("{:#x}", f.start),
                        text,
                        writes: ips.len(),
                        note: format!("built by immediate-to-stack movs{enc} - may be ordinary code, not hidden data"),
                    });
                    if out.len() >= MAX_STRINGS {
                        return (out, funcs.len());
                    }
                }
            }
            i += 1;
        }
    }
    (out, funcs.len())
}

pub fn scan(p: &Parsed) -> Vec<StackString> {
    scan_inner(p).0
}

/// The strings found, and how many functions the scan actually decoded and looked at.
pub fn scan_counted(p: &Parsed) -> (Vec<StackString>, usize) {
    scan_inner(p)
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

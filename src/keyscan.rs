//! Heuristic decode-key candidates: scans the entry-point code for simple
//! decode-loop instructions (XOR/ADD/SUB/ROL/ROR with a constant) and reports
//! candidates with offsets. Purely static hints for triage - NOT verified keys.
use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use iced_x86::{FlowControl, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Serialize, Clone, Debug)]
pub struct KeyCandidate {
    pub va: String,
    pub section: String,
    pub instruction: String,
    pub key: String,
    pub in_loop: bool,
    pub confidence: String, // "medium" | "high" - always a heuristic
    pub note: String,
    /// mnemonic as lowercase text: xor | add | sub | rol | ror
    pub op: String,
    /// the constant itself (masked to the immediate width)
    pub imm: u64,
    /// immediate width in bytes: 1 or 4
    pub imm_width: u8,
    /// statically resolved decode-target VA, when the memory operand's base
    /// register was loaded from a nearby `lea reg, [rip+disp]` or `mov reg, imm`.
    /// Heuristic: loop counters mutate the register, so this is the region START.
    pub target_va: Option<u64>,
    /// bytes available from target_va to the end of its section, when resolved
    pub target_len: Option<usize>,
    /// ranking score: higher means more of the decode-loop shape is present
    pub score: u8,
}

/// True when `ip` sits inside a backward branch's span, which is the shape of a loop body.
fn in_any_loop(loops: &[(u64, u64)], ip: u64) -> bool {
    loops.iter().any(|&(target, branch)| target <= ip && ip <= branch)
}

/// Rank a candidate. A constant applied to memory inside a loop, with the region
/// resolved, is the strongest static shape; a register-only constant is weakest.
fn score_of(in_loop: bool, mem_dst: bool, has_target: bool, width: u8) -> u8 {
    let mut s = 0u8;
    if mem_dst {
        s += 2;
    }
    if in_loop {
        s += 2;
    }
    if has_target {
        s += 1;
    }
    if width == 1 {
        s += 1;
    }
    s
}

pub fn scan(p: &Parsed) -> Vec<KeyCandidate> {
    let mut out: Vec<KeyCandidate> = Vec::new();
    if !p.headers.machine.starts_with("x86") && !p.headers.machine.contains("x64") && !p.headers.machine.contains("AMD64") {
        return out;
    }
    let mut d = Disassembler::new(p);
    let mut fmt = Disassembler::formatter();
    let entry_va = p.headers.image_base + p.headers.entry_rva as u64;
    let funcs = d.discover(64);
    for f in &funcs {
        // collect backward branch spans: (target, branch address). A candidate is
        // inside a loop only when it sits between a branch and its target, which
        // is what makes the constant part of a repeated operation.
        let mut loops: Vec<(u64, u64)> = Vec::new();
        for b in &f.blocks {
            for ins in &b.insns {
                match ins.flow_control() {
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                        let t = ins.near_branch_target();
                        if t < ins.ip() {
                            loops.push((t, ins.ip()));
                        }
                    }
                    _ => {}
                }
            }
        }
        // linear definite-value tracking per register: set on `lea r,[rip+d]` and
        // `mov r, imm`; kept across add/sub/inc/dec by small constants (a loop
        // index walking a buffer keeps pointing into the same region); cleared on
        // any other write. Used to resolve decode-loop targets statically.
        let mut reg_vals: HashMap<Register, u64> = HashMap::new();
        for b in &f.blocks {
            for ins in &b.insns {
                let m = ins.mnemonic();
                // maintain the pointer map before testing this instruction
                match m {
                    Mnemonic::Lea
                        if ins.op_count() == 2
                            && matches!(ins.op_kind(0), OpKind::Register)
                            && matches!(ins.op_kind(1), OpKind::Memory)
                            && matches!(ins.memory_base(), Register::RIP | Register::EIP) =>
                    {
                        // iced-x86 reports the displacement of a RIP-relative
                        // operand as the already-resolved absolute address
                        reg_vals.insert(ins.op0_register(), ins.memory_displacement64());
                    }
                    Mnemonic::Lea
                        if ins.op_count() == 2
                            && matches!(ins.op_kind(0), OpKind::Register)
                            && matches!(ins.op_kind(1), OpKind::Memory)
                            && ins.memory_base() == Register::None =>
                    {
                        reg_vals.insert(ins.op0_register(), ins.memory_displacement64());
                    }
                    Mnemonic::Mov
                        if ins.op_count() == 2
                            && matches!(ins.op_kind(0), OpKind::Register)
                            && matches!(ins.op_kind(1),
                                OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64
                                | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) =>
                    {
                        let v = ins.immediate(1);
                        if v >= 0x1000 {
                            reg_vals.insert(ins.op0_register(), v);
                        } else {
                            reg_vals.remove(&ins.op0_register());
                        }
                    }
                    Mnemonic::Add | Mnemonic::Sub | Mnemonic::Inc | Mnemonic::Dec
                        if ins.op_count() >= 1 && matches!(ins.op_kind(0), OpKind::Register) =>
                    {
                        // index walk: keep the region-start value
                    }
                    _ if ins.op_count() >= 1 && matches!(ins.op_kind(0), OpKind::Register) => {
                        reg_vals.remove(&ins.op0_register());
                    }
                    _ => {}
                }
                let is_crypto = matches!(m, Mnemonic::Xor | Mnemonic::Add | Mnemonic::Sub | Mnemonic::Rol | Mnemonic::Ror);
                if !is_crypto || ins.op_count() < 2 {
                    continue;
                }
                let imm = match ins.op_kind(1) {
                    OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => ins.immediate(1) as u64,
                    OpKind::Immediate32 | OpKind::Immediate32to64 => ins.immediate(1) as u64,
                    _ => continue,
                };
                // mask to immediate width so e.g. `xor eax, 0xffffffff` shows 0xffffffff, not a sign-extended 64-bit value
                let imm = match ins.op_kind(1) {
                    OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => imm & 0xff,
                    OpKind::Immediate32 | OpKind::Immediate32to64 => imm & 0xffff_ffff,
                    _ => imm,
                };
                let mem_dst = matches!(ins.op_kind(0),
                    OpKind::Memory | OpKind::MemorySegSI | OpKind::MemorySegESI
                    | OpKind::MemorySegRSI | OpKind::MemorySegDI | OpKind::MemorySegEDI
                    | OpKind::MemoryESDI | OpKind::MemoryESEDI);
                let in_loop = in_any_loop(&loops, ins.ip());
                let imm_width: u8 = match ins.op_kind(1) {
                    OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => 1,
                    _ => 4,
                };
                let op = format!("{:?}", m).to_lowercase();
                let target_va = if mem_dst {
                    match ins.memory_base() {
                        Register::None => Some(ins.memory_displacement64()),
                        Register::RIP | Register::EIP => {
                            // already the resolved absolute address
                            Some(ins.memory_displacement64())
                        }
                        r => reg_vals.get(&r).copied(),
                    }
                } else {
                    None
                };
                let target_len = target_va.and_then(|va| {
                    let rva = va.checked_sub(p.headers.image_base)?;
                    if rva > u32::MAX as u64 {
                        return None;
                    }
                    p.bytes_at_rva(rva as u32).map(|b| b.len())
                });
                // add/sub on a register with a small positive or small negative immediate is pointer
                // and counter arithmetic (`add rax, 4`, `sub rsi, -4`), not a key.
                if !mem_dst && matches!(m, Mnemonic::Add | Mnemonic::Sub) && matches!(ins.op0_register(), Register::RSP | Register::ESP) {
                    continue; // stack adjust
                }
                if !mem_dst && matches!(m, Mnemonic::Add | Mnemonic::Sub) {
                    let small = if imm_width == 1 { imm <= 0x40 || imm >= 0xc0 } else { imm <= 0x1000 || imm >= 0xffff_f000 };
                    if small {
                        continue;
                    }
                }
                let key = if imm <= 0xff { format!("{imm:#04x}") } else { format!("{imm:#010x}") };
                let sec = p.section_of_rva((ins.ip() - p.headers.image_base) as u32)
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| "?".into());
                let conf = if in_loop && mem_dst { "high" } else { "medium" };
                let note = if in_loop && mem_dst {
                    "arithmetic op with constant on memory, inside a backward loop - classic decode loop shape"
                } else if mem_dst {
                    "arithmetic op with constant on memory"
                } else {
                    "arithmetic op with constant (may be ordinary code, not a key)"
                };
                out.push(KeyCandidate {
                    va: format!("{:#x}", ins.ip()),
                    section: sec,
                    instruction: d.fmt_insn(&mut fmt, ins),
                    key,
                    in_loop,
                    confidence: conf.into(),
                    note: note.into(),
                    op,
                    imm,
                    imm_width,
                    target_va,
                    target_len,
                    score: score_of(in_loop, mem_dst, target_va.is_some(), imm_width),
                });
            }
        }
        let _ = entry_va;
        if out.len() >= 64 {
            break;
        }
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.va.cmp(&b.va)));
    out.truncate(64);
    out
}

/// The candidate worth showing first, if any: the highest score with a resolved
/// decode target, which is the one an analyst can test against the bytes.
pub fn best(cands: &[KeyCandidate]) -> Option<&KeyCandidate> {
    cands.iter().filter(|c| c.target_va.is_some()).max_by_key(|c| c.score).or_else(|| cands.first())
}

pub fn print_human(cands: &[KeyCandidate]) {
    if cands.is_empty() {
        println!("no decode-key candidates found in entry-point code");
        return;
    }
    println!("(heuristic hints for triage - NOT verified keys)");
    for c in cands {
        println!("{} {} [{} confidence, score {}]{}", c.va, c.instruction, c.confidence, c.score,
            if c.in_loop { " in-loop" } else { "" });
        if let Some(va) = c.target_va {
            match c.target_len {
                Some(n) => println!("    target {va:#x}, {n} bytes left in its section"),
                None => println!("    target {va:#x}"),
            }
        }
        println!("    key {} - {}", c.key, c.note);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_membership_needs_the_span() {
        let loops = [(0x1000u64, 0x1010u64)];
        assert!(in_any_loop(&loops, 0x1004));
        assert!(in_any_loop(&loops, 0x1010));
        assert!(!in_any_loop(&loops, 0x0fff));
        assert!(!in_any_loop(&loops, 0x1011));
    }

    #[test]
    fn score_prefers_memory_inside_a_loop_with_a_target() {
        assert_eq!(score_of(true, true, true, 1), 6);
        assert_eq!(score_of(true, true, false, 4), 4);
        assert_eq!(score_of(false, true, true, 1), 4);
        assert!(score_of(true, true, true, 1) > score_of(false, false, false, 4));
    }

    #[test]
    fn best_prefers_a_resolved_target() {
        let mk = |va: &str, score: u8, target: Option<u64>| KeyCandidate {
            va: va.into(), section: ".text".into(), instruction: String::new(), key: "0x11".into(), in_loop: true,
            confidence: "high".into(), note: String::new(), op: "xor".into(), imm: 0x11, imm_width: 1,
            target_va: target, target_len: target.map(|_| 100), score,
        };
        let v = vec![mk("0x1", 6, None), mk("0x2", 5, Some(0x4000))];
        assert_eq!(best(&v).map(|c| c.va.as_str()), Some("0x2"));
        assert!(best(&[]).is_none());
    }
}

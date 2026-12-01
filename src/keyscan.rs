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
        // collect backward branch targets across the function
        let mut backward: Vec<u64> = Vec::new();
        for b in &f.blocks {
            for ins in &b.insns {
                match ins.flow_control() {
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                        let t = ins.near_branch_target();
                        if t < ins.ip() {
                            backward.push(t);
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
                let in_loop = backward.iter().any(|&t| t <= ins.ip());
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
                });
            }
        }
        let _ = entry_va;
        if out.len() >= 64 {
            break;
        }
    }
    out.sort_by_key(|c| if c.confidence == "high" { 0 } else { 1 });
    out.truncate(64);
    out
}

pub fn print_human(cands: &[KeyCandidate]) {
    if cands.is_empty() {
        println!("no decode-key candidates found in entry-point code");
        return;
    }
    println!("(heuristic hints for triage - NOT verified keys)");
    for c in cands {
        println!("{} {} [{} confidence]{}", c.va, c.instruction, c.confidence,
            if c.in_loop { " in-loop" } else { "" });
        println!("    key {} - {}", c.key, c.note);
    }
}

//! Jump-table / switch recovery (#31): finds table reads whose target is a run of
//! pointers or offsets into executable memory, i.e. a switch table.
//! Recognised lowerings:
//!   - x64 absolute pointer tables (8-byte entries, `jmp [table + index*8]`)
//!   - x86 absolute pointer tables (4-byte entries, `jmp ds:[table + index*4]`)
//!   - MSVC `/O2` 32-bit offset tables (entries are RVAs from the image base)
//!   - GCC / Clang 32-bit offset tables (entries are signed offsets from a code
//!     label loaded with `lea` right before the dispatch)
use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use iced_x86::{Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize, Debug, Clone)]
pub struct JumpTable {
    pub table_va: u64,
    pub entries: usize,
    pub kind: String,
    /// every target up to the table cap (VA): the pseudo view renders one case per entry,
    /// so a display-sized sample here showed half a dispatch and called the rest a summary
    pub targets: Vec<u64>,
    /// addresses of instructions that reference the table
    pub referenced_from: Vec<u64>,
    /// for offset tables: the code address the entries are relative to
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_to: Option<u64>,
}

const MAX_ABS: usize = 256;
const MAX_OFF: usize = 512;

fn read_u32(p: &Parsed, rva: u32) -> Option<u32> {
    let o = p.rva_to_offset(rva)?;
    Some(u32::from_le_bytes(p.bytes.get(o..o + 4)?.try_into().ok()?))
}
fn read_i32(p: &Parsed, rva: u32) -> Option<i64> {
    read_u32(p, rva).map(|v| v as i32 as i64)
}
fn read_u64(p: &Parsed, rva: u32) -> Option<u64> {
    let o = p.rva_to_offset(rva)?;
    Some(u64::from_le_bytes(p.bytes.get(o..o + 8)?.try_into().ok()?))
}

/// rva inside a mapped, readable, non-executable data section?
fn in_data(p: &Parsed, rva: u32) -> bool {
    p.section_of_rva(rva).map(|s| s.readable && !s.executable).unwrap_or(false)
}

fn is_exec_va(p: &Parsed, base: u64, va: u64) -> bool {
    if va < base || va - base > u32::MAX as u64 {
        return false;
    }
    p.section_of_rva((va - base) as u32).map(|s| s.executable).unwrap_or(false)
}

fn distinct(targets: &[u64]) -> usize {
    targets.iter().collect::<BTreeSet<_>>().len()
}

/// Consecutive qwords that point into executable sections (x64 absolute table).
fn abs_table_len(p: &Parsed, rva: u32, base: u64, max: usize) -> (usize, Vec<u64>) {
    let mut n = 0;
    let mut targets = Vec::new();
    while n < max {
        let Some(v) = read_u64(p, rva + (n as u32) * 8) else { break };
        if !is_exec_va(p, base, v) {
            break;
        }
        if targets.len() < max {
            targets.push(v);
        }
        n += 1;
    }
    (n, targets)
}

/// Consecutive dwords that are absolute virtual addresses of executable code
/// (x86 absolute table).
fn abs32_table_len(p: &Parsed, rva: u32, base: u64, max: usize) -> (usize, Vec<u64>) {
    let mut n = 0;
    let mut targets = Vec::new();
    while n < max {
        let Some(v) = read_u32(p, rva + (n as u32) * 4) else { break };
        let va = v as u64;
        if !is_exec_va(p, base, va) {
            break;
        }
        if targets.len() < max {
            targets.push(va);
        }
        n += 1;
    }
    (n, targets)
}

/// MSVC /O2 offset table: consecutive u32 offsets that all land in executable
/// memory relative to the image base.
fn off32_table_len(p: &Parsed, rva: u32, max: usize) -> (usize, Vec<u64>) {
    let mut n = 0;
    let mut targets = Vec::new();
    let base = p.headers.image_base;
    while n < max {
        let Some(off) = read_u32(p, rva + (n as u32) * 4) else { break };
        if !p.section_of_rva(off).map(|s| s.executable).unwrap_or(false) {
            break;
        }
        if targets.len() < max {
            targets.push(base + off as u64);
        }
        n += 1;
    }
    (n, targets)
}

/// GCC / Clang offset table: signed 32-bit offsets from a code label that the
/// dispatcher loaded with `lea`. A real table maps its first case to the label
/// itself, so a zero entry is required before the shape is accepted.
fn rel_table_len(p: &Parsed, rva: u32, rel_base: u64, max: usize) -> (usize, Vec<u64>) {
    let base = p.headers.image_base;
    let mut n = 0;
    let mut targets = Vec::new();
    let mut zero_seen = false;
    while n < max {
        let Some(off) = read_i32(p, rva + (n as u32) * 4) else { break };
        if off == 0 {
            if zero_seen {
                break;
            }
            zero_seen = true;
        }
        let va = rel_base.wrapping_add_signed(off);
        if !is_exec_va(p, base, va) {
            break;
        }
        if targets.len() < max {
            targets.push(va);
        }
        n += 1;
    }
    if !zero_seen {
        return (0, Vec::new());
    }
    (n, targets)
}

/// What kind of switch table sits at virtual address `t`, if any.
/// `rel_base` is the code address a relative-offset table's entries are measured
/// from (the `lea` target seen before the dispatch), when one is known.
fn classify(p: &Parsed, t: u64, rel_base: Option<u64>) -> Option<(usize, &'static str, Vec<u64>, Option<u64>)> {
    let base = p.headers.image_base;
    if t < base || t - base > u32::MAX as u64 {
        return None;
    }
    let rva = (t - base) as u32;
    if !in_data(p, rva) {
        return None;
    }
    if rva % 4 == 0 {
        if p.headers.bits == 64 {
            let (n, targets) = abs_table_len(p, rva, base, MAX_ABS);
            if n >= 3 && distinct(&targets) >= 2 {
                return Some((n, "absolute pointers", targets, None));
            }
        } else {
            let (n, targets) = abs32_table_len(p, rva, base, MAX_ABS);
            if n >= 3 && distinct(&targets) >= 2 {
                return Some((n, "absolute pointers", targets, None));
            }
        }
    }
    if let Some(rb) = rel_base {
        if rva % 4 == 0 {
            let (n, targets) = rel_table_len(p, rva, rb, MAX_OFF);
            if n >= 4 && distinct(&targets) >= 2 {
                return Some((n, "32-bit relative offsets", targets, Some(rb)));
            }
        }
    }
    if rva % 4 == 0 {
        let (n, targets) = off32_table_len(p, rva, MAX_OFF);
        if n >= 4 && distinct(&targets) >= 2 {
            return Some((n, "32-bit offsets", targets, None));
        }
    }
    None
}

fn in_data_va(p: &Parsed, t: u64) -> bool {
    let base = p.headers.image_base;
    t >= base && t - base <= u32::MAX as u64 && in_data(p, (t - base) as u32)
}

/// Virtual address of the data the instruction indexes through, if it indexes
/// through data at all: either a rip-relative read or an absolute x86 address
/// combined with an index register (`jmp ds:[table + eax*4]`).
fn table_operand_va(ins: &iced_x86::Instruction) -> Option<u64> {
    let mem0 = ins.op0_kind() == OpKind::Memory;
    let mem1 = ins.op1_kind() == OpKind::Memory;
    if !mem0 && !mem1 {
        return None;
    }
    if ins.is_ip_rel_memory_operand() {
        return Some(ins.ip_rel_memory_address());
    }
    if ins.memory_base() == Register::None && ins.memory_index() != Register::None {
        return Some(ins.memory_displacement64());
    }
    None
}

pub fn find(p: &Parsed, max_funcs: usize) -> Vec<JumpTable> {
    let mut d = Disassembler::new(p);
    let funcs = d.discover(max_funcs);
    let mut tables: Vec<JumpTable> = Vec::new();
    for f in &funcs {
        for b in &f.blocks {
            // the code label a relative table is measured from, when the block
            // loads one before the dispatch
            let mut rel_base: Option<u64> = None;
            // a data label loaded with `lea`, which the indexed read then indexes
            let mut data_table: Option<(u64, u64)> = None;
            for ins in &b.insns {
                if ins.mnemonic() == Mnemonic::Lea && ins.op1_kind() == OpKind::Memory && ins.is_ip_rel_memory_operand() {
                    let t = ins.ip_rel_memory_address();
                    if in_data_va(p, t) {
                        data_table = Some((t, ins.ip()));
                    } else if is_exec_va(p, p.headers.image_base, t) {
                        rel_base = Some(t);
                    }
                    continue;
                }
                let Some(t) = table_operand_va(ins) else { continue };
                if let Some(jt) = tables.iter_mut().find(|jt| jt.table_va == t) {
                    if !jt.referenced_from.contains(&ins.ip()) {
                        jt.referenced_from.push(ins.ip());
                    }
                    continue;
                }
                let Some((entries, kind, targets, relative_to)) = classify(p, t, rel_base) else { continue };
                tables.push(JumpTable {
                    table_va: t,
                    entries,
                    kind: kind.into(),
                    targets,
                    referenced_from: vec![ins.ip()],
                    relative_to,
                });
            }
            // relative-offset shape: `lea base, code` + `lea table, data` + indexed read
            if let (Some((t, ip)), Some(rb)) = (data_table, rel_base) {
                if !tables.iter().any(|jt| jt.table_va == t) {
                    if let Some((entries, kind, targets, relative_to)) = classify(p, t, Some(rb)) {
                        tables.push(JumpTable {
                            table_va: t,
                            entries,
                            kind: kind.into(),
                            targets,
                            referenced_from: vec![ip],
                            relative_to,
                        });
                    }
                }
            }
        }
    }
    for jt in &mut tables {
        jt.referenced_from.sort_unstable();
    }
    tables.sort_by_key(|t| t.table_va);
    tables
}

pub fn print_human(tables: &[JumpTable]) {
    if tables.is_empty() {
        println!("no jump tables found (direct switch lowering, or tables not referenced through an indexed read)");
        return;
    }
    println!("{} possible jump table(s):", tables.len());
    for t in tables {
        let from = t.referenced_from.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", ");
        match t.relative_to {
            Some(rb) => println!("  {:#x}: {} entries ({} relative to {:#x}), referenced from {}", t.table_va, t.entries, t.kind, rb, from),
            None => println!("  {:#x}: {} entries ({}), referenced from {}", t.table_va, t.entries, t.kind, from),
        }
        for (i, tg) in t.targets.iter().enumerate() {
            println!("      [{i}] -> {tg:#x}");
        }
        if t.entries > t.targets.len() {
            println!("      ... +{} more targets (--json for all)", t.entries - t.targets.len());
        }
    }
}

/// Describe the jump table at virtual address `t`, if the bytes there look like
/// one (same tests as `find`, but for one address; used by the pseudo-C printer).
pub fn table_at(p: &Parsed, t: u64) -> Option<JumpTable> {
    let (entries, kind, targets, relative_to) = classify(p, t, None)?;
    Some(JumpTable { table_va: t, entries, kind: kind.into(), targets, referenced_from: vec![], relative_to })
}

/// Same as `table_at`, but told which code address a relative-offset table is
/// measured from (the `lea` target the dispatcher loaded).
pub fn table_at_with(p: &Parsed, t: u64, rel_base: Option<u64>) -> Option<JumpTable> {
    let (entries, kind, targets, relative_to) = classify(p, t, rel_base)?;
    Some(JumpTable { table_va: t, entries, kind: kind.into(), targets, referenced_from: vec![], relative_to })
}

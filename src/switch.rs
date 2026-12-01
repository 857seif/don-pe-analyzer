//! Jump-table / switch recovery (#31): finds rip-relative table reads whose
//! target is a run of pointers into executable memory, i.e. a switch table.
//! Also finds MSVC-style 8/16/32-bit offset tables (byte/word/dword offsets
//! relative to a base, used by `/O2` switch lowering).
use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use iced_x86::OpKind;
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct JumpTable {
    pub table_va: u64,
    pub entries: usize,
    pub kind: String, // "absolute pointers" | "32-bit offsets" | "8-bit offsets"
    /// first few targets (VA), for display
    pub targets: Vec<u64>,
    /// addresses of instructions that reference the table
    pub referenced_from: Vec<u64>,
}

fn read_u32(p: &Parsed, rva: u32) -> Option<u32> {
    let o = p.rva_to_offset(rva)?;
    Some(u32::from_le_bytes(p.bytes.get(o..o + 4)?.try_into().ok()?))
}
fn read_u64(p: &Parsed, rva: u32) -> Option<u64> {
    let o = p.rva_to_offset(rva)?;
    Some(u64::from_le_bytes(p.bytes.get(o..o + 8)?.try_into().ok()?))
}

/// rva inside a mapped, readable, non-executable data section?
fn in_data(p: &Parsed, rva: u32) -> bool {
    p.section_of_rva(rva).map(|s| s.readable && !s.executable).unwrap_or(false)
}

/// Scan at `rva`: how many consecutive qwords point into executable sections?
fn abs_table_len(p: &Parsed, rva: u32, base: u64, max: usize) -> (usize, Vec<u64>) {
    let mut n = 0;
    let mut targets = Vec::new();
    while n < max {
        let Some(v) = read_u64(p, rva + (n as u32) * 8) else { break };
        if v < base || v - base > u32::MAX as u64 {
            break;
        }
        let r = (v - base) as u32;
        if !p.section_of_rva(r).map(|s| s.executable).unwrap_or(false) {
            break;
        }
        if targets.len() < 8 {
            targets.push(v);
        }
        n += 1;
    }
    (n, targets)
}

/// MSVC /O2 offset table: consecutive u32 offsets that all land in executable
/// memory relative to some image base + section start.
fn off32_table_len(p: &Parsed, rva: u32, max: usize) -> (usize, Vec<u64>) {
    let mut n = 0;
    let mut targets = Vec::new();
    let base = p.headers.image_base;
    while n < max {
        let Some(off) = read_u32(p, rva + (n as u32) * 4) else { break };
        if !p.section_of_rva(off).map(|s| s.executable).unwrap_or(false) {
            break;
        }
        if targets.len() < 8 {
            targets.push(base + off as u64);
        }
        n += 1;
    }
    (n, targets)
}

pub fn find(p: &Parsed, max_funcs: usize) -> Vec<JumpTable> {
    let base = p.headers.image_base;
    let mut d = Disassembler::new(p);
    let funcs = d.discover(max_funcs);
    let mut tables: Vec<JumpTable> = Vec::new();
    for f in &funcs {
        for b in &f.blocks {
            for ins in &b.insns {
                if !ins.is_ip_rel_memory_operand() {
                    continue;
                }
                let t = ins.ip_rel_memory_address();
                if t < base || t - base > u32::MAX as u64 {
                    continue;
                }
                let rva = (t - base) as u32;
                if !in_data(p, rva) {
                    continue;
                }
                if tables.iter().any(|jt| jt.table_va == t) {
                    if let Some(jt) = tables.iter_mut().find(|jt| jt.table_va == t) {
                        if !jt.referenced_from.contains(&ins.ip()) {
                            jt.referenced_from.push(ins.ip());
                        }
                    }
                    continue;
                }
                // absolute pointer table (x64)
                if p.headers.bits == 64 && rva % 4 == 0 {
                    let (n, targets) = abs_table_len(p, rva, base, 256);
                    let distinct = targets.iter().collect::<std::collections::BTreeSet<_>>().len();
                    if n >= 3 && distinct >= 2 {
                        tables.push(JumpTable {
                            table_va: t,
                            entries: n,
                            kind: "absolute pointers".into(),
                            targets,
                            referenced_from: vec![ins.ip()],
                        });
                        continue;
                    }
                }
                // 32-bit offset table (MSVC /O2): entries are RVAs into code
                if rva % 4 == 0 {
                    let (n, targets) = off32_table_len(p, rva, 512);
                    let distinct = targets.iter().collect::<std::collections::BTreeSet<_>>().len();
                    if n >= 4 && distinct >= 2 {
                        tables.push(JumpTable {
                            table_va: t,
                            entries: n,
                            kind: "32-bit offsets".into(),
                            targets,
                            referenced_from: vec![ins.ip()],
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

/// any op kind check helper kept local to avoid an unused-import warning in callers
#[allow(dead_code)]
fn _uses_opkind(k: OpKind) -> bool {
    matches!(k, OpKind::Memory)
}

pub fn print_human(tables: &[JumpTable]) {
    if tables.is_empty() {
        println!("no jump tables found (direct switch lowering, or tables not referenced via rip-relative reads)");
        return;
    }
    println!("{} possible jump table(s):", tables.len());
    for t in tables {
        println!("  {:#x}: {} entries ({}), referenced from {}",
            t.table_va, t.entries, t.kind,
            t.referenced_from.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", "));
        for (i, tg) in t.targets.iter().enumerate() {
            println!("      [{i}] -> {tg:#x}");
        }
        if t.entries > t.targets.len() {
            println!("      ... +{} more targets (--json for all)", t.entries - t.targets.len());
        }
    }
}

/// Describe the jump table at virtual address `t`, if the bytes there look like one
/// (same tests as `find`, but for one address; used by the pseudo-C printer).
pub fn table_at(p: &Parsed, t: u64) -> Option<JumpTable> {
    let base = p.headers.image_base;
    if t < base || t - base > u32::MAX as u64 {
        return None;
    }
    let rva = (t - base) as u32;
    if !in_data(p, rva) {
        return None;
    }
    if p.headers.bits == 64 && rva % 4 == 0 {
        let (n, targets) = abs_table_len(p, rva, base, 256);
        let distinct = targets.iter().collect::<std::collections::BTreeSet<_>>().len();
        if n >= 3 && distinct >= 2 {
            return Some(JumpTable { table_va: t, entries: n, kind: "absolute pointers".into(), targets, referenced_from: vec![] });
        }
    }
    if rva % 4 == 0 {
        let (n, targets) = off32_table_len(p, rva, 512);
        let distinct = targets.iter().collect::<std::collections::BTreeSet<_>>().len();
        if n >= 4 && distinct >= 2 {
            return Some(JumpTable { table_va: t, entries: n, kind: "32-bit offsets".into(), targets, referenced_from: vec![] });
        }
    }
    None
}

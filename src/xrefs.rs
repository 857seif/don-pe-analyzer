//! Cross-references (code + data) and a whole-file direct-call graph. (backlog #36, #37)
use crate::apis::ApiHit;
use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use iced_x86::{FlowControl, Mnemonic, OpKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum XrefKind {
    Call,
    Jump,
    CondJump,
    DataRead,
    DataWrite,
}

impl std::fmt::Display for XrefKind {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let s = match self {
            XrefKind::Call => "call",
            XrefKind::Jump => "jmp",
            XrefKind::CondJump => "jcc",
            XrefKind::DataRead => "read",
            XrefKind::DataWrite => "write",
        };
        write!(f, "{s}")
    }
}

#[derive(Serialize, Clone)]
pub struct Xref {
    pub from: u64,
    /// start of the function the reference sits in, so a whole function can be asked about
    pub from_func: u64,
    pub to: u64,
    pub kind: XrefKind,
    /// resolved name of the target when known (function / import / string preview)
    pub target: String,
}

#[derive(Serialize)]
pub struct XrefResult {
    pub xrefs: Vec<Xref>,
    /// caller -> callees (direct calls only, whole file)
    pub call_graph: BTreeMap<String, BTreeSet<String>>,
}

fn short_string_at(p: &Parsed, va: u64, base: u64) -> Option<String> {
    if va < base || va - base > u32::MAX as u64 {
        return None;
    }
    let bytes = p.bytes_at_rva((va - base) as u32)?;
    let mut s = String::new();
    for &b in bytes.iter().take(40) {
        if b == 0 {
            break;
        }
        if !(0x20..0x7f).contains(&b) {
            return None;
        }
        s.push(b as char);
    }
    if s.len() >= 4 {
        Some(format!("\"{s}\""))
    } else {
        None
    }
}

/// Scan every discovered function and collect code + data xrefs plus the call graph.
/// `max_funcs` caps discovery (same cap as `functions`).
pub fn build(p: &Parsed, max_funcs: usize) -> XrefResult {
    let mut d = Disassembler::new(p);
    let funcs = d.discover(max_funcs);
    let mut xrefs: Vec<Xref> = Vec::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in &funcs {
        for b in &f.blocks {
            for ins in &b.insns {
                match ins.flow_control() {
                    FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                        let kind = match ins.flow_control() {
                            FlowControl::Call => XrefKind::Call,
                            FlowControl::UnconditionalBranch => XrefKind::Jump,
                            _ => XrefKind::CondJump,
                        };
                        if matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                            let to = ins.near_branch_target();
                            let target = d.name_of(to);
                            if kind == XrefKind::Call {
                                graph.entry(f.name.clone()).or_default().insert(target.clone());
                            }
                            xrefs.push(Xref { from: ins.ip(), from_func: f.start, to, kind, target });
                        }
                    }
                    _ => {}
                }
                // data xrefs: RIP-relative (x64) or absolute memory operands
                let is_write = ins.op0_kind() == OpKind::Memory
                    && !matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Lea);
                let va = if ins.is_ip_rel_memory_operand() {
                    Some(ins.ip_rel_memory_address())
                } else {
                    // absolute [disp] with no base/index (x86 style)
                    (0..ins.op_count()).find_map(|i| {
                        if ins.op_kind(i) == OpKind::Memory
                            && ins.memory_base() == Register::None
                            && ins.memory_index() == Register::None
                        {
                            Some(ins.memory_displacement64())
                        } else {
                            None
                        }
                    })
                };
                if let Some(va) = va {
                    let target = if let Some(name) = d.iat.get(&va) {
                        name.clone()
                    } else if let Some(name) = d.names.get(&va) {
                        name.clone()
                    } else if let Some(s) = short_string_at(p, va, d.base) {
                        s
                    } else {
                        continue;
                    };
                    xrefs.push(Xref {
                        from: ins.ip(),
                        from_func: f.start,
                        to: va,
                        kind: if is_write { XrefKind::DataWrite } else { XrefKind::DataRead },
                        target,
                    });
                }
            }
        }
    }
    xrefs.sort_by_key(|x| (x.to, x.from));
    XrefResult { xrefs, call_graph: graph }
}

use iced_x86::Register;

/// For each interesting API hit, the code sites that reference it (direct
/// calls to a thunk, or IAT loads feeding an indirect call). Sorted by hit
/// order; each site list is sorted, deduped, capped at 16.
pub fn api_call_sites(r: &XrefResult, hits: &[ApiHit]) -> Vec<(String, Vec<u64>)> {
    hits.iter()
        .map(|h| {
            let suffix = format!("!{}", h.function);
            let mut sites: Vec<u64> = r
                .xrefs
                .iter()
                .filter(|x| x.target.ends_with(&suffix) || x.target.eq_ignore_ascii_case(&h.function))
                .map(|x| x.from)
                .collect();
            sites.sort_unstable();
            sites.dedup();
            sites.truncate(16);
            (format!("{}!{}", h.dll, h.function), sites)
        })
        .filter(|(_, s)| !s.is_empty())
        .collect()
}

pub fn print_human(r: &XrefResult, to_filter: Option<u64>, from_filter: Option<u64>) {
    if let Some(from) = from_filter {
        let hits: Vec<&Xref> = r.xrefs.iter().filter(|x| x.from == from || x.from_func == from).collect();
        if hits.is_empty() {
            println!("nothing is referenced from {from:#x}");
            return;
        }
        println!("{} references out of {from:#x}", hits.len());
        let mut seen: BTreeMap<(u64, String), (XrefKind, usize)> = BTreeMap::new();
        for x in hits {
            let e = seen.entry((x.to, x.target.clone())).or_insert((x.kind.clone(), 0));
            e.1 += 1;
        }
        let mut rows: Vec<_> = seen.into_iter().collect();
        rows.sort_by(|a, b| a.0 .0.cmp(&b.0 .0));
        for ((to, target), (kind, n)) in rows {
            println!("  {to:#x}  {:<6} {n:>3}x  {target}", kind);
        }
        return;
    }
    match to_filter {
        Some(to) => {
            let hits: Vec<&Xref> = r.xrefs.iter().filter(|x| x.to == to).collect();
            if hits.is_empty() {
                println!("no xrefs to {to:#x}");
            }
            for x in hits {
                println!("{:#x}  {:<6} -> {:#x}  {}", x.from, x.kind, x.to, x.target);
            }
        }
        None => {
            println!("{} xrefs total (use --to <addr> to filter, --json for all)", r.xrefs.len());
            let mut counts: BTreeMap<(&String, &u64), usize> = BTreeMap::new();
            for x in &r.xrefs {
                *counts.entry((&x.target, &x.to)).or_default() += 1;
            }
            let mut top: Vec<_> = counts.into_iter().collect();
            top.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
            println!("most-referenced targets:");
            for ((t, to), c) in top.into_iter().take(30) {
                println!("  {c:>5}x  {to:#x}  {t}");
            }
        }
    }
}

pub fn print_callgraph(r: &XrefResult, dot: bool) {
    if dot {
        println!("digraph callgraph {{");
        println!("  node [fontname=\"monospace\"];");
        let mut targets: BTreeSet<&String> = BTreeSet::new();
        for (caller, callees) in &r.call_graph {
            for c in callees {
                targets.insert(c);
                println!("  \"{caller}\" -> \"{c}\";");
            }
        }
        println!("}}");
    } else {
        let mut indeg: BTreeMap<&String, usize> = BTreeMap::new();
        for callees in r.call_graph.values() {
            for c in callees {
                *indeg.entry(c).or_default() += 1;
            }
        }
        println!("{} functions, {} call edges", r.call_graph.len(), r.call_graph.values().map(|s| s.len()).sum::<usize>());
        println!("most-called functions:");
        let mut top: Vec<_> = indeg.into_iter().collect();
        top.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
        for (name, c) in top.into_iter().take(30) {
            println!("  {c:>5}x  {name}");
        }
    }
}

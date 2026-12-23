//! Phases 1b + 2: function discovery, x86/x64 disassembly, basic blocks, control-flow graph.
use crate::pe_info::Parsed;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone)]
pub struct Block {
    pub start: u64,
    pub insns: Vec<Instruction>,
    pub succ: Vec<u64>,
}

#[derive(Clone)]
pub struct Function {
    pub start: u64,
    pub name: String,
    pub blocks: Vec<Block>,
    pub calls: BTreeSet<u64>,
}

pub struct Disassembler<'a> {
    pub p: &'a Parsed,
    pub bits: u32,
    pub base: u64,
    /// va of IAT slot -> "dll!func"
    pub iat: HashMap<u64, String>,
    pub names: BTreeMap<u64, String>,
}

#[derive(Serialize)]
pub struct JsonInsn {
    pub addr: String,
    pub bytes: String,
    pub text: String,
}
#[derive(Serialize)]
pub struct JsonBlock {
    pub start: String,
    pub successors: Vec<String>,
    pub instructions: Vec<JsonInsn>,
}
#[derive(Serialize)]
pub struct JsonFunc {
    pub name: String,
    pub start: String,
    pub blocks: Vec<JsonBlock>,
}

impl<'a> Disassembler<'a> {
    pub fn new(p: &'a Parsed) -> Self {
        let base = p.headers.image_base;
        let mut iat = HashMap::new();
        for i in p.imports.iter().chain(p.delay_imports.iter()) {
            iat.insert(base + i.iat_rva, format!("{}!{}", i.dll, i.name));
        }
        let mut names = BTreeMap::new();
        names.insert(base + p.headers.entry_rva as u64, "entry_point".to_string());
        for e in &p.exports {
            if e.forwarded_to.is_none() {
                let n = e.name.clone().unwrap_or_else(|| format!("export_{:x}", e.rva));
                names.insert(base + e.rva as u64, n);
            }
        }
        if let Some(tls) = &p.tls {
            for (i, &cb) in tls.callbacks.iter().enumerate() {
                names.insert(cb, format!("tls_callback_{i}"));
            }
        }
        Disassembler { p, bits: p.headers.bits, base, iat, names }
    }

    pub fn is_exec(&self, va: u64) -> bool {
        va >= self.base
            && va - self.base < u32::MAX as u64
            && self
                .p
                .section_of_rva((va - self.base) as u32)
                .map(|s| s.executable)
                .unwrap_or(false)
    }

    pub fn name_of(&self, va: u64) -> String {
        self.names.get(&va).cloned().unwrap_or_else(|| format!("sub_{va:x}"))
    }

    /// Entry point + exports + (recursively) direct call targets. Capped at `max`.
    pub fn discover(&mut self, max: usize) -> Vec<Function> {
        let mut queue: Vec<u64> = self.names.keys().copied().collect();
        // x64 .pdata lists every function with unwind info, including ones only reached
        // indirectly (vtables, callbacks). This is authoritative, not a guess.
        // Pushed at the front: the queue is a stack, so these are decoded last and never
        // starve entry-point/export/call-graph discovery when `max` is small.
        let seeds: Vec<u64> = self.p.exceptions.iter().rev().map(|rf| self.base + rf.begin_rva as u64).collect();
        queue.splice(0..0, seeds);
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        let mut funcs = Vec::new();
        while let Some(a) = queue.pop() {
            if funcs.len() >= max {
                break;
            }
            if !seen.insert(a) || !self.is_exec(a) {
                continue;
            }
            let f = self.decode_function(a);
            for &c in &f.calls {
                if !seen.contains(&c) {
                    queue.push(c);
                }
            }
            if !f.blocks.is_empty() {
                funcs.push(f);
            }
        }
        funcs.sort_by_key(|f| f.start);
        self.name_functions(&mut funcs);
        funcs
    }

    /// Give unnamed functions a meaningful name when the evidence is direct:
    /// `thunk_<Api>` for a bare `jmp [IAT]` stub, `<Api>_wrapper` for a tiny function
    /// whose only call is one import. Everything else stays `sub_<va>`.
    fn name_functions(&mut self, funcs: &mut [Function]) {
        let mut used: BTreeSet<String> = self.names.values().cloned().collect();
        for f in funcs.iter_mut() {
            if self.names.contains_key(&f.start) {
                continue;
            }
            let n_ins: usize = f.blocks.iter().map(|b| b.insns.len()).sum();
            let mut imps: Vec<String> = Vec::new();
            let mut direct_calls = 0;
            let mut jmp_thunk = false;
            for b in &f.blocks {
                for ins in &b.insns {
                    if let Some(t) = self.import_target(ins) {
                        match ins.flow_control() {
                            FlowControl::Call => imps.push(t),
                            FlowControl::IndirectBranch if n_ins == 1 => jmp_thunk = true,
                            _ => {}
                        }
                    } else if ins.flow_control() == FlowControl::Call {
                        direct_calls += 1;
                    }
                }
            }
            let api = |t: &String| t.rsplit('!').next().unwrap_or(t).to_string();
            let cand = if jmp_thunk {
                f.blocks[0].insns.first().and_then(|i| self.import_target(i)).map(|t| format!("thunk_{}", api(&t)))
            } else if n_ins <= 14 && direct_calls == 0 && imps.len() == 1 {
                Some(format!("{}_wrapper", api(&imps[0])))
            } else {
                None
            };
            if let Some(mut name) = cand {
                if name.len() > 60 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                if used.contains(&name) {
                    name = format!("{name}_{:x}", f.start);
                }
                used.insert(name.clone());
                self.names.insert(f.start, name.clone());
                f.name = name;
            }
        }
    }

    /// Decode the function at `va` whether or not recursive descent reached it.
    ///
    /// A stub can run from a handler the entry point never falls through to, and
    /// an address the caller named outright is worth decoding even when the
    /// discovery pass never found it.
    pub fn function_at(&self, va: u64) -> Option<Function> {
        if !self.is_exec(va) {
            return None;
        }
        let f = self.decode_function(va);
        if f.blocks.is_empty() {
            None
        } else {
            Some(f)
        }
    }

    pub fn decode_function(&self, start: u64) -> Function {
        let mut insns: BTreeMap<u64, Instruction> = BTreeMap::new();
        let mut leaders: BTreeSet<u64> = BTreeSet::new();
        let mut calls = BTreeSet::new();
        let mut work = vec![start];
        leaders.insert(start);
        let mut budget = 30000usize;
        while let Some(mut a) = work.pop() {
            let Some(code) = self.p.bytes_at_rva((a - self.base) as u32) else { continue };
            let mut dec = Decoder::with_ip(self.bits, code, a, DecoderOptions::NONE);
            // a data label loaded with `lea` in this run of instructions; a jump-table
            // dispatch reads its table through it
            let mut data_lea: Option<u64> = None;
            while dec.can_decode() {
                if insns.contains_key(&a) || budget == 0 {
                    break;
                }
                let ins = dec.decode();
                if ins.is_invalid() {
                    break;
                }
                budget -= 1;
                insns.insert(a, ins);
                a = ins.next_ip();
                let tgt = || {
                    let t = ins.near_branch_target();
                    if self.is_exec(t) { Some(t) } else { None }
                };
                if ins.mnemonic() == Mnemonic::Lea && ins.op1_kind() == OpKind::Memory && ins.is_ip_rel_memory_operand() {
                    let t = ins.ip_rel_memory_address();
                    let in_data = t >= self.base
                        && t - self.base <= u32::MAX as u64
                        && self.p.section_of_rva((t - self.base) as u32).map(|s| s.readable && !s.executable).unwrap_or(false);
                    if in_data {
                        data_lea = Some(t);
                    }
                }
                // a switch table names code the recursive descent cannot reach any other
                // way: its cases are real blocks, so seed them here
                if ins.flow_control() == FlowControl::IndirectBranch && ins.mnemonic() == Mnemonic::Jmp {
                    let table = if ins.is_ip_rel_memory_operand() {
                        Some(ins.ip_rel_memory_address())
                    } else if ins.memory_base() == Register::None && ins.memory_index() != Register::None {
                        Some(ins.memory_displacement64())
                    } else {
                        data_lea
                    };
                    if let Some(t) = table {
                        if let Some(jt) = crate::switch::table_at(self.p, t) {
                            for target in jt.targets {
                                if self.is_exec(target) && !insns.contains_key(&target) {
                                    leaders.insert(target);
                                    work.push(target);
                                }
                            }
                        }
                    }
                }
                match ins.flow_control() {
                    FlowControl::Next => {}
                    FlowControl::Call => {
                        if matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                            if let Some(t) = tgt() {
                                calls.insert(t);
                            }
                        }
                    }
                    FlowControl::UnconditionalBranch => {
                        if let Some(t) = tgt() {
                            leaders.insert(t);
                            work.push(t);
                        }
                        break;
                    }
                    FlowControl::ConditionalBranch => {
                        if let Some(t) = tgt() {
                            leaders.insert(t);
                            work.push(t);
                        }
                        leaders.insert(a);
                    }
                    FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => break,
                    _ => {}
                }
                if ins.mnemonic() == Mnemonic::Int3 {
                    break;
                }
            }
        }
        // group into blocks
        let mut blocks: Vec<Block> = Vec::new();
        let mut prev_end: Option<u64> = None;
        let mut prev_term = true;
        for (&addr, &ins) in &insns {
            let new_block = leaders.contains(&addr) || prev_end != Some(addr) || prev_term;
            if new_block {
                blocks.push(Block { start: addr, insns: Vec::new(), succ: Vec::new() });
            }
            blocks.last_mut().unwrap().insns.push(ins);
            prev_end = Some(ins.next_ip());
            prev_term = matches!(
                ins.flow_control(),
                FlowControl::UnconditionalBranch | FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception
            ) || ins.mnemonic() == Mnemonic::Int3;
        }
        for i in 0..blocks.len() {
            let last = *blocks[i].insns.last().unwrap();
            let next = last.next_ip();
            let mut succ = Vec::new();
            let t = last.near_branch_target();
            match last.flow_control() {
                FlowControl::UnconditionalBranch => {
                    if insns.contains_key(&t) {
                        succ.push(t)
                    }
                }
                FlowControl::ConditionalBranch => {
                    if insns.contains_key(&t) {
                        succ.push(t)
                    }
                    if insns.contains_key(&next) {
                        succ.push(next)
                    }
                }
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => {}
                _ => {
                    if last.mnemonic() != Mnemonic::Int3 && insns.contains_key(&next) {
                        succ.push(next)
                    }
                }
            }
            blocks[i].succ = succ;
        }
        blocks.sort_by_key(|b| (b.start != start, b.start));
        Function { start, name: self.name_of(start), blocks, calls }
    }

    pub fn fmt_insn(&self, f: &mut IntelFormatter, ins: &Instruction) -> String {
        let mut s = String::new();
        f.format(ins, &mut s);
        s
    }

    pub fn formatter() -> IntelFormatter {
        let mut f = IntelFormatter::new();
        f.options_mut().set_hex_prefix("0x");
        f.options_mut().set_hex_suffix("");
        f.options_mut().set_uppercase_hex(false);
        f.options_mut().set_space_after_operand_separator(true);
        f
    }

    /// Resolve an indirect call/jmp through an IAT slot to its import name.
    pub fn import_target(&self, ins: &Instruction) -> Option<String> {
        if ins.op0_kind() == OpKind::Memory && (ins.memory_base() == iced_x86::Register::None || ins.is_ip_rel_memory_operand()) {
            let va = ins.memory_displacement64();
            return self.iat.get(&va).cloned();
        }
        None
    }

    pub fn to_json(&self, f: &Function) -> JsonFunc {
        let mut fm = Self::formatter();
        JsonFunc {
            name: f.name.clone(),
            start: format!("0x{:x}", f.start),
            blocks: f
                .blocks
                .iter()
                .map(|b| JsonBlock {
                    start: format!("0x{:x}", b.start),
                    successors: b.succ.iter().map(|s| format!("0x{s:x}")).collect(),
                    instructions: b
                        .insns
                        .iter()
                        .map(|i| {
                            let off = self.p.rva_to_offset((i.ip() - self.base) as u32).unwrap_or(0);
                            let bytes = self.p.bytes[off..off + i.len()]
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            JsonInsn { addr: format!("0x{:x}", i.ip()), bytes, text: self.fmt_insn(&mut fm, i) }
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    pub fn print_listing(&self, f: &Function) {
        self.print_listing_refs(f, &[]);
    }

    /// A data address an instruction touches, when the instruction names one.
    fn data_ref(&self, i: &Instruction) -> Option<u64> {
        if i.is_ip_rel_memory_operand() {
            return Some(i.ip_rel_memory_address());
        }
        if i.op_count() >= 1 && i.op0_kind() == OpKind::Memory && i.memory_base() == Register::None && i.memory_index() == Register::None {
            let d = i.memory_displacement64();
            if d >= self.base {
                return Some(d);
            }
        }
        for n in 0..i.op_count() {
            match i.op_kind(n) {
                OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                    let v = i.immediate(n);
                    if v >= self.base && v < self.base + 0x4000_0000 {
                        return Some(v);
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn print_listing_refs(&self, f: &Function, strings: &[(u64, String)]) {
        print!("{}", self.listing_text(f, strings));
    }

    /// The listing as text, so the same rendering reaches the terminal and the window.
    pub fn listing_text(&self, f: &Function, strings: &[(u64, String)]) -> String {
        let mut out = String::new();
        let mut fm = Self::formatter();
        out.push_str(&format!("; function {} @ 0x{:x}  ({} blocks)\n", f.name, f.start, f.blocks.len()));
        for b in &f.blocks {
            out.push_str(&format!("loc_{:x}:\n", b.start));
            for i in &b.insns {
                let off = self.p.rva_to_offset((i.ip() - self.base) as u32).unwrap_or(0);
                let bytes: String = self.p.bytes[off..off + i.len()].iter().map(|b| format!("{b:02x}")).collect();
                let mut text = self.fmt_insn(&mut fm, i);
                if let Some(imp) = self.import_target(i) {
                    text.push_str(&format!("   ; {imp}"));
                } else if matches!(i.flow_control(), FlowControl::Call) {
                    if matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                        text.push_str(&format!("   ; {}", self.name_of(i.near_branch_target())));
                    }
                }
                if let Some(a) = self.data_ref(i) {
                    if let Some(t) = str_at(strings, a) {
                        text.push_str(&format!("   ; \"{t}\""));
                    }
                }
                out.push_str(&format!("  0x{:08x}  {:<24} {}\n", i.ip(), bytes, text));
            }
        }
        out
    }

    pub fn print_dot(&self, f: &Function) {
        let mut fm = Self::formatter();
        println!("digraph \"{}\" {{\n  node [shape=box, fontname=monospace];", f.name);
        for b in &f.blocks {
            let label: Vec<String> = b.insns.iter().map(|i| format!("{:x}: {}", i.ip(), self.fmt_insn(&mut fm, i).replace('"', "'"))).collect();
            println!("  \"{:x}\" [label=\"{}\\l\"];", b.start, label.join("\\l"));
            for s in &b.succ {
                println!("  \"{:x}\" -> \"{:x}\";", b.start, s);
            }
        }
        println!("}}");
    }

    pub fn print_graph(&self, f: &Function) {
        println!("function {} @ 0x{:x}", f.name, f.start);
        for b in &f.blocks {
            let s: Vec<String> = b.succ.iter().map(|x| format!("loc_{x:x}")).collect();
            println!("  loc_{:x} ({} insns) -> [{}]", b.start, b.insns.len(), s.join(", "));
        }
    }
}

/// The string that starts at or before `va` and still covers it.
fn str_at(strings: &[(u64, String)], va: u64) -> Option<&str> {
    let i = strings.partition_point(|(a, _)| *a <= va);
    if i == 0 {
        return None;
    }
    let (start, text) = &strings[i - 1];
    if va - start < text.len() as u64 {
        Some(text)
    } else {
        None
    }
}

/// Printable strings keyed by the address they live at, sorted, so a listing can name the data an
/// instruction points at instead of only its address.
pub fn string_map(p: &crate::pe_info::Parsed, min_len: usize) -> Vec<(u64, String)> {
    let mut out: Vec<(u64, String)> = Vec::new();
    for f in crate::strings::extract(&p.bytes, min_len) {
        let Some((va, _)) = p.sections.iter().find_map(|s| {
            let start = s.raw_offset as usize;
            if f.offset >= start && f.offset < start + s.raw_size as usize {
                Some((p.headers.image_base + s.virtual_address as u64 + (f.offset - start) as u64, s))
            } else {
                None
            }
        }) else {
            continue;
        };
        let text = f.text.replace('"', "'").replace('\\', "/");
        out.push((va, text));
    }
    out.sort_by_key(|(a, _)| *a);
    out.dedup_by_key(|(a, _)| *a);
    out
}

#[cfg(test)]
mod function_at_tests {
    use super::*;

    #[test]
    fn an_address_discovery_missed_is_decoded_when_it_is_asked_for() {
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
        let p = crate::pe_info::parse(file).unwrap();
        let mut d = Disassembler::new(&p);
        let funcs = d.discover(2000);
        let mut missed = None;
        for s in p.sections.iter().filter(|s| s.executable) {
            let mut a = d.base + s.virtual_address as u64;
            let end = a + s.raw_size as u64;
            while a < end {
                if !funcs.iter().any(|f| f.start == a) {
                    missed = Some(a);
                    break;
                }
                a += 0x10;
            }
            if missed.is_some() {
                break;
            }
        }
        let at = missed.expect("the fixture has executable bytes discovery did not cover");
        assert!(d.function_at(at).is_some(), "an executable address discovery missed was refused: {at:#x}");
    }

    #[test]
    fn an_address_outside_every_executable_section_is_refused() {
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
        let p = crate::pe_info::parse(file).unwrap();
        let d = Disassembler::new(&p);
        assert!(d.function_at(0x10).is_none());
    }
}

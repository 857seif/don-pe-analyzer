//! Themida / WinLicense: what the packed file shows, and what a run of its stub
//! establishes. This module reports; it does not unpack.
//!
//! The shape it reads, in the order the file and a run present it:
//!
//! ```text
//! entry inside a protector section   the stub, not the program
//!   .boot / .themida                 one section holding the stub's code on disk,
//!                                    one holding reserved space with no raw bytes
//! call <decompressor>                the entry point's first byte is a call whose
//!                                    target begins with a pop: the decompressor
//!                                    takes its own return address off the stack
//! <runtime entry>                    where that decompressor jumps when it is done
//! pushfd ... lock cmpxchg ... popfd  the byte shape of a virtual machine enter
//! ```
//!
//! Every fact below comes from the file bytes or from the emulator's own report:
//! per-section steps and first entry, the write log, page-permission refusals and
//! the stop. Nothing here claims an entry point. The verdict is always "detected,
//! not unpacked" and the address it names is a candidate.

use std::collections::HashSet;

pub use crate::emu::{StopClass, Transfer};

/// Section names the Oreans protectors use. A name is evidence of a claim, not
/// proof of the protector: the report says which of the two it is looking at.
pub const PROTECTOR_NAMES: &[&str] = &[
    ".themida", ".winlice", ".winlicense", ".oreans", ".twin", ".vlizer", ".vdata", ".boot",
];

/// Distinct bytes a run has to write into a protector-named section before this
/// journal treats that section as filled. One number, read by the evidence line
/// and by the candidate note, so the two sentences cannot describe two thresholds.
const FILL_THRESHOLD: u64 = 0x1000;

pub fn is_protector_name(name: &str) -> bool {
    let n = name.trim_matches(char::from(0)).trim().to_ascii_lowercase();
    PROTECTOR_NAMES.iter().any(|p| *p == n)
}

pub fn section_label(img: &Image, idx: usize) -> String {
    let Some(s) = img.sections.get(idx) else { return format!("section #{idx} (outside the section table)") };
    let t = s.name.trim_matches(char::from(0)).trim();
    if t.is_empty() {
        format!("section #{idx} (no name in the file, RVA {:#x})", s.rva)
    } else {
        t.to_string()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SectionView {
    pub name: String,
    pub rva: u64,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub raw_offset: u64,
    pub executable: bool,
}

impl SectionView {
    pub fn span(&self) -> u64 {
        self.virtual_size.max(self.raw_size)
    }
    pub fn holds_rva(&self, rva: u64) -> bool {
        rva >= self.rva && rva < self.rva + self.span()
    }
    pub fn raw_holds_rva(&self, rva: u64) -> bool {
        rva >= self.rva && rva < self.rva + self.raw_size
    }
    /// Nothing on disk and something in the address space: space the protector
    /// fills at run time.
    pub fn is_reserved(&self) -> bool {
        self.raw_size == 0 && self.virtual_size > 0
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    pub base: u64,
    pub entry_rva: u64,
    pub size_of_image: u64,
    pub sections: Vec<SectionView>,
}

impl Image {
    pub fn section_of(&self, rva: u64) -> Option<(usize, &SectionView)> {
        self.sections.iter().enumerate().find(|(_, s)| s.holds_rva(rva))
    }
    pub fn label_of(&self, rva: u64) -> Option<String> {
        self.section_of(rva).map(|(i, _)| section_label(self, i))
    }
    /// File offset of an RVA, only when that RVA is backed by bytes on disk.
    pub fn offset_of(&self, rva: u64) -> Option<usize> {
        let (_, s) = self.section_of(rva)?;
        if !s.raw_holds_rva(rva) {
            return None;
        }
        Some(s.raw_offset as usize + (rva - s.rva) as usize)
    }
    pub fn has_protector_name(&self) -> bool {
        self.sections.iter().any(|s| is_protector_name(&s.name))
    }
    pub fn entry_section(&self) -> Option<(usize, &SectionView)> {
        self.section_of(self.entry_rva)
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunFacts {
    pub steps: u64,
    pub stop_reason: String,
    /// (section, steps executed there, step at which it was first entered)
    pub sec_exec: Vec<(String, u64, Option<u64>)>,
    pub perm_faults: u64,
    pub perm_sites: Vec<(u64, u64, String)>,
    /// the emulator's entry candidate: the first executable code the run reached
    /// in a section other than the entry point's. The unpack summary names this
    /// same address, so the journal and the summary cannot name two of them.
    pub oep_va: Option<u64>,
    /// the run's own write-then-execute candidate, when it sat in the stub's section
    pub oep_own_section: Option<u64>,
    pub handoff_return: Option<u64>,
    pub fault_rip: Option<u64>,
    pub seh: Vec<String>,
    /// every store the run attempted, including the ones the log dropped
    pub writes: u64,
    /// (rip, address, value, byte count)
    pub write_log: Vec<(u64, u64, u64, u64)>,
    pub map_events: Vec<(u64, u64)>,
    pub stop_slot: Option<(u64, u64)>,
    /// the emulator's own class for why the run ended, set where the stop is set
    pub stop_class: Option<StopClass>,
    /// (address of the transferring instruction, its text, how it took the target)
    /// when the run stopped on a transfer to unmapped memory
    pub stop_transfer: Option<(u64, String, String)>,
    /// every recorded control transfer that crossed from one image section to
    /// another or left the image, as the emulator logged it
    pub transfers: Vec<Transfer>,
    /// transfers the emulator's log dropped past its cap
    pub transfers_dropped: u64,
    /// every write-then-execute event as (step, address, length); None when the
    /// run did not export them, which is a different fact from "there were none"
    pub wx_events: Option<Vec<(u64, u64, u64)>>,
    /// the first bytes the run held at an address this module may name, as
    /// (address, bytes). The module cannot read a section with nothing on disk,
    /// so these come from the run's memory.
    pub code_at: Vec<(u64, Vec<u8>)>,
    /// the step of every API call the run logged
    pub api_steps: Vec<u64>,
    /// an address named by static analysis of the rebuilt image, when a lane has
    /// one. The run neither confirms nor creates it: the journal prints the two
    /// side by side.
    pub static_entry_va: Option<u64>,
    /// the API log hit its cap, so calls after the cap are not in api_steps
    pub api_capped: bool,
    /// (step, distinct instruction addresses executed so far), sampled; empty when
    /// the run kept no such series
    pub exec_growth: Vec<(u64, u64)>,
    /// (address, executions, first step, last step) for the addresses the emulator
    /// watched. None when the run kept no counts, which is not the same as zero.
    pub watched: Option<Vec<(u64, u64, Option<u64>, Option<u64>)>>,
    /// the image addresses the run read as data before it executed them, as
    /// (step, address, bytes read), one entry per address and the first 4,096 of
    /// them. The rule is the byte, not the page, so a table beside a decoder's
    /// code is in here. None when the run kept no such log.
    pub data_refs: Option<Vec<(u64, u64, Vec<u8>)>>,
    /// distinct addresses that fell past that cap, so `len() + this` is every
    /// address the run read and a capped list never reads as a complete one
    pub data_refs_dropped: u64,
    /// how many addresses of that whole set the run executed after reading them,
    /// counted over the dropped ones too and once per address
    pub data_refs_became_code: u64,
    /// every import the image declares, as (dll, name, slot address, the target in
    /// the slot when the run stopped). An empty list is "the run exported no table".
    pub imports: Vec<(String, String, u64, Option<u64>)>,
}

impl RunFacts {
    pub fn log_dropped(&self) -> bool {
        self.writes > self.write_log.len() as u64
    }
}

/// The stop class the emulator assigned where it set the stop. This module has no
/// vocabulary of its own for why a run ended: it reads the emulator's class and
/// the transfer field, and prints the emulator's label.
pub fn classify_stop(run: &RunFacts) -> Option<StopClass> {
    run.stop_class
}

/// The run stopped on a transfer to an address nobody mapped. The class alone
/// does not say so (a coverage limit is also an instruction the interpreter
/// cannot follow), so this keys on the transfer field the emulator filled in at
/// the same site.
fn left_image(run: &RunFacts) -> Option<&(u64, String, String)> {
    run.stop_transfer.as_ref()
}

/// The entry point's call/pop decompressor, as bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootShape {
    pub entry_rva: u64,
    pub target_rva: u64,
    /// the first byte of the call target, kept so a report can show what it was
    pub target_first_byte: u8,
}

impl BootShape {
    pub fn starts_with_pop(self) -> bool {
        (0x58..=0x5f).contains(&self.target_first_byte)
    }
}

/// Recognise the call whose target starts with a `pop`. That is how a
/// decompressor takes its own return address off the stack, and it is the one
/// file-side fact that says the entry point is compressed rather than the
/// program itself.
pub fn boot_shape(bytes: &[u8], img: &Image) -> Option<BootShape> {
    let entry = img.entry_rva;
    let at = img.offset_of(entry)?;
    let head = bytes.get(at..at + 5)?;
    if head[0] != 0xe8 {
        return None;
    }
    let rel = i32::from_le_bytes([head[1], head[2], head[3], head[4]]) as i64;
    let target = (entry as i64).checked_add(5)?.checked_add(rel)?;
    if target < 0 {
        return None;
    }
    let target = target as u64;
    let first = *bytes.get(img.offset_of(target)?)?;
    Some(BootShape { entry_rva: entry, target_rva: target, target_first_byte: first })
}

/// The byte shape of a virtual machine enter at `rva`, within `window` bytes of
/// its own section's raw data. This is a shape match, not a classification: the
/// structural test (flags preserved, one exit block) needs a decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnterShape {
    pub at_rva: u64,
    pub pushfd_after: Option<usize>,
    pub locked_cmpxchg: bool,
    pub popfd_before_ret: bool,
    pub window: usize,
}

impl EnterShape {
    pub fn complete(self) -> bool {
        self.pushfd_after.is_some() && self.locked_cmpxchg && self.popfd_before_ret
    }
}

pub fn enter_shape(bytes: &[u8], img: &Image, rva: u64, window: usize) -> Option<EnterShape> {
    let at = img.offset_of(rva)?;
    let (_, sec) = img.section_of(rva)?;
    let room = (sec.raw_size as usize).saturating_sub((rva - sec.rva) as usize);
    let len = room.min(window);
    let win = bytes.get(at..at + len)?;
    if win.is_empty() {
        return None;
    }
    let pushfd_after = win.iter().take(16).position(|b| *b == 0x9c);
    let locked_cmpxchg = win.windows(3).any(|w| w == [0xf0, 0x0f, 0xb1]);
    let popfd_before_ret = win.windows(2).any(|w| w == [0x9d, 0xc3])
        || win
            .windows(9)
            .any(|w| w[0] == 0x9d && w[1..].iter().any(|b| *b == 0xc3));
    Some(EnterShape { at_rva: rva, pushfd_after, locked_cmpxchg, popfd_before_ret, window: len })
}

/// Distinct bytes the run wrote into each section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fill {
    pub section: String,
    pub distinct_bytes: u64,
    pub span: u64,
    pub log_dropped: bool,
}

pub fn fills(img: &Image, run: &RunFacts) -> Vec<Fill> {
    let mut seen: Vec<HashSet<u64>> = vec![HashSet::new(); img.sections.len()];
    for (_, va, _, len) in &run.write_log {
        let Some(rva) = va.checked_sub(img.base) else { continue };
        let Some((i, _)) = img.section_of(rva) else { continue };
        for b in 0..(*len).min(64) {
            seen[i].insert(rva + b);
        }
    }
    img.sections
        .iter()
        .enumerate()
        .filter(|(i, s)| !seen[*i].is_empty() || s.executable)
        .map(|(i, s)| Fill {
            section: section_label(img, i),
            distinct_bytes: seen[i].len() as u64,
            span: s.span(),
            log_dropped: run.log_dropped(),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub rva: u64,
    pub section: String,
    /// Distinct bytes the run wrote into the candidate's whole section, as this
    /// run measured them. None when the run recorded no fill for that section:
    /// a placeholder zero would read as a measurement nobody took.
    pub section_fill: Option<u64>,
    /// The step at which the run first entered that section, when the step log
    /// recorded one.
    pub entered_at_step: Option<u64>,
    pub inside_protector_section: bool,
    pub source: &'static str,
}

/// The address a run offers as the boundary between stub and program, and the
/// facts that keep it a candidate.
pub fn boundary(img: &Image, run: &RunFacts) -> Option<Candidate> {
    // Every candidate reports the section's own numbers, measured from this run's
    // write log and step log. Nothing here is a placeholder: a candidate with no
    // count says so rather than printing a zero nobody measured.
    let fill = fills(img, run);
    let section_facts = |label: &str| -> (Option<u64>, Option<u64>) {
        let written = fill.iter().find(|f| f.section == label).map(|f| f.distinct_bytes);
        let first = run.sec_exec.iter().find(|(n, _, _)| n == label).and_then(|(_, _, first)| *first);
        (written, first)
    };
    if let Some(va) = run.oep_va {
        let rva = va.checked_sub(img.base)?;
        if let Some((_, sec)) = img.section_of(rva) {
            let label = img.label_of(rva).unwrap_or_default();
            let (section_fill, entered_at_step) = section_facts(&label);
            return Some(Candidate {
                rva,
                section: label,
                section_fill,
                entered_at_step,
                inside_protector_section: is_protector_name(&sec.name),
                source: "the first executable code the run reached in a section other than the entry point's: the emulator's entry candidate, and the same address the unpack summary names",
            });
        }
    }
    if let Some(va) = run.oep_own_section {
        let rva = va.checked_sub(img.base)?;
        let (_, sec) = img.section_of(rva)?;
        let label = img.label_of(rva).unwrap_or_default();
        let (section_fill, entered_at_step) = section_facts(&label);
        return Some(Candidate {
            rva,
            section: label,
            section_fill,
            entered_at_step,
            inside_protector_section: is_protector_name(&sec.name),
            source: "the first byte the run wrote and then executed, inside the stub's own section",
        });
    }
    if let Some(va) = run.handoff_return {
        let rva = va.checked_sub(img.base)?;
        if let Some((_, sec)) = img.section_of(rva) {
            let label = img.label_of(rva).unwrap_or_default();
            let (section_fill, entered_at_step) = section_facts(&label);
            return Some(Candidate {
                rva,
                section: label,
                section_fill,
                entered_at_step,
                inside_protector_section: is_protector_name(&sec.name),
                source: "the first address the run executed after the write-then-execute handoff: the byte it wrote and then executed is the entry candidate the unpacker names, and this is where control arrived from it",
            });
        }
    }
    let entry_section = img.entry_section().map(|(i, _)| i);
    let fill = fills(img, run);
    let mut best: Option<Candidate> = None;
    for (i, sec) in img.sections.iter().enumerate() {
        if Some(i) == entry_section || !sec.executable {
            continue;
        }
        let label = section_label(img, i);
        let Some((_, steps, first)) = run.sec_exec.iter().find(|(n, _, _)| *n == label) else { continue };
        if *steps == 0 {
            continue;
        }
        let Some(first) = *first else { continue };
        let fill_bytes = fill.iter().find(|f| f.section == label).map(|f| f.distinct_bytes);
        let c = Candidate {
            rva: sec.rva,
            section: label,
            section_fill: fill_bytes,
            entered_at_step: Some(first),
            inside_protector_section: is_protector_name(&sec.name),
            source: "the first section outside the stub's own that the run entered, named by its start rather than the address it entered at",
        };
        if best.as_ref().map(|b| first < b.entered_at_step.unwrap_or(u64::MAX)).unwrap_or(true) {
            best = Some(c);
        }
    }
    best
}

/// The protector's dispatcher trampoline: `push rbp` straight into a `jmp rel32`
/// (and usually `pop rbp; jmp rel32` after it), with none of the frame setup a
/// compiled function opens with. Two unrelated programs protected by the same
/// build show the identical shape at their reported candidate, so these bytes
/// are the protector's dispatcher, not a program's first instruction.
pub fn is_dispatcher_trampoline(b: &[u8]) -> bool {
    if b.len() < 6 || b[0] != 0x55 || b[1] != 0xe9 {
        return false;
    }
    let head = &b[..b.len().min(16)];
    let frame_setup = head.windows(3).any(|w| w == [0x48, 0x89, 0xe5] || w == [0x48, 0x83, 0xec])
        || head.windows(2).any(|w| w == [0x8b, 0xec]);
    !frame_setup
}

fn hex_head(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

fn bytes_at<'a>(run: &'a RunFacts, va: u64) -> Option<&'a [u8]> {
    run.code_at.iter().find(|(a, _)| *a == va).map(|(_, b)| b.as_slice()).filter(|b| !b.is_empty())
}

/// The section an address sits in, read from the file's section table. The run's
/// own section index is a second reading of the same fact; when the two disagree
/// both are printed and neither is preferred, so this module never says an address
/// left a section without having checked the table.
fn section_of_va(img: &Image, va: u64) -> Option<usize> {
    va.checked_sub(img.base).and_then(|r| img.section_of(r)).map(|(i, _)| i)
}

fn section_text(img: &Image, va: u64, recorded: Option<usize>) -> String {
    match (section_of_va(img, va), recorded) {
        (Some(t), Some(r)) if t != r => format!(
            "{} by the section table and {} by the run's own index, and both are printed",
            section_label(img, t),
            section_label(img, r)
        ),
        (Some(t), _) => section_label(img, t),
        (None, Some(r)) => format!(
            "outside every section in the table, though the run's own index says {}",
            section_label(img, r)
        ),
        (None, None) => "outside every section in the table".to_string(),
    }
}

/// The execution counts the emulator kept for the 16 bytes starting at `va`, as
/// (address, executions). None when the run kept no counts covering that window,
/// which is not the same fact as zero executions.
fn watch_window(run: &RunFacts, va: u64) -> Option<Vec<(u64, u64)>> {
    let w = run.watched.as_ref()?;
    if !w.iter().any(|(a, _, _, _)| *a == va) {
        return None;
    }
    Some(
        (va..va.saturating_add(16))
            .map(|a| {
                let hits = w.iter().find(|(x, _, _, _)| *x == a).map(|(_, h, _, _)| *h).unwrap_or(0);
                (a, hits)
            })
            .collect(),
    )
}

/// One hop of a chain followed out of a transfer target: control moved from `from`
/// to `to`, and whether that came from the run's own transfer log or from the bytes
/// the run left behind.
#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub from: u64,
    pub to: u64,
    pub by: String,
    pub from_run: bool,
    pub step: Option<u64>,
    pub bytes: Vec<u8>,
}

fn jmp_rel32(b: &[u8]) -> Option<i64> {
    if b.len() >= 5 && b[0] == 0xe9 {
        Some(i32::from_le_bytes([b[1], b[2], b[3], b[4]]) as i64)
    } else {
        None
    }
}

fn next_hop(run: &RunFacts, va: u64) -> Option<Hop> {
    // the run's own record first: it is what actually happened
    if let Some(t) = run.transfers.iter().find(|t| t.from == va) {
        let bytes = if t.to_bytes.is_empty() {
            bytes_at(run, t.to).map(|b| b.to_vec()).unwrap_or_default()
        } else {
            t.to_bytes.clone()
        };
        return Some(Hop { from: t.from, to: t.to, by: format!("{} taken from a {}", t.kind, t.via), from_run: true, step: Some(t.step), bytes });
    }
    // otherwise the bytes: only a direct rel32 jump is followed, and it is labelled
    let b = bytes_at(run, va)?;
    let d = jmp_rel32(b)?;
    let to = (va as i64 + 5 + d) as u64;
    Some(Hop {
        from: va,
        to,
        by: "jmp rel32, read from the bytes because the run recorded no transfer from there".to_string(),
        from_run: false,
        step: None,
        bytes: bytes_at(run, to).map(|x| x.to_vec()).unwrap_or_default(),
    })
}

/// Follow a chain out of a handover target, up to `hops` deep. It stops when the
/// run kept no bytes and recorded no transfer at the current address.
pub fn follow_chain(run: &RunFacts, start_va: u64, hops: usize) -> Vec<Hop> {
    let mut out = Vec::new();
    let mut cur = start_va;
    for _ in 0..hops {
        match next_hop(run, cur) {
            Some(h) => {
                cur = h.to;
                out.push(h);
            }
            None => break,
        }
    }
    out
}

/// The chain in one line per hop, and what it amounts to. The reading is printed,
/// never asserted: the same two jumps fit a dispatcher trampoline and a prologue
/// the mutation engine split in two.
fn chain_lines(img: &Image, run: &RunFacts, start_va: u64, hops: usize) -> Vec<String> {
    let rva = |va: u64| va.checked_sub(img.base).map(|r| format!("RVA {r:#x}")).unwrap_or_else(|| format!("{va:#x}"));
    let chain = follow_chain(run, start_va, hops);
    if chain.is_empty() {
        return vec![format!("chain: the run kept nothing at {} to follow, so this is not measured", rva(start_va))];
    }
    let mut lines = Vec::new();
    let mut shaped = 0usize;
    for (i, h) in chain.iter().enumerate() {
        let shape = is_dispatcher_trampoline(&h.bytes);
        if shape {
            shaped += 1;
        }
        lines.push(format!(
            "chain hop {}: {} to {} by {}{}; the bytes there are {}",
            i + 1,
            rva(h.from),
            rva(h.to),
            h.by,
            h.step.map(|s| format!(" at step {s}")).unwrap_or_default(),
            if h.bytes.is_empty() {
                "not kept by the run".to_string()
            } else if shape {
                format!("{}, push rbp then jmp with no frame setup: the same dispatcher shape", hex_head(&h.bytes))
            } else {
                format!("{}, which is not the dispatcher shape", hex_head(&h.bytes))
            }
        ));
    }
    lines.push(if shaped == chain.len() {
        format!("chain: all {} hop(s) kept the dispatcher shape, which is what following a dispatcher looks like; a split prologue would reach its second half and stop", chain.len())
    } else {
        let first_other = chain.iter().find(|h| !is_dispatcher_trampoline(&h.bytes));
        format!(
            "chain: {} of {} hop(s) kept the dispatcher shape; the first that did not is at {}",
            shaped,
            chain.len(),
            first_other.map(|h| rva(h.to)).unwrap_or_default()
        )
    });
    lines
}

/// The shape a VM entry has: pushfq first, or a pushfq with a movabs key inside the
/// first 16 bytes. A function prologue has neither, which is what separates a
/// virtualized entry from a native one.
fn is_vm_entry_bytes(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    if b[0] == 0x9c {
        return true;
    }
    let head = &b[..b.len().min(16)];
    let pushfq = head.iter().any(|x| *x == 0x9c);
    let movabs = head.windows(2).any(|w| w[0] == 0x48 && (0xb8..=0xbf).contains(&w[1]));
    pushfq && movabs
}

/// Where a VM entry appears on the way out of a handover target, as the hop number
/// (0 for the target itself) and the bytes there. None when no hop shows that shape,
/// including when the run kept no bytes to read.
fn vm_entry_at(run: &RunFacts, t: &Transfer) -> Option<(usize, Vec<u8>)> {
    let own = if t.to_bytes.is_empty() {
        bytes_at(run, t.to).map(|b| b.to_vec()).unwrap_or_default()
    } else {
        t.to_bytes.clone()
    };
    if is_vm_entry_bytes(&own) {
        return Some((0, own));
    }
    let chain = follow_chain(run, t.to, 13);
    chain.iter().position(|h| is_vm_entry_bytes(&h.bytes)).map(|i| (i + 1, chain[i].bytes.clone()))
}

/// How many import slots were bound when the run stopped. Printed beside the
/// handover and never folded into a verdict: a call through an unbound slot cannot
/// reach the program's API, so a run that stops with slots unbound has no import
/// call to show, and that absence is not evidence against an entry.
fn import_state_line(run: &RunFacts) -> String {
    if run.imports.is_empty() {
        return "imports at the stop: the run exported no import table, so how many were bound is not measured".to_string();
    }
    let total = run.imports.len();
    let bound = run.imports.iter().filter(|(_, _, _, b)| b.is_some()).count();
    let unbound: Vec<String> = run
        .imports
        .iter()
        .filter(|(_, _, _, b)| b.is_none())
        .map(|(d, n, _, _)| format!("{d}!{n}"))
        .collect();
    let mut s = format!("imports at the stop: {bound} of {total} slot(s) bound, {} unbound", total - bound);
    if !unbound.is_empty() {
        let head: Vec<&str> = unbound.iter().take(4).map(|x| x.as_str()).collect();
        s.push_str(&format!(
            " (first: {}{})",
            head.join(", "),
            if unbound.len() > head.len() { format!(", and {} more", unbound.len() - head.len()) } else { String::new() }
        ));
        s.push_str("; a call through an unbound slot cannot reach the program's API, so no import call after the handover is not evidence against an entry");
    }
    s
}

/// One condition the handover has to meet, with its result. `pass` is None when
/// the run did not record what the condition needs: not measured is not a fail,
/// and it is not a pass either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub pass: Option<bool>,
    pub detail: String,
    /// informational conditions are printed and never decide the certification
    pub decides: bool,
}

impl Check {
    fn line(&self) -> String {
        let r = match self.pass {
            Some(true) => "pass",
            Some(false) => "FAIL",
            None => "not measured",
        };
        let tail = if self.decides { "" } else { " (informational, not decisive)" };
        format!("handover check, {}: {r} - {}{tail}", self.name, self.detail)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Handover {
    pub transfer: Transfer,
    pub checks: Vec<Check>,
    pub certified: bool,
}

fn check_one(img: &Image, run: &RunFacts, t: &Transfer) -> Handover {
    let rva = |va: u64| va.checked_sub(img.base).map(|r| format!("RVA {r:#x}")).unwrap_or_else(|| format!("{va:#x}"));
    let mut checks = vec![Check {
        name: "a, a transfer into bytes the run wrote",
        pass: Some(t.to_written),
        detail: format!("the transfer at step {} landed on {}, whose byte the run wrote before it ran", t.step, rva(t.to)),
        decides: true,
    }];
    let wx_steps: Option<Vec<u64>> = run.wx_events.as_ref().map(|v| v.iter().map(|e| e.0).collect());
    let wx_after = wx_steps.as_ref().map(|v| v.iter().filter(|s| **s > t.step).count());
    checks.push(match (&wx_steps, wx_after) {
        (Some(v), Some(0)) => Check {
            name: "b, no write-then-execute after the transfer",
            pass: Some(true),
            detail: format!("0 of {} write-then-execute event(s) came after step {}", v.len(), t.step),
            decides: true,
        },
        (Some(v), Some(n)) => Check {
            name: "b, no write-then-execute after the transfer",
            pass: Some(false),
            detail: format!(
                "{n} of {} write-then-execute event(s) came after step {}, the last at step {}: the run was still writing code",
                v.len(),
                t.step,
                v.iter().max().copied().unwrap_or(0)
            ),
            decides: true,
        },
        _ => Check {
            name: "b, no write-then-execute after the transfer",
            pass: None,
            detail: "the run recorded no step for its write-then-execute events".to_string(),
            decides: true,
        },
    });
    let api_after = run.api_steps.iter().filter(|s| **s > t.step).count();
    let growth_after: Vec<&(u64, u64)> = run.exec_growth.iter().filter(|(s, _)| *s > t.step).collect();
    let stable_stretch = growth_after.len() >= 2
        && growth_after.windows(2).all(|w| w[1].1 > w[0].1)
        && wx_after == Some(0);
    checks.push(if api_after > 0 {
        Check {
            name: "c, API calls or a stable stretch after the transfer",
            pass: Some(true),
            detail: format!("{api_after} API call(s) after step {}", t.step),
            decides: true,
        }
    } else if stable_stretch {
        Check {
            name: "c, API calls or a stable stretch after the transfer",
            pass: Some(true),
            detail: format!(
                "0 API calls, but {} samples after step {} each reached new addresses, with no further writes",
                growth_after.len(),
                t.step
            ),
            decides: true,
        }
    } else if run.api_capped {
        Check {
            name: "c, API calls or a stable stretch after the transfer",
            pass: None,
            detail: "the API log hit its cap, so calls after it are not recorded".to_string(),
            decides: true,
        }
    } else if run.exec_growth.is_empty() {
        // no call and no series: nothing here was measured, and a run that stops with
        // its imports unbound has no call to show, which is not the same as a failure
        Check {
            name: "c, API calls or a stable stretch after the transfer",
            pass: None,
            detail: format!(
                "no API call after step {} and the run kept no series of new addresses to test a stable stretch, so this is not measured; {} step(s) ran after the transfer",
                t.step,
                run.steps.saturating_sub(t.step)
            ),
            decides: true,
        }
    } else {
        Check {
            name: "c, API calls or a stable stretch after the transfer",
            pass: Some(false),
            detail: format!(
                "0 API calls after step {}, {} step(s) ran after it, and the sampled series of new addresses does not grow throughout",
                t.step,
                run.steps.saturating_sub(t.step)
            ),
            decides: true,
        }
    });
    // d is informational: the section is read from the table, and membership of a
    // protector section never decides, because on a build that decrypts its whole
    // section before the handoff the program's own code sits inside it too.
    let in_protector = section_of_va(img, t.to).and_then(|i| img.sections.get(i)).map(|s| is_protector_name(&s.name));
    checks.push(Check {
        name: "d, target outside the protector's own sections",
        pass: in_protector.map(|b| !b),
        detail: format!("the target is in {}", section_text(img, t.to, t.to_sec)),
        decides: false,
    });
    // e is informational: the byte shape fits both a dispatcher trampoline and a
    // prologue the mutation engine split, so it is printed and never decides.
    let tb = if t.to_bytes.is_empty() { bytes_at(run, t.to) } else { Some(t.to_bytes.as_slice()) };
    checks.push(match tb {
        Some(b) if is_dispatcher_trampoline(b) => Check {
            name: "e, the target's byte shape",
            pass: Some(false),
            detail: format!(
                "the target starts {}, push rbp then jmp with no frame setup: the dispatcher trampoline shape. A prologue the mutation engine split in two has the same shape, so this is reported and does not decide",
                hex_head(b)
            ),
            decides: false,
        },
        Some(b) => Check {
            name: "e, the target's byte shape",
            pass: Some(true),
            detail: format!("the target starts {}, not the dispatcher trampoline shape", hex_head(b)),
            decides: false,
        },
        None => Check {
            name: "e, the target's byte shape",
            pass: None,
            detail: "the run kept no bytes at the target".to_string(),
            decides: false,
        },
    });
    // f decides: a dispatcher round trip comes back to the target and resumes in its
    // first bytes once per round, while a split prologue resumes there once.
    let window = watch_window(run, t.to);
    let back_into: Vec<(u64, u64)> = match section_of_va(img, t.from) {
        Some(src) => run.transfers.iter().filter(|x| x.step > t.step).filter(|x| section_of_va(img, x.to) == Some(src)).map(|x| (x.step, x.to)).collect(),
        None => Vec::new(),
    };
    let returns_measured = !run.transfers.is_empty() && run.transfers_dropped == 0;
    // f has two routes to the same fact and they are different evidence, so the line
    // says which one answered: the watch counts for the target's own bytes, or a later
    // transfer in the log that went back into the section the handover came from.
    let when = |va: u64| {
        run.watched
            .as_ref()
            .and_then(|v| v.iter().find(|(a, _, _, _)| *a == va))
            .map(|(_, _, f, l)| (*f, *l))
            .unwrap_or((None, None))
    };
    let span = |f: Option<u64>, l: Option<u64>| match (f, l) {
        (Some(a), Some(b)) => format!(", first at step {a} and last at step {b}"),
        (Some(a), None) => format!(", first at step {a}"),
        _ => String::new(),
    };
    let (f_pass, f_detail) = if let Some(w) = &window {
        let target_hits = w.iter().find(|(a, _)| *a == t.to).map(|(_, h)| *h).unwrap_or(0);
        let other = w.iter().filter(|(a, _)| *a != t.to).copied().max_by_key(|(_, h)| *h);
        let busy_hits = other.map(|(_, h)| h).unwrap_or(0);
        let (tf, tl) = when(t.to);
        let worst = target_hits.max(busy_hits);
        let reading = if worst == 0 {
            "0 times is a count and not an absence: control never came back to the target or to its first bytes"
        } else if worst == 1 {
            "once is a prologue resuming, not a round trip"
        } else {
            "more than once is the round trip a dispatcher makes"
        };
        let busy_text = match other {
            Some((va, _)) => {
                let (bf, bl) = when(va);
                format!(
                    "the busiest other address in its first 16 bytes, {}, ran {busy_hits} time(s){}",
                    rva(va),
                    span(bf, bl)
                )
            }
            None => "no other address in its first 16 bytes ran at all".to_string(),
        };
        (
            Some(worst <= 1),
            format!(
                "the watch answered: the target itself ran {target_hits} time(s){}, and {busy_text} - {reading}",
                span(tf, tl)
            ),
        )
    } else if !back_into.is_empty() {
        let (step, to) = back_into[0];
        (
            Some(false),
            format!(
                "the transfer log answered: {} later transfer(s) went back into {}, the first at step {step} to {} - that is the round trip a dispatcher makes, and the run kept {}",
                back_into.len(),
                section_text(img, t.from, t.from_sec),
                rva(to),
                if run.watched.is_some() { "counts, but not for the target's bytes" } else { "no counts for the target's bytes" }
            ),
        )
    } else {
        let why = match run.watched.as_ref() {
            None => "the run kept no execution counts at all".to_string(),
            Some(v) => format!(
                "the run kept counts for {} address(es) and the target is not one of them",
                v.len()
            ),
        };
        (
            None,
            format!(
                "{why}, and the transfer log {} - so neither route answered, whether control comes back to it was not measured, and a check that was not measured cannot certify an entry",
                if returns_measured {
                    format!(
                        "recorded no return into {} (a return inside the same section would not be a crossing it records)",
                        section_text(img, t.from, t.from_sec)
                    )
                } else {
                    "dropped entries as well".to_string()
                }
            ),
        )
    };
    checks.push(Check { name: "f, the run does not come back to the transfer target", pass: f_pass, detail: f_detail, decides: true });
    // g decides: program code reaches the world outside itself, a dispatcher does not.
    // A read set that all became code is the decoder's own bytes, so a read after the
    // transfer is not the program reading data: the evidence g would rest on is void,
    // and a check whose evidence is void cannot certify anything. The same equality the
    // virtualized-entry branch uses decides it, and an API call after the transfer is
    // evidence g can still stand on.
    let read_total = run.data_refs.as_ref().map(|v| v.len() as u64 + run.data_refs_dropped);
    let reads_all_became_code = read_total.is_some()
        && run.data_refs_became_code > 0
        && read_total == Some(run.data_refs_became_code);
    let data_after: Vec<&(u64, u64, Vec<u8>)> = if reads_all_became_code {
        Vec::new()
    } else {
        run.data_refs.as_ref().map(|v| v.iter().filter(|(s, _, _)| *s > t.step).collect()).unwrap_or_default()
    };
    let (g_pass, g_detail) = if reads_all_became_code && api_after == 0 {
        (
            Some(false),
            format!(
                "no API call after step {}, and every image address the run read ({}) was executed afterwards, so those reads are the decoder's own bytes and not the program reading data",
                t.step,
                read_total.unwrap_or(0)
            ),
        )
    } else if api_after > 0 || !data_after.is_empty() {
        let first = data_after.first().map(|(s, va, b)| {
            format!(
                ", and it read image data at {} at step {}{}",
                rva(*va),
                s,
                if b.is_empty() { String::new() } else { format!(" ({} byte(s) starting {})", b.len(), hex_head(b)) }
            )
        });
        (
            Some(true),
            format!(
                "{api_after} API call(s) after step {}{}",
                t.step,
                first.unwrap_or_else(|| ", and the run recorded no image data read after it".to_string())
            ),
        )
    } else if run.data_refs.is_some() && !run.api_capped {
        (
            Some(false),
            format!("no API call and no image data read after step {}, and both logs were kept", t.step),
        )
    } else {
        (
            None,
            format!(
                "neither reading is available: the run kept {} and {}",
                if run.data_refs.is_some() { "an image data read log with nothing after the transfer" } else { "no log of image data reads" },
                if run.api_capped { "an API log that hit its cap" } else { "an API log with nothing after the transfer" }
            ),
        )
    };
    checks.push(Check { name: "g, after the transfer the code reads image data or calls an import", pass: g_pass, detail: g_detail, decides: true });
    // A deciding check that could not be measured does not block certification: it is
    // named as not measured on the entry line instead. A deciding check that failed
    // always does. One behavioural check must have passed, or nothing was measured.
    // f is the check that discriminates an entry from a dispatcher round trip, so a run
    // that could not measure it certifies nothing: absence of evidence is not evidence.
    let failed = checks.iter().any(|c| c.decides && c.pass == Some(false));
    let f_passed = checks.iter().any(|c| c.decides && c.pass == Some(true) && c.name.starts_with("f,"));
    let certified = !failed && f_passed;
    Handover { transfer: t.clone(), checks, certified }
}

/// Every recorded transfer into bytes the run wrote, wherever it started, each
/// checked against what the run did afterwards. Section membership does not pick
/// the transfers: on a build that decrypts its whole protector section before the
/// handoff, every transfer starts and ends inside that section. The dispatcher
/// check and the behaviour checks do the discriminating. The first target is
/// usually the protector's own runtime, so the program's entry is a later transfer
/// in the same list.
pub fn handovers(img: &Image, run: &RunFacts) -> Vec<Handover> {
    run.transfers
        .iter()
        .filter(|t| t.to_written)
        .map(|t| check_one(img, run, t))
        .collect()
}

/// The first handover that passes every deciding check. When none does, the
/// latest one is returned with its failures, so the journal says what failed
/// rather than naming an entry. None when the run recorded no such transfer.
pub fn handover(img: &Image, run: &RunFacts) -> Option<Handover> {
    let all = handovers(img, run);
    match all.iter().position(|h| h.certified) {
        Some(i) => all.into_iter().nth(i),
        None => all.into_iter().last(),
    }
}

fn compact(h: &Handover) -> String {
    let marks: Vec<String> = h
        .checks
        .iter()
        .map(|c| {
            let r = match c.pass {
                Some(true) => "pass",
                Some(false) => "FAIL",
                None => "n/m",
            };
            let letter = c.name.split(',').next().unwrap_or(c.name);
            if c.decides { format!("{letter} {r}") } else { format!("{letter} {r} (info)") }
        })
        .collect();
    marks.join(", ")
}

/// An independent route to the same address: the first write-then-execute event
/// inside a protector-named section. It is printed beside the handover target and
/// never replaces it. When the two differ, both are printed and nothing is chosen.
fn wx_second_source(img: &Image, run: &RunFacts, target: Option<u64>) -> String {
    let Some(ev) = &run.wx_events else {
        return "second source, first write-then-execute event in a protector section: not measured, the run did not export the events".to_string();
    };
    let first = ev.iter().find(|(_, va, _)| {
        va.checked_sub(img.base)
            .and_then(|r| img.section_of(r))
            .is_some_and(|(_, sec)| is_protector_name(&sec.name))
    });
    let Some((step, va, len)) = first else {
        return format!(
            "second source, first write-then-execute event in a protector section: none among {} event(s)",
            ev.len()
        );
    };
    let rva = va.checked_sub(img.base).map(|r| format!("RVA {r:#x}")).unwrap_or_else(|| format!("{va:#x}"));
    let base = format!(
        "second source, first write-then-execute event in a protector section: step {step}, {rva}, {len} byte(s)"
    );
    match target {
        Some(t) if t == *va => format!("{base}; it agrees with the handover target"),
        Some(t) => {
            let trva = t.checked_sub(img.base).map(|r| format!("RVA {r:#x}")).unwrap_or_else(|| format!("{t:#x}"));
            format!("{base}; it DISAGREES with the handover target {trva}, and both are reported, neither is preferred")
        }
        None => format!("{base}; there is no handover target to compare it with"),
    }
}

/// The static address beside what the run established. Two sources, printed
/// together; when they differ both numbers are printed and neither is preferred.
fn static_cross_check(img: &Image, run: &RunFacts, certified: Option<u64>) -> Option<String> {
    let va = run.static_entry_va?;
    let r = |va: u64| va.checked_sub(img.base).map(|x| format!("RVA {x:#x}")).unwrap_or_else(|| format!("{va:#x}"));
    Some(match certified {
        Some(c) if img.base + c == va => format!("static cross-check: the static analysis names {} and the run's certified entry is the same address", r(va)),
        Some(c) => format!(
            "static cross-check: the static analysis names {} and the run certified RVA {c:#x}; they DISAGREE, both are reported, neither is preferred",
            r(va)
        ),
        None => format!(
            "static cross-check: the static analysis names {}; the run certified no entry, so it neither confirms nor contradicts that address",
            r(va)
        ),
    })
}

fn handover_lines(img: &Image, run: &RunFacts, stop: Option<StopClass>) -> (Vec<String>, bool, Option<u64>, bool) {
    let (mut lines, certified, entry, virtualized) = handover_lines_inner(img, run, stop);
    if let Some(l) = static_cross_check(img, run, entry) {
        lines.push(l);
    }
    (lines, certified, entry, virtualized)
}

fn handover_lines_inner(img: &Image, run: &RunFacts, stop: Option<StopClass>) -> (Vec<String>, bool, Option<u64>, bool) {
    let mut lines = Vec::new();
    let all = handovers(img, run);
    let Some(h) = handover(img, run) else {
        let dropped = if run.transfers_dropped > 0 {
            format!("; the transfer log dropped {} entries, so an edge may be missing from it", run.transfers_dropped)
        } else {
            String::new()
        };
        lines.push(format!(
            "handover: none recorded. The run ended before one, at step {}, class: {}{dropped}",
            run.steps,
            stop.map(|c| c.label()).unwrap_or("the emulator recorded no class for this stop")
        ));
        lines.push(wx_second_source(img, run, None));
        lines.push(import_state_line(run));
        lines.push("entry: none, no transfer into bytes the run wrote was recorded. That is what this run showed, not a missing result".to_string());
        return (lines, false, None, false);
    };
    let rva0 = |va: u64| va.checked_sub(img.base).map(|r| format!("RVA {r:#x}")).unwrap_or_else(|| format!("{va:#x}"));
    // the count says which list this is: the transfers that landed in written bytes,
    // out of every transfer the run recorded, so a reader holding the run's own numbers
    // can tie the two together
    let recorded = run.transfers.len();
    let excluded = recorded.saturating_sub(all.len());
    lines.push(format!(
        "{}{} recorded transfer(s) landed in bytes the run wrote; each is listed with its check results (n/m is not measured){}{}",
        if excluded > 0 { format!("{} of the ", all.len()) } else { String::new() },
        recorded,
        if excluded > 0 {
            format!("; the other {excluded} did not land in bytes the run wrote, so this list does not judge them")
        } else {
            String::new()
        },
        if run.transfers_dropped > 0 { format!(", and the transfer log dropped {} entries", run.transfers_dropped) } else { String::new() }
    ));
    let show: Vec<usize> = if all.len() <= 40 {
        (0..all.len()).collect()
    } else {
        (0..20).chain(all.len() - 20..all.len()).collect()
    };
    for (n, i) in show.iter().enumerate() {
        if all.len() > 40 && n == 20 {
            lines.push(format!("  ... {} transfer(s) between these are not listed here", all.len() - 40));
        }
        let x = &all[*i];
        lines.push(format!(
            "  transfer {} of {}: step {}, {} to {}: {}",
            i + 1,
            all.len(),
            x.transfer.step,
            rva0(x.transfer.from),
            rva0(x.transfer.to),
            compact(x)
        ));
    }
    let f_failed = all.iter().filter(|x| x.checks.iter().any(|c| c.name.starts_with("f,") && c.pass == Some(false))).count();
    let f_passed = all.iter().filter(|x| x.checks.iter().any(|c| c.name.starts_with("f,") && c.pass == Some(true))).count();
    lines.push(format!(
        "f, the check that tells an entry from a dispatcher round trip, failed on {f_failed} of {} transfer(s) into written bytes, passed on {f_passed} and could not be measured on {}: a transfer that fails f is one the run came back to",
        all.len(),
        all.len() - f_failed - f_passed
    ));
    lines.push(if h.certified {
        "the transfer below is the first one that passed every deciding check".to_string()
    } else {
        "no transfer passed every deciding check; the latest one is detailed below".to_string()
    });
    let t = &h.transfer;
    lines.push(format!(
        "handover: step {}, from {} ({}) to {} ({}), a {} taken from a {}; the target byte was {}",
        t.step,
        rva0(t.from),
        section_text(img, t.from, t.from_sec),
        rva0(t.to),
        section_text(img, t.to, t.to_sec),
        t.kind,
        t.via,
        if t.to_written { "written by the run" } else { "present in the file" }
    ));
    for c in &h.checks {
        lines.push(c.line());
    }
    lines.push(wx_second_source(img, run, Some(t.to)));
    for l in chain_lines(img, run, t.to, 5) {
        lines.push(l);
    }
    lines.push(import_state_line(run));
    let short = |n: &'static str| n.split(',').next().unwrap_or(n).to_string();
    let deciding: Vec<&Check> = h.checks.iter().filter(|c| c.decides).collect();
    let passed_names: Vec<String> = deciding.iter().filter(|c| c.pass == Some(true)).map(|c| short(c.name)).collect();
    let missing: Vec<String> = deciding.iter().filter(|c| c.pass.is_none()).map(|c| short(c.name)).collect();
    let failed: Vec<String> = deciding.iter().filter(|c| c.pass == Some(false)).map(|c| short(c.name)).collect();
    let entry = t.to.checked_sub(img.base);
    if h.certified {
        if missing.is_empty() {
            lines.push(format!(
                "entry: {} is certified by behaviour, condition(s) {} all passed; d and e are reported above and do not decide it",
                rva0(t.to),
                passed_names.join(", ")
            ));
        } else {
            lines.push(format!(
                "entry: {} is certified by behaviour, with condition(s) {} not measured; condition(s) {} passed. Not measured is neither a pass nor a failure, and d and e are reported above and do not decide it",
                rva0(t.to),
                missing.join(", "),
                passed_names.join(", ")
            ));
        }
    } else if let Some((hop, vbytes)) = vm_entry_at(run, t) {
        // A VM entry whose executed code reads no image data of its own is the protector
        // running its own interpreter: the original program's native code is not in the
        // image, so there is no native entry to certify or to refuse.
        //
        // A decoder is the other shape: it reads its own encoded bytes and executes them
        // after, so those reads are not data the program used. `data_refs_became_code` is
        // counted over the whole read set - the kept list plus the dropped count, since a
        // dropped reference is still a reference the run counted - so when it equals the
        // total, every address the run read was executed afterwards and the reads are the
        // decoder. When it is less than the total, some reads stayed data and others did
        // not, and a partial count tells a reader nothing they can act on, so nothing is
        // claimed and the refusal below stands.
        let read_total = run.data_refs.as_ref().map(|v| v.len() as u64 + run.data_refs_dropped);
        if read_total == Some(0) {
            lines.push(format!(
                "entry: none to name, and none is missing. The protector virtualizes the entry: {} shows a VM entry, {}, a pushfq entry rather than a prologue, and the executed code made no rip-relative data reference at all. The original program's native code is not present in the image to name as an entry, so this run has no native entry to certify and none was refused",
                if hop == 0 { format!("the handover target {}", rva0(t.to)) } else { format!("hop {hop} out of the handover target, at {}", rva0(t.to)) },
                hex_head(&vbytes)
            ));
            lines.push("note: the native-entry checks above are printed for completeness. g fails on a virtualized entry by construction, because the interpreter reads no image data of its own and calls no import of its own".to_string());
            return (lines, false, None, true);
        }
        if read_total.is_some() && read_total == Some(run.data_refs_became_code) {
            lines.push(format!(
                "entry: none to name, and none is missing. The protector virtualizes the entry: {} shows a VM entry, {}, a pushfq entry rather than a prologue, and every address the run read as data ({}) was executed afterwards, so those reads are the decoder's own bytes rather than tables of the original program. The original program's native code is not present in the image to name as an entry, so this run has no native entry to certify and none was refused",
                if hop == 0 { format!("the handover target {}", rva0(t.to)) } else { format!("hop {hop} out of the handover target, at {}", rva0(t.to)) },
                hex_head(&vbytes),
                read_total.unwrap_or(0)
            ));
            return (lines, false, None, true);
        }
    }
    // The certified branch above has already named the entry. These two refusals are for a
    // handover that did not certify, and printing one of them under a certification would
    // contradict it: a run that certified would also read "none certified".
    if !h.certified {
        if !failed.is_empty() {
            lines.push(format!(
                "entry: none certified. The latest transfer into written bytes is at {}, and condition(s) {} did not pass, so it is not named as the entry. That is what this run showed, not a missing result",
                rva0(t.to),
                failed.join(", ")
            ));
        } else {
            lines.push(format!(
                "entry: none certified. The latest transfer into written bytes is at {}, and condition f, the one that tells an entry from a dispatcher round trip, was not measured ({}), so nothing about it is claimed either way. A check that was not measured cannot certify an entry. That is what this run showed, not a missing result",
                rva0(t.to),
                if missing.is_empty() { "no counts kept".to_string() } else { format!("{} not measured", missing.join(", ")) }
            ));
        }
    }
    (lines, h.certified, if h.certified { entry } else { None }, false)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Journal {
    pub applicable: bool,
    pub evidence: String,
    pub lines: Vec<String>,
    pub candidate: Option<Candidate>,
    /// the entry the handover certified, as an RVA; None unless every deciding check passed
    pub entry_rva: Option<u64>,
    /// the protector virtualizes the entry, so the image holds no native original code
    /// to name. A separate outcome from a refused entry: nothing failed here.
    pub virtualized: bool,
}

impl Journal {
    pub fn verdict(&self) -> &'static str {
        if self.virtualized {
            return "detected, not unpacked: the protector virtualizes the entry, so the image holds no native original code to name as an entry; imports and a rebuilt image still have to pass their gates";
        }
        if self.entry_rva.is_some() {
            return "detected, not unpacked: a handover passed its behaviour checks and its target is named on the entry line; imports and a rebuilt image still have to pass their gates";
        }
        match &self.candidate {
            Some(c) if c.inside_protector_section => {
                "detected, not unpacked: the only candidate is inside a protector section, so the boundary between the stub and the program was not observed on this run"
            }
            Some(_) => {
                "detected, not unpacked: one candidate boundary is named in this journal, and nothing is claimed from it until imports and a rebuilt image pass their gates"
            }
            None => "detected, not unpacked: this run produced no candidate boundary",
        }
    }

    pub fn text(&self) -> String {
        if !self.applicable {
            return String::new();
        }
        let mut t = String::from("\nThemida / WinLicense journal (file bytes and this run only; nothing is claimed as unpacked):");
        t.push_str(&format!("\n  evidence: {}", self.evidence));
        for l in &self.lines {
            t.push_str(&format!("\n  {l}"));
        }
        t.push_str(&format!("\n  verdict: {}", self.verdict()));
        t
    }
}

/// A section name alone is not a reason to write a journal: the suite carries a
/// fixture whose entry sits in a section called .themida and holds none of the
/// protector's structure. The journal prints when the file or the run established
/// one of these: the entry point is the call/pop decompressor shape, a
/// protector-named section is reserved space with nothing on disk, the run
/// entered a section outside the stub's own, or the run stopped before finishing
/// after writing into a protector-named section.
pub fn journal(img: &Image, bytes: &[u8], run: &RunFacts) -> Journal {
    let entry_sec = img.entry_section();
    let reserved: Vec<String> = img
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_reserved())
        .map(|(i, _)| section_label(img, i))
        .collect();
    let boot = boot_shape(bytes, img);
    let decompressor_entry = boot.map(|b| b.starts_with_pop()).unwrap_or(false);
    let mut candidate = boundary(img, run);
    // A candidate whose bytes are the protector's own dispatcher trampoline is not
    // offered as a candidate: it is named for what it is and dropped.
    let mut dispatcher_note: Option<String> = None;
    if let Some(c) = &candidate {
        if let Some(b) = bytes_at(run, img.base + c.rva) {
            if is_dispatcher_trampoline(b) {
                dispatcher_note = Some(format!(
                    "no entry candidate offered: the address the run reached at RVA {:#x} starts {}, push rbp then jmp with no frame setup. That is the shape of the protector's dispatcher trampoline and the same shape a prologue has when the mutation engine splits the push from the rest, so the shape alone does not settle what it is. It is not offered as a candidate here; the handover checks below decide it on behaviour",
                    c.rva,
                    hex_head(b)
                ));
                candidate = None;
            }
        }
    }
    let stop = classify_stop(run);
    let fill = fills(img, run);
    let protector_fill: u64 = fill
        .iter()
        .filter(|f| is_protector_name(&f.section))
        .map(|f| f.distinct_bytes)
        .sum();
    let evidence = if decompressor_entry {
        "the entry point's first byte is a call whose target starts with a pop, the decompressor shape, so the code that runs first is a stub"
    } else if !reserved.is_empty() && img.has_protector_name() {
        "a protector-named section is reserved space with nothing on disk, so its contents are built at run time"
    } else if candidate.is_some() {
        "the run established a candidate boundary, described on the candidate line"
    } else if stop != Some(StopClass::CleanExit) && protector_fill >= FILL_THRESHOLD {
        "the run stopped before finishing after writing into a protector-named section"
    } else {
        return Journal { applicable: false, evidence: String::new(), lines: Vec::new(), candidate: None, entry_rva: None, virtualized: false };
    };
    let mut lines = Vec::new();
    if let Some((i, s)) = entry_sec {
        lines.push(format!(
            "entry RVA {:#x} is in {}, which has {} bytes on disk and {} bytes of address space",
            img.entry_rva,
            section_label(img, i),
            s.raw_size,
            s.virtual_size
        ));
    } else {
        lines.push(format!("entry RVA {:#x} is outside every section", img.entry_rva));
    }
    for label in &reserved {
        lines.push(format!("{label} is reserved space: nothing on disk, so everything in it is built at run time"));
    }
    match boot_shape(bytes, img) {
        Some(b) if b.starts_with_pop() => lines.push(format!(
            "boot stage: the entry point's first byte is a call to RVA {:#x}, and that target begins with {:#04x}, a pop of a saved register - the call/pop shape a decompressor starts with",
            b.target_rva, b.target_first_byte
        )),
        Some(b) => lines.push(format!(
            "boot stage: the entry point's first byte is a call to RVA {:#x}, but that target begins with {:#04x}, not a pop, so this is not the call/pop decompressor shape",
            b.target_rva, b.target_first_byte
        )),
        None => lines.push(
            "boot stage: the entry point does not begin with a call into the image, so the boot decompressor was not recognised from the file"
                .to_string(),
        ),
    }
    let runtime_entry = boot_shape(bytes, img).filter(|b| b.starts_with_pop()).map(|b| b.target_rva);
    if let Some(rva) = runtime_entry {
        match enter_shape(bytes, img, rva, 512) {
            Some(e) => lines.push(format!(
                "runtime entry RVA {rva:#x}: in the first {} bytes, pushfd {} within the first 16 bytes, a locked cmpxchg {}, popfd before a ret {} - a byte shape, not a classification",
                e.window,
                if e.pushfd_after.is_some() { "present" } else { "absent" },
                if e.locked_cmpxchg { "present" } else { "absent" },
                if e.popfd_before_ret { "present" } else { "absent" }
            )),
            None => lines.push(format!(
                "runtime entry RVA {rva:#x} has no bytes on disk to read a shape from"
            )),
        }
    }
    if run.steps > 0 {
        // Only sections that executed are listed under where the steps went; the
        // ones that got none are named apart, so the frame never counts a section
        // among the steps it did not spend.
        let mut parts = Vec::new();
        let mut idle: Vec<String> = Vec::new();
        for (i, (name, steps, first)) in run.sec_exec.iter().enumerate() {
            let label = if i < img.sections.len() { section_label(img, i) } else { name.clone() };
            if *steps == 0 {
                idle.push(label);
                continue;
            }
            parts.push(match first {
                Some(s) => format!("{label} {steps} steps (first entered at step {s})"),
                None => format!("{label} {steps} steps (the run recorded no step at which it entered it)"),
            });
        }
        if !parts.is_empty() {
            lines.push(format!("where the run spent its {} steps: {}", run.steps, parts.join("; ")));
        }
        if !idle.is_empty() {
            // Name a few and count the rest: the frame has to say which sections
            // got no steps without turning into a section table.
            let shown = idle.len().min(4);
            let mut list = idle[..shown].join(", ");
            if idle.len() > shown {
                list.push_str(&format!(", and {} more", idle.len() - shown));
            }
            lines.push(format!("sections with no steps in this run: {list}"));
        }
        let f: Vec<String> = fill
            .iter()
            .filter(|f| f.distinct_bytes > 0)
            .cloned()
            .map(|f| format!("{} {} of {} bytes", f.section, f.distinct_bytes, f.span))
            .collect();
        if f.is_empty() {
            // No count is not the same fact as a count of zero: a run whose write
            // log dropped entries can hold no byte count for a section it wrote.
            if run.log_dropped() {
                lines.push(
                    "no byte count for the image's own sections, and the write log dropped entries, so this run's record cannot say how much was written"
                        .to_string(),
                );
            } else {
                lines.push("the run wrote nothing into the image's own sections".to_string());
            }
        } else {
            lines.push(format!(
                "bytes the run wrote into the image: {}{}",
                f.join("; "),
                if run.log_dropped() { " (the write log dropped entries, so these counts are a floor)" } else { "" }
            ));
        }
    }
    if run.perm_faults > 0 {
        let first = run
            .perm_sites
            .first()
            .map(|(rip, addr, what)| format!(", the first at rip {rip:#x} on {addr:#x} ({what})"))
            .unwrap_or_default();
        lines.push(format!("{} access(es) refused by page flags{}", run.perm_faults, first));
    }
    if !run.map_events.is_empty() {
        let (va, rip) = run.map_events[0];
        lines.push(format!(
            "{} region(s) mapped after load; the first at {va:#x} from rip {rip:#x}",
            run.map_events.len()
        ));
    }
    lines.push(format!(
        "stop class: {}",
        stop.map(|c| c.label()).unwrap_or("the emulator recorded no class for this stop")
    ));
    if let Some((from, insn, how)) = left_image(run) {
        lines.push(format!(
            "execution left the image: the transfer at {from:#x} ({insn}) took its target from a {how}, and that address is not mapped"
        ));
    }
    lines.push(format!(
        "stop reason: {}",
        if run.stop_reason.is_empty() { "none recorded" } else { run.stop_reason.as_str() }
    ));
    if let Some(rip) = run.fault_rip {
        lines.push(format!("the last fault was raised at rip {rip:#x}"));
    }
    if let Some(c) = &candidate {
        // A count of zero taken from a log that dropped entries is a floor nobody
        // can read as a measurement: the dropped stores may have gone here. The
        // line then says the record holds no count, which is the fact it has.
        let counted = match c.section_fill {
            Some(0) if run.log_dropped() => None,
            other => other,
        };
        let written = match counted {
            Some(n) if run.log_dropped() => {
                format!("the run wrote {n} byte(s) of that section, a floor because the write log dropped entries")
            }
            Some(n) => format!("the run wrote {n} byte(s) of that section"),
            None if c.section_fill.is_some() => {
                "the write log dropped entries, so there is no byte count for that section, and a zero would not be a measurement"
                    .to_string()
            }
            None => "no byte count for that section".to_string(),
        };
        let entered = match c.entered_at_step {
            Some(s) => format!("first entered it at step {s}"),
            None => "the run recorded no step at which it first entered that section".to_string(),
        };
        lines.push(format!("heuristic candidate: RVA {:#x} in {}; {}; {}", c.rva, c.section, written, entered));
        lines.push(format!("what that address is: an earlier heuristic, not the entry. {}", c.source));
        if let Some(n) = counted {
            if n < FILL_THRESHOLD {
                lines.push(format!(
                    "the candidate's section holds {n} byte(s) the run wrote, below this journal's own {FILL_THRESHOLD:#x}-byte fill threshold, the one its evidence line uses before it treats a protector section as filled: this names where control went, not evidence of a decoded section"
                ));
            }
        }
    } else {
        match &dispatcher_note {
            Some(n) => lines.push(n.clone()),
            None => lines.push("heuristic candidate: none - no section outside the stub's own was entered by this run".to_string()),
        }
    }
    let (hlines, _certified, entry_rva, virtualized) = handover_lines(img, run, stop);
    lines.extend(hlines);
    Journal { applicable: true, evidence: evidence.to_string(), lines, candidate, entry_rva, virtualized }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_section_image() -> Image {
        Image {
            base: 0x400000,
            entry_rva: 0x1000,
            size_of_image: 0x3000,
            sections: vec![SectionView {
                name: ".boot".into(),
                rva: 0x1000,
                virtual_size: 0x1000,
                raw_size: 0x200,
                raw_offset: 0x200,
                executable: true,
            }],
        }
    }

    fn buf_with(at: usize, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[at..at + data.len()].copy_from_slice(data);
        b
    }

    #[test]
    fn a_call_to_a_pop_is_the_decompressor_shape() {
        let img = one_section_image();
        // entry at rva 0x1000 -> file offset 0x200; call rel32 +0x3b lands at rva 0x1040
        let mut bytes = buf_with(0x200, &[0xe8, 0x3b, 0x00, 0x00, 0x00]);
        bytes[0x240] = 0x5f;
        let b = boot_shape(&bytes, &img).expect("shape");
        assert_eq!(b.target_rva, 0x1040);
        assert!(b.starts_with_pop(), "0x5f is pop rdi");
    }

    #[test]
    fn an_entry_that_is_not_a_call_is_not_the_shape() {
        let img = one_section_image();
        let bytes = buf_with(0x200, &[0x55, 0x8b, 0xec, 0x83, 0xec]);
        assert!(boot_shape(&bytes, &img).is_none());
    }

    #[test]
    fn a_call_outside_the_image_has_no_target_byte() {
        let img = one_section_image();
        // call with a displacement far past the section's raw data
        let bytes = buf_with(0x200, &[0xe8, 0x00, 0x10, 0x00, 0x00]);
        assert!(boot_shape(&bytes, &img).is_none());
    }

    #[test]
    fn the_enter_shape_reads_three_marks() {
        let img = one_section_image();
        let mut code = vec![0x9c]; // pushfd
        code.extend_from_slice(&[0x60, 0x90, 0x90]); // pushad, nops
        code.extend_from_slice(&[0xf0, 0x0f, 0xb1, 0x0e]); // lock cmpxchg [esi], ecx
        code.extend_from_slice(&[0x9d, 0xc3]); // popfd; ret
        let bytes = buf_with(0x240, &code);
        let e = enter_shape(&bytes, &img, 0x1040, 512).expect("bytes there");
        assert!(e.complete(), "{e:?}");
        assert_eq!(e.pushfd_after, Some(0));
    }

    #[test]
    fn no_pushfd_is_not_the_enter_shape() {
        let img = one_section_image();
        let bytes = buf_with(0x240, &[0x60, 0xf0, 0x0f, 0xb1, 0x0e, 0x9d, 0xc3]);
        let e = enter_shape(&bytes, &img, 0x1040, 512).expect("bytes there");
        assert!(!e.complete());
    }

    fn two_section_image() -> Image {
        Image {
            base: 0x400000,
            entry_rva: 0x1000,
            size_of_image: 0x5000,
            sections: vec![
                SectionView {
                    name: ".boot".into(),
                    rva: 0x1000,
                    virtual_size: 0x1000,
                    raw_size: 0x200,
                    raw_offset: 0x200,
                    executable: true,
                },
                SectionView {
                    name: String::new(),
                    rva: 0x2000,
                    virtual_size: 0x2000,
                    raw_size: 0,
                    raw_offset: 0,
                    executable: true,
                },
            ],
        }
    }

    #[test]
    fn the_journal_names_the_entry_candidate_the_summary_names_not_the_stub_byte() {
        let img = two_section_image();
        let run = RunFacts {
            steps: 900_000,
            stop_reason: "jumped to unmapped memory 0x0".into(),
            oep_va: Some(0x402001),
            oep_own_section: Some(0x402002),
            sec_exec: vec![(".boot".into(), 880_000, Some(0)), (section_label(&img, 1), 20_000, Some(900))],
            ..Default::default()
        };
        let c = boundary(&img, &run).expect("candidate");
        assert_eq!(c.rva, 0x2001, "the entry candidate is the candidate, not the byte one past it");
    }

    #[test]
    fn a_reserved_section_is_one_with_no_bytes_on_disk() {
        let img = two_section_image();
        assert!(img.sections[1].is_reserved());
        assert!(!img.sections[0].is_reserved());
        let label = section_label(&img, 1);
        assert!(label.contains("section #1"), "{label}");
        assert!(label.contains("no name in the file"), "{label}");
        assert!(label.contains("RVA 0x2000"), "{label}");
        assert_eq!(section_label(&img, 0), ".boot");
    }

    #[test]
    fn writes_are_counted_per_section_and_a_dropped_log_is_a_floor() {
        let img = two_section_image();
        let run = RunFacts {
            steps: 10,
            writes: 5,
            write_log: vec![
                (0x401010, 0x402000, 0, 4),
                (0x401010, 0x402000, 0, 4),
                (0x401010, 0x402004, 0, 4),
                (0x401010, 0x401100, 0, 4),
            ],
            ..Default::default()
        };
        let f = fills(&img, &run);
        let blank = f.iter().find(|f| f.section == section_label(&img, 1)).expect("blank section");
        assert_eq!(blank.distinct_bytes, 8, "six bytes of the two 4-byte stores at 0x402000 overlap");
        assert!(blank.log_dropped);
        let boot = f.iter().find(|f| f.section == ".boot").expect("boot section");
        assert_eq!(boot.distinct_bytes, 4);
    }

    #[test]
    fn a_section_outside_the_stub_is_the_candidate() {
        let img = two_section_image();
        let run = RunFacts {
            steps: 900_000,
            stop_reason: "step limit reached (900000 instructions)".into(),
            sec_exec: vec![(".boot".into(), 880_000, Some(0)), (section_label(&img, 1), 20_000, Some(900))],
            write_log: vec![(0x401010, 0x402000, 0, 4)],
            writes: 1,
            ..Default::default()
        };
        let c = boundary(&img, &run).expect("candidate");
        assert_eq!(c.section, section_label(&img, 1));
        assert_eq!(c.rva, 0x2000);
        assert_eq!(c.entered_at_step, Some(900));
        assert!(!c.inside_protector_section);
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(j.applicable);
        assert!(j.text().contains("detected, not unpacked"), "{}", j.text());
        assert!(
            !j.text().contains("detected, not decoded") && !j.text().contains("claimed as decoded"),
            "the journal says unpacked where it means it: {}",
            j.text()
        );
        let want = format!("heuristic candidate: RVA 0x2000 in {}", section_label(&img, 1));
        assert!(j.text().contains(&want), "{}", j.text());
    }

    #[test]
    fn a_candidate_inside_a_protector_section_says_the_boundary_was_not_seen() {
        let img = two_section_image();
        let run = RunFacts {
            steps: 1000,
            oep_own_section: Some(0x401010),
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(j.text().contains("inside a protector section"), "{}", j.text());
    }

    #[test]
    fn a_file_with_no_protector_shape_gets_no_journal() {
        let img = Image {
            base: 0x400000,
            entry_rva: 0x1000,
            size_of_image: 0x2000,
            sections: vec![SectionView {
                name: ".text".into(),
                rva: 0x1000,
                virtual_size: 0x1000,
                raw_size: 0x200,
                raw_offset: 0x200,
                executable: true,
            }],
        };
        let j = journal(&img, &vec![0u8; 0x400], &RunFacts::default());
        assert!(!j.applicable);
        assert!(j.text().is_empty());
    }

    #[test]
    fn a_section_named_themida_with_no_protector_structure_gets_no_journal() {
        // the numbers are the suite's t64-renamed-sections-themida.exe: a 64-bit
        // program whose entry sits in a section that carries the name only
        let img = Image {
            base: 0x1_4000_0000,
            entry_rva: 0x427c,
            size_of_image: 0x22000,
            sections: vec![
                SectionView { name: ".themida".into(), rva: 0x1000, virtual_size: 0xee21, raw_size: 0xf000, raw_offset: 0x400, executable: true },
                SectionView { name: ".winlice".into(), rva: 0x10000, virtual_size: 0x3844, raw_size: 0x3a00, raw_offset: 0xf400, executable: false },
                SectionView { name: ".data".into(), rva: 0x14000, virtual_size: 0x4144, raw_size: 0x1400, raw_offset: 0x12e00, executable: false },
            ],
        };
        let mut bytes = vec![0u8; 0x16000];
        bytes[0x400 + 0x327c] = 0x48;
        let run = RunFacts {
            steps: 90_000,
            stop_reason: "returned from entry point (clean exit)".into(),
            sec_exec: vec![(".themida".into(), 88_000, Some(0)), (".data".into(), 2_000, Some(80_000))],
            writes: 40,
            write_log: vec![(0x1_4000_1010, 0x1_4000_14000, 0, 8)],
            ..Default::default()
        };
        let j = journal(&img, &bytes, &run);
        assert!(!j.applicable, "{}", j.text());
    }

    #[test]
    fn a_run_that_stops_after_filling_a_protector_section_gets_a_journal() {
        let img = Image {
            base: 0x400000,
            entry_rva: 0x1000,
            size_of_image: 0x4000,
            sections: vec![
                SectionView { name: ".themida".into(), rva: 0x1000, virtual_size: 0x1000, raw_size: 0x200, raw_offset: 0x200, executable: true },
                SectionView { name: ".rsrc".into(), rva: 0x2000, virtual_size: 0x1000, raw_size: 0x200, raw_offset: 0x400, executable: false },
            ],
        };
        let mut bytes = vec![0u8; 0x600];
        bytes[0x200] = 0x48;
        let mut write_log = Vec::new();
        for i in 0..0x1200u64 {
            write_log.push((0x401010, 0x401000 + i, 0, 1));
        }
        let run = RunFacts {
            steps: 5_000_000,
            stop_reason: "step limit reached (5000000 instructions)".into(),
            sec_exec: vec![(".themida".into(), 5_000_000, Some(0))],
            writes: write_log.len() as u64,
            write_log,
            ..Default::default()
        };
        let j = journal(&img, &bytes, &run);
        assert!(j.applicable, "a filled protector section is a reason to write the journal");
        assert!(j.text().contains("stopped before finishing after writing into a protector-named section"), "{}", j.text());
    }

    #[test]
    fn the_stop_class_is_the_emulators_not_a_reading_of_the_sentence() {
        // the sentence says "coverage limit" and the run left the image; the
        // class and the transfer field decide, so the order of any test on the
        // sentence cannot matter because there is none
        let run = RunFacts {
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            stop_class: Some(StopClass::CoverageLimit),
            stop_transfer: Some((0x1401ee89d, "ret".into(), "stack return".into())),
            ..Default::default()
        };
        assert_eq!(classify_stop(&run), Some(StopClass::CoverageLimit));
        assert!(left_image(&run).is_some());
        let limit = RunFacts { stop_class: Some(StopClass::StepLimit), ..Default::default() };
        assert_eq!(classify_stop(&limit), Some(StopClass::StepLimit));
        assert!(left_image(&limit).is_none());
        assert_eq!(classify_stop(&RunFacts::default()), None);
    }

    #[test]
    fn a_transfer_out_of_the_image_is_named_from_the_transfer_field() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 10,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            stop_class: Some(StopClass::CoverageLimit),
            stop_transfer: Some((0x1401ee89d, "ret".into(), "stack return".into())),
            handoff_return: Some(0x1_401B_A209),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("stop class: the interpreter could not follow the code"), "{text}");
        assert!(text.contains("execution left the image: the transfer at 0x1401ee89d (ret) took its target from a stack return"), "{text}");
        let none = RunFacts { stop_class: None, stop_transfer: None, ..run };
        let text = journal(&img, &vec![0u8; 0x400], &none).text();
        assert!(text.contains("the emulator recorded no class for this stop"), "{text}");
        assert!(!text.contains("execution left the image"), "{text}");
    }

    fn handoff_image() -> Image {
        Image {
            base: 0x1_4000_0000,
            entry_rva: 0x582058,
            size_of_image: 0x8ae000,
            sections: vec![
                SectionView {
                    name: ".boot".into(),
                    rva: 0x582000,
                    virtual_size: 0x32bc00,
                    raw_size: 0x32bc00,
                    raw_offset: 0x400,
                    executable: true,
                },
                SectionView {
                    name: ".themida".into(),
                    rva: 0xa000,
                    virtual_size: 0x578000,
                    raw_size: 0,
                    raw_offset: 0,
                    executable: true,
                },
            ],
        }
    }

    #[test]
    fn a_handoff_candidate_reports_the_sections_fill_and_entry_step() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 78_469_312,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            sec_exec: vec![(".boot".into(), 57_486_005, Some(0)), (".themida".into(), 20_983_296, Some(57_486_005))],
            handoff_return: Some(0x1_401B_A209),
            write_log: vec![(0x1_401E_E000, 0x1_401B_A208, 0, 4)],
            writes: 2,
            ..Default::default()
        };
        let c = boundary(&img, &run).expect("candidate");
        assert_eq!(c.rva, 0x1ba209);
        assert_eq!(c.section, ".themida");
        assert_eq!(c.section_fill, Some(4), "the fill is measured from the write log");
        assert_eq!(c.entered_at_step, Some(57_486_005), "the step comes from the step log, not a None");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(!text.contains("0 bytes written there"), "{text}");
        assert!(text.contains("first entered it at step 57486005"), "{text}");
        assert!(text.contains("a floor because the write log dropped entries"), "{text}");
        assert!(text.contains("what that address is:"), "{text}");
    }

    #[test]
    fn a_handoff_candidate_with_no_recorded_step_says_so() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 1_000,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            handoff_return: Some(0x1_401B_A209),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("the run wrote 0 byte(s) of that section"), "{text}");
        assert!(text.contains("recorded no step at which it first entered that section"), "{text}");
        assert!(!text.contains("0 bytes written there"), "{text}");
        assert!(!text.contains("step unknown"), "{text}");
    }

    #[test]
    fn a_candidate_in_a_section_with_no_count_says_there_is_no_count() {
        // a section the run never wrote and cannot execute has no fill entry, so
        // there is no number to print and the line must say that rather than 0
        let mut img = handoff_image();
        img.sections.push(SectionView {
            name: ".rsrc".into(),
            rva: 0x582000 + 0x32bc00,
            virtual_size: 0x1000,
            raw_size: 0x200,
            raw_offset: 0x800,
            executable: false,
        });
        let target = 0x1_4000_0000 + 0x582000 + 0x32bc00 + 0x10;
        let run = RunFacts {
            steps: 10,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            handoff_return: Some(target),
            ..Default::default()
        };
        let c = boundary(&img, &run).expect("candidate");
        assert_eq!(c.section, ".rsrc");
        assert_eq!(c.section_fill, None, "no fill entry means no count, not zero");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("no byte count for that section"), "{text}");
    }

    #[test]
    fn a_zero_from_a_dropped_log_is_not_printed_as_a_measurement() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 1_000,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            handoff_return: Some(0x1_401B_A209),
            writes: 9,
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("the write log dropped entries, so there is no byte count for that section"), "{text}");
        assert!(!text.contains("the run wrote 0 byte(s) of that section"), "{text}");
        assert!(!text.contains("below this journal's own"), "{text}");
        // the same run with nothing dropped states its zero plainly
        let kept = RunFacts { writes: 0, ..run };
        let text = journal(&img, &vec![0u8; 0x400], &kept).text();
        assert!(text.contains("the run wrote 0 byte(s) of that section"), "{text}");
    }

    #[test]
    fn a_dropped_write_log_does_not_become_a_count_of_zero() {
        // writes > write_log.len() means the log dropped stores, so "wrote nothing"
        // would be a zero the record cannot support
        let img = handoff_image();
        let dropped = RunFacts {
            steps: 10,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            handoff_return: Some(0x1_401B_A209),
            writes: 9,
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &dropped).text();
        assert!(!text.contains("wrote nothing into the image's own sections"), "{text}");
        assert!(text.contains("cannot say how much was written"), "{text}");
        let kept = RunFacts { writes: 0, ..dropped };
        let text = journal(&img, &vec![0u8; 0x400], &kept).text();
        assert!(text.contains("the run wrote nothing into the image's own sections"), "{text}");
    }

    #[test]
    fn the_step_frame_lists_only_the_sections_that_ran() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 1_000,
            stop_reason: "step limit reached (1000 instructions)".into(),
            sec_exec: vec![(".boot".into(), 1_000, Some(0)), (".themida".into(), 0, None)],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(
            text.contains("where the run spent its 1000 steps: .boot 1000 steps (first entered at step 0)"),
            "{text}"
        );
        assert!(!text.contains(".themida 0 steps"), "{text}");
        assert!(text.contains("sections with no steps in this run: .themida"), "{text}");
    }

    #[test]
    fn a_thin_fill_names_this_journals_own_threshold() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 1_000,
            stop_reason: "jumped to unmapped memory 0x0 (coverage limit: indirect/dynamic target)".into(),
            sec_exec: vec![(".boot".into(), 900, Some(0)), (".themida".into(), 100, Some(900))],
            handoff_return: Some(0x1_401B_A209),
            write_log: vec![(0x1_401E_E000, 0x1_401B_A208, 0, 4)],
            writes: 1,
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("below this journal's own 0x1000-byte fill threshold"), "{text}");
        assert!(!text.contains("generic unpacker path"), "{text}");
    }

    fn tr(step: u64, from: u64, to: u64, written: bool, bytes: &[u8]) -> Transfer {
        Transfer {
            step,
            from,
            to,
            kind: "jmp",
            via: "register",
            to_written: written,
            from_sec: Some(0),
            to_sec: Some(1),
            to_bytes: bytes.to_vec(),
        }
    }

    const FN_BYTES: [u8; 8] = [0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x90];
    const TRAMP: [u8; 12] = [0x55, 0xe9, 0xce, 0x4b, 0xf1, 0xff, 0x5d, 0xe9, 0x41, 0x9e, 0xe8, 0xff];

    #[test]
    fn the_dispatcher_trampoline_is_a_shape_and_a_prologue_is_not() {
        assert!(is_dispatcher_trampoline(&TRAMP));
        assert!(is_dispatcher_trampoline(&[0x55, 0xe9, 0x83, 0x1d, 0xec, 0xff]));
        assert!(!is_dispatcher_trampoline(&[0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20]));
        assert!(!is_dispatcher_trampoline(&[0x55, 0xe9, 0, 0, 0, 0, 0x48, 0x89, 0xe5]));
        assert!(!is_dispatcher_trampoline(&[0x55]));
    }

    #[test]
    fn a_trampoline_candidate_is_named_and_not_offered() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 1_000,
            stop_reason: "jumped to unmapped memory 0x0".into(),
            handoff_return: Some(0x1_401B_A209),
            code_at: vec![(0x1_401B_A209, TRAMP.to_vec())],
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        let text = j.text();
        assert!(text.contains("no entry candidate offered: the address the run reached at RVA 0x1ba209 starts 55 e9"), "{text}");
        assert!(text.contains("the shape alone does not settle what it is"), "{text}");
        assert!(!text.contains("heuristic candidate: RVA"), "{text}");
        assert!(j.candidate.is_none());
    }

    #[test]
    fn a_handover_that_passes_every_deciding_check_is_certified_even_inside_a_protector_section() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(50, 0x1_400A_0000, 16), (90, 0x1_400A_1000, 16)]),
            api_steps: vec![150, 160],
            watched: Some(vec![(0x1_400A_1000, 1, Some(100), Some(100))]),
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(h.certified, "{h:?}");
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert_eq!(j.entry_rva, Some(0xa1000));
        let text = j.text();
        assert!(text.contains("entry: RVA 0xa1000 is certified by behaviour"), "{text}");
        assert!(text.contains("handover check, d, target outside the protector's own sections: FAIL"), "{text}");
        assert!(text.contains("(informational, not decisive)"), "{text}");
    }

    #[test]
    fn a_runtime_still_decrypting_is_not_certified() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            stop_class: Some(StopClass::StepLimit),
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16), (200, 0x1_400A_2000, 16), (300, 0x1_400A_3000, 16)]),
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert_eq!(j.entry_rva, None);
        let text = j.text();
        assert!(text.contains("handover check, b, no write-then-execute after the transfer: FAIL"), "{text}");
        assert!(text.contains("handover check, c, API calls or a stable stretch after the transfer: not measured"), "{text}");
        assert!(text.contains("entry: none certified"), "{text}");
        assert!(text.contains("condition(s) b did not pass"), "{text}");
    }

    #[test]
    fn the_dispatcher_shape_is_information_and_does_not_refuse_an_entry() {
        // the same two jumps fit a dispatcher trampoline and a prologue the mutation
        // engine split, so the shape is printed and never decides on its own
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![(0x1_400A_1000, 1, Some(100), Some(100))]),
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(h.certified, "a, b, c and f passed, and the shape is not allowed to refuse it");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("handover check, e, the target's byte shape: FAIL"), "{text}");
        assert!(text.contains("does not decide"), "{text}");
        assert!(text.contains("entry: RVA 0xa1000 is certified by behaviour"), "{text}");
        assert!(text.contains("condition(s) a, b, c, f, g all passed"), "{text}");
        assert!(text.contains("d and e are reported above and do not decide it"), "{text}");
    }

    #[test]
    fn unmeasured_is_neither_pass_nor_fail() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &[])],
            api_steps: vec![150],
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(!h.certified, "f was not measured, and a check that was not measured cannot certify an entry");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("b, no write-then-execute after the transfer: not measured"), "{text}");
        assert!(text.contains("e, the target's byte shape: not measured"), "{text}");
        assert!(text.contains("A check that was not measured cannot certify an entry"), "{text}");
    }

    #[test]
    fn no_handover_says_the_run_ended_before_one_with_step_and_class() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 77,
            stop_class: Some(StopClass::StepLimit),
            transfers_dropped: 3,
            transfers: vec![tr(5, 0x1_4058_2100, 0x1_4058_3000, false, &[])],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("handover: none recorded. The run ended before one, at step 77, class: the step budget ran out"), "{text}");
        assert!(text.contains("dropped 3 entries"), "{text}");
    }

    #[test]
    fn a_disagreeing_second_source_prints_both_addresses() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(40, 0x1_400A_0040, 8), (90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("step 40, RVA 0xa0040, 8 byte(s); it DISAGREES with the handover target RVA 0xa1000"), "{text}");
        let agree = RunFacts { wx_events: Some(vec![(90, 0x1_400A_1000, 16)]), ..run };
        let text = journal(&img, &vec![0u8; 0x400], &agree).text();
        assert!(text.contains("it agrees with the handover target"), "{text}");
    }

    #[test]
    fn every_crossing_is_listed_and_the_first_passing_one_is_the_entry() {
        let img = handoff_image();
        let mut run = RunFacts {
            steps: 9_000,
            transfers: vec![
                tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP),
                tr(2_000, 0x1_4058_2200, 0x1_400A_5000, true, &FN_BYTES),
                tr(6_000, 0x1_4058_2300, 0x1_400A_9000, true, &FN_BYTES),
            ],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16), (1_990, 0x1_400A_5000, 16)]),
            api_steps: vec![2_500],
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_5000, 1, Some(2_000), Some(2_000)),
                (0x1_400A_9000, 1, Some(6_000), Some(6_000)),
            ]),
            ..Default::default()
        };
        // the first crossing is the protector's own runtime: wx follows it and its bytes are the trampoline
        let all = handovers(&img, &run);
        assert_eq!(all.len(), 3);
        assert!(!all[0].certified);
        assert!(all[1].certified, "{:?}", all[1]);
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("3 recorded transfer(s) landed in bytes the run wrote"), "{text}");
        assert!(text.contains("transfer 1 of 3: step 100"), "{text}");
        assert!(text.contains("transfer 3 of 3: step 6000"), "{text}");
        assert!(text.contains("the first one that passed every deciding check"), "{text}");
        assert!(text.contains("entry: RVA 0xa5000 is certified"), "{text}");
        // the source section does not pick the list: a transfer inside one section counts
        run.transfers[1].from_sec = Some(1);
        run.transfers[1].to_sec = Some(1);
        assert_eq!(handovers(&img, &run).len(), 3);
        // a transfer into bytes the file already held is not a handover
        run.transfers[1].to_written = false;
        assert_eq!(handovers(&img, &run).len(), 2);
    }

    #[test]
    fn a_long_list_is_cut_in_the_middle_and_says_how_many() {
        let img = handoff_image();
        let transfers: Vec<Transfer> = (0..50u64).map(|i| tr(i * 10, 0x1_4058_2100, 0x1_400A_0000 + i * 0x10, true, &TRAMP)).collect();
        let run = RunFacts { steps: 1_000, transfers, ..Default::default() };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("50 recorded transfer(s)"), "{text}");
        assert!(text.contains("10 transfer(s) between these are not listed here"), "{text}");
        assert!(text.contains("transfer 50 of 50"), "{text}");
    }

    #[test]
    fn a_resume_site_that_runs_again_fails_f() {
        // a dispatcher round trip comes back to the target and resumes once per round
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_1006, 40, Some(400), Some(4_900)),
            ]),
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(!h.certified, "the code came back to the target 40 times");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("handover check, f, the run does not come back to the transfer target: FAIL"), "{text}");
        assert!(text.contains("ran 40 time(s)"), "{text}");
        assert!(text.contains("condition(s) f did not pass"), "{text}");
    }

    #[test]
    fn no_watch_counts_at_all_is_not_measured_and_certifies_nothing() {
        // the transfer log alone cannot say whether control came back, so a run with no
        // counts must not certify on the absence of evidence
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150, 160],
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        let f = h.checks.iter().find(|c| c.name.starts_with("f,")).expect("f");
        assert_eq!(f.pass, None, "no counts kept is not a pass: {f:?}");
        assert!(!h.certified, "a, b, c and g passed, but f could not be measured");
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert_eq!(j.entry_rva, None);
        let text = j.text();
        assert!(text.contains("f, the run does not come back to the transfer target: not measured"), "{text}");
        assert!(text.contains("condition f, the one that tells an entry from a dispatcher round trip, was not measured"), "{text}");
        assert!(text.contains("A check that was not measured cannot certify an entry"), "{text}");
    }

    #[test]
    fn a_return_seen_in_the_transfer_log_fails_f_even_with_no_counts() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![
                tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES),
                tr(300, 0x1_400A_1000, 0x1_4058_4000, true, &FN_BYTES),
            ],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let all = handovers(&img, &run);
        let f = all[0].checks.iter().find(|c| c.name.starts_with("f,")).expect("f");
        assert_eq!(f.pass, Some(false), "the log shows a transfer back into .boot: {f:?}");
        assert!(f.detail.contains("1 later transfer(s) went back into .boot"), "{:?}", f.detail);
    }

    const VM_ENTRY: [u8; 12] = [0x9c, 0x48, 0xb8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

    #[test]
    fn the_header_says_which_list_it_is_out_of_the_runs_own_count() {
        // the run recorded 3 transfers and 2 landed in written bytes: a reader holding
        // the run's own numbers has to be able to tie the two together
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![
                tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES),
                tr(200, 0x1_4058_2200, 0x1_400A_2000, true, &FN_BYTES),
                tr(300, 0x1_4058_2300, 0x1_400A_3000, false, &[]),
            ],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![(0x1_400A_1000, 1, Some(100), Some(100))]),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("2 of the 3 recorded transfer(s) landed in bytes the run wrote"), "{text}");
        assert!(text.contains("the other 1 did not land in bytes the run wrote, so this list does not judge them"), "{text}");
    }

    #[test]
    fn the_f_summary_counts_what_the_list_shows() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![
                tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES),
                tr(200, 0x1_4058_2200, 0x1_400A_2000, true, &FN_BYTES),
                tr(300, 0x1_4058_2300, 0x1_400A_3000, true, &FN_BYTES),
            ],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_2000, 5, Some(200), Some(400)),
            ]),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(
            text.contains("failed on 1 of 3 transfer(s) into written bytes, passed on 1 and could not be measured on 1"),
            "{text}"
        );
    }

    #[test]
    fn f_says_whether_the_run_kept_any_counts_at_all() {
        // "no counts kept" and "counts kept, this target missing from them" are
        // different facts about the run, and the line has to say which one it is
        let img = handoff_image();
        let base = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let none = journal(&img, &vec![0u8; 0x400], &base).text();
        assert!(none.contains("the run kept no execution counts at all"), "{none}");
        let other = RunFacts { watched: Some(vec![(0x1_400A_9000, 1, Some(9), Some(9))]), ..base };
        let text = journal(&img, &vec![0u8; 0x400], &other).text();
        assert!(text.contains("the run kept counts for 1 address(es) and the target is not one of them"), "{text}");
    }

    #[test]
    fn a_virtualized_entry_is_its_own_outcome_not_a_refusal() {
        // pushfq and a movabs key with no rip-relative data reference anywhere: the
        // protector is running its interpreter, and there is no native entry to name
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![]),
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(j.virtualized, "this is the third outcome");
        assert_eq!(j.entry_rva, None, "nothing is certified on this path");
        let text = j.text();
        assert!(text.contains("entry: none to name, and none is missing. The protector virtualizes the entry"), "{text}");
        assert!(text.contains("no rip-relative data reference at all"), "{text}");
        assert!(text.contains("has no native entry to certify and none was refused"), "{text}");
        assert!(!text.contains("none certified"), "{text}");
        assert!(j.verdict().contains("the protector virtualizes the entry"), "{}", j.verdict());
    }

    #[test]
    fn virtualization_needs_the_data_reference_measured() {
        // without the log, the absence of a data reference was not measured, so this stays
        // a refusal rather than becoming a claim about the protector
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(!j.virtualized);
        let text = j.text();
        assert!(!text.contains("The protector virtualizes the entry"), "{text}");
        assert!(text.contains("was not measured"), "{text}");
    }

    #[test]
    fn a_data_reference_rules_out_virtualization() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"license".to_vec())]),
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(!j.virtualized, "the code read image data, so it is not an interpreter that never does");
        assert!(!j.text().contains("The protector virtualizes the entry"));
    }

    #[test]
    fn a_read_set_that_all_became_code_certifies_no_entry() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_1006, 1, Some(101), Some(101)),
            ]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"encoded".to_vec())]),
            data_refs_became_code: 1,
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(!h.certified, "the only reads became code, so g cannot certify on them: {h:?}");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("none certified"), "{text}");
        assert!(text.contains("the decoder's own bytes and not the program reading data"), "{text}");
    }

    #[test]
    fn a_read_set_that_stayed_data_still_certifies() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_1006, 1, Some(101), Some(101)),
            ]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"license".to_vec())]),
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(h.certified, "a table that stayed data is what g is for: {h:?}");
    }

    #[test]
    fn a_read_set_that_all_became_code_is_the_decoder_not_tables() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"encoded".to_vec())]),
            data_refs_became_code: 1,
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(j.virtualized, "a decoder's own bytes are not data the program used");
        let text = j.text();
        assert!(text.contains("every address the run read as data (1) was executed afterwards"), "{text}");
        assert!(text.contains("the decoder's own bytes rather than tables"), "{text}");
        assert!(!text.contains("none certified"), "{text}");
    }

    #[test]
    fn a_dropped_read_counts_towards_the_read_set() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"encoded".to_vec())]),
            data_refs_dropped: 2,
            data_refs_became_code: 3,
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(j.virtualized, "one kept and two dropped reads, all three executed afterwards");
        assert!(j.text().contains("every address the run read as data (3) was executed afterwards"), "{}", j.text());
    }

    #[test]
    fn a_partial_count_of_reads_that_became_code_claims_nothing() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"license".to_vec())]),
            data_refs_dropped: 2,
            data_refs_became_code: 1,
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(!j.virtualized, "some reads stayed data, so this is not the decoder shape either");
        assert!(!j.text().contains("was executed afterwards"), "{}", j.text());
    }

    #[test]
    fn an_empty_list_with_dropped_reads_is_not_an_absence_of_reads() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &VM_ENTRY)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![]),
            data_refs_dropped: 4,
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        assert!(!j.virtualized, "the run did read addresses, they were only dropped from the list");
        assert!(!j.text().contains("no rip-relative data reference at all"), "{}", j.text());
    }

    #[test]
    fn a_resume_site_that_runs_once_passes_f() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_1006, 1, Some(101), Some(101)),
            ]),
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(h.certified, "{h:?}");
        assert!(journal(&img, &vec![0u8; 0x400], &run).text().contains("f, the run does not come back to the transfer target: pass"));
    }

    #[test]
    fn no_watch_and_a_dropped_transfer_log_leaves_f_not_measured() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            transfers_dropped: 2,
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("handover check, f, the run does not come back to the transfer target: not measured"), "{text}");
        assert!(text.contains("the transfer log dropped entries as well"), "{text}");
    }

    #[test]
    fn unbound_imports_are_printed_beside_the_handover_and_do_not_fail_g() {
        // 67 of 71 unbound at the stop: a call through an unbound slot cannot reach
        // the program's API, so no import call is not evidence against an entry
        let img = handoff_image();
        let imports = vec![
            ("KERNEL32.dll".to_string(), "GetProcAddress".to_string(), 0x1_4000_1000u64, Some(0x1_4060_0000u64)),
            ("KERNEL32.dll".to_string(), "LoadLibraryA".to_string(), 0x1_4000_1008, Some(0x1_4060_0100)),
            ("USER32.dll".to_string(), "MessageBoxA".to_string(), 0x1_4000_1010, None),
            ("USER32.dll".to_string(), "GetDC".to_string(), 0x1_4000_1018, None),
            ("ADVAPI32.dll".to_string(), "RegOpenKeyExA".to_string(), 0x1_4000_1020, None),
            ("ADVAPI32.dll".to_string(), "RegQueryValueExA".to_string(), 0x1_4000_1028, None),
        ];
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            imports,
            watched: Some(vec![(0x1_400A_1000, 1, Some(100), Some(100))]),
            ..Default::default()
        };
        let h = handover(&img, &run).expect("handover");
        assert!(h.certified, "f measured, g not measured: that is not a failure");
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("imports at the stop: 2 of 6 slot(s) bound, 4 unbound"), "{text}");
        assert!(text.contains("USER32.dll!MessageBoxA"), "{text}");
        assert!(text.contains("not evidence against an entry"), "{text}");
        assert!(text.contains("g, after the transfer the code reads image data or calls an import: not measured"), "{text}");
    }

    #[test]
    fn an_image_data_read_after_the_transfer_passes_g() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![(400, 0x1_400A_4000, b"license".to_vec())]),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("g, after the transfer the code reads image data or calls an import: pass"), "{text}");
        assert!(text.contains("RVA 0xa4000"), "{text}");
        assert!(text.contains("6c 69 63 65 6e 73 65"), "{text}");
    }

    #[test]
    fn a_deciding_check_that_was_kept_and_found_nothing_fails_g() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            data_refs: Some(vec![]),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("g, after the transfer the code reads image data or calls an import: FAIL"), "{text}");
        assert!(text.contains("both logs were kept"), "{text}");
    }

    #[test]
    fn the_chain_follows_the_jumps_and_asserts_neither_reading() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![
                tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &TRAMP),
                tr(120, 0x1_400A_1000, 0x1_400A_2000, true, &TRAMP),
                tr(140, 0x1_400A_2000, 0x1_400A_3000, true, &FN_BYTES),
            ],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_2000, 1, Some(120), Some(120)),
                (0x1_400A_3000, 1, Some(140), Some(140)),
            ]),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("chain hop 1: RVA 0xa1000 to RVA 0xa2000 by jmp taken from a register at step 120"), "{text}");
        assert!(text.contains("chain hop 2: RVA 0xa2000 to RVA 0xa3000"), "{text}");
        assert!(text.contains("chain: 1 of 2 hop(s) kept the dispatcher shape; the first that did not is at RVA 0xa3000"), "{text}");
    }

    #[test]
    fn a_chain_with_nothing_kept_says_not_measured() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &[])],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("chain: the run kept nothing at RVA 0xa1000 to follow, so this is not measured"), "{text}");
    }

    #[test]
    fn a_section_index_that_disagrees_with_the_table_prints_both() {
        let img = handoff_image();
        let mut t = tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES);
        t.to_sec = Some(0); // the run says .boot; the table says .themida
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![t],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains(".themida by the section table and .boot by the run's own index, and both are printed"), "{text}");
    }

    #[test]
    fn a_target_in_a_section_is_never_called_outside_every_section() {
        let img = handoff_image();
        let mut t = tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES);
        t.to_sec = None; // the run recorded no index, but the table holds the address
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![t],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &run).text();
        assert!(text.contains("to RVA 0xa1000 (.themida)"), "{text}");
        assert!(!text.contains("to RVA 0xa1000 (outside every section"), "{text}");
    }

    #[test]
    fn the_static_address_is_printed_beside_the_run_and_never_replaces_it() {
        let img = handoff_image();
        let base = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![(0x1_400A_1000, 1, Some(100), Some(100))]),
            static_entry_va: Some(0x1_400A_1000),
            ..Default::default()
        };
        let text = journal(&img, &vec![0u8; 0x400], &base).text();
        assert!(text.contains("the run's certified entry is the same address"), "{text}");
        let other = RunFacts { static_entry_va: Some(0x1_400B_0000), ..base.clone() };
        let text = journal(&img, &vec![0u8; 0x400], &other).text();
        assert!(text.contains("they DISAGREE, both are reported, neither is preferred"), "{text}");
        assert!(text.contains("entry: RVA 0xa1000 is certified"), "{text}");
        let none = RunFacts { api_steps: vec![], wx_events: Some(vec![(90, 0x1_400A_1000, 16), (400, 0x1_400A_9000, 16)]), ..base };
        let text = journal(&img, &vec![0u8; 0x400], &none).text();
        assert!(text.contains("the run certified no entry, so it neither confirms nor contradicts"), "{text}");
        assert!(text.contains("not a missing result"), "{text}");
    }

    #[test]
    fn a_certified_handover_does_not_also_say_none_certified() {
        let img = handoff_image();
        let run = RunFacts {
            steps: 5_000,
            transfers: vec![tr(100, 0x1_4058_2100, 0x1_400A_1000, true, &FN_BYTES)],
            wx_events: Some(vec![(90, 0x1_400A_1000, 16)]),
            api_steps: vec![150],
            watched: Some(vec![
                (0x1_400A_1000, 1, Some(100), Some(100)),
                (0x1_400A_1006, 1, Some(104), Some(104)),
            ]),
            ..Default::default()
        };
        let j = journal(&img, &vec![0u8; 0x400], &run);
        let text = j.text();
        assert!(text.contains("entry: RVA 0xa1000 is certified by behaviour"), "{text}");
        assert_eq!(j.entry_rva, Some(0xa1000), "{text}");
        assert!(
            !text.contains("entry: none certified"),
            "a certified handover must not also say none certified: {text}"
        );
    }

}

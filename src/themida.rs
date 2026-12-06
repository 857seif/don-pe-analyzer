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

pub use crate::emu::StopClass;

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

#[derive(Debug, Clone, PartialEq)]
pub struct Journal {
    pub applicable: bool,
    pub evidence: String,
    pub lines: Vec<String>,
    pub candidate: Option<Candidate>,
}

impl Journal {
    pub fn verdict(&self) -> &'static str {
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
    let candidate = boundary(img, run);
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
        return Journal { applicable: false, evidence: String::new(), lines: Vec::new(), candidate: None };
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
        lines.push(format!("candidate: RVA {:#x} in {}; {}; {}", c.rva, c.section, written, entered));
        lines.push(format!("what that address is: {}", c.source));
        if let Some(n) = counted {
            if n < FILL_THRESHOLD {
                lines.push(format!(
                    "the candidate's section holds {n} byte(s) the run wrote, below this journal's own {FILL_THRESHOLD:#x}-byte fill threshold, the one its evidence line uses before it treats a protector section as filled: this names where control went, not evidence of a decoded section"
                ));
            }
        }
    } else {
        lines.push("candidate: none - no section outside the stub's own was entered by this run".to_string());
    }
    Journal { applicable: true, evidence: evidence.to_string(), lines, candidate }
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
        let want = format!("candidate: RVA 0x2000 in {}", section_label(&img, 1));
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
}

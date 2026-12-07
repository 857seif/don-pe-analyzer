use crate::pe_info::Parsed;
use anyhow::Result;
use serde_json::json;

const PROTECTOR_SECTIONS: &[&str] = &[
    ".themida", "themida", ".winlice", ".oreans", ".twin", ".vlizer", ".vdata", ".boot",
    ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2", ".enigma", ".epbox", "epbox0",
    ".aspr", ".obsidium", ".armadillo", ".adr", ".nanomite", ".securom", ".stxt371",
    ".stxt774", ".pelock", ".pelocknt",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Recovered,
    PartialMemoryImage,
    NotRecovered,
}

impl Verdict {
    fn label(&self) -> &'static str {
        match self {
            Verdict::Recovered => "RECOVERED",
            Verdict::PartialMemoryImage => "PARTIAL MEMORY IMAGE",
            Verdict::NotRecovered => "NOT RECOVERED",
        }
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub verdict: Verdict,
    pub steps: u64,
    pub stop_reason: String,
    pub entry_rva: Option<u64>,
    pub entry_section: Option<String>,
    pub failed: Vec<String>,
    pub passed: Vec<String>,
    pub files: Vec<(String, usize)>,
    pub stage_events: usize,
    pub text: String,
    pub notes: Vec<String>,
    pub stages: Vec<(String, usize, bool)>,
    /// Why a managed payload ended the run: the payload is .NET and the
    /// emulator has no CLR. None when the payload is native.
    pub managed: Option<String>,
    /// The readable copy and its report, when one was written.
    pub readable: Option<Readable>,
    /// control transfers the run recorded, capped by the emulator's own log
    pub transfers: Vec<crate::emu::Transfer>,
    /// how many transfers that log dropped from the middle
    pub transfers_dropped: u64,
    /// write-then-execute events; None when the run kept no counts at all
    pub wx_events: Option<Vec<(u64, u64, u64)>>,
    /// how many write-then-execute addresses the emulator dropped past its cap
    pub wx_dropped: u64,
}

pub fn finished_cleanly(class: Option<crate::emu::StopClass>) -> bool {
    matches!(class, Some(crate::emu::StopClass::CleanExit))
}

/// The readable copy and the report next to it: a file a reader can open in
/// their own tools or read by eye, and the facts that are real about those
/// bytes. It is what the stub had produced when the run stopped, never the
/// original program, and nothing in it was run.
#[derive(Debug)]
pub struct Readable {
    pub copy: String,
    pub report: String,
    pub bytes: usize,
    pub sections: usize,
}

/// Write the readable copy of `source` and a plain-text report beside it. The
/// report leads with what the copy is and is not, then states only what the
/// bytes support: sections and sizes, rebuilt imports, the decode layers the
/// run peeled, the rule and capa hits, and the stop that ended the run.
pub fn write_readable(
    path: &str,
    source: &str,
    origin: &str,
    facts: &crate::unpack::UnpackFacts,
    notes: &[String],
) -> std::result::Result<Readable, String> {
    let bytes = std::fs::read(source).map_err(|e| format!("could not read {source}: {e}"))?;
    let parsed = crate::pe_info::parse(bytes.clone()).ok();
    let ext = if parsed.is_some() { "exe" } else { "bin" };
    let copy = format!("{path}.readable.{ext}");
    std::fs::write(&copy, &bytes).map_err(|e| format!("could not write {copy}: {e}"))?;
    let mut t = String::new();
    t.push_str(&format!("readable copy: {copy} ({} bytes, from {origin})\n", bytes.len()));
    t.push_str("what this is: the bytes the stub had produced when the run stopped, written out to be read statically - in your own tools or by eye. Nothing in this copy has been run.\n");
    t.push_str("what it is not: the original program. No entry point and no imports are claimed as the original's, so a reader should treat the code as the stub's output and the headers as the stub's own.\n");
    let mut sections = 0usize;
    match &parsed {
        Some(p) => {
            sections = p.sections.len();
            t.push_str(&format!("file: {copy}, {} byte(s), {} section(s)\n", bytes.len(), sections));
            for s in &p.sections {
                t.push_str(&format!(
                    "  section {}  virtual 0x{:x} ({} byte(s))  raw 0x{:x} ({} byte(s))\n",
                    if s.name.trim().is_empty() { "[blank]" } else { s.name.trim() },
                    s.virtual_address,
                    s.virtual_size,
                    s.raw_offset,
                    s.raw_size
                ));
            }
        }
        None => t.push_str(&format!("file: {copy}, {} byte(s), not a PE: the bytes do not parse as an image, so there are no sections to list\n", bytes.len())),
    }
    match facts.imports {
        Some((m, f)) => t.push_str(&format!("imports rebuilt: {f} function(s) in {m} module(s)\n")),
        None => {
            let why = match facts.imports_note.as_str() {
                "no stubs were referenced" => "the run resolved no API stub it could rebuild from",
                "no room for a new section header" => "the rebuilt headers had no room for a new section header",
                "" => "no import directory was rebuilt for these bytes",
                other => other,
            };
            t.push_str(&format!("imports rebuilt: none - {why}\n"));
            let own = parsed.as_ref().map(|p| p.imports.len()).unwrap_or(0);
            if own == 0 {
                t.push_str("  that is what the rebuild did, not a claim about these bytes: this copy's own import directory lists no function(s) either, so any imports the layer lines below report belong to images found inside these bytes\n");
            } else {
                t.push_str(&format!(
                    "  that is what the rebuild did, not a claim about these bytes: this copy's own import directory lists {own} function(s)\n"
                ));
            }
        }
    }
    let pick = |keys: &[&str]| -> Vec<String> {
        notes
            .iter()
            .filter(|l| keys.iter().any(|k| l.to_ascii_lowercase().contains(k)))
            .map(|l| l.trim().to_string())
            .collect()
    };
    let mut layers: Vec<(String, Vec<String>, usize)> = Vec::new();
    for l in notes {
        let low = l.to_ascii_lowercase();
        if !(low.contains("recovered layer") || low.contains("decode layer") || low.contains("layers peeled") || low.contains("static decode of the recovered")) {
            continue;
        }
        let line = l.trim().to_string();
        let (key, off) = match line.split_once(" at dump offset ") {
            Some((head, tail)) => {
                let (off, rest) = tail.split_once(' ').unwrap_or((tail, ""));
                (format!("{head} {rest}").trim().to_string(), Some(off.to_string()))
            }
            None => (line.clone(), None),
        };
        match layers.iter_mut().find(|(k, _, _)| *k == key) {
            Some((_, offs, n)) => {
                *n += 1;
                if let Some(o) = off {
                    if !offs.contains(&o) {
                        offs.push(o);
                    }
                }
            }
            None => layers.push((key, off.into_iter().collect(), 1)),
        }
    }
    let total: usize = layers.iter().map(|(_, _, n)| *n).sum();
    t.push_str(&format!(
        "decode layers peeled: {}\n",
        if layers.is_empty() { "none reported".to_string() } else { format!("{} distinct layer(s) from {total} report(s)", layers.len()) }
    ));
    for (line, offs, n) in &layers {
        match offs.len() {
            0 => t.push_str(&format!("  {line}\n")),
            1 => t.push_str(&format!("  {line} - at dump offset {}\n", offs[0])),
            _ => t.push_str(&format!("  {line} - at dump offsets {}\n", offs.join(", "))),
        }
        if *n > offs.len().max(1) {
            t.push_str(&format!("    the same layer was reported {n} times\n"));
        }
    }
    let hits = pick(&["rules on the recovered", "capa on the recovered", "ip addresses inside"]);
    t.push_str(&format!("rule and capa hits: {}\n", if hits.is_empty() { "none reported".to_string() } else { String::new() }));
    for l in &hits {
        t.push_str(&format!("  {l}\n"));
    }
    t.push_str(&format!(
        "the stop that ended the run: {} after {} step(s)\n",
        if facts.stop_reason.is_empty() { "no stop reason recorded" } else { facts.stop_reason.as_str() },
        facts.steps
    ));
    let report = format!("{path}.readable.txt");
    std::fs::write(&report, &t).map_err(|e| format!("could not write {report}: {e}"))?;
    Ok(Readable { copy, report, bytes: bytes.len(), sections })
}

/// The best bytes the run produced, as a path to copy from: the largest stage
/// file that re-parses, else the rebuilt image, else the memory image.
fn readable_source(facts: &crate::unpack::UnpackFacts) -> Option<(String, String)> {
    let mut best: Option<(String, usize)> = None;
    for (p, n, _) in &facts.recovered {
        let parses = std::fs::read(p).ok().map(|b| crate::pe_info::parse(b).is_ok()).unwrap_or(false);
        if parses && best.as_ref().map(|(_, bn)| n > bn).unwrap_or(true) {
            best = Some((p.clone(), *n));
        }
    }
    if let Some((p, n)) = best {
        return Some((p, format!("a stage the stub produced, {n} byte(s)")));
    }
    if let Some((p, n, _, ok)) = &facts.rebuilt {
        if *ok {
            return Some((p.clone(), format!("the rebuilt image, {n} byte(s)")));
        }
    }
    if !facts.output_path.is_empty() && std::fs::metadata(&facts.output_path).map(|m| m.len() > 0).unwrap_or(false) {
        let n = std::fs::metadata(&facts.output_path).map(|m| m.len()).unwrap_or(0);
        return Some((facts.output_path.clone(), format!("the memory image at the stop, {n} byte(s)")));
    }
    None
}

/// A payload the stub produced is a managed .NET image: its entry point is IL,
/// which only a CLR can run, and Don's emulator has no CLR. The run report says
/// this where the verdict is printed, so the exit code is never the only signal
/// and a missing CLR does not read as a crash of the unpack.
pub fn managed_note(p: &Parsed) -> Option<String> {
    let clr = p.clr.as_ref()?;
    let version = if clr.runtime_version.is_empty() { String::new() } else { format!(", runtime {}", clr.runtime_version) };
    let entry = if clr.entry_point == 0 { String::new() } else { format!(", entry token {:#010x}", clr.entry_point) };
    Some(format!(
        "why the run ended: the payload is a managed .NET image (CLR header{version}{entry}). Its entry point is IL that only a CLR can run, and Don's emulator has no CLR, so the .NET startup finds no runtime and leaves: that stop is the missing CLR, not a crash of the decode and not evidence about what the payload does"
    ))
}

/// The payload the stub produced, not the packed file: the recovered stages
/// first, since a stage file is the complete PE, then the memory image.
fn managed_payload(facts: &crate::unpack::UnpackFacts, image: Option<&[u8]>) -> Option<String> {
    for (path, _, _) in &facts.recovered {
        let note = std::fs::read(path)
            .ok()
            .and_then(|b| crate::pe_info::parse(b).ok())
            .and_then(|p| managed_note(&p));
        if note.is_some() {
            return note;
        }
    }
    image
        .and_then(|b| crate::pe_info::parse(b.to_vec()).ok())
        .and_then(|p| managed_note(&p))
}

pub const TUNED_MIN_CHANGED_PERCENT: usize = 10;
pub const TUNED_MIN_CHANGED_BYTES: usize = 64;

const DATA_ONLY_SECTIONS: &[&str] = &[".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".data", ".rdata", ".bss"];

fn data_only_section(name: &str) -> bool {
    let n = name.trim_matches(char::from(0)).trim().to_ascii_lowercase();
    DATA_ONLY_SECTIONS.iter().any(|p| *p == n)
}

pub fn change_is_meaningful(changed: usize, len: usize) -> bool {
    len > 0 && changed >= TUNED_MIN_CHANGED_BYTES && changed * 100 >= len * TUNED_MIN_CHANGED_PERCENT
}

fn protector_section(name: &str) -> bool {
    let n = name.trim_matches(char::from(0)).trim().to_ascii_lowercase();
    PROTECTOR_SECTIONS.iter().any(|p| *p == n)
}

fn section_diff(p: &Parsed, image: &[u8], rva: u64) -> Option<(String, usize, usize)> {
    let s = p.sections.iter().find(|s| {
        let lo = s.virtual_address as u64;
        rva >= lo && rva < lo + s.virtual_size.max(s.raw_size) as u64
    })?;
    let lo = s.virtual_address as usize;
    let len = (s.virtual_size.max(s.raw_size) as usize).min(image.len().saturating_sub(lo));
    let mut differ = 0usize;
    for i in 0..len {
        let packed = if (i as u32) < s.raw_size {
            p.bytes.get(s.raw_offset as usize + i).copied().unwrap_or(0)
        } else {
            0
        };
        if packed != image[lo + i] {
            differ += 1;
        }
    }
    Some((s.name.clone(), len, differ))
}

pub fn run(path: &str, output: Option<&str>, steps: u64) -> Result<Outcome> {
    let bytes = std::fs::read(path)?;
    let p = crate::pe_info::parse(bytes)?;
    let work = format!("{path}.memimage.bin");
    let mut facts = crate::unpack::UnpackFacts::default();
    let res = crate::unpack::unpack_emu_facts(path, Some(&work), steps, &mut facts);
    let mut failed: Vec<String> = Vec::new();
    let mut passed: Vec<String> = Vec::new();
    let mut files: Vec<(String, usize)> = Vec::new();

    if let Err(e) = &res {
        failed.push(format!("the run produced no image: {e}"));
        let o = Outcome {
            verdict: Verdict::NotRecovered,
            steps: facts.steps,
            stop_reason: facts.stop_reason.clone(),
            entry_rva: None,
            entry_section: None,
            failed,
            passed,
            files,
            stage_events: facts.write_then_execute_events,
            text: String::new(),
            notes: Vec::new(),
            stages: Vec::new(),
            managed: None,
            readable: None,
            transfers: facts.transfers.clone(),
            transfers_dropped: facts.transfers_dropped,
            wx_events: facts.wx_events.clone(),
            wx_dropped: facts.wx_dropped,
        };
        return Ok(finish(path, o));
    }

    if finished_cleanly(facts.stop_class) {
        passed.push(format!("rule 1: the run finished cleanly ({})", facts.stop_reason));
    } else {
        failed.push(format!(
            "rule 1: the run stopped after {} instructions without a clean finish: {}",
            facts.steps,
            facts.stop_reason
        ));
    }

    let image = std::fs::read(&work).ok();
    let managed = managed_payload(&facts, image.as_deref());
    let mut entry_section = None;
    match (facts.oep_rva, &image) {
        (Some(rva), Some(img)) => match section_diff(&p, img, rva) {
            Some((name, len, differ)) => {
                entry_section = Some(name.clone());
                if data_only_section(&name) {
                    failed.push(format!(
                        "rule 2: the entry point (RVA {rva:#x}) is in {name}, a resource, relocation or data section, which cannot hold the program's entry"
                    ));
                } else if protector_section(&name) {
                    failed.push(format!(
                        "rule 2: the entry point (RVA {rva:#x}) is in the protector section {name}, so it is stub code and not the original program"
                    ));
                } else {
                    passed.push(format!("rule 2: the entry point (RVA {rva:#x}) is in section {name}, not a protector section"));
                }
                if !change_is_meaningful(differ, len) {
                    failed.push(format!(
                        "rule 3: only {differ} of {len} bytes of the entry section {name} differ from the packed file; at least {TUNED_MIN_CHANGED_PERCENT}% and {TUNED_MIN_CHANGED_BYTES} bytes are needed before this counts as original code written there"
                    ));
                } else {
                    passed.push(format!("rule 3: {differ} of {len} bytes of the entry section {name} differ from the packed file"));
                }
            }
            None => failed.push(format!(
                "rules 2 and 3: the entry point (RVA {rva:#x}) is outside every section of the file"
            )),
        },
        (None, _) => failed.push("rules 2 and 3: no entry point was identified".into()),
        (_, None) => failed.push("rules 2 and 3: the memory image could not be read back".into()),
    }

    let verdict_pre = if failed.is_empty() {
        Verdict::Recovered
    } else if !finished_cleanly(facts.stop_class) && image.is_some() {
        Verdict::PartialMemoryImage
    } else {
        Verdict::NotRecovered
    };

    let rebuilt = facts.rebuilt.clone();
    let mut verdict = verdict_pre;
    let mem_dst = |ext: &str| format!("{path}.memimage.{ext}");
    if verdict == Verdict::Recovered {
        match &rebuilt {
            Some((rp, _, _, true)) => {
                let dst = output.map(|s| s.to_string()).unwrap_or_else(|| format!("{path}.unpacked.bin"));
                let b = std::fs::read(rp)?;
                let reparsed = crate::pe_info::parse(b.clone()).is_ok();
                if reparsed {
                    std::fs::write(&dst, &b)?;
                    files.push((dst, b.len()));
                } else {
                    failed.push("the rebuilt file does not re-parse".into());
                    verdict = Verdict::NotRecovered;
                }
            }
            _ => {
                failed.push("no rebuilt file that re-parses was produced".into());
                verdict = Verdict::NotRecovered;
            }
        }
    }
    if verdict != Verdict::Recovered {
        if let Some(img) = &image {
            match output {
                Some(dst) if std::fs::write(dst, img).is_ok() => {
                    let _ = std::fs::remove_file(&work);
                    files.push((dst.to_string(), img.len()));
                }
                _ => files.push((work.clone(), img.len())),
            }
        }
        if let Some((rp, sz, _, _)) = &rebuilt {
            let dst = mem_dst("exe");
            if std::fs::rename(rp, &dst).is_ok() {
                files.push((dst, *sz));
            }
        }
    }
    let notes: Vec<String> = res
        .as_deref()
        .unwrap_or("")
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    // A run that ended unfinished still produced bytes a reader may want to read
    // statically: write the readable copy and its report next to the other
    // outputs, and say where both went.
    let readable = readable_source(&facts)
        .and_then(|(src, origin)| write_readable(path, &src, &origin, &facts, &notes).ok());
    let stages: Vec<(String, usize, bool)> = facts
        .recovered
        .iter()
        .map(|(p, n, from)| {
            let ok = std::fs::read(p).ok().map(|b| crate::pe_info::parse(b).is_ok()).unwrap_or(false);
            (format!("{p} ({from})"), *n, ok)
        })
        .collect();
    let o = Outcome {
        verdict,
        steps: facts.steps,
        stop_reason: facts.stop_reason,
        entry_rva: facts.oep_rva,
        entry_section,
        failed,
        passed,
        files,
        stage_events: facts.write_then_execute_events,
        text: String::new(),
        notes,
        stages,
        managed,
        readable,
        transfers: facts.transfers.clone(),
        transfers_dropped: facts.transfers_dropped,
        wx_events: facts.wx_events.clone(),
            wx_dropped: facts.wx_dropped,
    };
    Ok(finish(path, o))
}

fn finish(path: &str, mut o: Outcome) -> Outcome {
    let mut t = String::new();
    t.push_str(&format!("verdict: {} for {path}\n", o.verdict.label()));
    t.push_str(&format!("run: {} instructions in Don's own emulator, stopped because: {}\n", o.steps, o.stop_reason));
    if let Some(note) = &o.managed {
        t.push_str(&format!("{note}\n"));
    }
    if let Some(r) = &o.readable {
        t.push_str(&format!("readable copy: {} ({} byte(s), {} section(s)) - read it statically, it was never run\n", r.copy, r.bytes, r.sections));
        t.push_str(&format!("readable report: {} - what the copy is and is not, then the facts about it\n", r.report));
    }
    // The count is of addresses at which an instruction the run wrote was executed, one
    // entry each in the emulator's own list. The list is capped and says how many it
    // dropped; when the run kept no list, say that instead of printing a zero.
    t.push_str(&match (&o.wx_events, o.wx_dropped) {
        (Some(v), 0) => format!(
            "write-then-execute: {} address(es) where an instruction the run wrote was executed, one entry each in wx_events; this count does not say which stage is the real entry\n",
            v.len()
        ),
        (Some(v), d) => format!(
            "write-then-execute: {} address(es) where an instruction the run wrote was executed, and {d} more past the cap, one entry each in wx_events; this count does not say which stage is the real entry\n",
            v.len()
        ),
        (None, _) => "write-then-execute: not recorded in this run, so nothing is claimed about which stage is the real entry\n".to_string(),
    });
    match (&o.entry_rva, &o.entry_section) {
        (Some(r), Some(s)) => t.push_str(&format!("entry candidate: RVA {r:#x} in section {s} (a candidate, not a finding)\n")),
        (Some(r), None) => t.push_str(&format!("entry candidate: RVA {r:#x}, outside every section\n")),
        _ => t.push_str("entry candidate: none\n"),
    }
    for l in &o.passed {
        t.push_str(&format!("  ok: {l}\n"));
    }
    for l in &o.failed {
        t.push_str(&format!("  FAILED: {l}\n"));
    }
    match o.verdict {
        Verdict::Recovered => t.push_str("recovered: all three rules hold. The file below re-parses and was never run.\n"),
        Verdict::PartialMemoryImage => t.push_str("what this is: a memory image captured from an unfinished run. It is not the original program and no entry point or imports are claimed.\n"),
        Verdict::NotRecovered => t.push_str("what this is: no original code was recovered. Any file listed below is the stub's memory, kept as evidence.\n"),
    }
    for (f, n) in &o.files {
        t.push_str(&format!("file: {f} ({n} bytes)\n"));
    }
    for (f, n, ok) in &o.stages {
        t.push_str(&format!(
            "stage file: {f} ({n} bytes), {}\n",
            if *ok { "re-parses" } else { "does NOT re-parse" }
        ));
    }
    if !o.notes.is_empty() {
        t.push_str("emulator notes (facts the run established; they do not change the verdict above):\n");
        for l in &o.notes {
            t.push_str(&format!("  {l}\n"));
        }
    }
    o.text = t;
    o
}

pub fn to_json(o: &Outcome) -> serde_json::Value {
    json!({
        "verdict": o.verdict.label(),
        "steps": o.steps,
        "stop_reason": o.stop_reason,
        "entry_rva": o.entry_rva.map(|v| format!("{v:#x}")),
        "entry_section": o.entry_section,
        "passed": o.passed,
        "failed": o.failed,
        "files": o.files.iter().map(|(p, n)| json!({"path": p, "bytes": n})).collect::<Vec<_>>(),
        "write_then_execute_events": o.wx_events.as_ref().map(|v| v.len()),
        "write_then_execute_dropped": o.wx_dropped,
        "stage_list_available": false,
        "stage_files": o.stages.iter().map(|(p, n, ok)| json!({"path": p, "bytes": n, "re_parses": ok})).collect::<Vec<_>>(),
        "emulator_notes": o.notes,
        "transfers": o.transfers,
        "transfers_dropped": o.transfers_dropped,
        "wx_events": o.wx_events,
        "emulator_report": "don FILE emulate --json",
        "managed_payload": o.managed.is_some(),
        "managed_note": o.managed,
        "readable": o.readable.as_ref().map(|r| json!({"copy": r.copy, "report": r.report, "bytes": r.bytes, "sections": r.sections})),
        // the same text the human path prints, as the last field, so a reader who pipes
        // the JSON to a file still has the readable account beside the numbers
        "report": o.text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clean_stop_satisfies_rule_one() {
        use crate::emu::StopClass as C;
        assert!(finished_cleanly(Some(C::CleanExit)));
        assert!(!finished_cleanly(None), "no recorded class is not a clean finish");
        assert!(!finished_cleanly(Some(C::ExitedNonZero)));
        assert!(!finished_cleanly(Some(C::StepLimit)));
        assert!(!finished_cleanly(Some(C::HandlerChainExhausted)));
    }

    #[test]
    fn protector_sections_are_recognised_by_name() {
        assert!(protector_section(".vmp0"));
        assert!(protector_section(".boot"));
        assert!(protector_section(".Themida"));
        assert!(!protector_section(".text"));
    }

    #[test]
    fn a_touched_section_is_not_a_decoded_section() {
        assert!(!change_is_meaningful(28, 40_960));
        assert!(!change_is_meaningful(0, 27_648));
        assert!(!change_is_meaningful(63, 100));
        assert!(change_is_meaningful(2_438, 2_560));
        assert!(change_is_meaningful(3_123_184, 4_300_800));
        assert!(data_only_section(".rsrc") && data_only_section(".RELOC") && !data_only_section(".text"));
    }

    /// Does this line of the emulator's own text claim that something was unpacked?
    ///
    /// A negation is not a claim: "detected, not unpacked" and "no unpacked image" say
    /// what did not happen, and they are the honest lines this tool must keep. A file
    /// name is not a sentence either: "sample.exe.unpacked.bin" only says where the bytes
    /// went. Anything else that says "unpacked" is a claim, and the emulator may not make
    /// one, because what it holds is a memory image at the step the run stopped.
    fn unpack_claim(line: &str) -> bool {
        // Two things are removed before the check, both named here so a reader can see
        // what is being let through: a file name, and the one denial in this tool whose
        // negation sits in the subject instead of beside the word. Everything else that
        // says "unpacked" has to carry its own "not" or "no" right beside it.
        let mut s = line.replace("nothing is claimed as unpacked", "");
        let words: Vec<&str> = s
            .split_whitespace()
            .filter(|w| !w.contains(".unpacked") && !w.contains("_unpacked"))
            .collect();
        s = words.join(" ").to_ascii_lowercase();
        let mut from = 0;
        while let Some(i) = s[from..].find("unpacked") {
            let at = from + i;
            let before = &s[at.saturating_sub(9)..at];
            let denied = ["not ", "no ", "never ", "cannot ", "n't ", "without "]
                .iter()
                .any(|m| before.ends_with(m));
            if !denied {
                return true;
            }
            from = at + "unpacked".len();
        }
        false
    }

    #[test]
    fn the_claim_checker_tells_a_claim_from_a_denial() {
        for claim in [
            "unpacked: /tmp/a.exe",
            "the emulator ran 900 more steps of the unpacked program",
            "that is the entry point of the code it unpacked",
            "no import stubs were referenced by the unpacked code",
            "(often: make unpacked code executable)",
        ] {
            assert!(unpack_claim(claim), "a positive claim must be caught: {claim}");
        }
        for denied in [
            "verdict: detected, not unpacked: this run produced no candidate boundary",
            "Themida / WinLicense journal (file bytes and this run only; nothing is claimed as unpacked):",
            "the run is unfinished, not a completed unpack: it stopped before the stub finished",
            "no unpacked image was written",
            "the stub did not unpack in the sandbox",
            "which no unpacker had rewritten yet: the stub jumped into data it had not unpacked",
            "wrote: sample.exe.unpacked.bin (12800 bytes, OEP candidate 0x140002000)",
        ] {
            assert!(!unpack_claim(denied), "a denial or a file name is not a claim: {denied}");
        }
    }

    #[test]
    fn the_json_and_the_text_carry_the_emulators_own_words() {
        // A copy under the temp dir: the verdict layer writes its image next to the file it
        // was given, and a test must not leave files inside the repository. One short run:
        // what is being checked is that nothing rewrites the emulator's lines on the way
        // out, and that is the same question at 60,000 steps as at 400,000.
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/crypt-iatcall.exe");
        let dir = std::env::temp_dir().join("don-json-words");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("crypt-iatcall.exe");
        std::fs::copy(src, &path).unwrap();
        let path = path.to_str().unwrap();
        let o = run(path, Some("/tmp/don-json-words.bin"), 60_000).expect("the verdict layer runs");
        assert!(!o.notes.is_empty(), "the run left no notes to check: {}", o.text);
        let j = to_json(&o);
        let json_notes: Vec<String> = j["emulator_notes"]
            .as_array()
            .expect("emulator_notes")
            .iter()
            .map(|v| v.as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(json_notes, o.notes, "the JSON and the text disagree about the emulator's words");
        for n in &o.notes {
            assert!(o.text.contains(n.as_str()), "a note is missing from the printed text: {n}");
        }
        assert_eq!(j["report"].as_str(), Some(o.text.as_str()), "the JSON report is not the text the human path prints");
        let joined = json_notes.join("\n");
        for s in [o.text.as_str(), joined.as_str()] {
            assert!(!s.contains("detected, not decoded"), "the scrubber's word reached the reader: {s}");
            assert!(!s.contains("claimed as decoded"), "the scrubber's word reached the reader: {s}");
        }
    }

    #[test]
    fn the_emulators_own_text_makes_no_claim_that_something_was_unpacked() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/crypt-iatcall.exe");
        let out = std::env::temp_dir().join("don-prose-test.bin");
        let mut facts = crate::unpack::UnpackFacts::default();
        let text = crate::unpack::unpack_emu_facts(path, out.to_str(), 60_000, &mut facts)
            .expect("the fixture runs in the interpreter");
        assert!(!text.is_empty(), "the run produced no text to read");
        let claims: Vec<&str> = text.lines().filter(|l| unpack_claim(l)).collect();
        assert!(claims.is_empty(), "the emulator text claims something was unpacked: {claims:?}\n{text}");
        println!("TEXT-BEGIN\n{text}\nTEXT-END");
    }

    /// A native PE with a minimal COR20 header and a "BSJB" metadata root in its
    /// first section: the parsed headers then carry a CLR header, which is what a
    /// managed payload Don recovers looks like.
    fn clr_fixture() -> Vec<u8> {
        let mut b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
        let u32at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let pe = u32at(&b, 0x3c) as usize;
        let soh = u16::from_le_bytes(b[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let sec = pe + 24 + soh;
        let (rva, off) = (u32at(&b, sec + 12), u32at(&b, sec + 20) as usize);
        let mut cor = Vec::new();
        cor.extend_from_slice(&72u32.to_le_bytes());
        cor.extend_from_slice(&2u16.to_le_bytes());
        cor.extend_from_slice(&5u16.to_le_bytes());
        cor.extend_from_slice(&(rva + 0x80).to_le_bytes());
        cor.extend_from_slice(&0x40u32.to_le_bytes());
        cor.extend_from_slice(&0u32.to_le_bytes());
        cor.extend_from_slice(&0x0600_0001u32.to_le_bytes());
        cor.resize(72, 0);
        b[off..off + 72].copy_from_slice(&cor);
        let mut md = b"BSJB".to_vec();
        md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0, 0]);
        md.extend_from_slice(b"v4.0.30319\0\0\0\0\0\0");
        b[off + 0x80..off + 0x80 + md.len()].copy_from_slice(&md);
        let dd = pe + 24 + 112 + 14 * 8;
        b[dd..dd + 4].copy_from_slice(&rva.to_le_bytes());
        b[dd + 4..dd + 8].copy_from_slice(&72u32.to_le_bytes());
        b
    }

    #[test]
    fn a_managed_payload_says_the_clr_is_missing() {
        let p = crate::pe_info::parse(clr_fixture()).unwrap();
        let n = managed_note(&p).expect("a CLR header makes the payload managed");
        assert!(n.starts_with("why the run ended:"), "{n}");
        assert!(n.contains("managed .NET image") && n.contains("no CLR"), "{n}");
        assert!(n.contains("0x06000001"), "the entry token is named: {n}");
        let native = crate::pe_info::parse(std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap()).unwrap();
        assert!(managed_note(&native).is_none(), "a native PE has no CLR header");
    }

    #[test]
    fn a_readable_copy_comes_with_a_report_that_says_what_it_is() {
        let dir = std::env::temp_dir();
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe");
        let path = dir.join("don-readable-case").to_string_lossy().into_owned();
        let facts = crate::unpack::UnpackFacts {
            steps: 5_462_385,
            stop_reason: "sample called ExitProcess (code 1)".into(),
            imports: Some((13, 79)),
            ..Default::default()
        };
        let notes = vec![
            "recovered layer 1: PE image at dump offset 0x21438 (6144 bytes, 3 sections, 1 imported functions, entry RVA 0x2e5e)".to_string(),
            "rules on the recovered bytes: 1 match(es): IsNET_EXE".to_string(),
            "capa on the recovered bytes: 3 of 620 rule(s) matched: x".to_string(),
            "an unrelated emulator note".to_string(),
        ];
        let r = write_readable(&path, src, "a test source", &facts, &notes).expect("the copy and its report are written");
        assert!(r.copy.ends_with(".readable.exe") && std::path::Path::new(&r.copy).exists(), "{}", r.copy);
        let t = std::fs::read_to_string(&r.report).unwrap();
        assert!(t.starts_with("readable copy: "), "{t}");
        assert!(t.contains("what this is: the bytes the stub had produced when the run stopped"), "{t}");
        assert!(t.contains("what it is not: the original program"), "{t}");
        assert!(t.contains("section .text"), "{t}");
        assert!(t.contains("imports rebuilt: 79 function(s) in 13 module(s)"), "{t}");
        assert!(t.contains("recovered layer 1") && t.contains("IsNET_EXE") && t.contains("3 of 620"), "{t}");
        assert!(!t.contains("an unrelated emulator note"), "only the facts asked for are listed: {t}");
        assert!(t.contains("the stop that ended the run: sample called ExitProcess (code 1) after 5462385 step(s)"), "{t}");
        let _ = std::fs::remove_file(&r.copy);
        let _ = std::fs::remove_file(&r.report);
    }

    #[test]
    fn the_managed_line_sits_under_the_run_line() {
        let o = Outcome {
            verdict: Verdict::PartialMemoryImage,
            steps: 5_462_385,
            stop_reason: "sample called ExitProcess (code 1)".into(),
            entry_rva: Some(0x1baf9),
            entry_section: Some(".MPRESS1".into()),
            transfers: Vec::new(),
            transfers_dropped: 0,
            wx_events: None,
            wx_dropped: 0,
            failed: Vec::new(),
            passed: Vec::new(),
            files: Vec::new(),
            stage_events: 16,
            text: String::new(),
            notes: Vec::new(),
            stages: Vec::new(),
            managed: Some("why the run ended: the payload is a managed .NET image".into()),
            readable: None,
        };
        let t = finish("mpress-real.exe", o).text;
        let lines: Vec<&str> = t.lines().collect();
        let run = lines.iter().position(|l| l.starts_with("run: ")).expect("the run line is printed");
        assert!(lines[run + 1].starts_with("why the run ended:"), "{t}");
    }
}

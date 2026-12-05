//! Dynamic unpacking verdict: runs the stub in Don's own emulator (through the
//! existing `unpack::unpack_emu_facts` path, which never executes the sample on
//! the host) and then decides, from facts only, whether the result may be called
//! an unpack. Nothing here touches the emulator or the unpacker.
//!
//! Three rules, none of them softened to let a sample pass. RECOVERED needs all:
//!   1. the run finished cleanly (not a step limit, coverage limit, unsupported
//!      instruction, crash or failed integrity check);
//!   2. the entry point is outside every protector section;
//!   3. the bytes of the entry's section in the dumped image differ from the
//!      bytes of that section in the packed file.
//! Otherwise the verdict is PARTIAL MEMORY IMAGE (run unfinished, an image
//! exists) or NOT RECOVERED, and the word "unpacked" is not used about the file.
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
}

/// Emulator strings are quoted as evidence; none of them may say the file was unpacked.
fn plain(s: &str) -> String {
    s.replace("an unpacked", "a decoded").replace("unpacked", "decoded").replace("Unpacked", "Decoded")
}

/// Rule 1. Strict: only a clean return from the entry point or a normal exit.
pub fn finished_cleanly(stop: &str) -> bool {
    stop.contains("clean exit") || stop.contains("(code 0)") || stop == "sample called exit()"
}

/// Rule 3 threshold. A stub that only patches a section (relocations, a few fixups,
/// an import slot) changes well under 1% of it; observed on real samples, a section
/// that really received decoded code differs from the packed file in 72% (Themida
/// .themida, partial) to 95% (MPRESS .MPRESS1). 10% sits ten times above patching
/// noise and well below real decoding, so a section that merely got touched cannot
/// satisfy the rule (the PECompact cmd sample changed 28 of 40,960 bytes, 0.07%).
/// The changed share must also reach MIN_CHANGED_BYTES so a tiny section cannot pass
/// on a handful of bytes.
pub const MIN_CHANGED_PERCENT: usize = 10;
pub const MIN_CHANGED_BYTES: usize = 64;

/// Rule 2 also rejects sections that cannot hold the entry of a program: resources,
/// relocations and import/export/exception data, whatever flags the packer gave them.
const DATA_ONLY_SECTIONS: &[&str] = &[".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".data", ".rdata", ".bss"];

fn data_only_section(name: &str) -> bool {
    let n = name.trim_matches(char::from(0)).trim().to_ascii_lowercase();
    DATA_ONLY_SECTIONS.iter().any(|p| *p == n)
}

pub fn change_is_meaningful(changed: usize, len: usize) -> bool {
    len > 0 && changed >= MIN_CHANGED_BYTES && changed * 100 >= len * MIN_CHANGED_PERCENT
}

fn protector_section(name: &str) -> bool {
    let n = name.trim_matches(char::from(0)).trim().to_ascii_lowercase();
    PROTECTOR_SECTIONS.iter().any(|p| *p == n)
}

/// Rule 3 helper: how many bytes of the entry section differ between the packed
/// file and the memory image. A section with no file data is compared with zeros.
/// `image` is laid out by RVA (header at offset 0).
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
    // The emulator path writes its files under whatever name it is given. Give it a
    // name that does not say "unpacked"; the verdict renames afterwards.
    let work = format!("{path}.memimage.bin");
    let mut facts = crate::unpack::UnpackFacts::default();
    let res = crate::unpack::unpack_emu_facts(path, Some(&work), steps, &mut facts);
    let mut failed: Vec<String> = Vec::new();
    let mut passed: Vec<String> = Vec::new();
    let mut files: Vec<(String, usize)> = Vec::new();

    if let Err(e) = &res {
        failed.push(format!("the run produced no image: {}", plain(&e.to_string())));
        let o = Outcome {
            verdict: Verdict::NotRecovered,
            steps: facts.steps,
            stop_reason: plain(&facts.stop_reason),
            entry_rva: None,
            entry_section: None,
            failed,
            passed,
            files,
            stage_events: facts.write_then_execute_events,
            text: String::new(),
            notes: Vec::new(),
            stages: Vec::new(),
        };
        return Ok(finish(path, o));
    }

    // Rule 1
    if finished_cleanly(&facts.stop_reason) {
        passed.push(format!("rule 1: the run finished cleanly ({})", plain(&facts.stop_reason)));
    } else {
        failed.push(format!(
            "rule 1: the run stopped after {} instructions without a clean finish: {}",
            facts.steps,
            plain(&facts.stop_reason)
        ));
    }

    // Rules 2 and 3 need an entry RVA and the memory image.
    let image = std::fs::read(&work).ok();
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
                        "rule 3: only {differ} of {len} bytes of the entry section {name} differ from the packed file; at least {MIN_CHANGED_PERCENT}% and {MIN_CHANGED_BYTES} bytes are needed before this counts as original code written there"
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
    } else if !finished_cleanly(&facts.stop_reason) && image.is_some() {
        Verdict::PartialMemoryImage
    } else {
        Verdict::NotRecovered
    };

    // Files: rename by verdict so the file name never overclaims.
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
            // An explicit --output names the file the user will look for: put the
            // memory image there, whatever the verdict says it is. The verdict text
            // still states what it is. Only the default name is chosen to not overclaim.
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
        .map(|l| plain(l.trim()))
        .filter(|l| !l.is_empty())
        .collect();
    let stages: Vec<(String, usize, bool)> = facts
        .recovered
        .iter()
        .map(|(p, n, from)| {
            let ok = std::fs::read(p).ok().map(|b| crate::pe_info::parse(b).is_ok()).unwrap_or(false);
            (format!("{p} ({})", plain(from)), *n, ok)
        })
        .collect();
    let o = Outcome {
        verdict,
        steps: facts.steps,
        stop_reason: plain(&facts.stop_reason),
        entry_rva: facts.oep_rva,
        entry_section,
        failed,
        passed,
        files,
        stage_events: facts.write_then_execute_events,
        text: String::new(),
        notes,
        stages,
    };
    Ok(finish(path, o))
}

fn finish(path: &str, mut o: Outcome) -> Outcome {
    let mut t = String::new();
    t.push_str(&format!("verdict: {} for {path}\n", o.verdict.label()));
    t.push_str(&format!("run: {} instructions in Don's own emulator, stopped because: {}\n", o.steps, o.stop_reason));
    t.push_str(&format!(
        "write-then-execute events: {} (the per-stage list is not available from the emulator yet, so this does not say which stage is the real entry)\n",
        o.stage_events
    ));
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
        "write_then_execute_events": o.stage_events,
        "stage_list_available": false,
        "stage_files": o.stages.iter().map(|(p, n, ok)| json!({"path": p, "bytes": n, "re_parses": ok})).collect::<Vec<_>>(),
        "emulator_notes": o.notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clean_stop_satisfies_rule_one() {
        assert!(finished_cleanly("returned from entry point (clean exit)"));
        assert!(finished_cleanly("sample called ExitProcess (code 0)"));
        assert!(!finished_cleanly("sample called ExitProcess (code 4294967295)"));
        assert!(!finished_cleanly("step limit reached (100 instructions)"));
        assert!(!finished_cleanly("unsupported instruction - coverage limit: x"));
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
        assert!(!change_is_meaningful(28, 40_960)); // PECompact cmd .rsrc
        assert!(!change_is_meaningful(0, 27_648)); // VMProtect .vmp0
        assert!(!change_is_meaningful(63, 100)); // too few bytes
        assert!(change_is_meaningful(2_438, 2_560)); // MPRESS .MPRESS1
        assert!(change_is_meaningful(3_123_184, 4_300_800)); // Themida .themida
        assert!(data_only_section(".rsrc") && data_only_section(".RELOC") && !data_only_section(".text"));
    }

    #[test]
    fn emulator_prose_never_says_unpacked() {
        assert!(!plain("an unpacked stub").contains("unpacked"));
    }
}

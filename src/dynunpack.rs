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
}

fn plain(s: &str) -> String {
    s.replace("an unpacked", "a decoded").replace("unpacked", "decoded").replace("Unpacked", "Decoded")
}

pub fn finished_cleanly(stop: &str) -> bool {
    stop.contains("clean exit") || stop.contains("(code 0)") || stop == "sample called exit()"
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
            managed: None,
        };
        return Ok(finish(path, o));
    }

    if finished_cleanly(&facts.stop_reason) {
        passed.push(format!("rule 1: the run finished cleanly ({})", plain(&facts.stop_reason)));
    } else {
        failed.push(format!(
            "rule 1: the run stopped after {} instructions without a clean finish: {}",
            facts.steps,
            plain(&facts.stop_reason)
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
    } else if !finished_cleanly(&facts.stop_reason) && image.is_some() {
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
        managed,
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
        "managed_payload": o.managed.is_some(),
        "managed_note": o.managed,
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
        assert!(!change_is_meaningful(28, 40_960));
        assert!(!change_is_meaningful(0, 27_648));
        assert!(!change_is_meaningful(63, 100));
        assert!(change_is_meaningful(2_438, 2_560));
        assert!(change_is_meaningful(3_123_184, 4_300_800));
        assert!(data_only_section(".rsrc") && data_only_section(".RELOC") && !data_only_section(".text"));
    }

    #[test]
    fn emulator_prose_never_says_unpacked() {
        assert!(!plain("an unpacked stub").contains("unpacked"));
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
    fn the_managed_line_sits_under_the_run_line() {
        let o = Outcome {
            verdict: Verdict::PartialMemoryImage,
            steps: 5_462_385,
            stop_reason: "sample called ExitProcess (code 1)".into(),
            entry_rva: Some(0x1baf9),
            entry_section: Some(".MPRESS1".into()),
            failed: Vec::new(),
            passed: Vec::new(),
            files: Vec::new(),
            stage_events: 16,
            text: String::new(),
            notes: Vec::new(),
            stages: Vec::new(),
            managed: Some("why the run ended: the payload is a managed .NET image".into()),
        };
        let t = finish("mpress-real.exe", o).text;
        let lines: Vec<&str> = t.lines().collect();
        let run = lines.iter().position(|l| l.starts_with("run: ")).expect("the run line is printed");
        assert!(lines[run + 1].starts_with("why the run ended:"), "{t}");
    }
}

//! Static decode preview: applies heuristic key candidates (from keyscan) to
//! file bytes and shows which plausible strings appear. NO code is executed.
//! Keys are unverified hints, so decoded output can be garbage - this is a
//! triage aid, not proof of content. When keyscan resolved the decode loop's
//! target address (nearby lea/mov), exactly that region is decoded; otherwise
//! each section is tried and the one with the best new-string yield is shown,
//! clearly labeled as a speculative guess.

use crate::keyscan::KeyCandidate;
use crate::pe_info::Parsed;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Serialize, Clone, Debug)]
pub struct DecodedString {
    pub va: String,
    pub text: String,
    pub encoding: String, // "ascii" | "utf16le"
}

#[derive(Serialize, Clone, Debug)]
pub struct DecodePreview {
    pub key: String,
    pub op: String,
    pub confidence: String, // candidate confidence; "speculative" for the section-guess path
    pub scope: String,      // where the key was applied
    pub new_count: usize,   // quality strings that appear only after decoding
    pub strings: Vec<DecodedString>,
    pub note: String,
    // export metadata (so the GUI can regenerate the decoded bytes on demand)
    pub imm: u64,
    pub imm_width: u8,
    pub target_rva: Option<u32>,
    pub section: Option<String>,
}

/// Regenerate the decoded bytes behind a preview (for GUI export).
pub fn render_bytes(p: &Parsed, pv: &DecodePreview) -> Option<Vec<u8>> {
    let kb: Vec<u8> = match pv.imm_width {
        1 => vec![pv.imm as u8],
        4 => (pv.imm as u32).to_le_bytes().to_vec(),
        _ => return None,
    };
    if let Some(rva) = pv.target_rva {
        let bytes = p.bytes_at_rva(rva)?;
        let take = bytes.len().min(REGION_CAP);
        return apply_op(&pv.op, &bytes[..take], &kb);
    }
    let name = pv.section.as_ref()?;
    let s = p.sections.iter().find(|s| &s.name == name)?;
    let start = (s.raw_offset as u64).min(p.bytes.len() as u64) as usize;
    let end = (s.raw_offset as u64 + s.raw_size as u64).min(p.bytes.len() as u64) as usize;
    if start >= end {
        return None;
    }
    let raw = &p.bytes[start..end];
    let raw = &raw[..raw.len().min(SECTION_CAP)];
    apply_op(&pv.op, raw, &kb)
}

const MAX_PREVIEWS: usize = 8;
const MAX_STRINGS: usize = 24;
const REGION_CAP: usize = 1024;
const SECTION_CAP: usize = 1 << 20;

fn key_bytes(c: &KeyCandidate) -> Option<Vec<u8>> {
    if c.imm == 0 {
        return None;
    }
    match c.imm_width {
        1 => Some(vec![c.imm as u8]),
        4 => Some((c.imm as u32).to_le_bytes().to_vec()),
        _ => None,
    }
}

/// decode transform: the inverse of the encode op seen in the binary
fn apply_op(op: &str, data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    match op {
        "xor" => {
            for (i, b) in data.iter().enumerate() {
                out.push(b ^ key[i % key.len()]);
            }
        }
        "add" => {
            for (i, b) in data.iter().enumerate() {
                out.push(b.wrapping_sub(key[i % key.len()]));
            }
        }
        "sub" => {
            for (i, b) in data.iter().enumerate() {
                out.push(b.wrapping_add(key[i % key.len()]));
            }
        }
        _ => return None, // rol/ror: not previewed
    }
    Some(out)
}

/// ASCII runs, min 6 printable chars
fn ascii_strings(base_va: u64, data: &[u8]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut run: Option<usize> = None;
    for i in 0..=data.len() {
        let printable = i < data.len() && (0x20..0x7f).contains(&data[i]);
        if printable {
            if run.is_none() {
                run = Some(i);
            }
        } else if let Some(s) = run.take() {
            if i - s >= 6 {
                out.push((base_va + s as u64, String::from_utf8_lossy(&data[s..i]).into_owned()));
            }
        }
    }
    out
}

/// UTF-16LE runs (printable char + 0x00), min 5 chars
fn utf16le_strings(base_va: u64, data: &[u8]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        if (0x20..0x7f).contains(&data[i]) && data[i + 1] == 0 {
            let mut start = i;
            // artifact guard: a printable byte right before the run means the
            // first "char" is really the last char of an ASCII string + its NUL
            if start >= 1 && (0x20..0x7f).contains(&data[start - 1]) {
                start += 2;
            }
            let mut j = start;
            let mut s = String::new();
            while j + 1 < data.len() && (0x20..0x7f).contains(&data[j]) && data[j + 1] == 0 {
                s.push(data[j] as char);
                j += 2;
            }
            if s.len() >= 5 {
                out.push((base_va + start as u64, s));
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// Is this string plausibly real text, not decode garbage? Heuristic filter:
/// common charset, no single character dominating, some variety, has letters,
/// and a vowel fraction in the usual range for identifiers and prose.
fn plausible(t: &str) -> bool {
    let chars: Vec<char> = t.chars().collect();
    let n = chars.len();
    if n < 6 {
        return false;
    }
    const COMMON: &str = " .,/\\_-:@%?=&;()'\"!+~";
    let ok = chars.iter().filter(|c| c.is_ascii_alphanumeric() || COMMON.contains(**c)).count();
    if ok * 10 < n * 9 {
        return false;
    }
    let mut counts = [0usize; 128];
    for c in &chars {
        counts[*c as usize & 0x7f] += 1;
    }
    let max = *counts.iter().max().unwrap_or(&0);
    if max * 5 > n * 3 {
        return false; // one char > 60% of the string
    }
    let distinct = counts.iter().filter(|&&c| c > 0).count();
    if distinct < 4 {
        return false;
    }
    if !chars.iter().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let vowels = chars.iter().filter(|c| "aeiouAEIOU".contains(**c)).count();
    vowels * 10 >= n && vowels * 10 <= n * 7 // 10%..70%
}

/// (va, text, encoding) triples passing the plausibility filter
fn quality_strings(base_va: u64, data: &[u8]) -> Vec<(u64, String, &'static str)> {
    let mut out: Vec<(u64, String, &'static str)> = ascii_strings(base_va, data)
        .into_iter()
        .map(|(v, t)| (v, t, "ascii"))
        .chain(utf16le_strings(base_va, data).into_iter().map(|(v, t)| (v, t, "utf16le")))
        .filter(|(_, t, _)| plausible(t))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn new_strings<'a>(
    raw: &[(u64, String, &'a str)],
    decoded: &[(u64, String, &'a str)],
) -> Vec<(u64, String, &'a str)> {
    let raw_set: HashSet<&str> = raw.iter().map(|(_, t, _)| t.as_str()).collect();
    let mut out: Vec<(u64, String, &'a str)> = decoded
        .iter()
        .filter(|(_, t, _)| !raw_set.contains(t.as_str()))
        .cloned()
        .collect();
    out.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    out
}

fn to_decoded(strs: &[(u64, String, &str)]) -> Vec<DecodedString> {
    strs.iter()
        .take(MAX_STRINGS)
        .map(|(va, t, enc)| DecodedString {
            va: format!("{va:#x}"),
            text: t.clone(),
            encoding: enc.to_string(),
        })
        .collect()
}

pub fn preview(p: &Parsed, cands: &[KeyCandidate]) -> Vec<DecodePreview> {
    let mut out: Vec<DecodePreview> = Vec::new();
    let mut seen: HashSet<(u64, String)> = HashSet::new();
    for c in cands {
        if out.len() >= MAX_PREVIEWS {
            break;
        }
        if !matches!(c.op.as_str(), "xor" | "add" | "sub") {
            continue; // rol/ror transforms are not previewed
        }
        if !seen.insert((c.imm, c.op.clone())) {
            continue;
        }
        let Some(kb) = key_bytes(c) else { continue };
        // Path 1: keyscan resolved the decode target - decode exactly that region.
        if let Some(tva) = c.target_va {
            if tva >= p.headers.image_base {
                let rva = (tva - p.headers.image_base) as u32;
                if let Some(bytes) = p.bytes_at_rva(rva) {
                    let take = bytes.len().min(REGION_CAP);
                    if let Some(dec) = apply_op(&c.op, &bytes[..take], &kb) {
                        let raw_q = quality_strings(tva, &bytes[..take]);
                        let dec_q = quality_strings(tva, &dec);
                        let new = new_strings(&raw_q, &dec_q);
                        if !new.is_empty() {
                            out.push(DecodePreview {
                                key: c.key.clone(),
                                op: c.op.clone(),
                                confidence: c.confidence.clone(),
                                scope: format!("decode-loop target {tva:#x} ({} bytes)", take),
                                new_count: new.len(),
                                strings: to_decoded(&new),
                                note: "target resolved from a nearby lea/mov - decode region is likely right; key still unverified".into(),
                                imm: c.imm,
                                imm_width: c.imm_width,
                                target_rva: Some(rva),
                                section: None,
                            });
                        }
                    }
                }
            }
            continue;
        }
        // Path 2: target unknown - try every section, keep the best new-string yield.
        let mut best: Option<(usize, String, Vec<(u64, String, &str)>)> = None;
        for s in &p.sections {
            let ln = s.name.to_lowercase();
            // compiler metadata sections (DWARF, import tables, resources) are never decode targets
            if ln.starts_with(".debug") || ln == ".idata" || ln == ".rsrc" || ln == ".reloc" || ln == ".pdata" || ln == ".xdata" || ln == ".eh_fram" {
                continue;
            }
            let start = (s.raw_offset as u64).min(p.bytes.len() as u64) as usize;
            let end = (s.raw_offset as u64 + s.raw_size as u64).min(p.bytes.len() as u64) as usize;
            if start >= end {
                continue;
            }
            let raw = &p.bytes[start..end];
            let raw = &raw[..raw.len().min(SECTION_CAP)];
            let Some(dec) = apply_op(&c.op, raw, &kb) else { continue };
            let base = p.headers.image_base + s.virtual_address as u64;
            let raw_q = quality_strings(base, raw);
            let dec_q = quality_strings(base, &dec);
            let new = new_strings(&raw_q, &dec_q);
            if new.len() >= 2 && best.as_ref().is_none_or(|(n, _, _)| new.len() > *n) {
                best = Some((new.len(), s.name.clone(), new));
            }
        }
        if let Some((n, name, strs)) = best {
            out.push(DecodePreview {
                key: c.key.clone(),
                op: c.op.clone(),
                confidence: "speculative".into(),
                scope: format!("section {name} (best string yield - target not resolved)"),
                new_count: n,
                strings: to_decoded(&strs),
                note: "decode target was not resolved, so the section is a guess by string yield - treat as a lead only".into(),
                imm: c.imm,
                imm_width: c.imm_width,
                target_rva: None,
                section: Some(name.clone()),
            });
        }
    }
    out
}

pub fn coverage(keys: usize, sections: usize) -> String {
    format!("{keys} key candidate(s) tried against {sections} section(s)")
}

pub fn empty_line(keys: usize, sections: usize) -> String {
    format!("no decode preview: {}, no combination yielded plausible strings", coverage(keys, sections))
}

pub fn print_human(prevs: &[DecodePreview], keys: usize, sections: usize) {
    if prevs.is_empty() {
        println!("{}", empty_line(keys, sections));
        return;
    }
    println!("(STATIC preview of heuristic keys - no code executed, keys unverified, output may be garbage)");
    for pv in prevs {
        println!("{} key {} on {} [{}]", pv.op, pv.key, pv.scope, pv.confidence);
        println!("    {} new plausible string(s) - {}", pv.new_count, pv.note);
        for s in &pv.strings {
            let enc = if s.encoding == "utf16le" { " (utf16le)" } else { "" };
            println!("    {}: {}{}", s.va, s.text, enc);
        }
        if pv.new_count > pv.strings.len() {
            println!("    ... and {} more", pv.new_count - pv.strings.len());
        }
    }
    println!("tried: {} key candidate(s) against {} section(s)", keys, sections);
}

#[cfg(test)]
mod empty_line_tests {
    use super::*;

    #[test]
    fn an_empty_preview_names_the_keys_and_sections_it_tried() {
        let l = empty_line(3, 5);
        assert_eq!(l, "no decode preview: 3 key candidate(s) tried against 5 section(s), no combination yielded plausible strings");
    }
}

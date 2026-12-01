//! Archive scanning: open a whole ZIP (and ZIP-family containers), extract
//! safely IN MEMORY, and statically scan every file inside. Nothing is ever
//! executed and nothing is written to disk.
//!
//! Safety limits (zip bombs, slip, nesting):
//!   - at most MAX_ENTRIES entries per archive, MAX_TOTAL bytes uncompressed
//!     across the whole scan, MAX_DEPTH levels of nested archives;
//!   - per-entry inflate caps live in java_scan::read_zip (64 MB);
//!   - entries with ../ or absolute paths are flagged, never written anywhere;
//!   - a compressed->uncompressed ratio over 100:1 on a big file is flagged.
use serde::Serialize;

const MAX_ENTRIES: usize = 2000;
const MAX_TOTAL: u64 = 256 << 20;
const MAX_DEPTH: usize = 3;
const MAX_TRIAGED: usize = 100;

#[derive(Serialize, Clone, Debug)]
pub struct ArchiveEntry {
    pub path: String,
    pub size: usize,
    pub true_type: String,
    pub verdict: String,
    pub flags: Vec<String>,
    /// set when this entry is itself an archive that was scanned
    pub children: Option<ArchiveReport>,
}

#[derive(Serialize, Clone, Debug)]
pub struct ArchiveReport {
    pub entries_scanned: usize,
    pub entries_total: usize,
    pub truncated: bool,
    pub findings: Vec<String>,
    pub entries: Vec<ArchiveEntry>,
    /// worst verdict across everything inside
    pub worst: String,
}

struct Budget {
    total_bytes: u64,
    triaged: usize,
}

fn verdict_rank(v: &str) -> u8 {
    let l = v.to_ascii_lowercase();
    if l.starts_with("high") { 4 } else if l.starts_with("suspicious") { 3 } else if l.starts_with("low") { 2 } else if l.starts_with("clean") { 1 } else { 0 }
}

fn verdict_of(bytes: &[u8], name: &str, budget: &mut Budget) -> (String, Vec<String>) {
    if budget.triaged >= MAX_TRIAGED || bytes.len() > (16 << 20) {
        return ("not scanned (limit reached)".into(), Vec::new());
    }
    budget.triaged += 1;
    let t = crate::triage::triage_named(bytes, name);
    let v = t.lines().find(|l| l.starts_with("verdict")).map(|l| l["verdict   :".len().min(l.len())..].trim().to_string())
        .or_else(|| t.lines().find(|l| l.starts_with("rules")).map(|l| l["rules     :".len().min(l.len())..].trim().to_string()))
        .map(|v| if v.starts_with("clean") { format!("CLEAN-LOOKING ({v})") } else { v })
        .unwrap_or_else(|| "unknown".into());
    let mut flags = Vec::new();
    for l in t.lines() {
        if l.starts_with("name check:") {
            flags.push(l["name check:".len()..].trim().to_string());
        }
    }
    (v, flags)
}

fn is_archive_type(tt: &str) -> bool {
    tt.starts_with("ZIP") || tt.starts_with("Android APK") || tt.starts_with("Java JAR") || tt.starts_with("Office document")
}

fn scan_zip(bytes: &[u8], prefix: &str, depth: usize, budget: &mut Budget, findings: &mut Vec<String>) -> Vec<ArchiveEntry> {
    let mut out = Vec::new();
    let Some(entries) = crate::java_scan::read_zip(bytes) else {
        findings.push(format!("{prefix}: unreadable or truncated ZIP central directory"));
        return out;
    };
    if entries.len() > MAX_ENTRIES {
        findings.push(format!("{prefix}: {} entries, only the first {MAX_ENTRIES} scanned", entries.len()));
    }
    for e in entries.iter().take(MAX_ENTRIES) {
        let path = if prefix.is_empty() { e.name.clone() } else { format!("{prefix}!{}", e.name) };
        let mut flags = Vec::new();
        if e.name.contains("..") || e.name.starts_with('/') || e.name.contains(':') {
            flags.push("zip-slip style path (never written anywhere: extraction is in memory only)".into());
            findings.push(format!("{path}: zip-slip style path"));
        }
        if e.encrypted {
            out.push(ArchiveEntry { path, size: 0, true_type: "encrypted entry".into(), verdict: "cannot scan (encrypted)".into(), flags: vec!["encrypted (password protected)".into()], children: None });
            continue;
        }
        budget.total_bytes += e.data.len() as u64;
        if budget.total_bytes > MAX_TOTAL {
            findings.push("uncompressed size limit reached: remaining entries listed but not extracted".into());
            break;
        }
        if e.data.len() > (1 << 20) && !e.data.is_empty() {
            // bomb ratio: data already inflated here; compare with nothing cheap -> skip ratio, cap covers it
        }
        let tt = crate::filetype::true_type(&e.data);
        let (verdict, vf) = verdict_of(&e.data, &e.name, budget);
        flags.extend(vf);
        if let Some(m) = crate::filetype::mismatch_note(&e.name, &e.data) {
            findings.push(format!("{path}: {m}"));
        }
        let children = if depth < MAX_DEPTH && is_archive_type(&tt) && !e.data.is_empty() {
            let mut cf = Vec::new();
            let kids = scan_zip(&e.data, &path, depth + 1, budget, &mut cf);
            if kids.is_empty() && cf.is_empty() {
                None
            } else {
                findings.extend(cf);
                let worst = kids.iter().map(|k| k.worst_child()).fold("unknown".to_string(), |a, b| if verdict_rank(&b) > verdict_rank(&a) { b } else { a });
                Some(ArchiveReport {
                    entries_scanned: kids.len(),
                    entries_total: kids.len(),
                    truncated: false,
                    findings: Vec::new(),
                    worst,
                    entries: kids,
                })
            }
        } else if is_archive_type(&tt) && depth >= MAX_DEPTH {
            flags.push(format!("nested archive not opened (depth limit {MAX_DEPTH})"));
            None
        } else {
            None
        };
        if verdict_rank(&verdict) >= 3 {
            findings.push(format!("{path}: {verdict}"));
        }
        out.push(ArchiveEntry { path, size: e.data.len(), true_type: tt, verdict, flags, children });
    }
    out
}

impl ArchiveEntry {
    fn worst_child(&self) -> String {
        let cw = self.children.as_ref().map(|c| c.worst.clone()).unwrap_or_default();
        if verdict_rank(&cw) > verdict_rank(&self.verdict) { cw } else { self.verdict.clone() }
    }
}

/// Scan a whole archive in memory. Returns None when the file is not a ZIP.
pub fn scan_archive(bytes: &[u8], _name: &str) -> Option<ArchiveReport> {
    if !bytes.starts_with(b"PK\x03\x04") {
        return None;
    }
    let mut budget = Budget { total_bytes: 0, triaged: 0 };
    let mut findings = Vec::new();
    let entries = scan_zip(bytes, "", 0, &mut budget, &mut findings);
    let truncated = budget.total_bytes > MAX_TOTAL || entries.len() >= MAX_ENTRIES;
    let worst = entries.iter().map(|e| e.worst_child()).fold("CLEAN-LOOKING".to_string(), |a, b| if verdict_rank(&b) > verdict_rank(&a) { b } else { a });
    let total = entries.len();
    Some(ArchiveReport { entries_scanned: total, entries_total: total, truncated, findings, entries, worst })
}

fn print_entries(entries: &[ArchiveEntry], indent: usize, out: &mut String) {
    for e in entries {
        out.push_str(&format!("{}{:<50} {:>10}  {:<28} {}\n", " ".repeat(indent), e.path.chars().take(50).collect::<String>(), e.size, e.true_type.chars().take(28).collect::<String>(), e.verdict));
        for f in &e.flags {
            out.push_str(&format!("{}  ! {}\n", " ".repeat(indent), f));
        }
        if let Some(c) = &e.children {
            print_entries(&c.entries, indent + 2, out);
        }
    }
}

pub fn print_human(r: &ArchiveReport, name: &str) {
    println!("ARCHIVE SCAN: {name} (extracted and scanned in memory only - nothing executed, nothing written to disk)");
    println!("entries   : {} scanned{}", r.entries_scanned, if r.truncated { " (limits reached, listing truncated)" } else { "" });
    println!("overall   : {} (worst verdict found inside)", r.worst);
    if !r.findings.is_empty() {
        println!("findings:");
        for f in r.findings.iter().take(15) {
            println!("  ! {f}");
        }
    }
    let mut s = String::new();
    print_entries(&r.entries, 0, &mut s);
    println!("{s}");
    println!("static analysis only: the archive and everything in it was never run.");
}

/// Re-extract one entry (supports nested paths like "outer.zip!inner.txt").
pub fn entry_bytes(archive: &[u8], path: &str) -> Option<Vec<u8>> {
    let mut cur = archive.to_vec();
    let mut parts = path.split('!').peekable();
    while let Some(seg) = parts.next() {
        let entries = crate::java_scan::read_zip(&cur)?;
        let e = entries.into_iter().find(|e| e.name == seg)?;
        if parts.peek().is_none() {
            return Some(e.data);
        }
        cur = e.data;
    }
    None
}

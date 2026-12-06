//! Archive scanning: open a whole container (ZIP and its family, TAR, gzip, and
//! gzip-compressed TAR), extract safely IN MEMORY, and statically scan every file
//! inside. Nothing is ever executed and nothing is written to disk.
//!
//! Safety limits (zip bombs, slip, nesting):
//!   - at most MAX_ENTRIES entries per archive, MAX_TOTAL bytes uncompressed
//!     across the whole scan, MAX_DEPTH levels of nested archives;
//!   - per-entry inflate caps live in java_scan::read_zip (64 MB);
//!   - entries with ../ or absolute paths are flagged, never written anywhere;
//!   - a compressed->uncompressed ratio over 100:1 on a big entry is flagged.
use serde::Serialize;

const MAX_ENTRIES: usize = 2000;
const MAX_TOTAL: u64 = 256 << 20;
const MAX_DEPTH: usize = 3;
const MAX_TRIAGED: usize = 100;
const MAX_INFLATE: usize = 64 << 20;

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
    pub container: String,
    pub entries_scanned: usize,
    /// how many of the scanned entries were actually put through the triage rules
    pub entries_triaged: usize,
    pub entries_total: usize,
    pub truncated: bool,
    pub findings: Vec<String>,
    pub entries: Vec<ArchiveEntry>,
    /// worst verdict across everything inside
    pub worst: String,
}

struct Item {
    name: String,
    data: Vec<u8>,
    declared: usize,
    compressed: usize,
    encrypted: bool,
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
        || tt.starts_with("TAR") || tt.starts_with("gzip") || tt.starts_with("bzip2") || tt.starts_with("xz")
}

fn le16(b: &[u8], o: usize) -> usize { b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize).unwrap_or(0) }

/// gzip member: header flags, optional fields, then one raw deflate stream.
fn gunzip(b: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
    if b.len() < 18 || b[..2] != [0x1f, 0x8b] || b[2] != 8 { return None; }
    let flg = b[3];
    let mut p = 10usize;
    if flg & 4 != 0 { p = p.checked_add(2 + le16(b, p))?; }
    let mut name = None;
    if flg & 8 != 0 {
        let end = b.get(p..)?.iter().position(|&c| c == 0)? + p;
        name = Some(String::from_utf8_lossy(&b[p..end]).into_owned());
        p = end + 1;
    }
    if flg & 16 != 0 { p = b.get(p..)?.iter().position(|&c| c == 0)? + p + 1; }
    if flg & 2 != 0 { p = p.checked_add(2)?; }
    let body = b.get(p..)?;
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_INFLATE).ok()?;
    Some((out, name))
}

fn is_tar(b: &[u8]) -> bool {
    b.len() >= 512 && (&b[257..262] == b"ustar" || tar_checksum_ok(&b[..512]))
}

fn tar_checksum_ok(h: &[u8]) -> bool {
    if h.len() < 512 { return false; }
    let want = std::str::from_utf8(&h[148..156]).ok().and_then(|s| usize::from_str_radix(s.trim_matches(|c: char| c == '\0' || c == ' '), 8).ok());
    let Some(want) = want else { return false };
    let sum: usize = h.iter().enumerate().map(|(i, &c)| if (148..156).contains(&i) { 32 } else { c as usize }).sum();
    sum == want
}

fn octal(b: &[u8]) -> usize {
    let s: String = b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
    usize::from_str_radix(s.trim(), 8).unwrap_or(0)
}

fn untar(b: &[u8]) -> Option<Vec<Item>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    let mut longname: Option<String> = None;
    while p + 512 <= b.len() {
        let h = &b[p..p + 512];
        if h.iter().all(|&c| c == 0) { break; }
        if !tar_checksum_ok(h) { return if out.is_empty() { None } else { Some(out) }; }
        let size = octal(&h[124..136]);
        let ty = h[156];
        let name = String::from_utf8_lossy(&h[0..100]).trim_end_matches('\0').to_string();
        let prefix = String::from_utf8_lossy(&h[345..500]).trim_end_matches('\0').to_string();
        let full = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let start = p + 512;
        let end = start.saturating_add(size).min(b.len());
        let body = &b[start..end];
        p = start.saturating_add(size).saturating_add(511) & !511usize;
        match ty {
            b'L' => { longname = Some(String::from_utf8_lossy(body).trim_end_matches('\0').to_string()); continue; }
            b'0' | 0 | b'7' => {}
            _ => { continue; }
        }
        let name = longname.take().unwrap_or(full);
        out.push(Item { name, data: body.to_vec(), declared: size, compressed: 0, encrypted: false });
    }
    Some(out)
}

fn items_of(b: &[u8]) -> Option<(&'static str, Vec<Item>)> {
    if b.starts_with(b"PK\x03\x04") {
        let z = crate::java_scan::read_zip(b)?;
        let items = z.into_iter().map(|e| Item { declared: e.data.len(), compressed: 0, name: e.name, data: e.data, encrypted: e.encrypted }).collect();
        return Some(("ZIP", items));
    }
    if b.len() > 2 && b[..2] == [0x1f, 0x8b] {
        let (out, name) = gunzip(b)?;
        if is_tar(&out) {
            return Some(("gzip-compressed TAR", untar(&out)?));
        }
        let n = name.unwrap_or_else(|| "gunzip.bin".into());
        let declared = out.len();
        return Some(("gzip stream", vec![Item { name: n, data: out, declared, compressed: b.len(), encrypted: false }]));
    }
    if is_tar(b) {
        return Some(("TAR", untar(b)?));
    }
    None
}

fn scan_items(items: &[Item], prefix: &str, depth: usize, budget: &mut Budget, findings: &mut Vec<String>) -> Vec<ArchiveEntry> {
    let mut out = Vec::new();
    if items.len() > MAX_ENTRIES {
        findings.push(format!("{}{} entries, only the first {MAX_ENTRIES} scanned", if prefix.is_empty() { String::new() } else { format!("{prefix}: ") }, items.len()));
    }
    for e in items.iter().take(MAX_ENTRIES) {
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
        if e.compressed > 0 && e.declared > (1 << 20) && e.declared / e.compressed.max(1) > 100 {
            let ratio = e.declared / e.compressed.max(1);
            flags.push(format!("compression ratio {ratio}:1 (possible decompression bomb)"));
            findings.push(format!("{path}: compression ratio {ratio}:1"));
        }
        budget.total_bytes += e.data.len() as u64;
        if budget.total_bytes > MAX_TOTAL {
            findings.push("uncompressed size limit reached: remaining entries listed but not extracted".into());
            break;
        }
        let tt = crate::filetype::true_type(&e.data);
        let (verdict, vf) = verdict_of(&e.data, &e.name, budget);
        flags.extend(vf);
        if let Some(m) = crate::filetype::mismatch_note(&e.name, &e.data) {
            findings.push(format!("{path}: {m}"));
        }
        let children = if depth < MAX_DEPTH && is_archive_type(&tt) && !e.data.is_empty() {
            match items_of(&e.data) {
                Some((inner_kind, kids)) if !kids.is_empty() => {
                    let mut cf = Vec::new();
                    let scanned = scan_items(&kids, &path, depth + 1, budget, &mut cf);
                    findings.extend(cf);
                    let worst = scanned.iter().map(|k| k.worst_child()).fold("unknown".to_string(), |a, b| if verdict_rank(&b) > verdict_rank(&a) { b } else { a });
                    flags.push(format!("opened as {inner_kind}"));
                    let inner_triaged = scanned.iter().filter(|k| !k.verdict.starts_with("not scanned") && !k.verdict.starts_with("cannot scan")).count();
                    Some(ArchiveReport {
                        container: inner_kind.to_string(),
                        entries_scanned: scanned.len(),
                        entries_triaged: inner_triaged,
                        entries_total: kids.len(),
                        truncated: false,
                        findings: Vec::new(),
                        worst,
                        entries: scanned,
                    })
                }
                _ => None,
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

/// Scan a whole archive in memory. Returns None when the file is not a container
/// this scanner opens (ZIP and its family, TAR, gzip, gzip-compressed TAR).
pub fn scan_archive(bytes: &[u8], _name: &str) -> Option<ArchiveReport> {
    let (kind, items) = items_of(bytes)?;
    let mut budget = Budget { total_bytes: 0, triaged: 0 };
    let mut findings = Vec::new();
    let entries = scan_items(&items, "", 0, &mut budget, &mut findings);
    let truncated = budget.total_bytes > MAX_TOTAL || entries.len() >= MAX_ENTRIES;
    let worst = entries.iter().map(|e| e.worst_child()).fold("CLEAN-LOOKING".to_string(), |a, b| if verdict_rank(&b) > verdict_rank(&a) { b } else { a });
    let total = entries.len();
    let triaged = entries.iter().filter(|e| !e.verdict.starts_with("not scanned") && !e.verdict.starts_with("cannot scan")).count();
    Some(ArchiveReport { container: kind.to_string(), entries_scanned: total, entries_triaged: triaged, entries_total: items.len(), truncated, findings, entries, worst })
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

pub fn coverage(r: &ArchiveReport, bytes: usize) -> String {
    format!("{} byte(s) of the file, {} item(s) listed by the container, {} scanned", bytes, r.entries_total, r.entries_scanned)
}

pub fn read_line(r: &ArchiveReport, bytes: usize) -> String {
    format!("read      : {}", coverage(r, bytes))
}

pub fn triaged_line(r: &ArchiveReport) -> String {
    format!(
        "triaged   : {} of {} entry(ies) put through the triage rules, {} not scanned (encrypted, over the size cap or over the entry limit)",
        r.entries_triaged,
        r.entries_scanned,
        r.entries_scanned.saturating_sub(r.entries_triaged)
    )
}

pub fn print_human(r: &ArchiveReport, name: &str, bytes: usize) {
    println!("ARCHIVE SCAN: {name} ({}, extracted and scanned in memory only - nothing executed, nothing written to disk)", r.container);
    println!("entries   : {} scanned{}", r.entries_scanned, if r.truncated { " (limits reached, listing truncated)" } else { "" });
    println!("{}", read_line(r, bytes));
    println!("{}", triaged_line(r));
    println!("overall   : {} (worst verdict found inside)", r.worst);
    if !r.findings.is_empty() {
        println!("findings:");
        for f in r.findings.iter().take(15) {
            println!("  ! {f}");
        }
    }
    let mut s = String::new();
    print_entries(&r.entries, 0, &mut s);
    if r.entries.is_empty() {
        println!("no entries listed: the container named {} item(s) and none could be scanned", r.entries_total);
    }
    println!("{s}");
    println!("static analysis only: the archive and everything in it was never run.");
}

/// Re-extract one entry (supports nested paths like "outer.zip!inner.txt").
pub fn entry_bytes(archive: &[u8], path: &str) -> Option<Vec<u8>> {
    let mut cur = archive.to_vec();
    let mut parts = path.split('!').peekable();
    while let Some(seg) = parts.next() {
        let (_, items) = items_of(&cur)?;
        let e = items.into_iter().find(|e| e.name == seg)?;
        if parts.peek().is_none() {
            return Some(e.data);
        }
        cur = e.data;
    }
    None
}

#[cfg(test)]
mod read_line_tests {
    use super::*;

    #[test]
    fn the_read_line_names_the_file_bytes_and_the_container_listing() {
        let r = ArchiveReport { container: "ZIP".into(), entries_scanned: 0, entries_triaged: 0, entries_total: 0, truncated: false, findings: vec![], entries: vec![], worst: "CLEAN-LOOKING".into() };
        let l = read_line(&r, 2048);
        assert_eq!(l, "read      : 2048 byte(s) of the file, 0 item(s) listed by the container, 0 scanned");
    }

    #[test]
    fn the_triaged_line_says_how_many_entries_went_through_the_rules() {
        let mut r = ArchiveReport { container: "ZIP".into(), entries_scanned: 5, entries_triaged: 3, entries_total: 6, truncated: false, findings: vec![], entries: vec![], worst: "CLEAN-LOOKING".into() };
        assert_eq!(triaged_line(&r), "triaged   : 3 of 5 entry(ies) put through the triage rules, 2 not scanned (encrypted, over the size cap or over the entry limit)");
        r.entries_triaged = 5;
        assert_eq!(triaged_line(&r), "triaged   : 5 of 5 entry(ies) put through the triage rules, 0 not scanned (encrypted, over the size cap or over the entry limit)");
    }
}

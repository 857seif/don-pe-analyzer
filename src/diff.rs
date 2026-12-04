//! Diff mode (#75): compare two PE files — what changed between versions.
use crate::compiler;
use crate::hashes;
use crate::pe_info::Parsed;
use crate::strings;
use crate::verdict;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
pub struct Diff {
    pub file_a: String,
    pub file_b: String,
    pub same_file: bool,
    pub size_a: usize,
    pub size_b: usize,
    pub machine_changed: Option<(String, String)>,
    pub timestamp: (String, String),
    pub toolchain: (String, String),
    pub verdict: (String, String),
    pub sections_added: Vec<String>,
    pub sections_removed: Vec<String>,
    /// same-named sections whose raw bytes differ (by SHA-256)
    pub sections_changed: Vec<String>,
    pub imports_added: Vec<String>,
    pub imports_removed: Vec<String>,
    pub exports_added: Vec<String>,
    pub exports_removed: Vec<String>,
    pub urls_added: Vec<String>,
    pub urls_removed: Vec<String>,
    pub domains_added: Vec<String>,
    pub domains_removed: Vec<String>,
    pub ips_added: Vec<String>,
    pub ips_removed: Vec<String>,
    pub entry: (String, String),
    pub packer: (String, String),
    pub shared_blocks_pct: f64,
    pub section_detail: Vec<String>,
    pub summary: Vec<String>,
}

fn block_hashes(b: &[u8]) -> BTreeSet<[u8; 16]> {
    b.chunks(4096).map(hashes::md5).collect()
}

fn set(v: Vec<String>) -> BTreeSet<String> {
    v.into_iter().collect()
}
fn delta(a: &BTreeSet<String>, b: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    (
        b.difference(a).cloned().collect(),
        a.difference(b).cloned().collect(),
    )
}

pub fn diff(path_a: &str, a: &Parsed, path_b: &str, b: &Parsed) -> Diff {
    let ha = hashes::compute(&a.bytes, &a.imports, &a.sections);
    let hb = hashes::compute(&b.bytes, &b.imports, &b.sections);
    let sa = strings::extract(&a.bytes, 5);
    let sb = strings::extract(&b.bytes, 5);
    let ia = strings::find_iocs(&sa);
    let ib = strings::find_iocs(&sb);
    let ta = compiler::detect(a, &sa).first().map(|d| d.toolchain.clone()).unwrap_or_else(|| "unknown".into());
    let tb = compiler::detect(b, &sb).first().map(|d| d.toolchain.clone()).unwrap_or_else(|| "unknown".into());
    let va = verdict::analyze(a);
    let vb = verdict::analyze(b);
    let imp = |p: &Parsed| set(p.imports.iter().chain(p.delay_imports.iter()).map(|i| format!("{}!{}", i.dll.to_lowercase(), i.name)).collect());
    let exp = |p: &Parsed| set(p.exports.iter().map(|e| e.name.clone().unwrap_or_else(|| format!("#{}", e.rva))).collect());
    let secs = |p: &Parsed| set(p.sections.iter().map(|s| s.name.clone()).collect());
    let im_a = imp(a);
    let im_b = imp(b);
    let ex_a = exp(a);
    let ex_b = exp(b);
    let se_a = secs(a);
    let se_b = secs(b);
    let (imports_added, imports_removed) = delta(&im_a, &im_b);
    let (exports_added, exports_removed) = delta(&ex_a, &ex_b);
    let (sections_added, sections_removed) = delta(&se_a, &se_b);
    let hash_of = |h: &hashes::Hashes, name: &str| h.sections.iter().find(|s| s.name == name).and_then(|s| s.sha256.clone());
    let sections_changed: Vec<String> = se_a.intersection(&se_b)
        .filter(|n| hash_of(&ha, n) != hash_of(&hb, n))
        .cloned()
        .collect();
    let ba = block_hashes(&a.bytes);
    let bb = block_hashes(&b.bytes);
    let shared_blocks_pct = if ba.is_empty() {
        0.0
    } else {
        ba.intersection(&bb).count() as f64 / ba.len() as f64 * 100.0
    };
    let entry_of = |p: &Parsed| -> String {
        let rva = p.headers.entry_rva as u64;
        let sec = p
            .sections
            .iter()
            .find(|s| rva >= s.virtual_address as u64 && rva < s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "no section".into());
        format!("{rva:#x} in {sec}")
    };
    let packer_of = |p: &Parsed| crate::packers::detect(p).first().map(|h| h.name.clone()).unwrap_or_else(|| "none".into());
    let pa = packer_of(a);
    let pb = packer_of(b);
    let mut summary: Vec<String> = Vec::new();
    let mut section_detail: Vec<String> = Vec::new();
    for name in &sections_changed {
        let sa = a.sections.iter().find(|x| &x.name == name);
        let sb = b.sections.iter().find(|x| &x.name == name);
        if let (Some(sa), Some(sb)) = (sa, sb) {
            section_detail.push(format!(
                "{name}: {} -> {} bytes, entropy {:.2} -> {:.2}",
                sa.raw_size, sb.raw_size, sa.entropy, sb.entropy
            ));
        }
    }
    let (urls_added, urls_removed) = delta(&set(ia.urls), &set(ib.urls));
    let (domains_added, domains_removed) = delta(&set(ia.domains), &set(ib.domains));
    let (ips_added, ips_removed) = delta(&set(ia.ips), &set(ib.ips));
    summary.push(format!("{shared_blocks_pct:.0}% of A's 4 KiB blocks are byte-identical in B"));
    if im_a == im_b && ex_a == ex_b {
        summary.push("imports and exports are identical: the same program shape, rebuilt".into());
    }
    if !imports_added.is_empty() {
        let injects = imports_added.iter().any(|i| {
            let l = i.to_ascii_lowercase();
            l.contains("createremotethread") || l.contains("writeprocessmemory") || l.contains("virtualallocex") || l.contains("queueuserapc") || l.contains("ntmapviewofsection")
        });
        if injects {
            summary.push(format!("B gains cross-process primitives: {}", imports_added.join(", ")));
        }
    }
    if pa != pb {
        summary.push(format!("packer changed: {pa} -> {pb}"));
    }
    if !urls_added.is_empty() || !urls_removed.is_empty() {
        summary.push(format!("{} URL(s) added, {} removed: the hosts changed", urls_added.len(), urls_removed.len()));
    }
    if !sections_changed.is_empty() && sections_added.is_empty() && sections_removed.is_empty() {
        summary.push(format!("section layout is the same; {} section(s) carry different bytes", sections_changed.len()));
    }
    Diff {
        file_a: path_a.into(),
        file_b: path_b.into(),
        same_file: ha.sha256 == hb.sha256,
        size_a: a.bytes.len(),
        size_b: b.bytes.len(),
        machine_changed: if a.headers.machine != b.headers.machine {
            Some((a.headers.machine.clone(), b.headers.machine.clone()))
        } else {
            None
        },
        timestamp: (a.headers.timestamp_utc.clone(), b.headers.timestamp_utc.clone()),
        toolchain: (ta, tb),
        verdict: (format!("{} ({})", va.level, va.score), format!("{} ({})", vb.level, vb.score)),
        sections_added,
        sections_removed,
        sections_changed,
        imports_added,
        imports_removed,
        exports_added,
        exports_removed,
        urls_added,
        urls_removed,
        domains_added,
        domains_removed,
        ips_added,
        ips_removed,
        entry: (entry_of(a), entry_of(b)),
        packer: (pa, pb),
        shared_blocks_pct,
        section_detail,
        summary,
    }
}

fn list_changes(title: &str, added: &[String], removed: &[String]) {
    if added.is_empty() && removed.is_empty() {
        return;
    }
    println!("{title}:");
    for s in added {
        println!("  + {s}");
    }
    for s in removed {
        println!("  - {s}");
    }
}

pub fn print_human(d: &Diff) {
    if d.same_file {
        println!("identical files (same SHA-256)");
        return;
    }
    println!("A: {} ({} bytes)", d.file_a, d.size_a);
    println!("B: {} ({} bytes)", d.file_b, d.size_b);
    if let Some((ma, mb)) = &d.machine_changed {
        println!("machine CHANGED: {ma} -> {mb}");
    }
    println!("timestamp: {} -> {} (forgeable)", d.timestamp.0, d.timestamp.1);
    if d.toolchain.0 != d.toolchain.1 {
        println!("toolchain: {} -> {}", d.toolchain.0, d.toolchain.1);
    }
    if d.verdict.0 != d.verdict.1 {
        println!("verdict: {} -> {}", d.verdict.0, d.verdict.1);
    }
    println!("shared bytes: {:.0}% of A's 4 KiB blocks are identical in B", d.shared_blocks_pct);
    if d.entry.0 != d.entry.1 {
        println!("entry point: {} -> {}", d.entry.0, d.entry.1);
    }
    if d.packer.0 != d.packer.1 {
        println!("packer: {} -> {}", d.packer.0, d.packer.1);
    }
    list_changes("sections", &d.sections_added, &d.sections_removed);
    if !d.sections_changed.is_empty() {
        println!("sections with changed bytes (same name, different SHA-256):");
        for s in &d.sections_changed {
            println!("  ~ {s}");
        }
        for s in &d.section_detail {
            println!("    {s}");
        }
    }
    list_changes("imports", &d.imports_added, &d.imports_removed);
    list_changes("exports", &d.exports_added, &d.exports_removed);
    list_changes("URLs", &d.urls_added, &d.urls_removed);
    list_changes("domains", &d.domains_added, &d.domains_removed);
    list_changes("IPs", &d.ips_added, &d.ips_removed);
    if d.sections_added.is_empty() && d.sections_removed.is_empty() && d.imports_added.is_empty()
        && d.imports_removed.is_empty() && d.exports_added.is_empty() && d.exports_removed.is_empty()
        && d.urls_added.is_empty() && d.urls_removed.is_empty() && d.domains_added.is_empty()
        && d.domains_removed.is_empty() && d.ips_added.is_empty() && d.ips_removed.is_empty()
    {
        println!("no structural differences in sections/imports/exports/indicators (code bytes still differ)");
    }
    if !d.summary.is_empty() {
        println!();
        for line in &d.summary {
            println!("{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_one_byte_change_shows_up_as_a_shared_block_ratio_and_a_named_section() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpress-real.exe");
        if !std::path::Path::new(path).exists() {
            return;
        }
        let original = std::fs::read(path).unwrap();
        let pa = crate::pe_info::parse(original.clone()).unwrap();
        let mut changed = original;
        changed[0x1000] ^= 0xFF;
        let pb = crate::pe_info::parse(changed).unwrap();
        let d = diff("a", &pa, "b", &pb);
        assert!(!d.same_file);
        assert!(d.shared_blocks_pct > 80.0 && d.shared_blocks_pct < 100.0, "{}", d.shared_blocks_pct);
        assert_eq!(d.sections_changed, vec![".MPRESS1".to_string()]);
        assert!(d.section_detail[0].contains("90112 -> 90112"), "{:?}", d.section_detail);
        assert!(d.summary.iter().any(|s| s.contains("byte-identical")), "{:?}", d.summary);
        assert!(d.summary.iter().any(|s| s.contains("imports and exports are identical")), "{:?}", d.summary);
    }
}

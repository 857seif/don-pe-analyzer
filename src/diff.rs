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
    pub resources_added: Vec<String>,
    pub resources_removed: Vec<String>,
    pub resources_changed: Vec<String>,
    pub tls: (String, String),
    pub pdb: (String, String),
    pub certificates: (String, String),
    pub rich: (String, String),
    pub entry: (String, String),
    pub packer: (String, String),
    pub shared_blocks_pct: f64,
    pub section_detail: Vec<String>,
    pub summary: Vec<String>,
    pub section_rows: Vec<SectionRow>,
    pub header_rows: Vec<HeaderRow>,
    pub verdict_line: String,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RowState {
    Same,
    Changed,
    Added,
    Removed,
}

#[derive(Serialize, Clone)]
pub struct SectionRow {
    pub name: String,
    pub state: RowState,
    pub virtual_address: (u32, u32),
    pub virtual_size: (u32, u32),
    pub raw_size: (u32, u32),
    pub entropy: (f64, f64),
    pub flags: (String, String),
}

#[derive(Serialize, Clone)]
pub struct HeaderRow {
    pub label: String,
    pub a: String,
    pub b: String,
    pub same: bool,
}

#[derive(Clone)]
struct SecSig {
    name: String,
    hash: [u8; 16],
    virtual_size: u32,
    flags: String,
}

fn sec_sigs(p: &Parsed) -> Vec<SecSig> {
    p.sections
        .iter()
        .map(|s| {
            let start = (s.raw_offset as usize).min(p.bytes.len());
            let end = start.saturating_add(s.raw_size as usize).min(p.bytes.len());
            SecSig {
                name: s.name.clone(),
                hash: hashes::md5(&p.bytes[start..end]),
                virtual_size: s.virtual_size,
                flags: s.flags.clone(),
            }
        })
        .collect()
}

fn pair_up(a: &[SecSig], b: &[SecSig]) -> Vec<(Option<usize>, Option<usize>, RowState)> {
    let mut out = Vec::new();
    let mut used = vec![false; b.len()];
    for (i, sa) in a.iter().enumerate() {
        let mut hit = None;
        for (j, sb) in b.iter().enumerate() {
            if !used[j] && sb.name == sa.name {
                hit = Some(j);
                break;
            }
        }
        match hit {
            Some(j) => {
                used[j] = true;
                let sb = &b[j];
                let same = sb.hash == sa.hash && sb.virtual_size == sa.virtual_size && sb.flags == sa.flags;
                out.push((Some(i), Some(j), if same { RowState::Same } else { RowState::Changed }));
            }
            None => out.push((Some(i), None, RowState::Removed)),
        }
    }
    for (j, _) in b.iter().enumerate() {
        if !used[j] {
            out.push((None, Some(j), RowState::Added));
        }
    }
    out
}

fn section_rows(a: &Parsed, b: &Parsed) -> Vec<SectionRow> {
    let sa = sec_sigs(a);
    let sb = sec_sigs(b);
    pair_up(&sa, &sb)
        .into_iter()
        .map(|(i, j, state)| {
            let x = i.map(|k| &a.sections[k]);
            let y = j.map(|k| &b.sections[k]);
            SectionRow {
                name: x.or(y).map(|s| s.name.clone()).unwrap_or_default(),
                state,
                virtual_address: (x.map(|s| s.virtual_address).unwrap_or(0), y.map(|s| s.virtual_address).unwrap_or(0)),
                virtual_size: (x.map(|s| s.virtual_size).unwrap_or(0), y.map(|s| s.virtual_size).unwrap_or(0)),
                raw_size: (x.map(|s| s.raw_size).unwrap_or(0), y.map(|s| s.raw_size).unwrap_or(0)),
                entropy: (x.map(|s| s.entropy).unwrap_or(0.0), y.map(|s| s.entropy).unwrap_or(0.0)),
                flags: (x.map(|s| s.flags.clone()).unwrap_or_default(), y.map(|s| s.flags.clone()).unwrap_or_default()),
            }
        })
        .collect()
}

fn header_rows(a: &Parsed, b: &Parsed) -> Vec<HeaderRow> {
    let rows = [
        ("machine", a.headers.machine.clone(), b.headers.machine.clone()),
        ("bits", a.headers.bits.to_string(), b.headers.bits.to_string()),
        ("entry RVA", format!("{:#x}", a.headers.entry_rva), format!("{:#x}", b.headers.entry_rva)),
        ("image base", format!("{:#x}", a.headers.image_base), format!("{:#x}", b.headers.image_base)),
        ("subsystem", a.headers.subsystem.clone(), b.headers.subsystem.clone()),
        ("size of image", a.headers.size_of_image.to_string(), b.headers.size_of_image.to_string()),
        ("checksum", format!("{:#x}", a.headers.checksum), format!("{:#x}", b.headers.checksum)),
        ("sections", a.headers.num_sections.to_string(), b.headers.num_sections.to_string()),
        ("timestamp (UTC)", a.headers.timestamp_utc.clone(), b.headers.timestamp_utc.clone()),
        ("linker", a.headers.linker_version.clone(), b.headers.linker_version.clone()),
        ("file size", a.headers.file_size.to_string(), b.headers.file_size.to_string()),
        ("file entropy", format!("{:.2}", a.headers.file_entropy), format!("{:.2}", b.headers.file_entropy)),
    ];
    rows.into_iter()
        .map(|(label, x, y)| HeaderRow { label: label.to_string(), same: x == y, a: x, b: y })
        .collect()
}

fn verdict_line(a: &Parsed, b: &Parsed, rows: &[SectionRow]) -> String {
    let changed = rows.iter().filter(|r| r.state == RowState::Changed).count();
    let added = rows.iter().filter(|r| r.state == RowState::Added).count();
    let removed = rows.iter().filter(|r| r.state == RowState::Removed).count();
    let mut parts = vec![if a.headers.entry_rva != b.headers.entry_rva {
        format!("entry RVA {:#x} -> {:#x}", a.headers.entry_rva, b.headers.entry_rva)
    } else {
        format!("entry RVA {:#x} unchanged", a.headers.entry_rva)
    }];
    if changed > 0 {
        parts.push(format!("{changed} section(s) rewritten"));
    }
    if added > 0 {
        parts.push(format!("{added} section(s) added"));
    }
    if removed > 0 {
        parts.push(format!("{removed} section(s) removed"));
    }
    if changed + added + removed == 0 {
        parts.push("section table identical".to_string());
    }
    parts.push(format!("{} -> {} bytes", a.headers.file_size, b.headers.file_size));
    parts.join("; ")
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

fn res_map(p: &Parsed) -> std::collections::BTreeMap<String, (usize, String)> {
    let mut m = std::collections::BTreeMap::new();
    for r in &p.resources {
        let ty = r.type_label.clone().unwrap_or_else(|| r.type_name.clone());
        let name = r.name_label.clone().unwrap_or_else(|| r.id.to_string());
        let key = format!("{ty}/{name}/{}", r.lang_name);
        let digest = p
            .bytes_at_rva(r.rva)
            .map(|b| {
                let n = (r.size as usize).min(b.len());
                hashes::hex(&hashes::md5(&b[..n]))
            })
            .unwrap_or_default();
        m.insert(key, (r.size as usize, digest));
    }
    m
}

fn tls_line(p: &Parsed) -> String {
    match &p.tls {
        None => "no TLS directory".to_string(),
        Some(t) if t.callbacks.is_empty() => "TLS directory without callbacks".to_string(),
        Some(t) => format!(
            "{} TLS callback(s): {}",
            t.callbacks.len(),
            t.callbacks.iter().map(|v| format!("0x{v:x}")).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn pdb_line(p: &Parsed) -> String {
    p.pdb.as_ref().map(|d| format!("{} (age {})", d.path, d.age)).unwrap_or_else(|| "no PDB record".to_string())
}

fn cert_line(p: &Parsed) -> String {
    if p.certs.is_empty() {
        return "no embedded certificate".to_string();
    }
    let c = &p.certs[0];
    format!("{} certificate(s), first: {}", p.certs.len(), c.cns.first().cloned().unwrap_or_else(|| "no CN".to_string()))
}

fn rich_line(p: &Parsed) -> String {
    if p.rich.is_empty() {
        return "no Rich header".to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    for e in &p.rich {
        let t = format!("{} build {}", e.tool, e.build);
        if !parts.contains(&t) {
            parts.push(t);
        }
    }
    format!("{} entries: {}", p.rich.len(), parts.join("; "))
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
    let ra = res_map(a);
    let rb = res_map(b);
    let (resources_added, resources_removed) = delta(&set(ra.keys().cloned().collect()), &set(rb.keys().cloned().collect()));
    let mut resources_changed: Vec<String> = Vec::new();
    for (key, (sa, ha)) in &ra {
        if let Some((sb, hb)) = rb.get(key) {
            if ha != hb {
                resources_changed.push(format!("{key}: {sa} -> {sb} bytes"));
            }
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
    if !resources_added.is_empty() || !resources_removed.is_empty() {
        summary.push(format!(
            "resource tree changed: {} entry(s) added, {} removed",
            resources_added.len(),
            resources_removed.len()
        ));
    }
    if !resources_changed.is_empty() {
        summary.push(format!("{} resource(s) kept their name and language but changed bytes", resources_changed.len()));
    }
    let tls_a = tls_line(a);
    let tls_b = tls_line(b);
    if tls_a != tls_b {
        summary.push(format!("TLS callbacks changed: {tls_a} -> {tls_b}; these run before the entry point"));
    }
    let pdb_a = pdb_line(a);
    let pdb_b = pdb_line(b);
    if pdb_a != pdb_b {
        summary.push(format!("debug path changed: {pdb_a} -> {pdb_b} (different build machine, or faked)"));
    }
    let cert_a = cert_line(a);
    let cert_b = cert_line(b);
    if cert_a != cert_b {
        summary.push(format!("signing material changed: {cert_a} -> {cert_b}"));
    }
    let rich_a = rich_line(a);
    let rich_b = rich_line(b);
    if rich_a != rich_b {
        summary.push(format!("Rich header changed: {rich_a} -> {rich_b}"));
    }
    if !sections_changed.is_empty() && sections_added.is_empty() && sections_removed.is_empty() {
        summary.push(format!("section layout is the same; {} section(s) carry different bytes", sections_changed.len()));
    }
    let section_rows = section_rows(a, b);
    let verdict_line = verdict_line(a, b, &section_rows);
    let header_rows = header_rows(a, b);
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
        resources_added,
        resources_removed,
        resources_changed,
        tls: (tls_a, tls_b),
        pdb: (pdb_a, pdb_b),
        certificates: (cert_a, cert_b),
        rich: (rich_a, rich_b),
        entry: (entry_of(a), entry_of(b)),
        packer: (pa, pb),
        shared_blocks_pct,
        section_detail,
        summary,
        section_rows,
        header_rows,
        verdict_line,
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

pub fn human_lines(d: &Diff) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if d.same_file {
        out.push("identical files (same SHA-256)".to_string());
        return out;
    }
    out.push(format!("A: {} ({} bytes)", d.file_a, d.size_a));
    out.push(format!("B: {} ({} bytes)", d.file_b, d.size_b));
    if let Some((ma, mb)) = &d.machine_changed {
        out.push(format!("machine CHANGED: {ma} -> {mb}"));
    }
    out.push(format!("timestamp: {} -> {} (forgeable)", d.timestamp.0, d.timestamp.1));
    if d.toolchain.0 != d.toolchain.1 {
        out.push(format!("toolchain: {} -> {}", d.toolchain.0, d.toolchain.1));
    }
    if d.verdict.0 != d.verdict.1 {
        out.push(format!("verdict: {} -> {}", d.verdict.0, d.verdict.1));
    }
    out.push(format!("shared bytes: {:.0}% of A's 4 KiB blocks are identical in B", d.shared_blocks_pct));
    if d.entry.0 != d.entry.1 {
        out.push(format!("entry point: {} -> {}", d.entry.0, d.entry.1));
    }
    if d.packer.0 != d.packer.1 {
        out.push(format!("packer: {} -> {}", d.packer.0, d.packer.1));
    }
    for (title, added, removed) in [
        ("sections", &d.sections_added, &d.sections_removed),
        ("imports", &d.imports_added, &d.imports_removed),
        ("exports", &d.exports_added, &d.exports_removed),
        ("resources", &d.resources_added, &d.resources_removed),
        ("URLs", &d.urls_added, &d.urls_removed),
        ("domains", &d.domains_added, &d.domains_removed),
        ("IPs", &d.ips_added, &d.ips_removed),
    ] {
        for a in added {
            out.push(format!("{title}: + {a}"));
        }
        for r in removed {
            out.push(format!("{title}: - {r}"));
        }
    }
    for s in &d.sections_changed {
        out.push(format!("section rewritten: {s}"));
    }
    for s in &d.section_detail {
        out.push(format!("  {s}"));
    }
    for r in &d.resources_changed {
        out.push(format!("resource rewritten: {r}"));
    }
    if d.tls.0 != d.tls.1 {
        out.push(format!("TLS: {} -> {}", d.tls.0, d.tls.1));
    }
    if d.pdb.0 != d.pdb.1 {
        out.push(format!("debug path: {} -> {}", d.pdb.0, d.pdb.1));
    }
    if d.certificates.0 != d.certificates.1 {
        out.push(format!("certificates: {} -> {}", d.certificates.0, d.certificates.1));
    }
    if d.rich.0 != d.rich.1 {
        out.push(format!("Rich header: {} -> {}", d.rich.0, d.rich.1));
    }
    out.push(String::new());
    out.extend(d.summary.iter().cloned());
    out
}

pub fn to_markdown(d: &Diff) -> String {
    let mut s = String::from("## Two-file comparison\n\n");
    if d.same_file {
        s.push_str(&format!("A and B are identical (same SHA-256).\n\nA: {}\nB: {}\n", d.file_a, d.file_b));
        return s;
    }
    s.push_str(&format!("- A: {} ({} bytes)\n- B: {} ({} bytes)\n", d.file_a, d.size_a, d.file_b, d.size_b));
    s.push_str(&format!("- verdict: {} -> {}\n", d.verdict.0, d.verdict.1));
    s.push_str(&format!("- timestamp: {} -> {}\n", d.timestamp.0, d.timestamp.1));
    if d.toolchain.0 != d.toolchain.1 {
        s.push_str(&format!("- toolchain: {} -> {}\n", d.toolchain.0, d.toolchain.1));
    }
    if d.entry.0 != d.entry.1 {
        s.push_str(&format!("- entry point: {} -> {}\n", d.entry.0, d.entry.1));
    }
    if d.packer.0 != d.packer.1 {
        s.push_str(&format!("- packer: {} -> {}\n", d.packer.0, d.packer.1));
    }
    s.push_str(&format!("- shared bytes: {:.0}% of A's 4 KiB blocks are identical in B\n", d.shared_blocks_pct));
    s.push_str("\n**What changed:**\n");
    for line in &d.summary {
        s.push_str(&format!("- {line}\n"));
    }
    for (title, added, removed) in [
        ("sections", &d.sections_added, &d.sections_removed),
        ("imports", &d.imports_added, &d.imports_removed),
        ("exports", &d.exports_added, &d.exports_removed),
        ("resources", &d.resources_added, &d.resources_removed),
        ("URLs", &d.urls_added, &d.urls_removed),
        ("domains", &d.domains_added, &d.domains_removed),
        ("IPs", &d.ips_added, &d.ips_removed),
    ] {
        if added.is_empty() && removed.is_empty() {
            continue;
        }
        s.push_str(&format!("\n**{title}:**\n"));
        for a in added {
            s.push_str(&format!("- added: {a}\n"));
        }
        for r in removed {
            s.push_str(&format!("- removed: {r}\n"));
        }
    }
    if !d.resources_changed.is_empty() {
        s.push_str("\n**resources with changed bytes:**\n");
        for r in &d.resources_changed {
            s.push_str(&format!("- {r}\n"));
        }
    }
    if d.tls.0 != d.tls.1 {
        s.push_str(&format!("\n**TLS:** {} -> {}\n", d.tls.0, d.tls.1));
    }
    if d.pdb.0 != d.pdb.1 {
        s.push_str(&format!("\n**debug path:** {} -> {}\n", d.pdb.0, d.pdb.1));
    }
    if d.certificates.0 != d.certificates.1 {
        s.push_str(&format!("\n**certificates:** {} -> {}\n", d.certificates.0, d.certificates.1));
    }
    if d.rich.0 != d.rich.1 {
        s.push_str(&format!("\n**Rich header:** {} -> {}\n", d.rich.0, d.rich.1));
    }
    s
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
    list_changes("resources", &d.resources_added, &d.resources_removed);
    if !d.resources_changed.is_empty() {
        println!("resources with changed bytes (same type, name and language):");
        for r in &d.resources_changed {
            println!("  ~ {r}");
        }
    }
    if d.tls.0 != d.tls.1 {
        println!("TLS: {} -> {}", d.tls.0, d.tls.1);
    }
    if d.pdb.0 != d.pdb.1 {
        println!("debug path: {} -> {}", d.pdb.0, d.pdb.1);
    }
    if d.certificates.0 != d.certificates.1 {
        println!("certificates: {} -> {}", d.certificates.0, d.certificates.1);
    }
    if d.rich.0 != d.rich.1 {
        println!("Rich header: {} -> {}", d.rich.0, d.rich.1);
    }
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
    fn section_rows_mark_rewritten_added_and_removed_sections() {
        let sig = |name: &str, byte: u8, vsize: u32| SecSig {
            name: name.to_string(),
            hash: [byte; 16],
            virtual_size: vsize,
            flags: "r-x".into(),
        };
        let a = vec![sig(".text", 1, 0x1000), sig(".data", 2, 0x200), sig(".gone", 3, 0x100)];
        let b = vec![sig(".text", 9, 0x1000), sig(".data", 2, 0x200), sig(".new", 4, 0x400)];
        let rows = pair_up(&a, &b);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].2, RowState::Changed);
        assert_eq!(rows[1].2, RowState::Same);
        assert_eq!(rows[2].2, RowState::Removed);
        assert_eq!(rows[3].2, RowState::Added);
        assert_eq!(rows[3].1, Some(2));
    }

    #[test]
    fn a_rewritten_section_shows_as_a_changed_row_and_the_verdict_says_so() {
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
        let row = d.section_rows.iter().find(|r| r.name == ".MPRESS1").expect("row");
        assert_eq!(row.state, RowState::Changed);
        assert_eq!(row.raw_size.0, row.raw_size.1);
        assert!(d.section_rows.iter().any(|r| r.state == RowState::Same), "{:?}", d.section_rows.iter().map(|r| (r.name.clone(), r.state)).collect::<Vec<_>>());
        assert!(d.verdict_line.contains("1 section(s) rewritten"), "{}", d.verdict_line);
        assert!(d.verdict_line.contains("entry RVA"));
        assert!(d.header_rows.iter().any(|r| r.label == "entry RVA" && r.same));
        assert!(d.header_rows.iter().any(|r| r.label == "machine"));
    }

    #[test]
    fn a_changed_resource_is_named_with_its_before_and_after_size() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpress-real.exe");
        if !std::path::Path::new(path).exists() {
            return;
        }
        let original = std::fs::read(path).unwrap();
        let pa = crate::pe_info::parse(original.clone()).unwrap();
        let Some(r) = pa.resources.iter().find(|r| r.size > 4) else { return };
        let Some(off) = pa.rva_to_offset(r.rva) else { return };
        let key_before = format!(
            "{}/{}/{}",
            r.type_label.clone().unwrap_or_else(|| r.type_name.clone()),
            r.name_label.clone().unwrap_or_else(|| r.id.to_string()),
            r.lang_name
        );
        let mut changed = original;
        changed[off] ^= 0xff;
        let pb = crate::pe_info::parse(changed).unwrap();
        let d = diff("a", &pa, "b", &pb);
        assert!(d.resources_changed.iter().any(|c| c.starts_with(&key_before)), "{:?}", d.resources_changed);
        assert!(d.summary.iter().any(|s| s.contains("changed bytes")), "{:?}", d.summary);
        assert!(to_markdown(&d).contains("resources with changed bytes"));
        assert!(human_lines(&d).iter().any(|l| l.contains("resource rewritten")), "{:?}", human_lines(&d));
    }

    #[test]
    fn a_tls_directory_that_gains_a_callback_is_called_out() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpress-real.exe");
        if !std::path::Path::new(path).exists() {
            return;
        }
        let original = std::fs::read(path).unwrap();
        let pa = crate::pe_info::parse(original.clone()).unwrap();
        if pa.tls.is_none() {
            return;
        }
        let mut pb = crate::pe_info::parse(original).unwrap();
        if let Some(mut t) = pb.tls.clone() {
            t.callbacks.push(0x40_1234);
            pb.tls = Some(t);
        }
        let d = diff("a", &pa, "b", &pb);
        assert_ne!(d.tls.0, d.tls.1);
        assert!(d.summary.iter().any(|s| s.contains("TLS callbacks changed")), "{:?}", d.summary);
    }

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

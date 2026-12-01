//! Dead / unreached code detection (#38): executable bytes not covered by any
//! discovered function. Gaps that are pure padding (00 / CC / 90 runs) are
//! ignored; what remains is code the recursive-descent discovery never reached
//! (dead code, or code only reached indirectly).
use crate::disasm::Disassembler;
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize)]
pub struct DeadRegion {
    pub start_rva: u32,
    pub end_rva: u32,
    pub size: usize,
    pub section: String,
    pub note: String,
}

#[derive(Serialize)]
pub struct DeadCodeReport {
    pub regions: Vec<DeadRegion>,
    pub exec_bytes_total: usize,
    pub covered_bytes: usize,
    /// percent of executable bytes no discovered function covers
    pub uncovered_pct: f64,
}

pub fn analyze(p: &Parsed, max_funcs: usize) -> DeadCodeReport {
    let base = p.headers.image_base;
    let mut d = Disassembler::new(p);
    let funcs = d.discover(max_funcs);
    // covered ranges in RVA space
    let mut covered: Vec<(u32, u32)> = Vec::new();
    for f in &funcs {
        for b in &f.blocks {
            for ins in &b.insns {
                let s = (ins.ip() - base) as u32;
                let e = (ins.next_ip() - base) as u32;
                covered.push((s, e));
            }
        }
    }
    covered.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (s, e) in covered {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    let covered_bytes: usize = merged.iter().map(|(s, e)| (e - s) as usize).sum();
    let exec_bytes_total: usize = p
        .sections
        .iter()
        .filter(|s| s.executable)
        .map(|s| s.raw_size as usize)
        .sum();

    let mut regions = Vec::new();
    for sec in p.sections.iter().filter(|s| s.executable) {
        let sec_start = sec.virtual_address;
        let sec_end = sec.virtual_address + sec.raw_size;
        let mut cursor = sec_start;
        for &(s, e) in &merged {
            if e <= cursor || s >= sec_end {
                continue;
            }
            if s > cursor {
                examine(p, sec, cursor, s.min(sec_end), &mut regions);
            }
            cursor = cursor.max(e);
        }
        if cursor < sec_end {
            examine(p, sec, cursor, sec_end, &mut regions);
        }
    }
    let uncovered = exec_bytes_total.saturating_sub(covered_bytes);
    DeadCodeReport {
        uncovered_pct: if exec_bytes_total > 0 {
            uncovered as f64 * 100.0 / exec_bytes_total as f64
        } else {
            0.0
        },
        regions,
        exec_bytes_total,
        covered_bytes,
    }
}

fn examine(p: &Parsed, sec: &crate::pe_info::Section, start: u32, end: u32, out: &mut Vec<DeadRegion>) {
    let size = (end - start) as usize;
    if size < 24 {
        return; // alignment gaps
    }
    let Some(bytes) = p.bytes_at_rva(start) else { return };
    let bytes = &bytes[..size.min(bytes.len())];
    let nonpad = bytes.iter().filter(|&&b| b != 0x00 && b != 0xCC && b != 0x90).count();
    if nonpad < size / 8 {
        return; // mostly padding
    }
    // high-entropy gap => maybe encrypted/obfuscated rather than dead
    let ent = crate::pe_info::shannon_entropy(bytes);
    let note = if ent > 7.0 {
        "high entropy — encrypted/obfuscated data or packed code, not dead code".to_string()
    } else {
        "no discovered function covers this range (dead code, or reached only indirectly)".to_string()
    };
    out.push(DeadRegion {
        start_rva: start,
        end_rva: end,
        size,
        section: sec.name.clone(),
        note,
    });
}

pub fn print_human(r: &DeadCodeReport) {
    println!(
        "executable bytes: {} total, {} covered by discovered functions ({:.1}% uncovered)",
        r.exec_bytes_total, r.covered_bytes, r.uncovered_pct
    );
    if r.regions.is_empty() {
        println!("no significant uncovered code regions");
        return;
    }
    println!("{} uncovered region(s) (>= 24 bytes, not padding):", r.regions.len());
    for g in r.regions.iter().take(50) {
        println!("  {:#010x}-{:#010x}  {:>7} bytes  [{}]  {}", g.start_rva, g.end_rva, g.size, g.section, g.note);
    }
    if r.regions.len() > 50 {
        println!("  ... +{} more (--json for all)", r.regions.len() - 50);
    }
}

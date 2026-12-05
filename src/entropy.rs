//! Sliding-window entropy: finds WHERE the high-entropy runs live, not just a
//! per-section average. Packed/encrypted blobs show up as long high-entropy
//! runs; ordinary code and data sit well below.
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct EntropyRegion {
    /// file offset of the run start
    pub offset: usize,
    pub size: usize,
    /// peak window entropy inside the run
    pub peak: f64,
    /// containing section, if any
    pub section: Option<String>,
}

pub fn hot_regions(p: &Parsed) -> Vec<(String, u64, f64, f64)> {
    let file = p.bytes.len() as u64;
    let mut out: Vec<(String, u64, f64, f64)> = p
        .sections
        .iter()
        .filter(|s| s.raw_size as u64 >= 4096 && s.entropy >= 7.2)
        .filter(|s| {
            let n = s.name.to_ascii_lowercase();
            !n.starts_with(".debug") && !n.starts_with(".zdebug")
        })
        .map(|s| {
            let share = if file > 0 { s.raw_size as f64 / file as f64 * 100.0 } else { 0.0 };
            (s.name.clone(), s.raw_size as u64, s.entropy, share)
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

pub const WINDOW: usize = 256;
pub const STEP: usize = 128;
/// 256 bytes of perfect randomness = 8.0; encrypted/compressed data lands >7.0
pub const HIGH: f64 = 7.0;

/// High-entropy runs in any byte buffer (PE or not), merged across
/// overlapping windows. Runs shorter than one full window are dropped.
/// Sorted by peak desc, capped. Section names are left empty.
pub fn scan_raw(data: &[u8]) -> Vec<EntropyRegion> {
    if data.len() < WINDOW {
        return Vec::new();
    }
    let mut runs: Vec<(usize, usize, f64)> = Vec::new(); // start, end, peak
    let mut cur: Option<(usize, usize, f64)> = None;
    // Sliding histogram: window entropy is updated byte by byte from a c*log2(c) table
    // (about 20x faster than recounting every 256-byte window on big files).
    let mut lut = [0f64; WINDOW + 1];
    for c in 1..=WINDOW {
        lut[c] = c as f64 * (c as f64).log2();
    }
    let n = WINDOW as f64;
    let mut counts = [0u16; 256];
    let mut sum = 0f64; // sum of c*log2(c)
    for &b in &data[..WINDOW] {
        let c = counts[b as usize] as usize;
        sum += lut[c + 1] - lut[c];
        counts[b as usize] += 1;
    }
    let mut i = 0;
    loop {
        let e = (n.log2() - sum / n).max(0.0);
        if e >= HIGH {
            match &mut cur {
                Some((_, end, peak)) => {
                    *end = i + WINDOW;
                    if e > *peak {
                        *peak = e;
                    }
                }
                None => cur = Some((i, i + WINDOW, e)),
            }
        } else if let Some(r) = cur.take() {
            runs.push(r);
        }
        if i + STEP + WINDOW > data.len() {
            break;
        }
        for k in 0..STEP {
            let old = data[i + k] as usize;
            let c = counts[old] as usize;
            sum += lut[c - 1] - lut[c];
            counts[old] -= 1;
            let new = data[i + WINDOW + k] as usize;
            let c = counts[new] as usize;
            sum += lut[c + 1] - lut[c];
            counts[new] += 1;
        }
        i += STEP;
    }
    if let Some(r) = cur.take() {
        runs.push(r);
    }
    let mut out: Vec<EntropyRegion> = runs
        .into_iter()
        .filter(|(s, e, _)| e - s >= WINDOW)
        .map(|(s, e, peak)| EntropyRegion { offset: s, size: e - s, peak, section: None })
        .collect();
    out.sort_by(|a, b| b.peak.partial_cmp(&a.peak).unwrap_or(std::cmp::Ordering::Equal));
    out.truncate(12);
    out
}

/// High-entropy runs in the whole file, with the containing PE section name
/// attached to each region.
pub fn scan(p: &Parsed) -> Vec<EntropyRegion> {
    let sec_of = |off: usize| -> Option<String> {
        p.sections
            .iter()
            .find(|s| (s.raw_offset as u64) <= off as u64 && (off as u64) < s.raw_offset as u64 + s.raw_size as u64)
            .map(|s| s.name.clone())
    };
    scan_raw(&p.bytes)
        .into_iter()
        .map(|mut r| {
            r.section = sec_of(r.offset);
            r
        })
        .collect()
}

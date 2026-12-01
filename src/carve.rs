//! Static embedded-payload carving (the static side of what CAPE calls payload extraction).
//! Finds PE/archive/document headers inside a file, and single-byte-XOR-encoded PEs, and
//! reports offset, size and hashes. Nothing is executed or unpacked by running code.
use crate::hashes::{hex, md5, sha256};
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct Payload {
    pub offset: usize,
    pub size: usize,
    pub kind: String,
    /// "plain", or "xor 0xNN" for single-byte XOR encoded payloads
    pub encoding: String,
    pub size_exact: bool,
    pub md5: String,
    pub sha256: String,
    pub note: String,
}

fn u16le(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn u32le(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}

/// Size of a PE image starting at b[0], or None when the header is not a plausible PE.
pub fn pe_size(b: &[u8]) -> Option<usize> {
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32le(b, 0x3c)?;
    if !(0x40..=0x1000).contains(&pe) || b.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = u16le(b, pe + 6)?;
    let optsz = u16le(b, pe + 20)?;
    if nsec == 0 || nsec > 96 || optsz < 64 {
        return None;
    }
    let sec = pe + 24 + optsz;
    let mut end = u32le(b, pe + 24 + 60)?; // SizeOfHeaders
    for i in 0..nsec {
        let o = sec + i * 40;
        let raw_sz = u32le(b, o + 16)?;
        let raw_off = u32le(b, o + 20)?;
        end = end.max(raw_off.checked_add(raw_sz)?);
    }
    Some(end)
}

fn find_from(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (from..=h.len() - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

fn zip_size(b: &[u8]) -> Option<usize> {
    // End of central directory record, searched from the end of the slice window
    let mut i = b.len().checked_sub(22)?;
    loop {
        if &b[i..i + 4] == b"PK\x05\x06" {
            let clen = u16le(b, i + 20)?;
            return Some(i + 22 + clen);
        }
        if i == 0 || b.len() - i > 70_000 {
            return None;
        }
        i -= 1;
    }
}

fn mk(data: &[u8], offset: usize, size: usize, kind: &str, enc: &str, exact: bool, note: &str) -> Payload {
    let s = &data[..size.min(data.len())];
    Payload { offset, size: s.len(), kind: kind.into(), encoding: enc.into(), size_exact: exact, md5: hex(&md5(s)), sha256: hex(&sha256(s)), note: note.into() }
}

pub fn carve(data: &[u8]) -> Vec<Payload> {
    let mut out: Vec<Payload> = Vec::new();
    let n = data.len();
    let mut i = 0usize;
    while i + 4 <= n {
        let w = &data[i..];
        let mut hit: Option<Payload> = None;
        let mut skip = 1usize;
        if w[0] == b'M' && w[1] == b'Z' {
            if let Some(sz) = pe_size(w) {
                let exact = i + sz <= n;
                if i != 0 {
                    hit = Some(mk(w, i, sz, "PE image", "plain", exact, if exact { "" } else { "truncated: declared size runs past end of file" }));
                    skip = sz.min(n - i).max(2);
                }
            }
        } else if w.starts_with(b"PK\x03\x04") {
            if i != 0 {
                let z = zip_size(w);
                hit = Some(mk(w, i, z.unwrap_or(n - i), "ZIP archive", "plain", z.is_some(), if z.is_some() { "" } else { "no end-of-central-directory found, size is to end of file" }));
                skip = z.unwrap_or(4).max(4);
            }
        } else if w.starts_with(b"\x1f\x8b\x08") && i != 0 {
            hit = Some(mk(w, i, n - i, "gzip stream", "plain", false, "size unknown, shown to end of file"));
        } else if w.starts_with(b"Rar!\x1a\x07") && i != 0 {
            hit = Some(mk(w, i, n - i, "RAR archive", "plain", false, "size unknown"));
        } else if w.starts_with(b"7z\xbc\xaf\x27\x1c") && i != 0 {
            hit = Some(mk(w, i, n - i, "7-Zip archive", "plain", false, "size unknown"));
        } else if w.starts_with(b"MSCF\0\0\0\0") && i != 0 {
            let sz = u32le(w, 8).unwrap_or(0);
            hit = Some(mk(w, i, if sz > 0 && i + sz <= n { sz } else { n - i }, "CAB archive", "plain", sz > 0 && i + sz <= n, ""));
        } else if w.starts_with(b"\x7fELF") && i != 0 && matches!(w.get(4), Some(1) | Some(2)) {
            hit = Some(mk(w, i, n - i, "ELF binary", "plain", false, "size unknown"));
        } else if w.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") && i != 0 {
            hit = Some(mk(w, i, n - i, "OLE2 container (old Office)", "plain", false, "size unknown"));
        } else if w.starts_with(b"%PDF-1.") && i != 0 {
            let e = find_from(w, b"%%EOF", 0).map(|e| e + 5);
            hit = Some(mk(w, i, e.unwrap_or(n - i), "PDF document", "plain", e.is_some(), ""));
        } else if w.starts_with(b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F") && i != 0 {
            hit = Some(mk(w, i, n - i, "Windows shortcut (LNK)", "plain", false, "size unknown"));
        }
        if let Some(h) = hit {
            out.push(h);
        }
        i += skip;
    }
    out.extend(carve_xor(data));
    out.sort_by_key(|p| p.offset);
    out.truncate(200);
    out
}

/// Single-byte XOR encoded PE: look for the encoded DOS-stub text and walk back to "MZ".
fn carve_xor(data: &[u8]) -> Vec<Payload> {
    let mut out = Vec::new();
    if data.len() > 128 << 20 {
        return out;
    }
    let stub = b"This program cannot be run";
    // The text sits at 0x4e in the usual stub; derive the image start from that.
    // One pass over the data instead of 255 full scans: the XOR of two neighbouring bytes does not
    // depend on the key, so most positions are rejected with one comparison.
    let d01 = stub[0] ^ stub[1];
    let d12 = stub[1] ^ stub[2];
    let mut found: Vec<(u8, usize)> = Vec::new();
    if data.len() >= stub.len() {
        for i in 0..=data.len() - stub.len() {
            if data[i] ^ data[i + 1] != d01 || data[i + 1] ^ data[i + 2] != d12 { continue; }
            let k = data[i] ^ stub[0];
            if k == 0 { continue; }
            if stub.iter().enumerate().all(|(j, c)| data[i + j] == c ^ k) {
                found.push((k, i));
            }
        }
    }
    found.sort();
    for (k, pos) in found {
        if pos < 0x4e {
            continue;
        }
        let start = pos - 0x4e;
        let head: Vec<u8> = data[start..(start + 0x1000).min(data.len())].iter().map(|c| c ^ k).collect();
        let Some(sz) = pe_size(&head) else { continue };
        let end = (start + sz).min(data.len());
        let dec: Vec<u8> = data[start..end].iter().map(|c| c ^ k).collect();
        out.push(mk(&dec, start, dec.len(), "PE image", &format!("xor {k:#04x}"), start + sz <= data.len(), "hashes are of the decoded bytes"));
        if out.len() > 20 {
            return out;
        }
    }
    out
}

/// Write each payload's decoded bytes to dir (never runs them). Returns file names.
pub fn extract(data: &[u8], list: &[Payload], dir: &std::path::Path) -> std::io::Result<Vec<String>> {
    std::fs::create_dir_all(dir)?;
    let mut names = Vec::new();
    for p in list {
        let end = (p.offset + p.size).min(data.len());
        let mut bytes = data[p.offset..end].to_vec();
        if let Some(k) = p.encoding.strip_prefix("xor 0x") {
            let k = u8::from_str_radix(k, 16).unwrap_or(0);
            bytes.iter_mut().for_each(|c| *c ^= k);
        }
        // .bin on purpose: never an executable extension
        let name = format!("payload_{:08x}.bin", p.offset);
        std::fs::write(dir.join(&name), bytes)?;
        names.push(name);
    }
    Ok(names)
}

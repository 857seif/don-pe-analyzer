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
        } else if w.starts_with(b"dex\n") && i != 0 && w.get(7) == Some(&0) {
            let sz = u32le(w, 0x20).unwrap_or(0);
            let exact = sz >= 0x70 && i + sz <= n;
            hit = Some(mk(w, i, if exact { sz } else { n - i }, "Android DEX", "plain", exact,
                if exact { "" } else { "declared file_size unusable, shown to end of file" }));
            if exact { skip = sz.max(4); }
        } else if w.starts_with(b"\xca\xfe\xba\xbe") && i != 0 {
            let maj = w.get(6..8).map(|x| u16::from_be_bytes([x[0], x[1]])).unwrap_or(0);
            let cp = w.get(8..10).map(|x| u16::from_be_bytes([x[0], x[1]])).unwrap_or(0);
            if (45..=70).contains(&maj) && cp >= 1 && w.get(4..6) == Some(&[0, 0]) {
                hit = Some(mk(w, i, n - i, "Java class file", "plain", false, "size unknown (constant pool not walked)"));
            }
        }
        if let Some(h) = hit {
            out.push(h);
        }
        i += skip;
    }
    out.extend(carve_xor(data));
    out.extend(carve_b64(data));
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
/// How many payloads extraction will write, and how many bytes in total. Both are stated
/// limits: the report says which one stopped the writing, and every payload stays listed.
pub const MAX_WRITTEN_PAYLOADS: usize = 64;
pub const MAX_WRITTEN_BYTES: u64 = 128 << 20;

pub struct ExtractOutcome {
    pub written: Vec<String>,
    pub bytes_written: u64,
    pub skipped: usize,
    /// which limit stopped the writing, if one did
    pub stopped_by: Option<&'static str>,
}

fn room_for(written: usize, bytes_written: u64, size: usize) -> bool {
    written < MAX_WRITTEN_PAYLOADS && bytes_written + size as u64 <= MAX_WRITTEN_BYTES
}

pub fn extract(data: &[u8], list: &[Payload], dir: &std::path::Path) -> std::io::Result<ExtractOutcome> {
    std::fs::create_dir_all(dir)?;
    let mut out = ExtractOutcome { written: Vec::new(), bytes_written: 0, skipped: 0, stopped_by: None };
    for p in list {
        let end = (p.offset + p.size).min(data.len());
        let size = end.saturating_sub(p.offset);
        if !room_for(out.written.len(), out.bytes_written, size) {
            out.stopped_by = Some(if out.written.len() >= MAX_WRITTEN_PAYLOADS { "payload count cap" } else { "byte cap" });
            break;
        }
        let mut bytes = data[p.offset..end].to_vec();
        if let Some(k) = p.encoding.strip_prefix("xor 0x") {
            let k = u8::from_str_radix(k, 16).unwrap_or(0);
            bytes.iter_mut().for_each(|c| *c ^= k);
        }
        // .bin on purpose: never an executable extension
        let name = format!("payload_{:08x}.bin", p.offset);
        std::fs::write(dir.join(&name), bytes)?;
        out.bytes_written += size as u64;
        out.written.push(name);
    }
    out.skipped = list.len().saturating_sub(out.written.len());
    Ok(out)
}

/// What extraction did, said the same way whether or not a limit stopped it.
pub fn extract_text(found: usize, dir: &str, o: &ExtractOutcome) -> String {
    match o.stopped_by {
        None => format!("wrote {} of {} payload(s) to {dir} as .bin, never executed", o.written.len(), found),
        Some("payload count cap") => format!(
            "wrote {} of {} payload(s) to {dir} as .bin; the {} not written are still listed in the report (limit: {MAX_WRITTEN_PAYLOADS} payloads)",
            o.written.len(), found, o.skipped
        ),
        Some(_) => format!(
            "stopped after {} byte(s) written to {dir}, {} payload(s) not written; they are still listed in the report (limit: {} MB)",
            o.bytes_written, o.skipped, MAX_WRITTEN_BYTES >> 20
        ),
    }
}

fn b64_val(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in s {
        if c == b'=' { break; }
        let v = b64_val(c)?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Base64-wrapped PE: "TVqQ" is base64 for the MZ header's first bytes, so the run
/// around it is decoded and checked for a real PE. Hashes are of the decoded bytes.
fn carve_b64(data: &[u8]) -> Vec<Payload> {
    let mut out = Vec::new();
    if data.len() > 128 << 20 || data.len() < 8 {
        return out;
    }
    let is_b64 = |c: u8| b64_val(c).is_some() || c == b'=';
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if !(data[i] == b'T' && data[i + 1] == b'V') {
            i += 1;
            continue;
        }
        if i > 0 && is_b64(data[i - 1]) {
            i += 2;
            continue;
        }
        let mut start = i;
        while start > 0 && is_b64(data[start - 1]) && i - start < 64 {
            start -= 1;
        }
        let mut end = i + 4;
        while end < data.len() && is_b64(data[end]) && end - start < (64 << 20) {
            end += 1;
        }
        let run = &data[start..end];
        if run.len() >= 32 {
            if let Some(dec) = b64_decode(run) {
                if dec.starts_with(b"MZ") {
                    if let Some(sz) = pe_size(&dec) {
                        let cut = dec.len().min(sz.max(1));
                        out.push(mk(&dec[..cut], start, cut, "PE image", "base64", sz <= dec.len(),
                            "hashes are of the decoded bytes"));
                        i = end;
                        continue;
                    }
                }
            }
        }
        i += 4;
    }
    out.truncate(10);
    out
}

/// The formats the offset scan looks for. The count is printed with an empty
/// result, so the reader knows how many signatures were tried rather than only
/// that nothing matched.
pub const SIGNATURES: &[&str] = &[
    "PE", "ZIP", "gzip", "RAR", "7z", "CAB", "ELF", "OLE2", "PDF", "LNK", "DEX", "Java class",
];

/// The lines the carve command prints, including the empty case: it names how
/// many bytes were read, at which offsets, against how many signatures and with
/// which extra passes, so "nothing found" is a result rather than a gap.
/// The two extra passes, and whether the size cap let them run. One function so the
/// found and empty reports cannot describe the same passes differently.
pub fn passes_for(len: usize) -> String {
    if len > 128 << 20 {
        "a base64 pass and a single-byte XOR pass, both skipped over the 128 MB cap".to_string()
    } else {
        "a base64 pass and a single-byte XOR pass over every byte".to_string()
    }
}

/// The one line that says what the carve run covered, for the branch it is in: what
/// was searched and found nothing, or how many payloads came out of how many bytes.
pub fn coverage(data: &[u8], list: &[Payload]) -> String {
    if list.is_empty() {
        format!(
            "no embedded payloads found: {} byte(s) read, every offset after 0 tried against {} signature(s) ({}), plus {}. The file itself is not counted as its own payload, and nothing was executed.",
            data.len(),
            SIGNATURES.len(),
            SIGNATURES.join(", "),
            passes_for(data.len())
        )
    } else {
        format!("{} embedded payload(s) found in {} byte(s) read, nothing was executed", list.len(), data.len())
    }
}

pub fn report_text(data: &[u8], list: &[Payload]) -> String {
    if list.is_empty() {
        return format!("{}\n", coverage(data, list));
    }
    let mut o = format!("{}\n", coverage(data, list));
    for x in list {
        o.push_str(&format!(
            "  {:#010x} {:>9} bytes  {:<26} {:<10} md5 {}{}\n",
            x.offset,
            x.size,
            x.kind,
            x.encoding,
            x.md5,
            if x.size_exact { "" } else { "  (size approximate)" }
        ));
    }
    o.push_str(&format!(
        "read from {} byte(s); {} signature(s) tried at every offset after 0, plus {}.\n",
        data.len(),
        SIGNATURES.len(),
        passes_for(data.len())
    ));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_carve_says_how_much_was_read_and_how_it_was_searched() {
        let data = vec![0u8; 4096];
        let list = carve(&data);
        assert!(list.is_empty(), "{:?}", list);
        let t = report_text(&data, &list);
        assert!(t.contains("4096 byte(s) read"), "{t}");
        assert!(t.contains(&format!("{} signature(s)", SIGNATURES.len())), "{t}");
        assert!(t.contains("base64 pass"), "{t}");
        assert!(t.contains("nothing was executed"), "{t}");
    }

    #[test]
    fn a_found_payload_is_listed_with_the_bytes_it_was_read_from() {
        let mut data = vec![0u8; 512];
        data.extend_from_slice(b"PK\x03\x04");
        data.extend_from_slice(&[0u8; 64]);
        let list = carve(&data);
        assert!(!list.is_empty(), "the ZIP header at offset 512 was not carved");
        let t = report_text(&data, &list);
        assert!(t.contains("ZIP archive"), "{t}");
        assert!(t.contains(&format!("read from {} byte(s)", data.len())), "{t}");
    }
}

#[cfg(test)]
mod passes_tests {
    use super::*;

    #[test]
    fn the_write_caps_stop_on_the_right_side_of_both_limits() {
        assert!(room_for(MAX_WRITTEN_PAYLOADS - 1, 0, 1), "one below the payload cap still writes");
        assert!(!room_for(MAX_WRITTEN_PAYLOADS, 0, 1), "at the payload cap nothing more is written");
        let room = (MAX_WRITTEN_BYTES - 10) as usize;
        assert!(room_for(0, (MAX_WRITTEN_BYTES - 10), 10), "exactly filling the byte budget still writes");
        assert!(!room_for(0, MAX_WRITTEN_BYTES - 9, 10), "one byte over the budget stops");
        let _ = room;
    }

    #[test]
    fn the_write_line_says_which_limit_stopped_it() {
        let complete = ExtractOutcome { written: vec!["a".into(), "b".into()], bytes_written: 20, skipped: 0, stopped_by: None };
        assert_eq!(extract_text(2, "/tmp/x", &complete), "wrote 2 of 2 payload(s) to /tmp/x as .bin, never executed");
        let by_count = ExtractOutcome { written: vec!["a".into()], bytes_written: 10, skipped: 9, stopped_by: Some("payload count cap") };
        assert_eq!(extract_text(10, "/tmp/x", &by_count), format!("wrote 1 of 10 payload(s) to /tmp/x as .bin; the 9 not written are still listed in the report (limit: {MAX_WRITTEN_PAYLOADS} payloads)"));
        let by_bytes = ExtractOutcome { written: vec!["a".into()], bytes_written: MAX_WRITTEN_BYTES, skipped: 4, stopped_by: Some("byte cap") };
        assert_eq!(extract_text(5, "/tmp/x", &by_bytes), format!("stopped after {} byte(s) written to /tmp/x, 4 payload(s) not written; they are still listed in the report (limit: {} MB)", MAX_WRITTEN_BYTES, MAX_WRITTEN_BYTES >> 20));
    }

    #[test]
    fn the_passes_line_says_when_the_cap_stopped_them() {
        assert_eq!(passes_for(1024), "a base64 pass and a single-byte XOR pass over every byte");
        assert_eq!(passes_for((128 << 20) + 1), "a base64 pass and a single-byte XOR pass, both skipped over the 128 MB cap");
    }
}

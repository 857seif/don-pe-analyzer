//! XOR-encrypted string discovery (#48): tries every single-byte XOR key and
//! reports keys that turn large chunks of the file into printable text that
//! carries an IOC-like anchor (URL, path, command, registry key, credential
//! shape). The anchor requirement is what keeps the scanner honest: random
//! binary decodes to word-shaped junk constantly, but never to "http://...".
//! Single-byte only; multi-byte / RC4 is out of scope (README says so).
use serde::Serialize;

/// Substrings real hidden payloads almost always contain and decoded binary
/// junk essentially never does. Lowercase; matched against lowercased runs.
const ANCHORS: &[&str] = &[
    "http", "www.", ".com", ".net", ".org", ".onion", ".exe", ".dll", ".bat", ".ps1",
    ".sys", "c:\\\\", "cmd", "powershell", "/bin/", "/etc/", "hkey", "software\\\\",
    "kernel32", "ntdll", "user32", "ws2_32", "wininet", "urlmon", "ftp", "mutex",
    "user-agent", "appdata", "system32", "schtasks", "rundll", "regsvr", "wscript",
    "cscript", "mshta", "token", "password", "passwd", "secret", "key=", "begin rsa",
    "begin private", "bitcoin", "wallet",
];

fn has_anchor(run: &[u8]) -> bool {
    let lower: Vec<u8> = run.iter().map(|b| b.to_ascii_lowercase()).collect();
    let s = String::from_utf8_lossy(&lower);
    ANCHORS.iter().any(|a| s.contains(a))
}

#[derive(Serialize)]
pub struct XorHit {
    pub key: String,
    /// number of phrase-like runs the key produces
    pub runs: usize,
    /// total bytes of phrase-like decoded text
    pub total_bytes: usize,
    /// longest decoded string found with this key
    pub sample: String,
    /// file offset of the sample (encoded bytes)
    pub sample_offset: usize,
}

fn is_text(b: u8) -> bool {
    // quotes excluded: decoded NUL padding often lands on ' or " and would
    // otherwise glue every hidden string into one giant diluted run
    (0x20..0x7f).contains(&b) && b != b'\'' && b != b'"' || b == b'\t'
}

/// A run counts as phrase-like text: mostly letters with a plausible vowel
/// ratio, lowercase present, and no characters real strings almost never have.
/// (Single-byte XOR of binary junk produces symbol soup with broken vowel
/// ratios; real decoded strings look like language/paths/URLs.)
fn phrase_like(run: &[u8]) -> bool {
    if run.len() < 10 {
        return false;
    }
    let mut letters = 0u32;
    let mut vowels = 0u32;
    let mut lower = 0u32;
    for &b in run {
        if b.is_ascii_alphabetic() {
            letters += 1;
            if matches!(b | 0x20, b'a' | b'e' | b'i' | b'o' | b'u') {
                vowels += 1;
            }
            if b.is_ascii_lowercase() {
                lower += 1;
            }
        } else if matches!(b, b'`' | b'~' | b'^' | b'[' | b']' | b'{' | b'}' | b'|' | b'<') {
            return false;
        }
    }
    if lower < 2 || letters == 0 || (letters as usize) * 100 < run.len() * 50 {
        return false;
    }
    if (lower as usize) * 10 < letters as usize * 3 {
        return false; // uppercase-heavy soup, not language
    }
    let vr = vowels as f64 / letters as f64;
    (0.20..=0.65).contains(&vr)
}

/// Scan `data` (already XORed with `key`) and count phrase-like runs.
fn score(decoded: &[u8], key: u8) -> Option<XorHit> {
    let mut runs = 0usize;
    let mut total = 0usize;
    let mut best: (usize, usize) = (0, 0); // (len, off)
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    let mut flush = |cur_start: usize, cur_len: usize, runs: &mut usize, best: &mut (usize, usize)| {
        if cur_len >= 10 && phrase_like(&decoded[cur_start..cur_start + cur_len]) && has_anchor(&decoded[cur_start..cur_start + cur_len]) {
            *runs += 1;
            total += cur_len;
            if cur_len > best.0 {
                *best = (cur_len, cur_start);
            }
        }
    };
    for (i, &b) in decoded.iter().enumerate() {
        if is_text(b) {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
        } else {
            flush(cur_start, cur_len, &mut runs, &mut best);
            cur_len = 0;
        }
    }
    flush(cur_start, cur_len, &mut runs, &mut best);
    if runs == 0 {
        return None;
    }
    let raw: Vec<u8> = decoded[best.1..best.1 + best.0.min(80)].to_vec();
    let sample = String::from_utf8_lossy(&raw).to_string();
    let _ = key;
    Some(XorHit {
        key: String::new(),
        runs,
        total_bytes: total,
        sample,
        sample_offset: best.1,
    })
}

/// Find single-byte XOR keys that reveal phrase-like text that was NOT
/// readable before decoding (that is what "encrypted" means: a key that merely
/// case-flips existing ASCII strings reveals nothing).
pub fn scan(data: &[u8], baseline_runs: usize) -> Vec<XorHit> {
    let _ = baseline_runs;
    // Large files: the hidden-string search looks at the first 16 MB only (keeps big overlays from taking minutes).
    let data = &data[..data.len().min(16 << 20)];
    // coverage map: where does the RAW file already have printable strings?
    // a decoded run only counts where the raw file has no text (otherwise the
    // key merely case-flips bytes that were already visible).
    let mut covered = vec![false; data.len()];
    {
        let mut i = 0;
        while i < data.len() {
            if is_text(data[i]) {
                let start = i;
                while i < data.len() && is_text(data[i]) {
                    i += 1;
                }
                if i - start >= 10 && phrase_like(&data[start..i]) {
                    for c in &mut covered[start..i] {
                        *c = true;
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    // keys are independent: spread them over the available cores (each thread owns one buffer)
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 8);
    let covered = &covered;
    let mut hits: Vec<XorHit> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                sc.spawn(move || {
                    let mut local = Vec::new();
                    let mut buf = vec![0u8; data.len()];
                    for key in (1u16..=255).filter(|k| (*k as usize) % workers == w) {
                        let k = key as u8;
                        for (d, &b) in buf.iter_mut().zip(data.iter()) {
                            *d = b ^ k;
                        }
                        if let Some(mut h) = score_hidden(covered, &buf, k) {
                            // one long hidden string or many short ones; scattered junk stays small
                            if h.total_bytes >= 120 {
                                h.key = format!("{k:#04x}");
                                local.push(h);
                            }
                        }
                    }
                    local
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    hits.sort_by(|a, b| a.key.cmp(&b.key)); // deterministic order before the stable rank sort
    hits.sort_by_key(|h| std::cmp::Reverse(h.runs));
    hits.truncate(10);
    hits
}

/// Like `score`, but a run only counts if the ORIGINAL bytes were mostly
/// non-printable (hidden) and the decoded text has no dominant character.
fn score_hidden(covered: &[bool], decoded: &[u8], key: u8) -> Option<XorHit> {
    let _ = key;
    let mut runs = 0usize;
    let mut total = 0usize;
    let mut best: (usize, usize) = (0, 0);
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    let mut consider = |start: usize, len: usize, runs: &mut usize, best: &mut (usize, usize)| {
        if len < 10 {
            return;
        }
        let run = &decoded[start..start + len];
        if !phrase_like(run) || !has_anchor(run) {
            return;
        }
        // was it hidden? the raw file must not already have text here
        let already = covered[start..start + len].iter().filter(|&&c| c).count();
        if already * 4 >= len {
            return;
        }
        // no dominant character (kills "AAAA...", "9999...")
        let mut freq = [0u32; 128];
        for &b in run {
            freq[(b & 0x7f) as usize] += 1;
        }
        if (*freq.iter().max().unwrap() as usize) * 5 >= len * 2 {
            return;
        }
        // no 3+ consecutive identical letters (structured binary junk decodes
        // to "zzzAPPPAmmm" patterns; real text almost never repeats letters)
        let mut last = 0u8;
        let mut rep = 0u32;
        for &b in run {
            if b == last && b.is_ascii_alphabetic() {
                rep += 1;
                if rep >= 2 {
                    return;
                }
            } else {
                rep = 0;
            }
            last = b;
        }
        // periodicity: structured binary decodes to repeating short patterns
        // ("im=a@CG8im=a@CG8..."); real text never self-repeats at 60%+
        let n = run.len();
        let mut periodic = false;
        for p in 2..=16usize.min(n / 2) {
            let m = (p..n).filter(|&i| run[i] == run[i - p]).count();
            if m * 5 >= (n - p) * 3 {
                periodic = true;
                break;
            }
        }
        if periodic {
            return;
        }
        // consonant-cluster + case-flip combo: random junk shows both a long
        // consonant run and constant upper/lower flipping; real words have at
        // most one ("schtasks" clusters but stays lowercase, "GetProcAddress"
        // flips case but never clusters)
        let mut cons = 0u32;
        let mut max_cons = 0u32;
        let mut letters = 0u32;
        let mut flips = 0u32;
        let mut prev_lower = false;
        for &b in run {
            if b.is_ascii_alphabetic() {
                let lower = b.is_ascii_lowercase();
                if letters > 0 && lower != prev_lower {
                    flips += 1;
                }
                prev_lower = lower;
                letters += 1;
                if !matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u') {
                    cons += 1;
                    max_cons = max_cons.max(cons);
                } else {
                    cons = 0;
                }
            } else {
                cons = 0;
            }
        }
        if max_cons >= 5 && letters >= 6 && flips * 20 >= (letters - 1) * 7 {
            return;
        }
        // must carry structure: real strings are sentences, paths, URLs, keys
        let distinct = freq.iter().filter(|&&c| c > 0).count();
        if distinct < 10 {
            return;
        }
        if !run.iter().any(|&b| matches!(b, b' ' | b'/' | b'\\' | b'.' | b'@' | b'=')) {
            return;
        }
        *runs += 1;
        total += len;
        if len > best.0 {
            *best = (len, start);
        }
    };
    for (i, &b) in decoded.iter().enumerate() {
        if is_text(b) {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
        } else {
            consider(cur_start, cur_len, &mut runs, &mut best);
            cur_len = 0;
        }
    }
    consider(cur_start, cur_len, &mut runs, &mut best);
    if runs == 0 {
        return None;
    }
    let raw: Vec<u8> = decoded[best.1..best.1 + best.0.min(80)].to_vec();
    Some(XorHit {
        key: String::new(),
        runs,
        total_bytes: total,
        sample: String::from_utf8_lossy(&raw).to_string(),
        sample_offset: best.1,
    })
}

/// Baseline printable-run count of the undecoded file.
pub fn baseline(data: &[u8]) -> usize {
    let zero = score(data, 0).map(|h| h.runs).unwrap_or(0);
    zero
}

pub fn print_human(hits: &[XorHit]) {
    if hits.is_empty() {
        println!("no single-byte-XOR encrypted string regions found");
        return;
    }
    println!("possible single-byte-XOR encoded IOCs (key -> decoded runs):");
    for h in hits {
        println!("  key {}: {} runs / {} bytes, longest @ {:#x}", h.key, h.runs, h.total_bytes, h.sample_offset);
        println!("      \"{}\"", h.sample);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_xor_key() {
        // the scanner is statistical: it flags keys that reveal MANY strings,
        // so the test hides a dozen of them
        let secrets: &[&[u8]] = &[b"ThisIsAHiddenString/one", b"http://evil-c2.example/beacon", b"secret-config-key-1234", b"Software\\Bad\\Persist", b"another-hidden-mutex-name", b"C:\\hidden\\payload.exe", b"user-agent: EvilBot/1.0", b"password=hunter2!!!!", b"token=abcdef1234567890", b"cmd.exe /c whoami /all", b"regsvr32 /s evil.dll!!", b"schtasks /create /tn x"];
        let mut data = vec![7u8; 64];
        for s in secrets {
            data.extend(s.iter().map(|b| b ^ 0x42));
            data.push(0x42 ^ b'\0');
        }
        data.extend(vec![7u8; 64]);
        let hits = scan(&data, 0);
        assert!(!hits.is_empty());
        assert!(hits.iter().any(|h| h.key == "0x42"));
        assert!(hits[0].total_bytes >= 100);
    }
}

//! Automatic decoding of an unknown payload.
//!
//! Given the bytes of a file (or one region of it), try the schemes that malware
//! actually uses, in the order that pays off, and keep going while a layer keeps
//! producing something better: compression first (a crypter usually compresses
//! before it encrypts), then the simple ciphers, then the structured ones.
//!
//! Every attempt is bounded: a size cap per region, a layer cap, and a wall
//! clock budget for the whole run. Nothing is executed - this is arithmetic on
//! bytes plus the same static readers Don already has.
//!
//! What is reported is what actually worked: the method, the key, the layer
//! count, and the recovered artifact (a PE, a readable text blob, an archive).

use std::io::Cursor;
use std::time::{Duration, Instant};

/// How many decode layers to peel at most.
const MAX_LAYERS: usize = 4;
/// Never decode a region larger than this (the rest is ignored, not hung on).
const MAX_REGION: usize = 64 * 1024 * 1024;
/// Total wall-clock budget for one file.
const BUDGET: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct Layer {
    pub method: String,
    pub key: String,
    pub offset: usize,
    pub in_len: usize,
    pub out_len: usize,
    pub score: u32,
}

#[derive(Debug, Clone)]
pub struct Artifact {
    pub kind: &'static str,
    pub size: usize,
    pub sha_hint: String,
    pub indicators: Vec<String>,
    pub strings: Vec<String>,
    pub inner_pe: Option<Box<Artifact>>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub layers: Vec<Layer>,
    pub artifact: Option<Artifact>,
    pub region: String,
    pub gave_up: Option<String>,
    /// the decoded bytes, so a caller can write them out
    pub decoded: Option<Vec<u8>>,
}

/// The bytes the last layer produced, for `--out`.
pub fn last_bytes(r: &Report) -> Option<Vec<u8>> {
    r.decoded.clone()
}

fn shannon(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f64;
    -counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

fn printable_ratio(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let n = b.iter().filter(|c| (0x20..=0x7e).contains(*c) || **c == b'\n' || **c == b'\r' || **c == b'\t').count();
    n as f64 / b.len() as f64
}

fn looks_like_pe(b: &[u8]) -> bool {
    pe_offset(b).is_some()
}

/// Offset of a PE image inside the first bytes (0 for a plain file, 4 or 8 when a
/// length prefix sits in front of it).
fn pe_offset(b: &[u8]) -> Option<usize> {
    for off in 0..64.min(b.len().saturating_sub(0x100)) {
        if &b[off..off + 2] == b"MZ" && crate::carve::pe_size(&b[off..]).is_some() {
            return Some(off);
        }
    }
    None
}

/// Offset of a compression magic in the first bytes.
/// True when the buffer starts exactly where a payload should: a PE, or a
/// compression stream at offset 0. Two attempts can score the same while one of
/// them has a block of garbage in front, so this breaks the tie.
fn starts_clean(b: &[u8]) -> bool {
    if b.len() < 8 {
        return false;
    }
    // pe_offset() also finds a PE that starts a few bytes in; here it has to be
    // at 0, or a decode that began one block early would count as clean.
    if pe_offset(b) == Some(0) {
        return true;
    }
    // Exact signatures only: stream_offset() looks for these anywhere in the
    // buffer, so using it here called a block of ciphertext a clean start.
    const MAGIC: [&[u8]; 8] = [
        &[0x78, 0x9c],
        &[0x78, 0x01],
        &[0x78, 0xda],
        &[0x1f, 0x8b],
        b"BZh",
        b"PK\x03\x04",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!",
    ];
    MAGIC.iter().any(|m| b.starts_with(m))
}

/// A section can be mostly stub data with the payload in one dense block, so
/// look for any high-entropy 1 KiB window instead of judging the whole section.
fn has_dense_window(b: &[u8]) -> bool {
    if b.len() < 1024 {
        return shannon(b) > 6.0;
    }
    let mut off = 0usize;
    while off + 1024 <= b.len() {
        if shannon(&b[off..off + 1024]) > 7.2 {
            return true;
        }
        off += 1024;
    }
    false
}

fn stream_offset(b: &[u8]) -> Option<(usize, &'static str)> {
    for off in 0..64.min(b.len().saturating_sub(4)) {
        let w = &b[off..];
        if w[0] == 0x78 && matches!(w[1], 0x01 | 0x5e | 0x9c | 0xda) {
            return Some((off, "zlib"));
        }
        if w[0] == 0x1f && w[1] == 0x8b {
            return Some((off, "gzip"));
        }
        if w.starts_with(b"7z\xbc\xaf") || w.starts_with(b"PK\x03\x04") {
            return Some((off, "archive"));
        }
    }
    None
}

fn text_score(b: &[u8]) -> u32 {
    let r = printable_ratio(b);
    if r < 0.85 || b.len() < 32 {
        return 0;
    }
    let mut s = 30;
    let low: Vec<u8> = b.iter().take(65536).map(|c| c.to_ascii_lowercase()).collect();
    let hay = String::from_utf8_lossy(&low);
    for (needle, pts) in [
        ("http://", 25),
        ("https://", 25),
        ("\\software\\", 12),
        ("cmd.exe", 10),
        ("powershell", 10),
        (".exe", 6),
        (".dll", 4),
        ("mutex", 6),
        ("mozilla/", 6),
    ] {
        if hay.contains(needle) {
            s += pts;
        }
    }
    s
}

/// How good a decode result looks. Higher is better; 40 is the bar to keep it.
fn score(b: &[u8]) -> u32 {
    if b.len() < 24 {
        return 0;
    }
    if pe_offset(b).is_some() {
        return 120;
    }
    if let Some((off, kind)) = stream_offset(b) {
        // Only count it if the stream really decompresses: random bytes hit 0x78
        // 0x9c often enough to matter.
        let w = &b[off..];
        let ok = match kind {
            "zlib" => inflate_zlib(w).is_some(),
            "gzip" => inflate_gzip(w).is_some(),
            _ => true,
        };
        if ok {
            return 50;
        }
    }
    text_score(b)
}

fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut n = 0usize;
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        n += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    if n >= 8 && out.len() >= 16 { Some(out) } else { None }
}

fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.len() < 32 || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let mut i = 0;
    while i < clean.len() {
        let hi = (clean[i] as char).to_digit(16)?;
        let lo = (clean[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

fn inflate_zlib(b: &[u8]) -> Option<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec_zlib(b).ok().filter(|d| d.len() >= 24)
}

fn inflate_raw(b: &[u8]) -> Option<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec(b).ok().filter(|d| d.len() >= 24)
}

fn inflate_gzip(b: &[u8]) -> Option<Vec<u8>> {
    // gzip = 10-byte header (+ optional fields) then a raw deflate stream
    if b.len() < 18 || &b[0..2] != [0x1f, 0x8b] {
        return None;
    }
    let flg = b[3];
    let mut off = 10usize;
    if flg & 0x04 != 0 {
        if b.len() < off + 2 {
            return None;
        }
        let xlen = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        off += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        while off < b.len() && b[off] != 0 {
            off += 1;
        }
        off += 1;
    }
    if flg & 0x10 != 0 {
        while off < b.len() && b[off] != 0 {
            off += 1;
        }
        off += 1;
    }
    if flg & 0x02 != 0 {
        off += 2;
    }
    inflate_raw(b.get(off..)?)
}

fn unlzma(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = Cursor::new(b);
    lzma_rs::lzma_decompress(&mut cur, &mut out).ok()?;
    if out.len() >= 24 { Some(out) } else { None }
}


fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return Vec::new();
    }
    let mut s: [u8; 256] = [0; 256];
    for (i, v) in s.iter_mut().enumerate() {
        *v = i as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut out = Vec::with_capacity(data.len());
    for &c in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(c ^ k);
    }
    out
}

/// Guess a repeating XOR key of `len` bytes by assuming one plaintext byte value
/// dominates each position (0x00 for a PE payload, 0x20 for text).
fn guess_repeat_key(b: &[u8], len: usize, assume: u8) -> Vec<u8> {
    let mut key = vec![0u8; len];
    for (i, slot) in key.iter_mut().enumerate() {
        let mut counts = [0usize; 256];
        let mut k = i;
        while k < b.len() {
            counts[b[k] as usize] += 1;
            k += len;
        }
        let best = (0..256).max_by_key(|&v| counts[v]).unwrap_or(0);
        *slot = (best as u8) ^ assume;
    }
    key
}

/// Key candidates taken from the file itself: strings are where a hand-written
/// crypter usually keeps its key, and short ASCII runs are cheap to try.
fn raw_key_windows(b: &[u8], out: &mut Vec<Vec<u8>>) {
    // A hand-written crypter keeps its key as bytes near the stub: try windows of
    // the usual key lengths over the start of the file. The AES/RC4 lengths come
    // first and get the most windows, because those ciphers need an exact key.
    for len in [16usize, 24, 32, 8, 12, 5, 4, 6, 10, 20] {
        let step = 4usize;
        let mut off = 0usize;
        let mut added = 0usize;
        let cap = if len == 16 || len == 32 { 1024 } else { 256 };
        while off + len <= b.len() && off < 8192 && added < cap {
            out.push(b[off..off + len].to_vec());
            added += 1;
            off += step;
        }
    }
}

fn key_candidates(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    let mut push = |r: &mut Vec<u8>, out: &mut Vec<Vec<u8>>| {
        if (4..=32).contains(&r.len()) && out.len() < 96 {
            out.push(r.clone());
        }
        r.clear();
    };
    for &c in b.iter().take(1 << 20) {
        if (0x20..=0x7e).contains(&c) {
            run.push(c);
            if run.len() > 32 {
                run.remove(0);
            }
        } else {
            push(&mut run, &mut out);
        }
    }
    push(&mut run, &mut out);
    // A stub can keep its key anywhere in the image, not just near the start, so
    // add raw windows over the whole file for the two common repeating-XOR key
    // lengths. They are only cheap to try against a compressed stream, so they go
    // last and the pair attempt is the one that uses them.
    for len in [8usize, 16] {
        // The key can start at any byte in the image, so step by one; on a big
        // file step further so the list stays a sane size.
        let step = (b.len() / 4000).max(1);
        let mut off = 0usize;
        let mut added = 0usize;
        while off + len <= b.len() && added < 4000 {
            out.push(b[off..off + len].to_vec());
            added += 1;
            off += step;
        }
    }
    for w in ["password", "secret", "key", "malware", "crypt", "reddit", "test123", "hunter2", "infected", "payload"] {
        out.push(w.as_bytes().to_vec());
    }
    raw_key_windows(b, &mut out);
    out
}


/// Known-plaintext key search for a repeating-key XOR.
///
/// If the plaintext is a PE or a compressed stream we know its first bytes
/// ("MZ", or the zlib header), so the first key bytes fall out directly and the
/// rest can be checked against the decoded result. This is what makes a
/// repeating key over compressed data recoverable at all.
fn kpa_repeat_xor(b: &[u8], prefix: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if b.len() < 32 || prefix.is_empty() {
        return None;
    }
    for len in prefix.len()..=32.min(b.len() / 4) {
        // key bytes we can derive: as many as the known prefix covers
        let mut key = vec![0u8; len];
        for i in 0..len {
            key[i] = b[i] ^ prefix[i % prefix.len()];
        }
        let out: Vec<u8> = b.iter().enumerate().map(|(i, c)| c ^ key[i % len]).collect();
        if score(&out) >= 45 {
            return Some((key, out));
        }
    }
    None
}


// ---- symmetric ciphers: AES (ECB / CBC / CTR) and ChaCha20 -------------------

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};

fn aes_ecb_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let n = data.len() / 16 * 16;
    if n < 32 {
        return Vec::new();
    }
    let mut out = data[..n].to_vec();
    match key.len() {
        16 => {
            let c = aes::Aes128::new_from_slice(key).unwrap();
            for ch in out.chunks_mut(16) {
                c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(ch));
            }
        }
        24 => {
            let c = aes::Aes192::new_from_slice(key).unwrap();
            for ch in out.chunks_mut(16) {
                c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(ch));
            }
        }
        32 => {
            let c = aes::Aes256::new_from_slice(key).unwrap();
            for ch in out.chunks_mut(16) {
                c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(ch));
            }
        }
        _ => return Vec::new(),
    }
    out
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let n = data.len() / 16 * 16;
    if n < 32 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut prev = *iv;
    for ch in data[..n].chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(ch);
        let saved = block;
        match key.len() {
            16 => {
                let c = aes::Aes128::new_from_slice(key).unwrap();
                c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block));
            }
            24 => {
                let c = aes::Aes192::new_from_slice(key).unwrap();
                c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block));
            }
            32 => {
                let c = aes::Aes256::new_from_slice(key).unwrap();
                c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block));
            }
            _ => return Vec::new(),
        }
        for i in 0..16 {
            out.push(block[i] ^ prev[i]);
        }
        prev = saved;
    }
    out
}

fn aes_ctr_crypt(key: &[u8], counter: &[u8; 16], data: &[u8]) -> Vec<u8> {
    if data.len() < 16 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = *counter;
    for ch in data.chunks(16) {
        let mut ks = aes::cipher::generic_array::GenericArray::clone_from_slice(&ctr);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key).unwrap().encrypt_block(&mut ks),
            24 => aes::Aes192::new_from_slice(key).unwrap().encrypt_block(&mut ks),
            32 => aes::Aes256::new_from_slice(key).unwrap().encrypt_block(&mut ks),
            _ => return Vec::new(),
        }
        for (i, b) in ch.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        for i in (0..16).rev() {
            ctr[i] = ctr[i].wrapping_add(1);
            if ctr[i] != 0 {
                break;
            }
        }
    }
    out
}

fn chacha20_crypt(key: &[u8], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    if data.len() < 32 {
        return Vec::new();
    }
    let mut out = data.to_vec();
    let mut cipher = match chacha20::ChaCha20::new_from_slices(key, nonce) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    cipher.apply_keystream(&mut out);
    out
}

/// TEA and XTEA decrypt a buffer as a chain of 8-byte blocks (64-bit halves),
/// so the plaintext length has to be a multiple of 8. Both take a 16-byte key.
fn tea_decrypt(data: &[u8], key: &[u8], xtea: bool) -> Vec<u8> {
    const DELTA: u32 = 0x9E37_79B9;
    if data.len() < 8 || key.len() < 16 {
        return Vec::new();
    }
    let n = data.len() / 8 * 8;
    let mut k = [0u32; 4];
    for i in 0..4 {
        k[i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    let mut out = Vec::with_capacity(n);
    for chunk in data[..n].chunks_exact(8) {
        let mut v0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let mut v1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let mut sum = DELTA.wrapping_mul(32);
        if xtea {
            for _ in 0..32 {
                let m = ((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0) ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]);
                v1 = v1.wrapping_sub(m);
                sum = sum.wrapping_sub(DELTA);
                let m = ((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1) ^ sum.wrapping_add(k[(sum & 3) as usize]);
                v0 = v0.wrapping_sub(m);
            }
        } else {
            for _ in 0..32 {
                let m = ((v0 << 4).wrapping_add(k[2])) ^ v0.wrapping_add(sum) ^ ((v0 >> 5).wrapping_add(k[3]));
                v1 = v1.wrapping_sub(m);
                let m = ((v1 << 4).wrapping_add(k[0])) ^ v1.wrapping_add(sum) ^ ((v1 >> 5).wrapping_add(k[1]));
                v0 = v0.wrapping_sub(m);
                sum = sum.wrapping_sub(DELTA);
            }
        }
        out.extend_from_slice(&v0.to_le_bytes());
        out.extend_from_slice(&v1.to_le_bytes());
    }
    out
}

/// XXTEA works on the whole buffer as 32-bit words and keeps the real plaintext
/// length in the last word, which is why it can encrypt arbitrary lengths.
fn xxtea_decrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    const DELTA: u32 = 0x9E37_79B9;
    let n = data.len() / 4;
    if n < 2 || key.len() < 16 {
        return Vec::new();
    }
    let mut v: Vec<u32> = data[..n * 4]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let mut k = [0u32; 4];
    for i in 0..4 {
        k[i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    let rounds = 6 + 52 / (n as u32);
    let mut sum = DELTA.wrapping_mul(rounds);
    let mut y = v[0];
    loop {
        let e = (sum >> 2) & 3;
        for p in (0..n).rev() {
            let z = v[if p == 0 { n - 1 } else { p - 1 }];
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ (sum ^ y).wrapping_add(k[(p & 3) ^ e as usize] ^ z);
            v[p] = v[p].wrapping_sub(mx);
            y = v[p];
        }
        sum = sum.wrapping_sub(DELTA);
        if sum == 0 {
            break;
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(n * 4);
    for w in &v {
        out.extend_from_slice(&w.to_le_bytes());
    }
    // The plaintext length travels in the last word; trust it only if it fits.
    let stored = v[n - 1] as usize;
    if stored >= 16 && stored <= out.len() {
        out.truncate(stored);
    }
    out
}

/// AES and ChaCha attempts over one region. Keys and IVs come from the file.
fn cipher_attempts(b: &[u8], keys: &[Vec<u8>], deadline: Instant, v: &mut Vec<Attempt>, iv_hint: Option<[u8; 16]>) {
    let mut push = |method: String, key: String, out: Vec<u8>| {
        if out.len() < 32 || out == b {
            return;
        }
        let s = score(&out);
        if s >= 45 {
            v.push(Attempt { method, key, out, score: s });
        }
    };
    let zero16 = [0u8; 16];
    // IV candidates: zeros, and the 16 bytes that sit just before the region are
    // not available here, so the caller passes them in the key list instead.
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    // XXTEA keeps the plaintext length in the last word, so trailing zero padding
    // from the section has to come off first or every block is misaligned.
    let trimmed: &[u8] = {
        let mut e = b.len();
        while e > 0 && b[e - 1] == 0 {
            e -= 1;
        }
        &b[..e]
    };
    // TEA/XTEA/XXTEA are cheap per key but there are a lot of keys; cap them so
    // the shared deadline still leaves room for AES.
    let mut tea_budget = 400usize;
    for k in keys {
        if Instant::now() > deadline {
            return;
        }
        let mut kl = k.len();
        if !(kl == 16 || kl == 24 || kl == 32) {
            // pad or trim to the nearest AES key size, both ways are cheap
            if k.len() >= 16 && k.len() < 24 {
                kl = 16;
            } else if k.len() >= 24 && k.len() < 32 {
                kl = 24;
            } else if k.len() >= 32 {
                kl = 32;
            } else {
                continue;
            }
        }
        let key = &k[..kl];
        if !seen.insert(key.to_vec()) {
            continue;
        }
        let label: String = key.iter().map(|x| format!("{x:02x}")).collect();
        push(format!("aes-{}-ecb", kl * 8), label.clone(), aes_ecb_decrypt(key, b));
        push(format!("aes-{}-cbc iv=0", kl * 8), label.clone(), aes_cbc_decrypt(key, &zero16, b));
        // A crypter usually stores the IV right in front of the ciphertext, so the
        // caller passes those 16 bytes in when the region starts after them.
        if let Some(iv) = iv_hint {
            push(format!("aes-{}-cbc iv=16 bytes before the payload", kl * 8), label.clone(), aes_cbc_decrypt(key, &iv, b));
        }
        push(format!("aes-{}-ctr counter=0", kl * 8), label.clone(), aes_ctr_crypt(key, &zero16, b));
        // the counter often starts at 1
        let mut one = [0u8; 16];
        one[15] = 1;
        push(format!("aes-{}-ctr counter=1", kl * 8), label.clone(), aes_ctr_crypt(key, &one, b));
        if kl == 16 && tea_budget > 0 {
            tea_budget -= 1;
            push("tea ecb".into(), label.clone(), tea_decrypt(b, key, false));
            push("xtea ecb".into(), label.clone(), tea_decrypt(b, key, true));
            push("xxtea".into(), label.clone(), xxtea_decrypt(trimmed, key));
        }
        if kl == 32 {
            let mut n = [0u8; 12];
            n.copy_from_slice(&key[..12]);
            push("chacha20 (nonce from key)".into(), String::new(), chacha20_crypt(key, &n, b));
            push("chacha20 (zero nonce)".into(), String::new(), chacha20_crypt(key, &[0u8; 12], b));
        }
    }
}

/// One decode attempt.
struct Attempt {
    method: String,
    key: String,
    out: Vec<u8>,
    score: u32,
}

fn try_all(b: &[u8], keys: &[Vec<u8>], deep: bool, deadline: Instant, iv_hint: Option<[u8; 16]>) -> Vec<Attempt> {
    let mut v: Vec<Attempt> = Vec::new();
    let original = b.to_vec();
    let mut push = |method: String, key: String, out: Option<Vec<u8>>, v: &mut Vec<Attempt>| {
        if let Some(o) = out {
            // A "decode" that returns the input unchanged is not a decode: it is
            // the same file being recognised as itself.
            if o == original {
                return;
            }
            let s = score(&o);
            if s > 0 {
                v.push(Attempt { method, key, out: o, score: s });
            }
        }
    };
    // 1. compression, including the wrappers around it, and a stream that sits
    // behind a small header (a length prefix is very common)
    if let Some((off, kind)) = stream_offset(b) {
        if off > 0 {
            let w = &b[off..];
            match kind {
                "zlib" => push(format!("zlib (at offset {off})"), String::new(), inflate_zlib(w), &mut v),
                "gzip" => push(format!("gzip (at offset {off})"), String::new(), inflate_gzip(w), &mut v),
                _ => {}
            }
        }
    }
    if let Some(off) = pe_offset(b) {
        if off > 0 {
            push(format!("pe image (at offset {off})"), String::new(), Some(b[off..].to_vec()), &mut v);
        }
    }
    push("zlib".into(), String::new(), inflate_zlib(b), &mut v);
    push("gzip".into(), String::new(), inflate_gzip(b), &mut v);
    push("deflate".into(), String::new(), inflate_raw(b), &mut v);
    push("lzma".into(), String::new(), unlzma(b), &mut v);
    if let Some(d) = b64_decode(b) {
        push("base64".into(), String::new(), Some(d.clone()), &mut v);
        push("base64+zlib".into(), String::new(), inflate_zlib(&d), &mut v);
        push("base64+deflate".into(), String::new(), inflate_raw(&d), &mut v);
    }
    if let Some(d) = hex_decode(b) {
        push("hex".into(), String::new(), Some(d.clone()), &mut v);
        push("hex+zlib".into(), String::new(), inflate_zlib(&d), &mut v);
    }
    // 2. repeating-key XOR: key length search, two plaintext assumptions
    let max_len = 32.min(b.len() / 4).max(2);
    for len in 2..=max_len {
        if Instant::now() > deadline {
            break;
        }
        for assume in [0x00u8, 0x20u8] {
            let k = guess_repeat_key(b, len, assume);
            if k.iter().all(|x| *x == 0) {
                continue; // an all-zero key is the identity, not a decode
            }
            let out: Vec<u8> = b.iter().enumerate().map(|(i, c)| c ^ k[i % len]).collect();
            let s = score(&out);
            if s > 0 {
                let hex: String = k.iter().map(|x| format!("{x:02x}")).collect();
                v.push(Attempt { method: format!("xor (repeating key, {len} bytes)"), key: hex, out, score: s });
            }
        }
    }
    // 2b. known-plaintext repeating-key XOR: assume the payload starts like a PE
    // or a zlib/gzip stream, which hands us the key bytes directly.
    for prefix in [b"MZ".as_slice(), &[0x78u8, 0x9c], &[0x78u8, 0xda], &[0x78u8, 0x01], &[0x1fu8, 0x8b]] {
        if let Some((key, out)) = kpa_repeat_xor(b, prefix) {
            if key.iter().all(|x| *x == 0) {
                continue; // an all-zero key is the identity, not a decode
            }
            let hex: String = key.iter().map(|v| format!("{v:02x}")).collect();
            let all_same = key.windows(2).all(|w| w[0] == w[1]);
            let sc = score(&out);
            v.push(Attempt {
                method: if all_same { format!("xor (single byte, known-plaintext) 0x{:02x}", key[0]) } else { format!("xor (repeating key {} bytes, known-plaintext)", key.len()) },
                key: if all_same { String::new() } else { hex },
                out,
                score: sc,
            });
        }
    }
    // 2c. Repeating-key XOR with a key the stub carries, straight onto a
    // compressed stream. A crypter does this in two passes, and neither pass
    // alone gives readable output, so the pair has to be tried together.
    for key in keys
        .iter()
        .filter(|k| (2..=32).contains(&k.len()) && !k.iter().all(|x| *x == 0))
        .take(9000)
    {
        if Instant::now() > deadline {
            break;
        }
        let x: Vec<u8> = b.iter().enumerate().map(|(i, c)| c ^ key[i % key.len()]).collect();
        let hex: String = key.iter().map(|v| format!("{v:02x}")).collect();
        for inf in [inflate_zlib(&x), inflate_raw(&x), inflate_gzip(&x)].into_iter().flatten() {
            let sc = score(&inf);
            if sc >= 45 {
                v.push(Attempt { method: format!("xor (repeating key {} bytes) + compressed stream", key.len()), key: hex.clone(), out: inf, score: sc });
                break;
            }
        }
        // A crypter often stacks a single-byte XOR on top of the repeating key.
        // The zlib header gives that byte away: it has to turn the first byte into
        // 0x78 and the second into one of the three zlib flags.
        if x.len() > 2 {
            let k1 = x[0] ^ 0x78;
            if [0x01u8, 0x9c, 0xda].contains(&(x[1] ^ k1)) {
                let y: Vec<u8> = x.iter().map(|c| c ^ k1).collect();
                for inf in [inflate_zlib(&y), inflate_raw(&y)].into_iter().flatten() {
                    let sc = score(&inf);
                    if sc >= 45 {
                        v.push(Attempt { method: format!("xor (repeating key {} bytes) + xor 0x{:02x} + compressed stream", key.len(), k1), key: hex.clone(), out: inf, score: sc });
                        break;
                    }
                }
            }
        }
    }
    // 3. RC4 with keys taken from the file's own strings and a short list.
    // Only on the deep pass: it is the expensive one, and a payload is found at
    // section level first.
    for key in keys.iter().filter(|_| deep) {
        if Instant::now() > deadline {
            break;
        }
        let out = rc4(key, b);
        let s = score(&out);
        if s > 0 {
            v.push(Attempt { method: "rc4".into(), key: format!("{:?}", String::from_utf8_lossy(key)), out, score: s });
        }
    }
    // 3b. AES / ChaCha with keys and IVs taken from the file
    if deep {
        cipher_attempts(b, keys, deadline, &mut v, iv_hint);
    }
    // 4. blind two-cipher chain: single-byte XOR followed by a repeating-key XOR.
    // Crypter stubs very often do exactly this pair, and neither half alone scores.
    for k in 1u16..=255 {
        if Instant::now() > deadline {
            break;
        }
        let k = k as u8;
        let x: Vec<u8> = b.iter().map(|c| c ^ k).collect();
        let max_len = 8.min(x.len() / 4).max(2);
        for len in 2..=max_len {
            for assume in [0x00u8, 0x20u8] {
                let key = guess_repeat_key(&x, len, assume);
                if key.iter().all(|z| *z == 0) {
                    continue;
                }
                let out: Vec<u8> = x.iter().enumerate().map(|(i, c)| c ^ key[i % len]).collect();
                let sc = score(&out);
                if sc >= 45 {
                    let hex: String = key.iter().map(|v| format!("{v:02x}")).collect();
                    v.push(Attempt { method: format!("xor single 0x{k:02x} + repeating key ({len} bytes)"), key: hex, out, score: sc });
                }
            }
        }
    }
    // 5. single-byte XOR over every key
    for k in 0u16..=255 {
        if Instant::now() > deadline {
            break;
        }
        let k = k as u8;
        if k == 0 {
            continue; // identity
        }
        let out: Vec<u8> = b.iter().map(|c| c ^ k).collect();
        let s = score(&out);
        if s > 0 {
            v.push(Attempt { method: "xor (single byte)".into(), key: format!("{k:#04x}"), out, score: s });
        }
    }
    v
}

fn indicators_of(b: &[u8]) -> (Vec<String>, Vec<String>) {
    let strings = crate::strings::extract(b, 5);
    let texts: Vec<String> = strings.iter().map(|s| s.text.clone()).collect();
    let iocs = crate::strings::find_iocs(&strings);
    let mut ind: Vec<String> = Vec::new();
    ind.extend(iocs.urls.iter().cloned());
    ind.extend(iocs.domains.iter().cloned());
    ind.extend(iocs.ips.iter().cloned());
    (ind, texts)
}

fn artifact_of(b: &[u8]) -> Artifact {
    let (indicators, strings) = indicators_of(b);
    let kind = if looks_like_pe(b) {
        "PE image"
    } else if stream_offset(b).is_some() {
        "compressed stream"
    } else if printable_ratio(b) > 0.85 {
        "text"
    } else {
        "binary"
    };
    let inner_pe = if kind == "PE image" {
        // A PE inside a PE: read it once more, so the report names what it is.
        crate::pe_info::parse(b.to_vec()).ok().map(|p| {
            Box::new(Artifact {
                kind: "PE image (parsed)",
                size: b.len(),
                sha_hint: format!("{} section(s), {} import(s)", p.sections.len(), p.imports.len()),
                indicators: Vec::new(),
                strings: Vec::new(),
                inner_pe: None,
            })
        })
    } else {
        None
    };
    Artifact {
        kind,
        size: b.len(),
        sha_hint: String::new(),
        indicators: indicators.into_iter().take(12).collect(),
        strings: strings.into_iter().filter(|s| s.len() >= 8).take(16).collect(),
        inner_pe,
    }
}

/// Decode one region as far as the layers go.
pub fn decode_region(bytes: &[u8], label: &str, keys: &[Vec<u8>], deep: bool, deadline: Instant, iv_hint: Option<[u8; 16]>) -> Report {
    let mut rep = Report { region: label.to_string(), ..Default::default() };
    let mut cur = bytes.to_vec();
    for layer in 1..=MAX_LAYERS {
        if Instant::now() > deadline {
            rep.gave_up = Some("time budget reached".into());
            break;
        }
        let mut attempts = try_all(&cur, keys, deep, deadline, if layer == 1 { iv_hint } else { None });
        attempts.retain(|a| a.out != bytes);
        if std::env::var("DON_DECODE_DEBUG").is_ok() {
            eprintln!("[decode] region {:?} layer {}: {} attempt(s), keys {}", label, layer, attempts.len(), keys.len());
            attempts.sort_by(|a, b| (b.score, starts_clean(&b.out)).cmp(&(a.score, starts_clean(&a.out))));
            for a in attempts.iter().take(3) {
                eprintln!("[decode]   score {} {} key {:?}", a.score, a.method, a.key);
            }
        }
        if attempts.is_empty() {
            break;
        }
        attempts.sort_by(|a, b| (b.score, starts_clean(&b.out)).cmp(&(a.score, starts_clean(&a.out))));
        let best = attempts.remove(0);
        if best.score < 45 {
            break; // weak text is not evidence of a decode
        }
        // A decode has to be clearly better than what we already have.
        let before = score(&cur);
        if best.score <= before && layer > 1 {
            break;
        }
        rep.layers.push(Layer {
            method: best.method.clone(),
            key: best.key.clone(),
            offset: 0,
            in_len: cur.len(),
            out_len: best.out.len(),
            score: best.score,
        });
        cur = best.out;
        if looks_like_pe(&cur) || printable_ratio(&cur) > 0.9 {
            break;
        }
    }
    if !rep.layers.is_empty() {
        let a = artifact_of(&cur);
        let worth = a.kind == "PE image"
            || a.kind == "compressed stream"
            || !a.indicators.is_empty()
            || printable_ratio(&cur) > 0.85;
        if worth {
            rep.artifact = Some(a);
            rep.decoded = Some(cur);
        } else {
            rep.layers.clear();
        }
    }
    rep
}

/// Try every region of a file and keep the best result.
pub fn decode_file(bytes: &[u8], pe: Option<&crate::pe_info::Parsed>) -> Report {
    let mut candidates: Vec<(String, &[u8], bool)> = Vec::new();
    if let Some(p) = pe {
        for s in &p.sections {
            let start = s.raw_offset as usize;
            let end = (start + s.raw_size as usize).min(bytes.len());
            if end > start + 32 {
                candidates.push((format!("section {}", s.name), &bytes[start..end], true));
                // A payload often starts a little way into the section, after the
                // stub's own key and variables. Try aligned starts inside it too.
                if has_dense_window(&bytes[start..end]) {
                    // A few likely starts, not every 16 bytes: each one costs a
                    // full pass over the key list.
                    for off in [0x40usize, 0x80, 0x100, 0x180, 0x200, 0x300, 0x400, 0x500, 0x510, 0x520, 0x600, 0x700, 0x800, 0x1000] {
                        if start + off + 64 < end {
                            candidates.push((format!("section {} +{off:#x}", s.name), &bytes[start + off..end], true));
                        }
                    }
                }
            }
        }
        if let Some(o) = &p.overlay {
            let start = o.offset as usize;
            if start < bytes.len() && bytes.len() - start > 32 {
                candidates.push(("overlay".to_string(), &bytes[start..], true));
            }
        }
    }
    candidates.push(("whole file".to_string(), bytes, true));
    let keys = key_candidates(bytes);
    // One budget for the whole file: many regions must not multiply the wait.
    let deadline = Instant::now() + BUDGET;
    let mut best = Report::default();
    for (label, region, deep) in candidates {
        if region.len() > MAX_REGION || Instant::now() > deadline {
            continue;
        }
        // The 16 bytes just before a region are its IV if the stub stored it there.
        let iv_hint = {
            let off = region.as_ptr() as usize - bytes.as_ptr() as usize;
            if off >= 16 && off <= bytes.len() {
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&bytes[off - 16..off]);
                Some(iv)
            } else {
                None
            }
        };
        let r = decode_region(region, &label, &keys, deep, deadline, iv_hint);
        let score_now = r.layers.last().map(|l| l.score).unwrap_or(0);
        let score_best = best.layers.last().map(|l| l.score).unwrap_or(0);
        // Two regions can decode to the same payload: one starting at its own
        // first byte, the other with a block of garbage in front because it began
        // 16 bytes early. Prefer the one that starts clean.
        let clean = |r: &Report| last_bytes(r).map(|b| starts_clean(&b)).unwrap_or(false);
        if std::env::var("DON_DECODE_DEBUG").is_ok() {
            eprintln!(
                "[decode] pick {:?}: score {} clean {} head {:?}",
                label,
                score_now,
                clean(&r),
                last_bytes(&r).map(|b| b.iter().take(4).cloned().collect::<Vec<u8>>())
            );
        }
        if (score_now, clean(&r)) > (score_best, clean(&best)) {
            best = r;
        }
    }
    best
}

pub fn print_human(r: &Report) {
    if r.layers.is_empty() {
        println!(
            "nothing decoded: no compression, encoding, XOR or RC4 attempt produced readable output ({})",
            if r.region.is_empty() { "no region looked encoded" } else { r.region.as_str() }
        );
        if let Some(g) = &r.gave_up {
            println!("  ({g})");
        }
        return;
    }
    println!("decoded {} layer(s) from {}:", r.layers.len(), r.region);
    for (i, l) in r.layers.iter().enumerate() {
        println!(
            "  layer {}: {}{}  {} -> {} bytes  (confidence {})",
            i + 1,
            l.method,
            if l.key.is_empty() { String::new() } else { format!(" key {}", l.key) },
            l.in_len,
            l.out_len,
            l.score
        );
    }
    if let Some(a) = &r.artifact {
        println!("recovered: {} ({} bytes)", a.kind, a.size);
        if let Some(p) = &a.inner_pe {
            println!("  it is a Windows program: {}", p.sha_hint);
        }
        if !a.indicators.is_empty() {
            println!("  indicators:");
            for i in &a.indicators {
                println!("    - {i}");
            }
        }
        if !a.strings.is_empty() {
            println!("  strings:");
            for s in a.strings.iter().take(10) {
                println!("    {}", s.chars().take(120).collect::<String>());
            }
        }
    }
    println!("(decoded in memory and re-read statically; nothing was executed)");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn aes128_ctr_matches_nist_vector() {
        // NIST SP 800-38A, F.5.1 CTR-AES128.Encrypt
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let ctr = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let pt = hex("6bc1bee22e409f96e93d7e117393172a");
        let ct = hex("874d6191b620e3261bef6864990db6ce");
        let mut c = [0u8; 16];
        c.copy_from_slice(&ctr);
        assert_eq!(aes_ctr_crypt(&key, &c, &ct), pt);
    }

    #[test]
    fn tea_and_xtea_match_reference_vectors() {
        // TEA: the published zero-key vector, words 0x41ea3a0a 0x94baa940
        // (written little-endian, which is how the block is laid out in memory).
        let z = [0u8; 16];
        assert_eq!(tea_decrypt(&hex("0a3aea4140a9ba94"), &z, false), vec![0u8; 8]);
        // XTEA: reference encipher() from the XTEA paper's code, 32 rounds,
        // key 00010203/04050607/08090a0b/0c0d0e0f, plaintext 41424344 45464748.
        let k = hex("000102030405060708090a0b0c0d0e0f");
        let ct = hex("0262789f4a0082da");
        assert_eq!(tea_decrypt(&ct, &k, true), hex("4443424148474645"));
    }

    #[test]
    fn xxtea_decrypts_a_known_vector() {
        // 24-byte plaintext "MZ" + 0x40..0x55, key 00..0f, produced by the
        // reference XXTEA (length word in the last 32-bit word).
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let ct = hex("7bcfada02bd4ebec18a9fe847bb71f165e01b27faa6b956b1361f18c");
        let pt = hex("4d5a404142434445464748494a4b4c4d4e4f505152535455");
        assert_eq!(xxtea_decrypt(&ct, &key), pt);
    }

    #[test]
    fn rc4_matches_known_vector() {
        // RC4 with key "Key" over "Plaintext" is BBF316E8D940AF0AD3
        let out = rc4(b"Key", b"Plaintext");
        assert_eq!(out, hex("bbf316e8d940af0ad3"));
    }
}

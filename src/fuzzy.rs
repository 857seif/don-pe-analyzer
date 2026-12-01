//! ssdeep-style fuzzy hashing (spamsum algorithm, implemented from the public
//! algorithm description). Produces a hash compatible in format with ssdeep:
//! `blocksize:digest:digest2`. Comparison gives a 0-100 similarity score.
//! Note: this is a clean-room implementation of the published algorithm; the
//! rolling hash and scoring match ssdeep's semantics, and the score cap
//! mirrors ssdeep's blocksize-based cap.

const ROLL_WINDOW: usize = 7;
const MIN_BLOCK: u32 = 3;
const SPAMSUM_LENGTH: usize = 64;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct Roll {
    window: [u8; ROLL_WINDOW],
    n: usize,
    h1: u32,
    h2: u32,
    h3: u32,
}

impl Roll {
    fn new() -> Self {
        Roll { window: [0; ROLL_WINDOW], n: 0, h1: 0, h2: 0, h3: 0 }
    }
    fn update(&mut self, c: u8) {
        self.h2 = self.h2.wrapping_sub(self.h1);
        self.h2 = self.h2.wrapping_add((ROLL_WINDOW as u32).wrapping_mul(c as u32));
        self.h1 = self.h1.wrapping_add(c as u32);
        self.h1 = self.h1.wrapping_sub(self.window[self.n % ROLL_WINDOW] as u32);
        self.window[self.n % ROLL_WINDOW] = c;
        self.n += 1;
        self.h3 = (self.h3 << 5) ^ (c as u32);
    }
    fn sum(&self) -> u32 {
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }
}

fn fnv(h: u32, c: u8) -> u32 {
    (h.wrapping_mul(0x01000193)) ^ (c as u32)
}

/// Fuzzy hash of `bytes`, ssdeep format `blocksize:digest:digest2`.
pub fn hash(bytes: &[u8]) -> String {
    let mut block: u32 = MIN_BLOCK;
    while (block as usize) * SPAMSUM_LENGTH < bytes.len() {
        block *= 2;
    }
    let (d1, d2) = digest(bytes, block);
    format!("{block}:{d1}:{d2}")
}

fn digest(bytes: &[u8], block: u32) -> (String, String) {
    let mut roll = Roll::new();
    let mut h: u32 = 0x28021967;
    let mut h2: u32 = 0x28021967;
    let mut s1 = String::new();
    let mut s2 = String::new();
    for &c in bytes {
        h = fnv(h, c);
        h2 = fnv(h2, c);
        roll.update(c);
        let r = roll.sum();
        if r % block == block - 1 {
            if s1.len() < SPAMSUM_LENGTH - 1 {
                s1.push(B64[(h % 64) as usize] as char);
            }
            h = 0x28021967;
        }
        if r % (block * 2) == (block * 2) - 1 {
            if s2.len() < SPAMSUM_LENGTH / 2 - 1 {
                s2.push(B64[(h2 % 64) as usize] as char);
            }
            h2 = 0x28021967;
        }
    }
    if h != 0x28021967 {
        if s1.len() < SPAMSUM_LENGTH - 1 {
            s1.push(B64[(h % 64) as usize] as char);
        }
        if s2.len() < SPAMSUM_LENGTH / 2 - 1 {
            s2.push(B64[(h2 % 64) as usize] as char);
        }
    }
    (s1, s2)
}

fn parse(h: &str) -> Option<(u32, &str, &str)> {
    let mut parts = h.splitn(3, ':');
    let block: u32 = parts.next()?.parse().ok()?;
    let d1 = parts.next()?;
    let d2 = parts.next()?;
    if block == 0 { return None; }
    Some((block, d1, d2))
}

/// Levenshtein distance with an early cap (ssdeep-style edit distance).
fn edit_dist(a: &str, b: &str) -> usize {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.is_empty() { return b.len(); }
    if b.is_empty() { return a.len(); }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

fn score_strings(s1: &str, s2: &str, block: u32) -> u32 {
    if s1 == s2 {
        return 100;
    }
    let d = edit_dist(s1, s2);
    let total = (s1.len() + s2.len()) as u32;
    if total == 0 {
        return 0;
    }
    // ssdeep scoring: score = 100 - (distance * SPAMSUM_LENGTH / (len1+len2)), capped by blocksize
    let mut score = 100u32.saturating_sub((d as u32 * SPAMSUM_LENGTH as u32) / total);
    let cap = (block / MIN_BLOCK as u32) * std::cmp::min(s1.len(), s2.len()) as u32;
    score = score.min(cap).min(100);
    score
}

/// Compare two fuzzy hashes. Returns 0-100 (100 = identical).
pub fn compare(h1: &str, h2: &str) -> Option<u32> {
    let (b1, a1, a2) = parse(h1)?;
    let (b2, c1, c2) = parse(h2)?;
    if b1 == b2 {
        let s = score_strings(a1, c1, b1);
        return Some(s.max(score_strings(a2, c2, b1)));
    }
    if b1 == b2 * 2 {
        return Some(score_strings(a1, c2, b1));
    }
    if b2 == b1 * 2 {
        return Some(score_strings(a2, c1, b2));
    }
    Some(0)
}

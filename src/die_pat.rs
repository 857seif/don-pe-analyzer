//! Detect It Easy signature pattern matcher (the hex pattern language used by .sg scripts).
//! Pattern format reference: Detect-It-Easy help/Signatures.md (MIT, see assets/DIE-LICENSE.txt).
//! Supported: hex bytes, `.`/`?` nibble wildcards, `'text'` literals, `**` non-zero byte,
//! `!!` non-ANSI byte, `__` non-ANSI non-zero byte, `$$` / `####` jump and address
//! placeholders (matched as any bytes of that width). Not supported: delta (`+`) patterns;
//! a pattern using them never matches and `compile` returns None.

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    /// value, mask (a bit set in mask must equal the value bit)
    Byte(u8, u8),
    NonZero,
    NotAnsi,
    NotAnsiNonZero,
}

fn hexv(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn is_ansi(b: u8) -> bool {
    (0x20..0x7f).contains(&b)
}

pub fn compile(sig: &str) -> Option<Vec<Tok>> {
    let s: Vec<u8> = sig.bytes().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'\'' | b'"' => {
                let q = c;
                let end = s[i + 1..].iter().position(|&x| x == q)? + i + 1;
                for &b in &s[i + 1..end] {
                    out.push(Tok::Byte(b, 0xff));
                }
                i = end + 1;
            }
            b'*' if s.get(i + 1) == Some(&b'*') => {
                out.push(Tok::NonZero);
                i += 2;
            }
            b'!' if s.get(i + 1) == Some(&b'!') => {
                out.push(Tok::NotAnsi);
                i += 2;
            }
            b'_' if s.get(i + 1) == Some(&b'_') => {
                out.push(Tok::NotAnsiNonZero);
                i += 2;
            }
            b'$' => {
                // $$ = 1-byte jump, $$$$ = 2, $$$$$$$$ = 4 (any bytes of that width)
                let n = s[i..].iter().take_while(|&&x| x == b'$').count();
                for _ in 0..n / 2 {
                    out.push(Tok::Byte(0, 0));
                }
                i += n;
            }
            b'#' => {
                let n = s[i..].iter().take_while(|&&x| x == b'#').count();
                for _ in 0..n / 2 {
                    out.push(Tok::Byte(0, 0));
                }
                i += n;
            }
            b'+' | b'~' | b'%' | b'|' | b'(' | b')' => {
                if c == b'%' && s.get(i + 1) == Some(&b'%') {
                    out.push(Tok::Byte(0, 0));
                    i += 2;
                } else {
                    return None;
                }
            }
            _ => {
                let a = s[i];
                let b = *s.get(i + 1)?;
                let (va, ma) = match hexv(a) {
                    Some(v) => (v, 0xf),
                    None if a == b'.' || a == b'?' => (0, 0),
                    None => return None,
                };
                let (vb, mb) = match hexv(b) {
                    Some(v) => (v, 0xf),
                    None if b == b'.' || b == b'?' => (0, 0),
                    None => return None,
                };
                out.push(Tok::Byte((va << 4) | vb, (ma << 4) | mb));
                i += 2;
            }
        }
    }
    Some(out)
}

pub fn matches_at(toks: &[Tok], data: &[u8], pos: usize) -> bool {
    if pos.checked_add(toks.len()).map_or(true, |e| e > data.len()) {
        return false;
    }
    for (k, t) in toks.iter().enumerate() {
        let b = data[pos + k];
        let ok = match t {
            Tok::Byte(v, m) => b & m == v & m,
            Tok::NonZero => b != 0,
            Tok::NotAnsi => !is_ansi(b),
            Tok::NotAnsiNonZero => !is_ansi(b) && b != 0,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// First match offset in data[start .. start+size) (the whole pattern must fit), or None.
pub fn find(toks: &[Tok], data: &[u8], start: usize, size: usize) -> Option<usize> {
    if toks.is_empty() || start >= data.len() {
        return None;
    }
    let end = start.saturating_add(size).min(data.len());
    if end < start + toks.len() {
        return None;
    }
    // fast path: first token is an exact byte
    let first = match toks[0] {
        Tok::Byte(v, 0xff) => Some(v),
        _ => None,
    };
    let last = end - toks.len();
    let mut p = start;
    while p <= last {
        if let Some(f) = first {
            match data[p..=last].iter().position(|&b| b == f) {
                Some(d) => p += d,
                None => return None,
            }
        }
        if matches_at(toks, data, p) {
            return Some(p);
        }
        p += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_wild_text() {
        let t = compile("4D5A....'PE'00").unwrap();
        assert!(matches_at(&t, b"MZ\x01\x02PE\x00", 0));
        assert!(!matches_at(&t, b"MZ\x01\x02PX\x00", 0));
        let t = compile("6?8D").unwrap();
        assert!(matches_at(&t, &[0x60, 0x8d], 0));
        assert!(matches_at(&t, &[0x6f, 0x8d], 0));
        assert!(!matches_at(&t, &[0x70, 0x8d], 0));
    }

    #[test]
    fn special_and_find() {
        let t = compile("EB$$**41").unwrap();
        assert!(matches_at(&t, &[0xeb, 0x05, 0x01, 0x41], 0));
        assert!(!matches_at(&t, &[0xeb, 0x05, 0x00, 0x41], 0));
        let t = compile("'abc'").unwrap();
        assert_eq!(find(&t, b"xxabcxx", 0, 7), Some(2));
        assert_eq!(find(&t, b"xxabcxx", 0, 4), None);
        assert!(compile("CD+EB").is_none());
    }
}

//! YARA-style rule matching (own engine, honest subset). NOT real YARA.
//!
//! Supported:
//!   meta:      key = "value" (description, severity=info|warn|high, weight=N)
//!   strings:   $a = "text" [nocase] [wide]
//!              $b = { 4D 5A ?? 90 }           hex with ?? wildcards
//!              $c = /regex-lite/              literals, `.` any byte, `.*` run, \xNN escapes
//!   condition: any/all/N of them | of ($a, $b, $p*)
//!              #id >= 2 (occurrence count)
//!              and / or / not / parentheses
//!              filesize < 100KB (>, >=, <=, ==, KB/MB)
//!              pe.imports("kernel32.dll", "CreateRemoteThread")
//!              pe.number_of_sections >= 5
//! Rules with no strings: section are allowed when the condition only uses
//! filesize / pe predicates. `//` and `/* */` comments are supported.
use serde::Serialize;

use crate::pe_info::Parsed;

#[derive(Debug, Clone)]
struct TextPat {
    bytes: Vec<u8>,
    nocase: bool,
    fullword: bool,
}

#[derive(Debug, Clone)]
enum Pattern {
    Text(TextPat),
    Hex(Vec<Option<u8>>),
    Regex(Vec<ReTok>),
}

#[derive(Debug, Clone, PartialEq)]
enum ReTok {
    Lit(u8),
    Any,     // .
    AnyRun,  // .*
}

#[derive(Debug, Clone, PartialEq)]
enum Cmp {
    Lt, Le, Gt, Ge, Eq, Ne,
}

#[derive(Debug, Clone)]
enum Cond {
    Of { min: usize, ids: Option<Vec<String>> }, // None = them
    Atom(String),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    Filesize(Cmp, u64),
    PeSections(Cmp, u64),
    PeImport(String, String),
    Count(String, Cmp, u64),
    Bool(bool),
}

#[derive(Debug, Clone)]
pub(crate) struct Rule {
    name: String,
    author: String,
    description: String,
    severity: String, // info | warn | high
    weight: u32,
    strings: Vec<(String, Pattern)>,
    cond: Cond,
}

#[derive(Serialize, Clone, Debug)]
pub struct RuleMatch {
    pub rule: String,
    pub author: String,
    pub description: String,
    pub severity: String,
    pub weight: u32,
    pub matched_strings: Vec<String>,
}

impl RuleMatch {
    pub fn severity_rank(&self) -> u8 {
        match self.severity.as_str() {
            "high" => 2,
            "warn" => 1,
            _ => 0,
        }
    }
}

/// Verdict from a set of matches: (total weight 0-100, human label).
/// Heuristic: rules match bytes/imports, they do not prove behavior.
pub fn verdict(matches: &[RuleMatch]) -> (u32, &'static str) {
    let w: u32 = matches.iter().map(|m| m.weight).sum();
    let w = w.min(100);
    let label = if w >= 60 {
        "high"
    } else if w >= 30 {
        "suspicious"
    } else if w > 0 {
        "low"
    } else {
        "clean"
    };
    (w, label)
}

// ---------------------------------------------------------------- parsing

fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_str = false;
    let mut in_re = false;
    let mut block = false;
    let bytes: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();
        if block {
            if c == '*' && next == Some('/') {
                block = false;
                i += 2;
                continue;
            }
            if c == '\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_str {
            out.push(c);
            if c == '\\' && next.is_some() {
                out.push(next.unwrap());
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_re {
            out.push(c);
            if c == '\\' && next.is_some() {
                out.push(next.unwrap());
                i += 2;
                continue;
            }
            if c == '/' {
                in_re = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '/' if next == Some('/') => {
                while i < bytes.len() && bytes[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '/' if next == Some('*') => {
                block = true;
                i += 2;
                continue;
            }
            '/' => {
                in_re = true;
                out.push(c);
            }
            '#' => out.push(c),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

fn parse_size(tok: &str) -> Result<u64, String> {
    let (num, mult) = if let Some(n) = tok.strip_suffix("MB") {
        (n, 1024 * 1024u64)
    } else if let Some(n) = tok.strip_suffix("KB") {
        (n, 1024u64)
    } else {
        (tok, 1u64)
    };
    if let Some(h) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).map(|n| n * mult).map_err(|_| format!("bad size '{tok}'"));
    }
    num.parse::<u64>()
        .map(|n| n * mult)
        .map_err(|_| format!("bad size '{tok}'"))
}

fn parse_cmp(tok: &str) -> Result<Cmp, String> {
    match tok {
        "<" => Ok(Cmp::Lt),
        "<=" => Ok(Cmp::Le),
        ">" => Ok(Cmp::Gt),
        ">=" => Ok(Cmp::Ge),
        "==" | "=" => Ok(Cmp::Eq),
        "!=" => Ok(Cmp::Ne),
        _ => Err(format!("bad comparison '{tok}'")),
    }
}

fn tokenize_cond(s: &str) -> Result<Vec<String>, String> {
    let mut toks = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' | ')' | ',' => {
                toks.push(c.to_string());
                i += 1;
            }
            '<' | '>' | '=' | '!' => {
                let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
                if ["<=", ">=", "==", "!="].contains(&two.as_str()) {
                    toks.push(two);
                    i += 2;
                } else if c == '=' && chars.get(i + 1) == Some(&'=') {
                    toks.push("==".into());
                    i += 2;
                } else {
                    toks.push(c.to_string());
                    i += 1;
                }
            }
            '"' => {
                let mut j = i + 1;
                let mut s = String::new();
                while j < chars.len() && chars[j] != '"' {
                    s.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated string in condition".into());
                }
                toks.push(format!("\"{s}\""));
                i = j + 1;
            }
            '#' => {
                // YARA-style occurrence count: #id  (NOT a comment marker)
                let mut j = i;
                while j < chars.len()
                    && !chars[j].is_whitespace()
                    && !"(,)<>!=".contains(chars[j])
                {
                    j += 1;
                }
                toks.push(chars[i..j].iter().collect());
                i = j;
            }
            _ => {
                let mut j = i;
                while j < chars.len()
                    && !chars[j].is_whitespace()
                    && !"(,)<>!=#".contains(chars[j])
                {
                    j += 1;
                }
                toks.push(chars[i..j].iter().collect());
                i = j;
            }
        }
    }
    Ok(toks)
}

struct CondParser {
    toks: Vec<String>,
    pos: usize,
}

impl CondParser {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(|s| s.as_str())
    }
    fn next(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn expect(&mut self, want: &str) -> Result<(), String> {
        match self.next().as_deref() {
            Some(t) if t == want => Ok(()),
            other => Err(format!("expected '{want}', got {other:?}")),
        }
    }

    fn parse_expr(&mut self) -> Result<Cond, String> {
        self.parse_or()
    }
    fn parse_or(&mut self) -> Result<Cond, String> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some("or") {
            self.next();
            let rhs = self.parse_and()?;
            lhs = Cond::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_and(&mut self) -> Result<Cond, String> {
        let mut lhs = self.parse_not()?;
        while self.peek() == Some("and") {
            self.next();
            let rhs = self.parse_not()?;
            lhs = Cond::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_not(&mut self) -> Result<Cond, String> {
        if self.peek() == Some("not") {
            self.next();
            return Ok(Cond::Not(Box::new(self.parse_not()?)));
        }
        self.parse_primary()
    }
    fn parse_primary(&mut self) -> Result<Cond, String> {
        let tok = self.next().ok_or("unexpected end of condition")?;
        match tok.as_str() {
            "(" => {
                let e = self.parse_expr()?;
                self.expect(")")?;
                Ok(e)
            }
            "true" => Ok(Cond::Bool(true)),
            "false" => Ok(Cond::Bool(false)),
            "any" | "all" => self.parse_of(tok == "all"),
            "filesize" => {
                let cmp = parse_cmp(&self.next().ok_or("filesize needs a comparison")?)?;
                let n = parse_size(&self.next().ok_or("filesize needs a value")?)?;
                Ok(Cond::Filesize(cmp, n))
            }
            "pe.number_of_sections" => {
                let cmp = parse_cmp(&self.next().ok_or("pe.number_of_sections needs a comparison")?)?;
                let n = parse_size(&self.next().ok_or("pe.number_of_sections needs a value")?)?;
                Ok(Cond::PeSections(cmp, n))
            }
            "pe.imports" => {
                self.expect("(")?;
                let dll = self.next().ok_or("pe.imports needs a dll")?;
                let dll = dll.trim_matches('"').to_ascii_lowercase();
                self.expect(",")?;
                let fun = self.next().ok_or("pe.imports needs a function")?;
                let fun = fun.trim_matches('"').to_string();
                self.expect(")")?;
                Ok(Cond::PeImport(dll, fun))
            }
            t if t.starts_with('#') => {
                let id = t.trim_start_matches('#').to_string();
                let cmp = parse_cmp(&self.next().ok_or("#count needs a comparison")?)?;
                let n = parse_size(&self.next().ok_or("#count needs a value")?)?;
                Ok(Cond::Count(id, cmp, n))
            }
            t if t.starts_with('$') => Ok(Cond::Atom(t.trim_start_matches('$').to_string())),
            t if t.chars().all(|c| c.is_ascii_digit()) => {
                // "N of them" / "N of (...)"
                let n: usize = t.parse().map_err(|_| format!("bad count '{t}'"))?;
                self.parse_of_n(n)
            }
            other => Err(format!("unsupported condition token '{other}'")),
        }
    }
    fn parse_of(&mut self, all: bool) -> Result<Cond, String> {
        self.expect("of")?;
        let ids = self.parse_of_set()?;
        let min = if all {
            usize::MAX // resolved at eval: all of set
        } else {
            1
        };
        Ok(Cond::Of { min, ids })
    }
    fn parse_of_n(&mut self, n: usize) -> Result<Cond, String> {
        self.expect("of")?;
        let ids = self.parse_of_set()?;
        Ok(Cond::Of { min: n, ids })
    }
    fn parse_of_set(&mut self) -> Result<Option<Vec<String>>, String> {
        match self.peek() {
            Some("them") => {
                self.next();
                Ok(None)
            }
            Some("(") => {
                self.next();
                let mut ids = Vec::new();
                loop {
                    let t = self.next().ok_or("unterminated of-list")?;
                    if t == ")" {
                        break;
                    }
                    if t == "," {
                        continue;
                    }
                    if !t.starts_with('$') {
                        return Err(format!("of-list entries must be $ids, got '{t}'"));
                    }
                    ids.push(t.trim_start_matches('$').to_string());
                }
                Ok(Some(ids))
            }
            other => Err(format!("expected 'them' or '($a, ...)' after 'of', got {other:?}")),
        }
    }
}

fn parse_cond(text: &str) -> Result<Cond, String> {
    let mut p = CondParser { toks: tokenize_cond(text)?, pos: 0 };
    let c = p.parse_expr()?;
    if p.pos != p.toks.len() {
        return Err(format!("trailing tokens in condition: {:?}", &p.toks[p.pos..]));
    }
    Ok(c)
}

fn parse_regex(body: &str) -> Result<Vec<ReTok>, String> {
    let b: Vec<char> = body.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '\\' if b.get(i + 1) == Some(&'x') => {
                let h: String = b.get(i + 2..i + 4).map(|s| s.iter().collect()).unwrap_or_default();
                let v = u8::from_str_radix(&h, 16).map_err(|_| format!("bad \\x escape in /{body}/"))?;
                toks.push(ReTok::Lit(v));
                i += 4;
            }
            '.' if b.get(i + 1) == Some(&'*') => {
                toks.push(ReTok::AnyRun);
                i += 2;
            }
            '.' => {
                toks.push(ReTok::Any);
                i += 1;
            }
            c => {
                let mut buf = [0u8; 4];
                for &byte in c.encode_utf8(&mut buf).as_bytes() {
                    toks.push(ReTok::Lit(byte));
                }
                i += 1;
            }
        }
    }
    Ok(toks)
}

#[allow(private_interfaces)]
pub fn parse_rules(text: &str) -> Result<Vec<Rule>, String> {
    let text = strip_comments(text);
    let mut rules = Vec::new();
    let mut cur: Option<Rule> = None;
    let mut section = "";
    let mut cond_buf = String::new();
    for raw in text.lines() {
        let line = raw.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("rule ") {
            if let Some(mut r) = cur.take() {
                if section == "condition" && !cond_buf.trim().is_empty() {
                    r.cond = parse_cond(&cond_buf)?;
                }
                rules.push(r);
            }
            let after = line.trim_start_matches("rule ");
            let name = after.split('{').next().unwrap_or("").trim().to_string();
            if name.is_empty() {
                return Err("rule without a name".into());
            }
            cur = Some(Rule {
                name,
                author: String::new(),
                description: String::new(),
                severity: "info".into(),
                weight: 10,
                strings: Vec::new(),
                cond: Cond::Of { min: 1, ids: None },
            });
            section = "";
            cond_buf.clear();
            // allow `rule x { strings:` on one line
            if let Some((_, rest)) = after.split_once('{') {
                match rest.trim() {
                    "meta:" => section = "meta",
                    "strings:" => section = "strings",
                    "condition:" => section = "condition",
                    "" => {}
                    other => return Err(format!("unexpected text after '{{': {other}")),
                }
            }
            continue;
        }
        let Some(r) = cur.as_mut() else {
            return Err(format!("content outside a rule: {line}"));
        };
        match line.as_str() {
            "meta:" => {
                section = "meta";
                continue;
            }
            "strings:" => {
                section = "strings";
                continue;
            }
            "condition:" => {
                section = "condition";
                continue;
            }
            "}" => {
                if section == "condition" && !cond_buf.trim().is_empty() {
                    r.cond = parse_cond(&cond_buf)?;
                    cond_buf.clear();
                }
                rules.push(r.clone());
                cur = None;
                section = "";
                continue;
            }
            _ => {}
        }
        match section {
            "meta" => {
                let (k, v) = line.split_once('=').ok_or_else(|| format!("bad meta line: {line}"))?;
                let k = k.trim();
                let v = v.trim().trim_matches('"');
                match k {
                    "author" => r.author = v.to_string(),
                    "description" => r.description = v.to_string(),
                    "severity" => {
                        r.severity = v.to_string();
                        r.weight = match v {
                            "warn" => 25,
                            "high" => 50,
                            _ => 10,
                        };
                    }
                    "weight" => r.weight = v.parse().map_err(|_| format!("bad weight in: {line}"))?,
                    _ => {}
                }
            }
            "strings" => {
                let (id, rest) = line.split_once('=').ok_or_else(|| format!("bad string line: {line}"))?;
                let id = id.trim().trim_start_matches('$').to_string();
                let rest = rest.trim();
                let pat = if let Some(hex) = rest.strip_prefix('{').and_then(|h| h.strip_suffix('}')) {
                    let mut bytes = Vec::new();
                    for tok in hex.split_whitespace() {
                        if tok == "??" {
                            bytes.push(None);
                        } else {
                            bytes.push(Some(u8::from_str_radix(tok, 16).map_err(|_| format!("bad hex byte '{tok}'"))?));
                        }
                    }
                    Pattern::Hex(bytes)
                } else if rest.starts_with('/') && rest.ends_with('/') && rest.len() >= 2 {
                    Pattern::Regex(parse_regex(&rest[1..rest.len() - 1])?)
                } else if let Some(q) = rest.strip_prefix('"') {
                    let end = q.rfind('"').ok_or_else(|| format!("unterminated string in: {line}"))?;
                    let body = &q[..end];
                    let mods: Vec<&str> = q[end + 1..].split_whitespace().collect();
                    let nocase = mods.contains(&"nocase");
                    let wide = mods.contains(&"wide");
                    let fullword = mods.contains(&"fullword");
                    if mods.iter().any(|m| ["xor", "base64", "base64wide", "gzip"].contains(m)) {
                        return Err(format!("unsupported string modifier in: {line}"));
                    }
                    let unescaped = body.replace("\\\"", "\"").replace("\\\\", "\\");
                    let mut bytes = unescaped.as_bytes().to_vec();
                    if wide {
                        let mut w = Vec::with_capacity(bytes.len() * 2);
                        for b in bytes {
                            w.push(b);
                            w.push(0);
                        }
                        bytes = w;
                    }
                    Pattern::Text(TextPat { bytes, nocase, fullword })
                } else {
                    return Err(format!("unsupported string pattern: {line}"));
                };
                r.strings.push((id, pat));
            }
            "condition" => {
                cond_buf.push_str(&line);
                cond_buf.push(' ');
            }
            _ => return Err(format!("line outside a section: {line}")),
        }
    }
    if let Some(mut r) = cur.take() {
        if section == "condition" && !cond_buf.trim().is_empty() {
            r.cond = parse_cond(&cond_buf)?;
        }
        rules.push(r);
    }
    Ok(rules)
}

// ---------------------------------------------------------------- matching

#[allow(dead_code)]
fn find_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && needle.len() <= hay.len() && scan_first(hay, needle[0], needle.len()).any(|i| &hay[i..i + needle.len()] == needle)
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Candidate start offsets: positions of `first` that leave room for `len` bytes.
/// A byte scan like this vectorizes; comparing every window does not.
fn scan_first(hay: &[u8], first: u8, len: usize) -> impl Iterator<Item = usize> + '_ {
    let last = hay.len().saturating_sub(len.saturating_sub(1));
    let mut from = 0usize;
    std::iter::from_fn(move || {
        if from >= last {
            return None;
        }
        let p = hay[from..last].iter().position(|&b| b == first)?;
        let at = from + p;
        from = at + 1;
        Some(at)
    })
}

fn text_ok(hay: &[u8], i: usize, needle: &[u8], fullword: bool) -> bool {
    i + needle.len() <= hay.len()
        && &hay[i..i + needle.len()] == needle
        && (!fullword || ((i == 0 || !word_byte(hay[i - 1])) && hay.get(i + needle.len()).map_or(true, |&b| !word_byte(b))))
}

type Hist = [u32; 256];

/// One pass over the file for every text/hex pattern that starts with two fixed bytes
/// (nearly all of them), instead of one scan per pattern. Returns occurrence counts keyed
/// by (rule index, string index); counting semantics match `count_text` / `count_hex`.
fn precount(rules: &[Rule], raw: &[u8], low: &[u8]) -> std::collections::HashMap<(usize, usize), usize> {
    // (rule, string, is_lower_haystack)
    let mut tab_raw: Vec<Vec<(u32, u32)>> = vec![Vec::new(); 65536];
    let mut tab_low: Vec<Vec<(u32, u32)>> = vec![Vec::new(); 65536];
    let mut lowered: std::collections::HashMap<(usize, usize), Vec<u8>> = std::collections::HashMap::new();
    let mut counts = std::collections::HashMap::new();
    for (ri, r) in rules.iter().enumerate() {
        for (si, (_, pat)) in r.strings.iter().enumerate() {
            let key = match pat {
                Pattern::Text(t) if t.bytes.len() >= 2 => {
                    let nb = if t.nocase { lower(&t.bytes) } else { t.bytes.clone() };
                    let k = ((nb[0] as usize) << 8) | nb[1] as usize;
                    if t.nocase {
                        lowered.insert((ri, si), nb);
                        tab_low[k].push((ri as u32, si as u32));
                    } else {
                        tab_raw[k].push((ri as u32, si as u32));
                    }
                    k
                }
                Pattern::Hex(h) if h.len() >= 2 && h[0].is_some() && h[1].is_some() => {
                    let k = ((h[0].unwrap() as usize) << 8) | h[1].unwrap() as usize;
                    tab_raw[k].push((ri as u32, si as u32));
                    k
                }
                _ => continue,
            };
            let _ = key;
            counts.insert((ri, si), 0usize);
        }
    }
    for (hay, tab) in [(raw, &tab_raw), (low, &tab_low)] {
        for i in 0..hay.len().saturating_sub(1) {
            let b = &tab[((hay[i] as usize) << 8) | hay[i + 1] as usize];
            for &(ri, si) in b {
                let (ri, si) = (ri as usize, si as usize);
                let ok = match &rules[ri].strings[si].1 {
                    Pattern::Text(t) => match lowered.get(&(ri, si)) {
                        Some(nb) => text_ok(hay, i, nb, t.fullword),
                        None => text_ok(hay, i, &t.bytes, t.fullword),
                    },
                    Pattern::Hex(h) => i + h.len() <= hay.len() && hex_at(hay, i, h),
                    Pattern::Regex(_) => false,
                };
                if ok {
                    *counts.get_mut(&(ri, si)).unwrap() += 1;
                }
            }
        }
    }
    counts
}

fn histogram(hay: &[u8]) -> Hist {
    let mut h = [0u32; 256];
    for &b in hay {
        h[b as usize] += 1;
    }
    h
}

/// Start offsets of candidate matches, anchored on the pattern byte that is rarest in
/// this file (so a pattern full of 0x00 or 'e' does not make every offset a candidate).
fn anchored<'a>(hay: &'a [u8], hist: &Hist, len: usize, fixed: impl Iterator<Item = (usize, u8)>) -> Box<dyn Iterator<Item = usize> + 'a> {
    if len == 0 || len > hay.len() {
        return Box::new(std::iter::empty());
    }
    let max_start = hay.len() - len;
    match fixed.min_by_key(|&(_, b)| hist[b as usize]) {
        Some((k, b)) => Box::new(scan_first(hay, b, 1).filter_map(move |p| p.checked_sub(k).filter(|&st| st <= max_start))),
        None => Box::new(0..=max_start),
    }
}

fn count_text(hay: &[u8], hist: &Hist, needle: &[u8], fullword: bool) -> usize {
    if needle.is_empty() || needle.len() > hay.len() {
        return 0;
    }
    anchored(hay, hist, needle.len(), needle.iter().copied().enumerate())
        .filter(|&i| text_ok(hay, i, needle, fullword))
        .count()
}

fn hex_at(hay: &[u8], i: usize, pat: &[Option<u8>]) -> bool {
    hay[i..i + pat.len()].iter().zip(pat.iter()).all(|(&b, p)| p.map(|p| p == b).unwrap_or(true))
}

fn count_hex(hay: &[u8], hist: &Hist, pat: &[Option<u8>]) -> usize {
    anchored(hay, hist, pat.len(), pat.iter().enumerate().filter_map(|(k, p)| p.map(|b| (k, b))))
        .filter(|&i| hex_at(hay, i, pat))
        .count()
}

fn count_regex(hay: &[u8], toks: &[ReTok]) -> usize {
    if toks.is_empty() {
        return 0;
    }
    regex_starts(hay, toks).filter(|&i| re_match_at(hay, i, toks)).count()
}

fn regex_starts<'a>(hay: &'a [u8], toks: &'a [ReTok]) -> Box<dyn Iterator<Item = usize> + 'a> {
    match toks.first() {
        Some(ReTok::Lit(b)) => Box::new(scan_first(hay, *b, 1)),
        _ => Box::new(0..hay.len()),
    }
}

fn re_match_at(hay: &[u8], start: usize, toks: &[ReTok]) -> bool {
    if toks.is_empty() {
        return true;
    }
    match &toks[0] {
        ReTok::Lit(b) => hay.get(start) == Some(b) && re_match_at(hay, start + 1, &toks[1..]),
        ReTok::Any => hay.get(start).is_some() && re_match_at(hay, start + 1, &toks[1..]),
        ReTok::AnyRun => {
            for skip in 0..=(hay.len() - start) {
                if re_match_at(hay, start + skip, &toks[1..]) {
                    return true;
                }
            }
            false
        }
    }
}

fn lower(v: &[u8]) -> Vec<u8> {
    v.iter().map(|b| b.to_ascii_lowercase()).collect()
}

fn cmp_u64(a: u64, cmp: &Cmp, b: u64) -> bool {
    match cmp {
        Cmp::Lt => a < b,
        Cmp::Le => a <= b,
        Cmp::Gt => a > b,
        Cmp::Ge => a >= b,
        Cmp::Eq => a == b,
        Cmp::Ne => a != b,
    }
}

fn pe_has_import(pe: &Parsed, dll: &str, func: &str) -> bool {
    pe.imports.iter().chain(pe.delay_imports.iter()).any(|i| {
        i.dll.to_ascii_lowercase().trim_end_matches(".dll") == dll.trim_end_matches(".dll")
            && i.name.eq_ignore_ascii_case(func)
    })
}

fn eval_cond(
    c: &Cond,
    matched: &std::collections::HashSet<String>,
    counts: &std::collections::HashMap<String, usize>,
    all_ids: &[String],
    filesize: u64,
    pe: Option<&Parsed>,
) -> bool {
    match c {
        Cond::Bool(b) => *b,
        Cond::Atom(id) => matched.contains(id),
        Cond::Count(id, cmp, n) => cmp_u64(counts.get(id).copied().unwrap_or(0) as u64, cmp, *n),
        Cond::Not(x) => !eval_cond(x, matched, counts, all_ids, filesize, pe),
        Cond::And(a, b) => eval_cond(a, matched, counts, all_ids, filesize, pe) && eval_cond(b, matched, counts, all_ids, filesize, pe),
        Cond::Or(a, b) => eval_cond(a, matched, counts, all_ids, filesize, pe) || eval_cond(b, matched, counts, all_ids, filesize, pe),
        Cond::Filesize(cmp, n) => cmp_u64(filesize, cmp, *n),
        Cond::PeSections(cmp, n) => pe.map(|p| cmp_u64(p.sections.len() as u64, cmp, *n)).unwrap_or(false),
        Cond::PeImport(dll, func) => pe.map(|p| pe_has_import(p, dll, func)).unwrap_or(false),
        Cond::Of { min, ids } => {
            let set: Vec<String> = match ids {
                None => all_ids.to_vec(),
                Some(list) => {
                    let mut v = Vec::new();
                    for want in list {
                        if let Some(prefix) = want.strip_suffix('*') {
                            v.extend(all_ids.iter().filter(|id| id.starts_with(prefix)).cloned());
                        } else {
                            v.push(want.clone());
                        }
                    }
                    v
                }
            };
            let need = if *min == usize::MAX { set.len() } else { *min };
            set.iter().filter(|id| matched.contains(*id)).count() >= need
        }
    }
}

/// "s1 = \"schtasks\" x2": a hit a reader can check against the file, not just
/// the rule's internal string id.
fn describe_hit(id: &str, pat: &Pattern, n: usize) -> String {
    let shown = match pat {
        Pattern::Text(t) => {
            let full = String::from_utf8_lossy(&t.bytes);
            let mut text: String = full.chars().take(60).collect();
            if full.chars().count() > 60 { text.push('…'); }
            format!("{id} = \"{text}\"")
        }
        Pattern::Hex(h) => {
            let bytes: Vec<String> = h.iter().take(8).map(|b| b.map(|x| format!("{x:02X}")).unwrap_or_else(|| "??".into())).collect();
            let more = if h.len() > 8 { " ..." } else { "" };
            format!("{id} = hex {}{more}", bytes.join(" "))
        }
        Pattern::Regex(_) => format!("{id} = regex"),
    };
    if n > 1 { format!("{shown} x{n}") } else { shown }
}

pub fn match_rules(file_bytes: &[u8], rules_text: &str, pe: Option<&Parsed>) -> Result<Vec<RuleMatch>, String> {
    let rules = parse_rules(rules_text)?;
    Ok(match_parsed(&rules, file_bytes, pe))
}

static BUNDLED_CACHE: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();
static DEFAULT_CACHE: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();

/// The bundled rule set, parsed once per process: parsing the rule text costs
/// more than matching a small file, and a folder triage runs it for every file.
pub(crate) fn bundled_parsed() -> &'static [Rule] {
    BUNDLED_CACHE.get_or_init(|| parse_rules(BUNDLED).unwrap_or_default())
}

/// The full default rule set (bundled + community + DIE), parsed once per process.
pub(crate) fn default_parsed() -> &'static [Rule] {
    DEFAULT_CACHE.get_or_init(|| parse_rules(&default_ruleset()).unwrap_or_default())
}

pub fn match_bundled(file_bytes: &[u8], pe: Option<&Parsed>) -> Vec<RuleMatch> {
    match_parsed(bundled_parsed(), file_bytes, pe)
}

pub fn match_default(file_bytes: &[u8], pe: Option<&Parsed>) -> Vec<RuleMatch> {
    match_parsed(default_parsed(), file_bytes, pe)
}

pub(crate) fn match_parsed(rules: &[Rule], file_bytes: &[u8], pe: Option<&Parsed>) -> Vec<RuleMatch> {
    let lower_hay = lower(file_bytes);
    let hist_raw = histogram(file_bytes);
    let hist_low = histogram(&lower_hay);
    let fast = precount(rules, file_bytes, &lower_hay);
    let mut out = Vec::new();
    for (ri, r) in rules.iter().enumerate() {
        let mut matched: Vec<String> = Vec::new();
        let mut matched_ids: Vec<String> = Vec::new();
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (si, (id, pat)) in r.strings.iter().enumerate() {
            let n = if let Some(&n) = fast.get(&(ri, si)) {
                n
            } else {
                match pat {
                Pattern::Text(t) => {
                    if t.nocase {
                        count_text(&lower_hay, &hist_low, &lower(&t.bytes), t.fullword)
                    } else {
                        count_text(file_bytes, &hist_raw, &t.bytes, t.fullword)
                    }
                }
                Pattern::Hex(h) => count_hex(file_bytes, &hist_raw, h),
                Pattern::Regex(toks) => count_regex(file_bytes, toks),
                }
            };
            if n > 0 {
                matched_ids.push(id.clone());
                matched.push(describe_hit(id, pat, n));
            }
            counts.insert(id.clone(), n);
        }
        let set: std::collections::HashSet<String> = matched_ids.iter().cloned().collect();
        let all_ids: Vec<String> = r.strings.iter().map(|(id, _)| id.clone()).collect();
        if eval_cond(&r.cond, &set, &counts, &all_ids, file_bytes.len() as u64, pe) {
            out.push(RuleMatch {
                rule: r.name.clone(),
                author: r.author.clone(),
                description: r.description.clone(),
                // Elastic family/shellcode signatures (Windows_*) carry no severity in the converted file: a hit on a
                // long byte pattern is a real indicator, so rate it "warn" instead of "info"
                severity: if r.severity == "info" && r.author.contains("Elastic") && r.name.starts_with("Windows_") { "warn".into() } else { r.severity.clone() },
                weight: if r.severity == "info" && r.author.contains("Elastic") && r.name.starts_with("Windows_") { 35 } else { r.weight },
                matched_strings: matched,
            });
        }
    }
    out.sort_by_key(|m| std::cmp::Reverse(m.severity_rank()));
    out
}

/// List rules in a ruleset as (name, description, severity) for display.
pub fn parse_rules_pub(text: &str) -> Result<Vec<(String, String, String)>, String> {
    Ok(parse_rules(text)?.iter().map(|r| (r.name.clone(), r.description.clone(), r.severity.clone())).collect())
}

/// Bundled generic heuristic ruleset (behavior/packer indicators, family-agnostic).
pub const BUNDLED: &str = include_str!("data/don-default.rules");

/// Community rules filtered to the supported subset (sources + licenses in samples/community-rules/).
pub const COMMUNITY: &str = include_str!("data/community-rules.dat");

/// Detect-It-Easy yara_rules (packer, crypto, packer/compiler), GPL-2.0: these
/// rule files are copyleft and are kept clearly separated from don's MIT code
/// (full GPL-2.0 text in samples/community-rules/LICENSE-GPL-2.0.txt).
pub const DIE_YARA_GPL: &str = include_str!("data/die-yara-gpl.rules");

/// Everything that runs when no rules file is given.
pub fn default_ruleset() -> String {
    format!("{BUNDLED}\n\n{COMMUNITY}\n\n{DIE_YARA_GPL}")
}

pub fn print_human(matches: &[RuleMatch], rule_count_note: &str) {
    if matches.is_empty() {
        println!("no rules matched ({rule_count_note})");
        return;
    }
    let (w, label) = verdict(matches);
    println!("verdict: {label} (heuristic weight {w}/100 - rule hits are byte/import matches, not behavior proof)");
    for m in matches {
        println!("MATCH [{}] {}  ({} weight{})", m.severity, m.rule, m.weight, if m.author.is_empty() { String::new() } else { format!(", by {}", m.author) });
        if !m.description.is_empty() {
            println!("       {}", m.description);
        }
        if !m.matched_strings.is_empty() {
            println!("       matched: {}", m.matched_strings.iter().map(|s| format!("${s}")).collect::<Vec<_>>().join(", "));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_and_hex_rules() {
        let rules = r#"
rule has_mz {
  strings:
    $mz = { 4D 5A }
    $k = "kernel32" nocase
  condition:
    all of them
}
rule never {
  strings:
    $x = "definitely-not-here-zzz"
  condition:
    any of them
}
"#;
        let data = b"MZ\x90....KERNEL32.dll....";
        let m = match_rules(data, rules, None).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "has_mz");
        assert_eq!(m[0].matched_strings.len(), 2);
    }
    #[test]
    fn wildcard_hex() {
        let m = match_rules(b"\xAA\x01\x99\x02\xBB", "rule r { strings:\n $a = { 01 ?? 02 }\n condition:\n any of them\n }", None).unwrap();
        assert_eq!(m.len(), 1);
    }
    #[test]
    fn n_of_them() {
        let rules = r#"
rule two {
  strings:
    $a = "aaa"
    $b = "bbb"
    $c = "ccc"
  condition:
    2 of them
}
"#;
        assert_eq!(match_rules(b"aaa bbb", rules, None).unwrap().len(), 1);
        assert_eq!(match_rules(b"aaa only", rules, None).unwrap().len(), 0);
    }
    #[test]
    fn n_of_list_and_not() {
        let rules = r#"
rule combo {
  strings:
    $a = "alpha"
    $b = "beta"
    $c = "gamma"
  condition:
    (1 of ($a, $b)) and not $c
}
"#;
        assert_eq!(match_rules(b"alpha here", rules, None).unwrap().len(), 1);
        assert_eq!(match_rules(b"alpha gamma", rules, None).unwrap().len(), 0);
        assert_eq!(match_rules(b"gamma only", rules, None).unwrap().len(), 0);
    }
    #[test]
    fn filesize_cond() {
        let rules = "rule big { condition:\n filesize > 1KB\n }";
        assert_eq!(match_rules(&vec![0u8; 2048], rules, None).unwrap().len(), 1);
        assert_eq!(match_rules(&vec![0u8; 100], rules, None).unwrap().len(), 0);
    }
    #[test]
    fn regex_lite() {
        let rules = "rule ip {\n strings:\n  $i = /[0-9]/\n condition:\n any of them\n }";
        // [0-9] is NOT supported (documented subset): literal brackets
        assert_eq!(match_rules(b"xx[0-9]yy", rules, None).unwrap().len(), 1);
        let rules2 = "rule path {\n strings:\n  $p = /C:\\\\.*\\.exe/\n condition:\n any of them\n }";
        let _ = rules2; // backslash-heavy; use simpler real test below
        let rules3 = "rule call {\n strings:\n  $c = /call.*eax/\n condition:\n any of them\n }";
        assert_eq!(match_rules(b"call dword ptr eax", rules3, None).unwrap().len(), 1);
        assert_eq!(match_rules(b"ret eax", rules3, None).unwrap().len(), 0);
    }
    #[test]
    fn wide_strings() {
        let rules = "rule w {\n strings:\n  $w = \"evil\" wide\n condition:\n any of them\n }";
        let wide: Vec<u8> = "evil".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(match_rules(&wide, rules, None).unwrap().len(), 1);
        assert_eq!(match_rules(b"evil", rules, None).unwrap().len(), 0);
    }
    #[test]
    fn meta_and_verdict() {
        let rules = r#"
rule bad {
  meta:
    description = "test high severity"
    severity = "high"
  strings:
    $a = "hit"
  condition:
    any of them
}
"#;
        let m = match_rules(b"a hit here", rules, None).unwrap();
        assert_eq!(m[0].severity, "high");
        assert_eq!(m[0].weight, 50);
        let (w, label) = verdict(&m);
        assert_eq!(w, 50);
        assert_eq!(label, "suspicious");
    }
    #[test]
    fn bundled_parses() {
        let rules = parse_rules(BUNDLED).unwrap();
        assert!(rules.len() >= 10, "bundled set should have 10+ rules, got {}", rules.len());
    }
    #[test]
    fn count_condition() {
        let rules = "rule dup {\n strings:\n  $m = { 4D 5A }\n condition:\n  #m >= 2\n }";
        assert_eq!(match_rules(b"MZ..MZ", rules, None).unwrap().len(), 1);
        assert_eq!(match_rules(b"MZ..xx", rules, None).unwrap().len(), 0);
    }
    #[test]
    fn prefix_of_list() {
        let rules = r#"
rule pfx {
  strings:
    $pa = "one"
    $pb = "two"
    $z = "zzz"
  condition:
    all of ($p*)
}
"#;
        assert_eq!(match_rules(b"one two", rules, None).unwrap().len(), 1);
        assert_eq!(match_rules(b"one only", rules, None).unwrap().len(), 0);
    }
}

/// Public wrappers so the capa matcher can reuse this module's byte search and
/// regex-lite engine instead of carrying a second implementation.
pub fn find_bytes_public(hay: &[u8], needle: &[u8]) -> bool {
    find_bytes(hay, needle)
}

/// True when any of `hay` matches the regex-lite pattern.
pub fn regex_match_public(pattern: &str, hay: &[String]) -> bool {
    let Ok(toks) = parse_regex(pattern) else { return false };
    hay.iter().any(|s| count_regex(s.as_bytes(), &toks) > 0)
}

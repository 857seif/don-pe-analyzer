//! Static Python support: PyInstaller archive listing, marshal/.pyc parsing, bytecode listing. Nothing is executed.
use std::collections::HashSet;

const OPN: &str = include_str!("data/py310_ops.txt");
const CMP: [&str; 6] = ["<", "<=", "==", "!=", ">", ">="];

#[derive(Clone, Debug)]
pub enum Obj { None, Bool(bool), Int(i64), Float(f64), Bytes(Vec<u8>), Str(String), Tuple(Vec<Obj>), List(Vec<Obj>), Set(Vec<Obj>), Dict(Vec<(Obj, Obj)>), Code(Box<Code>), Other(char) }

#[derive(Clone, Debug, Default)]
pub struct Code { pub name: String, pub filename: String, pub code: Vec<u8>, pub consts: Vec<Obj>, pub names: Vec<String>, pub varnames: Vec<String>, pub freevars: Vec<String>, pub first_line: i64 }

pub fn magic_version(b: &[u8]) -> Option<(u16, &'static str)> {
    if b.len() < 4 || b[2] != b'\r' || b[3] != b'\n' { return None; }
    let m = u16::from_le_bytes([b[0], b[1]]);
    let v = match m { 3350..=3379 => "3.6", 3390..=3399 => "3.7", 3400..=3419 => "3.8", 3420..=3429 => "3.9", 3430..=3449 => "3.10", 3450..=3499 => "3.11", 3500..=3549 => "3.12", 3550..=3599 => "3.13", _ => return None };
    Some((m, v))
}

struct R<'a> { b: &'a [u8], p: usize, refs: Vec<Obj>, v311: bool, depth: usize }
impl<'a> R<'a> {
    fn u8(&mut self) -> Option<u8> { let x = *self.b.get(self.p)?; self.p += 1; Some(x) }
    fn i32(&mut self) -> Option<i32> { let x = self.b.get(self.p..self.p + 4)?; self.p += 4; Some(i32::from_le_bytes([x[0], x[1], x[2], x[3]])) }
    fn bytes(&mut self, n: usize) -> Option<Vec<u8>> { let x = self.b.get(self.p..self.p.checked_add(n)?)?.to_vec(); self.p += n; Some(x) }
    fn s(&mut self, o: Obj) -> String { match o { Obj::Str(s) => s, Obj::Bytes(b) => String::from_utf8_lossy(&b).into_owned(), _ => String::new() } }
    fn strs(&mut self, o: Obj) -> Vec<String> { match o { Obj::Tuple(v) => v.into_iter().map(|x| self.s(x)).collect(), _ => vec![] } }
    fn obj(&mut self) -> Option<Obj> {
        self.depth += 1; if self.depth > 200 { return None; }
        let t = self.u8()?; let flag = t & 0x80 != 0; let t = (t & 0x7f) as char;
        let idx = if flag { self.refs.push(Obj::None); Some(self.refs.len() - 1) } else { None };
        let o = match t {
            '0' => Obj::None, 'N' => Obj::None, 'F' => Obj::Bool(false), 'T' => Obj::Bool(true), 'S' | '.' => Obj::Other(t),
            'i' => Obj::Int(self.i32()? as i64),
            'l' => { let n = self.i32()?; let k = n.unsigned_abs() as usize; let mut v: i128 = 0; for i in 0..k.min(8) { let x = self.b.get(self.p + i * 2..self.p + i * 2 + 2)?; v |= (u16::from_le_bytes([x[0], x[1]]) as i128) << (15 * i); } self.p += k * 2; Obj::Int(if n < 0 { -(v as i64) } else { v as i64 }) }
            'g' => { let x = self.bytes(8)?; Obj::Float(f64::from_le_bytes(x.try_into().ok()?)) }
            'y' => { self.bytes(16)?; Obj::Other('y') }
            'f' => { let n = self.u8()? as usize; let x = self.bytes(n)?; Obj::Float(String::from_utf8_lossy(&x).parse().unwrap_or(0.0)) }
            's' => { let n = self.i32()? as usize; Obj::Bytes(self.bytes(n)?) }
            't' | 'u' | 'a' | 'A' => { let n = self.i32()? as usize; Obj::Str(String::from_utf8_lossy(&self.bytes(n)?).into_owned()) }
            'z' | 'Z' => { let n = self.u8()? as usize; Obj::Str(String::from_utf8_lossy(&self.bytes(n)?).into_owned()) }
            '(' | '[' | '<' | '>' | ')' => {
                let n = if t == ')' { self.u8()? as usize } else { self.i32()? as usize };
                if n > 1_000_000 { return None; }
                let mut v = vec![]; for _ in 0..n { v.push(self.obj()?); }
                match t { '[' => Obj::List(v), '<' | '>' => Obj::Set(v), _ => Obj::Tuple(v) }
            }
            '{' => { let mut v = vec![]; loop { if self.b.get(self.p) == Some(&b'0') { self.p += 1; break; } let k = self.obj()?; let val = self.obj()?; v.push((k, val)); if v.len() > 100000 { return None; } } Obj::Dict(v) }
            'r' => { let i = self.i32()? as usize; self.refs.get(i).cloned().unwrap_or(Obj::None) }
            'c' => {
                let mut c = Code::default();
                if self.v311 {
                    for _ in 0..2 { self.i32()?; } self.i32()?; self.i32()?; self.i32()?; // argcount posonly kwonly stack flags
                    let o = self.obj()?; if let Obj::Bytes(b) = o { c.code = b; }
                    let o = self.obj()?; if let Obj::Tuple(v) = o { c.consts = v; }
                    let o = self.obj()?; c.names = self.strs(o);
                    let o = self.obj()?; c.varnames = self.strs(o);
                    self.obj()?; // kinds
                    let o = self.obj()?; c.filename = self.s(o);
                    let o = self.obj()?; c.name = self.s(o);
                    self.obj()?; c.first_line = self.i32()? as i64; self.obj()?; self.obj()?;
                } else {
                    for _ in 0..6 { self.i32()?; }
                    let o = self.obj()?; if let Obj::Bytes(b) = o { c.code = b; }
                    let o = self.obj()?; if let Obj::Tuple(v) = o { c.consts = v; }
                    let o = self.obj()?; c.names = self.strs(o);
                    let o = self.obj()?; c.varnames = self.strs(o);
                    let o = self.obj()?; c.freevars = self.strs(o);
                    self.obj()?;
                    let o = self.obj()?; c.filename = self.s(o);
                    let o = self.obj()?; c.name = self.s(o);
                    c.first_line = self.i32()? as i64; self.obj()?;
                }
                Obj::Code(Box::new(c))
            }
            _ => return None,
        };
        self.depth -= 1;
        if let Some(i) = idx { self.refs[i] = o.clone(); }
        Some(o)
    }
}

pub fn unmarshal(b: &[u8], v311: bool) -> Option<Obj> { R { b, p: 0, refs: vec![], v311, depth: 0 }.obj() }

/// Parse a .pyc file. Returns (version, code).
pub fn parse_pyc(b: &[u8]) -> Option<(&'static str, Code)> {
    let (m, v) = magic_version(b)?;
    let hdr = if m < 3390 { 12 } else { 16 };
    match unmarshal(b.get(hdr..)?, m >= 3450)? { Obj::Code(c) => Some((v, *c)), _ => None }
}

fn arg_text(c: &Code, op: usize, arg: usize, off: usize) -> String {
    let nm = |v: &Vec<String>| v.get(arg).cloned().unwrap_or_default();
    match op {
        100 => match c.consts.get(arg) { Some(o) => obj_text(o), None => String::new() },
        90 | 91 | 95 | 96 | 97 | 98 | 101 | 106 | 108 | 109 | 116 | 160 => nm(&c.names),
        124..=126 => nm(&c.varnames),
        107 => CMP.get(arg).unwrap_or(&"?").to_string(),
        93 | 110 | 122 | 143 | 154 | 111..=115 | 121 => format!("to {}", if matches!(op, 93 | 110 | 122 | 143 | 154) { off + 2 + arg * 2 } else { arg * 2 }),
        135 | 136 | 137 | 138 | 148 => c.varnames.len().checked_sub(0).and_then(|_| c.freevars.get(arg).cloned()).unwrap_or_default(),
        _ => String::new(),
    }
}

pub fn obj_text(o: &Obj) -> String {
    match o {
        Obj::None => "None".into(), Obj::Bool(b) => if *b { "True".into() } else { "False".into() }, Obj::Int(i) => i.to_string(), Obj::Float(f) => f.to_string(),
        Obj::Bytes(b) => { let s: String = b.iter().take(60).map(|&x| if (32..127).contains(&x) { (x as char).to_string() } else { format!("\\x{:02x}", x) }).collect(); format!("b'{}{}'", s, if b.len() > 60 { "..." } else { "" }) }
        Obj::Str(s) => { let t: String = s.chars().take(80).collect(); format!("{:?}{}", t, if s.chars().count() > 80 { "..." } else { "" }) }
        Obj::Tuple(v) => format!("({})", v.iter().take(8).map(obj_text).collect::<Vec<_>>().join(", ")),
        Obj::List(v) => format!("[{}]", v.iter().take(8).map(obj_text).collect::<Vec<_>>().join(", ")),
        Obj::Set(v) => format!("{{{}}}", v.iter().take(8).map(obj_text).collect::<Vec<_>>().join(", ")),
        Obj::Dict(v) => format!("{{{} items}}", v.len()),
        Obj::Code(c) => format!("<code {}>", c.name),
        Obj::Other(c) => format!("<{}>", c),
    }
}

/// Wordcode listing (3.6 to 3.10 opcode numbering).
pub fn disassemble(c: &Code) -> Vec<String> {
    let mut out = vec![]; let mut ext = 0usize; let mut i = 0;
    while i + 1 < c.code.len() {
        let op = c.code[i] as usize; let mut arg = c.code[i + 1] as usize;
        if op == 144 { ext = (ext | arg) << 8; i += 2; continue; }
        arg |= ext; ext = 0;
        let n = OPN.split(' ').nth(op).unwrap_or("?");
        if n != "?" { let a = if op >= 90 { arg_text(c, op, arg, i) } else { String::new() }; out.push(format!("{:5} {:<22} {}", i, n, a).trim_end().to_string()); }
        i += 2;
    }
    out
}

/// Rough pseudo-source: string stack simulation for calls, assignments and imports.
pub fn pseudo(c: &Code) -> Vec<String> {
    let mut out = vec![]; let mut st: Vec<String> = vec![]; let mut ext = 0usize; let mut i = 0;
    while i + 1 < c.code.len() {
        let op = c.code[i] as usize; let mut arg = c.code[i + 1] as usize;
        if op == 144 { ext = (ext | arg) << 8; i += 2; continue; }
        arg |= ext; ext = 0;
        let nm = |v: &Vec<String>| v.get(arg).cloned().unwrap_or_default();
        match op {
            100 => st.push(c.consts.get(arg).map(obj_text).unwrap_or_default()),
            101 | 116 | 124 | 135 | 136 => st.push(if op == 124 { nm(&c.varnames) } else { nm(&c.names) }),
            106 | 160 => { let o = st.pop().unwrap_or_default(); st.push(format!("{}.{}", o, nm(&c.names))); }
            90 | 125 | 97 => {
                let v = st.pop().unwrap_or_default(); let n = if op == 125 { nm(&c.varnames) } else { nm(&c.names) };
                if v == format!("import {}", n) { out.push(v); } else if let Some(f) = v.strip_prefix("function ") { out.push(format!("def {}  # see below ({})", n, f)); } else { out.push(format!("{} = {}", n, v)); }
            }
            132 => { let q = st.pop().unwrap_or_default(); let _code = st.pop(); st.push(format!("function {}", q.trim_matches('"'))); }
            141 => { let kw = st.pop().unwrap_or_default(); let mut a: Vec<String> = (0..arg).map(|_| st.pop().unwrap_or_default()).collect(); a.reverse(); let f = st.pop().unwrap_or_default(); st.push(format!("{}({}  /*kw {}*/)", f, a.join(", "), kw)); }
            95 => { let o = st.pop().unwrap_or_default(); let v = st.pop().unwrap_or_default(); out.push(format!("{}.{} = {}", o, nm(&c.names), v)); }
            108 => { st.pop(); st.pop(); st.push(format!("import {}", nm(&c.names))); }
            109 => { let m = st.last().cloned().unwrap_or_default(); st.push(format!("{} -> {}", m, nm(&c.names))); }
            131 | 161 => { let mut a: Vec<String> = (0..arg).map(|_| st.pop().unwrap_or_default()).collect(); a.reverse(); let f = st.pop().unwrap_or_default(); st.push(format!("{}({})", f, a.join(", "))); }
            0x40 | 0x17 | 0x14 | 0x16 | 0x18 | 0x19 | 0x1a | 0x1b | 0x1c | 0x1d => { let b = st.pop().unwrap_or_default(); let a = st.pop().unwrap_or_default(); st.push(format!("({} op {})", a, b)); }
            1 => { let v = st.pop().unwrap_or_default(); if v.contains('(') || v.starts_with("import") { out.push(v); } }
            83 => { let v = st.pop().unwrap_or_default(); out.push(format!("return {}", v)); }
            _ => {}
        }
        i += 2;
    }
    out
}

const SUSP: &[(&str, &str, &str)] = &[
    ("exec", "dynamic code execution", "T1059.006"), ("eval", "dynamic code execution", "T1059.006"), ("compile", "builds code at run time", "T1027"),
    ("marshal", "loads marshalled code objects", "T1027"), ("loads", "deserialises data (check marshal/pickle)", "T1027"), ("b64decode", "base64 decode", "T1140"), ("decompress", "decompress payload", "T1140"),
    ("subprocess", "starts processes", "T1059"), ("Popen", "starts processes", "T1059"), ("system", "runs shell command", "T1059"), ("socket", "network sockets", "T1095"), ("urlopen", "downloads over HTTP", "T1105"),
    ("ctypes", "calls native APIs", "T1106"), ("VirtualAlloc", "allocates executable memory", "T1055"), ("CreateRemoteThread", "remote thread injection", "T1055"), ("keyboard", "keylogging library", "T1056.001"),
    ("pynput", "keylogging library", "T1056.001"), ("win32crypt", "DPAPI credential access", "T1555"), ("CryptUnprotectData", "DPAPI credential access", "T1555"), ("Fernet", "symmetric encryption (AES)", "T1486"),
    ("AES", "AES encryption", "T1486"), ("winreg", "registry access", "T1112"), ("webbrowser", "opens browser", "T1204"), ("ImageGrab", "screen capture", "T1113"), ("getpass", "user/password access", "T1056"),
];

#[derive(Debug, Default, serde::Serialize)]
pub struct PyFinding { pub unit: String, pub name: String, pub why: String, pub mitre: String }

pub fn walk<'a>(c: &'a Code, f: &mut dyn FnMut(&'a Code)) { f(c); for o in &c.consts { if let Obj::Code(x) = o { walk(x, f); } } }

pub fn findings(unit: &str, c: &Code) -> Vec<PyFinding> {
    let mut seen = HashSet::new(); let mut v = vec![];
    walk(c, &mut |k| {
        let mut all: Vec<String> = k.names.clone(); all.extend(k.varnames.clone());
        for o in &k.consts { if let Obj::Str(s) = o { if s.len() < 40 { all.push(s.clone()); } } }
        for n in all { for (p, why, m) in SUSP { if n == *p && seen.insert((unit.to_string(), *p)) { v.push(PyFinding { unit: unit.into(), name: n.clone(), why: why.to_string(), mitre: format!("ATT&CK {}", m) }); } } }
        for o in &k.consts { if let Obj::Bytes(b) = o { if b.len() > 200 && seen.insert((unit.to_string(), "blob".into())) { v.push(PyFinding { unit: unit.into(), name: format!("{} byte blob", b.len()), why: "large embedded bytes (encrypted or compressed payload?)".into(), mitre: "ATT&CK T1027".into() }); } } }
    });
    v
}

// ---- PyInstaller ----
#[derive(Debug, serde::Serialize)]
pub struct PyiEntry { pub name: String, pub kind: char, pub size: usize, pub csize: usize, pub compressed: bool, pub pos: usize }

pub struct Pyi { pub py_version: u32, pub entries: Vec<PyiEntry>, pub pkg_start: usize, pub data: Vec<u8> }

fn be32(b: &[u8], o: usize) -> usize { b.get(o..o + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize).unwrap_or(0) }
const MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

pub fn is_pyinstaller(b: &[u8]) -> bool { b.windows(8).rev().take(1).count() > 0 && find_cookie(b).is_some() }
fn find_cookie(b: &[u8]) -> Option<usize> {
    let start = b.len().saturating_sub(1 << 20);
    b[start..].windows(8).rposition(|w| w == MAGIC).map(|p| p + start)
}

pub fn parse_pyi(b: &[u8]) -> Option<Pyi> {
    let c = find_cookie(b)?;
    let pkg_len = be32(b, c + 8); let toc_pos = be32(b, c + 12); let toc_len = be32(b, c + 16); let pyver = be32(b, c + 20) as u32;
    let cookie_len = if b.len() >= c + 88 && b[c + 24..c + 88].iter().any(|&x| x == b'p' || x == b'.') { 88 } else { 24 };
    let end = c + cookie_len;
    let pkg_start = end.checked_sub(pkg_len)?;
    let toc = b.get(pkg_start + toc_pos..pkg_start + toc_pos + toc_len)?;
    let mut es = vec![]; let mut o = 0;
    while o + 18 <= toc.len() {
        let el = be32(toc, o); if el < 18 || o + el > toc.len() { break; }
        let pos = be32(toc, o + 4); let dl = be32(toc, o + 8); let ul = be32(toc, o + 12);
        let flag = toc[o + 16]; let kind = toc[o + 17] as char;
        let name = String::from_utf8_lossy(&toc[o + 18..o + el]).trim_end_matches('\0').to_string();
        es.push(PyiEntry { name, kind, size: ul, csize: dl, compressed: flag == 1, pos: pkg_start + pos });
        o += el;
    }
    Some(Pyi { py_version: pyver, entries: es, pkg_start, data: b.to_vec() })
}

impl Pyi {
    pub fn extract(&self, e: &PyiEntry) -> Option<Vec<u8>> {
        let raw = self.data.get(e.pos..e.pos + e.csize)?;
        if e.compressed { miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, 64 << 20).ok() } else { Some(raw.to_vec()) }
    }
}

pub fn kind_name(k: char) -> &'static str { match k { 'b' => "binary", 'm' | 'M' => "module (pyc)", 's' => "entry script", 'z' | 'Z' => "PYZ archive", 'd' => "dependency", 'x' => "data", 'o' => "runtime option", 'l' => "zip lib", _ => "other" } }

/// Full text report for a Python-related file.
pub fn coverage(b: &[u8], read: usize, candidates: usize) -> String {
    if let Some((v, _)) = parse_pyc(b) {
        format!("Python {v} bytecode file: {} byte(s) read", b.len())
    } else if parse_pyi(b).is_some() {
        format!("read: {read} code unit(s) parsed of {candidates} candidate(s), {} byte(s) of the archive", b.len())
    } else {
        format!("not a PyInstaller archive or .pyc file: {} byte(s) read, no PyInstaller cookie and no .pyc magic found", b.len())
    }
}

pub fn report(b: &[u8], raw: bool) -> String {
    let mut s = String::new();
    if let Some(p) = parse_pyi(b) {
        s.push_str(&format!("PyInstaller archive: Python {}.{} runtime, {} entries\n\n", p.py_version / 100, p.py_version % 100, p.entries.len()));
        for e in &p.entries { s.push_str(&format!("  {:<14} {:>9} bytes  {}\n", kind_name(e.kind), e.size, e.name)); }
        let pyv311 = p.py_version >= 311;
        let mut candidates = 0usize;
        let mut read = 0usize;
        for e in &p.entries {
            if matches!(e.kind, 's' | 'm' | 'M') && !e.name.starts_with("pyi_") && !e.name.starts_with("pyimod") && !e.name.contains('/') && !e.name.contains('.') || e.kind == 's' {
                candidates += 1;
                if let Some(d) = p.extract(e) {
                    s.push_str(&format!("\n=== {} ({}) ===\n", e.name, kind_name(e.kind)));
                    let code = if magic_version(&d).is_some() { parse_pyc(&d).map(|x| x.1) } else { match unmarshal(&d, pyv311) { Some(Obj::Code(c)) => Some(*c), _ => None } };
                    match code { Some(c) => { read += 1; s.push_str(&code_text(&e.name, &c, raw)) }, None => s.push_str("could not read this unit as marshalled code\n") }
                }
            }
        }
        s.push_str(&format!("{}\n", coverage(b, read, candidates)));
        return s;
    }
    if let Some((_, c)) = parse_pyc(b) {
        s.push_str(&format!("{}\n\n", coverage(b, 0, 0)));
        s.push_str(&code_text("pyc", &c, raw));
        return s;
    }
    format!("{}\n", coverage(b, 0, 0))
}

pub fn code_text(unit: &str, c: &Code, raw: bool) -> String {
    let mut s = String::new();
    for f in findings(unit, c) { s.push_str(&format!("[finding] {} : {} ({})\n", f.name, f.why, f.mitre)); }
    walk(c, &mut |k| {
        s.push_str(&format!("\ndef {}({})  # {} line {}\n", k.name, k.varnames.join(", "), k.filename, k.first_line));
        let l = if raw { disassemble(k) } else { pseudo(k) };
        for x in l { s.push_str("    "); s.push_str(&x); s.push('\n'); }
    });
    s
}

pub fn is_python(b: &[u8]) -> bool { magic_version(b).is_some() && parse_pyc(b).is_some() || find_cookie(b).is_some() }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pyc_fixture() {
        let b = std::fs::read("tests/fixtures/py-sample.pyc").unwrap();
        let (_, c) = parse_pyc(&b).unwrap();
        assert!(findings("t", &c).iter().any(|f| f.name == "exec" || f.name == "b64decode"));
        assert!(code_text("t", &c, true).contains("LOAD_NAME") || code_text("t", &c, true).contains("LOAD_CONST"));
    }
    #[test]
    fn a_file_that_is_not_python_says_how_much_was_read() {
        let t = report(b"hello", false);
        assert!(t.contains("5 byte(s) read, no PyInstaller cookie and no .pyc magic found"), "{t}");
    }
    #[test]
    fn a_pyinstaller_report_counts_the_units_it_parsed() {
        let b = std::fs::read("tests/fixtures/py-fake-pyi.bin").unwrap();
        let t = report(&b, false);
        assert!(t.contains("code unit(s) parsed of"), "{t}");
        assert!(t.contains(&format!("{} byte(s) of the archive", b.len())), "{t}");
    }
    #[test]
    fn pyi_fixture() {
        let b = std::fs::read("tests/fixtures/py-fake-pyi.bin").unwrap();
        let p = parse_pyi(&b).unwrap();
        assert!(p.entries.iter().any(|e| e.kind == 's'));
        assert!(report(&b, false).contains("def "));
    }
}

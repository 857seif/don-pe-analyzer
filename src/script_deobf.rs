//! Script obfuscator detection and layer-by-layer static deobfuscation. Text only, nothing is run.
use crate::capecfg::b64decode;
use crate::script_scan::Finding;

fn count(s: &str, p: &str) -> usize { s.matches(p).count() }
fn f(out: &mut Vec<Finding>, layer: usize, sev: &str, kind: &str, value: String, note: &str) {
    if !out.iter().any(|x| x.kind == kind && x.layer == layer) { out.push(Finding { kind: kind.into(), severity: sev.into(), layer, value, note: note.into() }); }
}

/// Detect obfuscator families. Each finding carries an ATT&CK id (T1027 family).
pub fn detect(t: &str, layer: usize, out: &mut Vec<Finding>) {
    let low = t.to_ascii_lowercase();
    let hexid = count(t, "_0x");
    if hexid >= 8 { f(out, layer, "warn", "JS obfuscator (hex identifiers)", format!("{} _0x names", hexid), "javascript-obfuscator / obfuscator.io style. ATT&CK T1027.013"); }
    if low.contains("eval(function(p,a,c,k,e,") { f(out, layer, "warn", "JS packer (Dean Edwards)", "eval(function(p,a,c,k,e,d)".into(), "words are replaced by a dictionary at run time. ATT&CK T1027.002"); }
    if t.contains("ﾟωﾟ") { f(out, layer, "high", "aaencode", "emoticon-encoded JavaScript".into(), "whole script is hidden as kaomoji. ATT&CK T1027"); }
    if t.contains("$=~[];") && t.contains("___:++$") { f(out, layer, "high", "jjencode", "symbol-encoded JavaScript".into(), "whole script is hidden as symbols. ATT&CK T1027"); }
    let sym = t.chars().filter(|c| "[]()!+".contains(*c)).count();
    if t.len() > 300 && sym * 100 / t.chars().filter(|c| !c.is_whitespace()).count().max(1) > 90 { f(out, layer, "high", "JSFuck", format!("{} chars of []()!+", sym), "JavaScript written with six characters. ATT&CK T1027"); }
    if count(&low, "[char]") >= 6 { f(out, layer, "warn", "PowerShell [char] building", format!("{} [char] casts", count(&low, "[char]")), "string assembled from character codes. ATT&CK T1027.010"); }
    let jsy = low.contains("=>") || low.contains("function(") || low.contains("function ") || low.contains("const ") || low.contains("require(");
    if !jsy && t.matches('`').count() >= 10 { f(out, layer, "warn", "PowerShell backtick escapes", format!("{} backticks", t.matches('`').count()), "tick obfuscation breaks keywords. ATT&CK T1027.010"); }
    if low.contains("-join") && (low.contains("[-1..-") || low.contains("[array]::reverse")) { f(out, layer, "warn", "PowerShell string reversal", "-join with reverse index".into(), "Invoke-Obfuscation style. ATT&CK T1027.010"); }
    if count(&low, "-f '") + count(&low, "-f \"") >= 2 && low.contains("{0}") { f(out, layer, "warn", "PowerShell format-operator splitting", "{0}{1} with -f".into(), "Invoke-Obfuscation style. ATT&CK T1027.010"); }
    if low.contains("-bxor") { f(out, layer, "warn", "PowerShell XOR decode", "-bxor".into(), "bytes are XOR-decoded at run time. ATT&CK T1027"); }
    if low.contains("deflatestream") || low.contains("gzipstream") { f(out, layer, "warn", "PowerShell compressed payload", "Deflate/GZip stream".into(), "payload hidden as compressed base64. ATT&CK T1027.015"); }
    if low.contains("convertto-securestring") && low.contains("-key") { f(out, layer, "high", "PowerShell AES-encrypted payload", "ConvertTo-SecureString -Key".into(), "payload is AES encrypted, key sits in the script. ATT&CK T1027"); }
    if low.contains("$pshome[") || low.contains("$env:comspec[") || low.contains("$verbosepreference.tostring()[") { f(out, layer, "high", "Invoke-Obfuscation IEX hiding", "IEX built from env/preference characters".into(), "ATT&CK T1027.010"); }
    if low.contains("&('i'+'ex')") || low.contains(".('i'+'ex')") || low.contains("&(\"i\"+\"ex\")") { f(out, layer, "high", "PowerShell IEX concatenation", "('i'+'ex')".into(), "ATT&CK T1027.010"); }
    let chr = count(&low, "chr(") + count(&low, "chrw(");
    if chr >= 10 { f(out, layer, "warn", "VBScript Chr() building", format!("{} Chr calls", chr), "string assembled from character codes. ATT&CK T1027.010"); }
    if low.contains("strreverse(") { f(out, layer, "warn", "VBScript StrReverse", "StrReverse".into(), "reversed strings. ATT&CK T1027"); }
    if (low.contains("execute(") || low.contains("executeglobal") || low.contains("execute ")) && (chr >= 3 || low.contains("strreverse(")) { f(out, layer, "high", "VBScript decode-then-Execute", "Execute on built string".into(), "ATT&CK T1059.005"); }
    if low.contains("-encodedcommand") || (low.contains("powershell") && (low.contains(" -enc ") || low.contains(" -e "))) { f(out, layer, "warn", "PowerShell encoded command", "-EncodedCommand".into(), "command line is base64 of UTF-16 text. ATT&CK T1027.010 / T1059.001"); }
    if low.contains("frombase64string") && (low.contains("iex") || low.contains("invoke-expression")) { f(out, layer, "high", "PowerShell base64 then IEX", "FromBase64String + IEX".into(), "decoded text is run as code. ATT&CK T1027.010"); }
    if low.contains("toint32(") && (low.contains(",2)") || low.contains(", 2)") || low.contains(",8)")) { f(out, layer, "warn", "PowerShell binary/octal char codes", "[Convert]::ToInt32(x,2|8)".into(), "letters hidden as binary or octal numbers. ATT&CK T1027.010"); }
    if low.contains("atob(") && (low.contains("eval(") || low.contains("function(")) { f(out, layer, "high", "JS atob then eval", "atob + eval".into(), "base64 text is run as code. ATT&CK T1027.010"); }
    if low.contains("new function(") || low.contains("[\"constructor\"]") || low.contains(".constructor(\"") { f(out, layer, "warn", "JS Function constructor", "new Function / constructor()".into(), "eval without the word eval. ATT&CK T1027"); }
    if count(&low, "string.fromcharcode") >= 3 && count(&low, "charcodeat") >= 1 { f(out, layer, "warn", "JS XOR/char-code loop", "charCodeAt + fromCharCode".into(), "strings decoded with a key loop. ATT&CK T1027"); }
    if low.contains("unescape(") && count(&low, "%u") + count(&low, "%") >= 40 { f(out, layer, "warn", "JS unescape payload", "unescape('%..')".into(), "percent-encoded body. ATT&CK T1027"); }
    if low.contains("exec(") && (low.contains("b64decode") || low.contains("marshal.loads") || low.contains("zlib.decompress") || low.contains("codecs.decode")) { f(out, layer, "high", "Python decode-then-exec", "exec() on decoded data".into(), "payload hidden by base64/zlib/marshal. ATT&CK T1027.010 / T1059.006"); }
    if low.contains("pyarmor") || low.contains("__pyarmor__") { f(out, layer, "warn", "PyArmor", "pyarmor".into(), "Python protector, bytecode is encrypted. ATT&CK T1027.002"); }
    if low.contains("wscript.shell") && low.contains("replace(") && count(&low, "replace(") >= 4 { f(out, layer, "warn", "VBScript Replace() decoding", format!("{} Replace calls", count(&low, "replace(")), "junk text removed at run time. ATT&CK T1027.010"); }
    if low.contains("for /f") && low.contains("delims=") && low.contains("call %") { f(out, layer, "warn", "batch for/call indirection", "for /f + call %var%".into(), "command assembled in a loop variable. ATT&CK T1027.010"); }
    let sub = count(&low, ":~");
    if sub >= 10 { f(out, layer, "warn", "batch substring obfuscation", format!("{} %var:~n,m% uses", sub), "letters picked from variables. ATT&CK T1027.010"); }
    if count(&low, "^") >= 15 && low.contains("cmd") { f(out, layer, "warn", "batch caret escapes", format!("{} carets", count(&low, "^")), "carets break command names. ATT&CK T1027.010"); }
    let esc = count(&low, "\\x") + count(&low, "\\u00");
    if esc >= 30 { f(out, layer, "warn", "hex/unicode escaped strings", format!("{} escapes", esc), "strings stored as \\x41 style escapes. ATT&CK T1027"); }
    // PowerShell/batch-only patterns inside JavaScript-looking text are template literals, bit operators and so on
    if jsy { let start = out.len().min(out.len()); let _ = start; out.retain(|x| x.layer != layer || !(x.kind.starts_with("PowerShell") || x.kind.starts_with("batch"))); }
}

fn is_quote(c: u8) -> bool { c == b'\'' || c == b'"' }

/// Join 'a'+'b' style string pieces.
fn join_concat(t: &str) -> Option<String> {
    let b = t.as_bytes(); let mut o = String::with_capacity(t.len()); let mut i = 0; let mut changed = false;
    while i < b.len() {
        if is_quote(b[i]) && i > 0 {
            // look for quote ws* + ws* quote of same type
            let q = b[i]; let mut j = i + 1; while j < b.len() && (b[j] == b' ') { j += 1; }
            if j < b.len() && b[j] == b'+' {
                j += 1; while j < b.len() && b[j] == b' ' { j += 1; }
                if j < b.len() && b[j] == q && !o.ends_with(['=', '(', ',']) { i = j + 1; changed = true; continue; }
            }
        }
        o.push_str(&t[i..i + t[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)]);
        i += t[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    if changed { Some(o) } else { None }
}

fn untick(t: &str) -> Option<String> {
    if t.matches('`').count() < 10 { return None; }
    let mut o = String::new(); let mut it = t.chars().peekable();
    while let Some(c) = it.next() { if c == '`' { if let Some(n) = it.peek() { if "0abefnrtv".contains(*n) { o.push(c); } } } else { o.push(c); } }
    Some(o)
}

/// Replace runs of [char]N / Chr(N) / fromCharCode(a,b,..) with the decoded text.
fn char_runs(t: &str) -> Option<String> {
    let low = t.to_ascii_lowercase(); let mut res = vec![];
    // PowerShell [char]72+[char]101 ...
    let mut i = 0;
    while let Some(p) = low[i..].find("[char]") {
        let st = i + p; let mut j = st; let mut s = String::new(); let mut n = 0;
        loop {
            let r = &low[j..];
            if let Some(rest) = r.strip_prefix("[char]") {
                let d: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if d.is_empty() { break; }
                if let Ok(v) = d.parse::<u32>() { if let Some(ch) = char::from_u32(v) { s.push(ch); n += 1; } }
                j += 6 + d.len();
                let k = &low[j..]; let skip = k.len() - k.trim_start_matches([' ', '+', ',']).len(); j += skip;
            } else { break; }
        }
        if n >= 4 { res.push(s); }
        i = j.max(st + 6); if i >= low.len() { break; }
    }
    // VBS Chr(N)&Chr(N)
    let mut i = 0;
    while let Some(p) = low[i..].find("chr(") {
        let st = i + p; let mut j = st; let mut s = String::new(); let mut n = 0;
        loop {
            let r = &low[j..];
            let pre = if r.starts_with("chrw(") { 5 } else if r.starts_with("chr(") { 4 } else { break };
            let d: String = r[pre..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if d.is_empty() || !r[pre + d.len()..].starts_with(')') { break; }
            if let Ok(v) = d.parse::<u32>() { if let Some(ch) = char::from_u32(v) { s.push(ch); n += 1; } }
            j += pre + d.len() + 1;
            let k = &low[j..]; let skip = k.len() - k.trim_start_matches([' ', '&', '+']).len(); j += skip;
        }
        if n >= 4 { res.push(s); }
        i = j.max(st + 4); if i >= low.len() { break; }
    }
    // fromCharCode(1,2,3)
    let mut i = 0;
    while let Some(p) = low[i..].find("fromcharcode(") {
        let st = i + p + 13; let end = low[st..].find(')').map(|e| st + e).unwrap_or(low.len());
        let s: String = low[st..end].split(',').filter_map(|x| x.trim().parse::<u32>().ok()).filter_map(char::from_u32).collect();
        if s.len() >= 4 { res.push(s); }
        i = end; if i >= low.len() { break; }
    }
    if res.is_empty() { None } else { Some(res.join("\n")) }
}

fn unescape_js(t: &str) -> Option<String> {
    if count(t, "\\x") + count(t, "\\u00") < 8 { return None; }
    let b: Vec<char> = t.chars().collect(); let mut o = String::new(); let mut i = 0;
    while i < b.len() {
        if b[i] == '\\' && i + 3 < b.len() && b[i + 1] == 'x' { if let Ok(v) = u32::from_str_radix(&b[i + 2..i + 4].iter().collect::<String>(), 16) { o.push(char::from_u32(v).unwrap_or('?')); i += 4; continue; } }
        if b[i] == '\\' && i + 5 < b.len() && b[i + 1] == 'u' { if let Ok(v) = u32::from_str_radix(&b[i + 2..i + 6].iter().collect::<String>(), 16) { o.push(char::from_u32(v).unwrap_or('?')); i += 6; continue; } }
        o.push(b[i]); i += 1;
    }
    Some(o)
}

fn radix_val(tok: &str, radix: usize) -> Option<usize> {
    let mut v = 0usize;
    for c in tok.chars() { let d = c.to_digit(36).map(|x| x as usize).or_else(|| if c.is_ascii_uppercase() { Some(c as usize - 'A' as usize + 36) } else { None })?; if d >= radix { return None; } v = v * radix + d; }
    Some(v)
}

/// Dean Edwards p,a,c,k,e,d unpacker (pure text substitution).
fn unpack_packer(t: &str) -> Option<String> {
    let p = t.find("}('")?;
    let b = t.as_bytes(); let mut i = p + 3; let mut payload = String::new();
    while i < b.len() { if b[i] == b'\\' && i + 1 < b.len() { payload.push(b[i + 1] as char); i += 2; continue; } if b[i] == b'\'' { break; } payload.push(b[i] as char); i += 1; }
    let rest = &t[i + 1..];
    let rest = rest.strip_prefix(',')?;
    let mut parts = rest.splitn(3, ',');
    let radix: usize = parts.next()?.trim().parse().ok()?;
    let _count = parts.next()?;
    let tail = parts.next()?;
    let ds = tail.find('\'')? + 1; let de = ds + tail[ds..].find('\'')?;
    let dict: Vec<&str> = tail[ds..de].split('|').collect();
    if !(2..=62).contains(&radix) { return None; }
    let mut o = String::new(); let mut cur = String::new();
    let flush = |cur: &mut String, o: &mut String| { if !cur.is_empty() { match radix_val(cur, radix).and_then(|v| dict.get(v)).filter(|w| !w.is_empty()) { Some(w) => o.push_str(w), None => o.push_str(cur) } cur.clear(); } };
    for c in payload.chars() { if c.is_ascii_alphanumeric() || c == '_' { cur.push(c); } else { flush(&mut cur, &mut o); o.push(c); } }
    flush(&mut cur, &mut o);
    Some(o)
}

/// Batch: resolve set VAR=value and %VAR:~n,m% substrings.
fn batch_substr(t: &str) -> Option<String> {
    if count(t, ":~") < 10 { return None; }
    let mut vars = std::collections::HashMap::new();
    for l in t.lines() { let l = l.trim(); let ll = l.to_ascii_lowercase(); if ll.starts_with("set ") { if let Some(eq) = l.find('=') { let name = l[4..eq].trim().trim_start_matches('"').to_ascii_lowercase(); vars.insert(name, l[eq + 1..].trim_end_matches('"').to_string()); } } }
    let b: Vec<char> = t.chars().collect(); let mut o = String::new(); let mut i = 0; let mut changed = false;
    while i < b.len() {
        if b[i] == '%' {
            if let Some(e) = b[i + 1..].iter().position(|&c| c == '%') {
                let inner: String = b[i + 1..i + 1 + e].iter().collect();
                if let Some((n, r)) = inner.split_once(":~") {
                    if let Some(val) = vars.get(&n.to_ascii_lowercase()) {
                        let mut it = r.split(','); let st: i64 = it.next().and_then(|x| x.trim().parse().ok()).unwrap_or(0); let ln: Option<i64> = it.next().and_then(|x| x.trim().parse().ok());
                        let cs: Vec<char> = val.chars().collect(); let n = cs.len() as i64;
                        let s0 = if st < 0 { (n + st).max(0) } else { st.min(n) };
                        let e0 = match ln { Some(l) if l < 0 => (n + l).max(s0), Some(l) => (s0 + l).min(n), None => n };
                        o.extend(&cs[s0 as usize..e0 as usize]); i += e + 2; changed = true; continue;
                    }
                }
            }
        }
        o.push(b[i]); i += 1;
    }
    if changed { Some(o) } else { None }
}

/// Base64 runs whose decoded bytes are a raw-deflate / gzip stream (PowerShell compressed one-liners).
fn b64_inflate(t: &str) -> Vec<String> {
    let mut res = vec![]; let mut cur = String::new();
    let run = |cur: &mut String, res: &mut Vec<String>| {
        if cur.len() >= 40 { if let Some(d) = b64decode(cur) {
            let data: &[u8] = if d.starts_with(&[0x1f, 0x8b]) && d.len() > 18 { &d[10..] } else { &d };
            if let Ok(x) = miniz_oxide::inflate::decompress_to_vec_with_limit(data, 8 << 20) {
                let txt = if x.len() > 4 && x[1] == 0 && x[3] == 0 { x.chunks(2).filter_map(|c| c.first().copied()).map(|c| c as char).collect() } else { String::from_utf8_lossy(&x).into_owned() };
                if txt.chars().filter(|c| c.is_ascii_graphic() || c.is_whitespace()).count() * 100 / txt.chars().count().max(1) >= 85 { res.push(txt); }
            }
        } }
        cur.clear();
    };
    for c in t.chars() { if c.is_ascii_alphanumeric() || "+/=".contains(c) { cur.push(c); } else { run(&mut cur, &mut res); } }
    run(&mut cur, &mut res);
    res
}


/// Base64 runs that decode to readable text (UTF-16LE for PowerShell -enc, otherwise plain text).
fn b64_text(t: &str) -> Vec<String> {
    let mut res = vec![]; let mut cur = String::new();
    let run = |cur: &mut String, res: &mut Vec<String>| {
        if cur.len() >= 24 { if let Some(d) = b64decode(cur) {
            let txt: String = if d.len() > 4 && d[1] == 0 && d[3] == 0 { d.chunks(2).filter_map(|c| c.first().copied()).map(|c| c as char).collect() } else { String::from_utf8_lossy(&d).into_owned() };
            let n = txt.chars().count().max(1);
            if txt.len() >= 8 && txt.chars().filter(|c| c.is_ascii_graphic() || c.is_whitespace()).count() * 100 / n >= 92 && txt.chars().any(|c| c.is_ascii_alphabetic()) { res.push(txt); }
        } }
        cur.clear();
    };
    for c in t.chars() { if c.is_ascii_alphanumeric() || "+/=".contains(c) { cur.push(c); } else { run(&mut cur, &mut res); } }
    run(&mut cur, &mut res);
    res
}

/// %41%42 style percent escapes to text.
fn unpercent(t: &str) -> Option<String> {
    if t.matches('%').count() < 20 { return None; }
    let b = t.as_bytes(); let mut o = Vec::new(); let mut i = 0; let mut ch = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 0 && i + 2 <= b.len() - 1 + 0 { if let Some(Ok(v)) = t.get(i + 1..i + 3).map(|h| u8::from_str_radix(h, 16)) { o.push(v); i += 3; ch += 1; continue; } }
        o.push(b[i]); i += 1;
    }
    if ch < 20 { return None; }
    Some(String::from_utf8_lossy(&o).into_owned())
}

/// Return (label, decoded text) for every transform that changed the text.
pub fn decode(t: &str) -> Vec<(String, String)> {
    let mut v = vec![];
    if let Some(x) = join_concat(t) { v.push(("string concatenation joined".to_string(), x)); }
    if let Some(x) = untick(t) { v.push(("PowerShell backticks removed".into(), x)); }
    if let Some(x) = char_runs(t) { v.push(("character codes decoded ([char] / Chr / fromCharCode)".into(), x)); }
    if let Some(x) = unescape_js(t) { v.push(("\\x / \\u escapes decoded".into(), x)); }
    if t.to_ascii_lowercase().contains("eval(function(p,a,c,k,e,") { if let Some(x) = unpack_packer(t) { v.push(("JS packer unpacked".into(), x)); } }
    if let Some(x) = batch_substr(t) { v.push(("batch %var:~n,m% resolved".into(), x)); }
    if let Some(x) = unpercent(t) { v.push(("percent escapes decoded".into(), x)); }
    for x in b64_text(t) { if !v.iter().any(|(_, y)| *y == x) { v.push(("base64 text decoded".into(), x)); } }
    for x in b64_inflate(t) { v.push(("base64 then deflate/gzip decompressed".into(), x)); }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concat_and_chars() {
        let d = decode("$a = 'Down'+'loadString'; IEX ([char]73+[char]69+[char]88+[char]32)");
        assert!(d.iter().any(|(_, x)| x.contains("DownloadString")));
        assert!(d.iter().any(|(_, x)| x.contains("IEX ")));
    }
    #[test]
    fn packer() {
        let s = "eval(function(p,a,c,k,e,d){}('0 1(\\'2\\')',3,3,'var|alert|hi'.split('|'),0,{}))";
        let d = decode(s);
        assert!(d.iter().any(|(_, x)| x.contains("var alert('hi')")), "{:?}", d);
    }
    #[test]
    fn b64_utf16_and_percent() {
        // "Write-Host hello" as UTF-16LE base64
        let d = decode("powershell -enc VwByAGkAdABlAC0ASABvAHMAdAAgAGgAZQBsAGwAbwA=");
        assert!(d.iter().any(|(_, x)| x.contains("Write-Host hello")), "{:?}", d);
        let p = "%61".repeat(25);
        assert!(decode(&p).iter().any(|(_, x)| x.starts_with("aaaa")));
        let mut o = vec![];
        detect("import base64\nexec(base64.b64decode(x))", 0, &mut o);
        assert!(o.iter().any(|f| f.kind.contains("Python")));
    }
    #[test]
    fn detect_hex() {
        let mut o = vec![];
        detect(&"_0x1a2b _0x3c4d ".repeat(6), 0, &mut o);
        assert!(!o.is_empty());
    }
}

/// Peel the file layer by layer and return the readable text of every layer (static, nothing runs).
pub fn layers(bytes: &[u8]) -> Vec<(usize, String, String)> {
    let mut out = vec![(0usize, "original file".to_string(), crate::script_scan::to_text(bytes))];
    let mut cur = vec![out[0].2.clone()];
    for layer in 1..=4 {
        let mut next = vec![];
        for t in &cur {
            if let Some(d) = crate::script_scan::percent_decode_runs(t) { next.push(("URL %xx escapes decoded".to_string(), d)); }
            for d in crate::script_scan::base64_blobs(t) { next.push(("base64 decoded".to_string(), d)); }
            next.extend(decode(t));
        }
        next.retain(|(_, d)| !out.iter().any(|(_, _, o)| o == d));
        if next.is_empty() { break; }
        cur = next.iter().map(|x| x.1.clone()).collect();
        for (l, d) in next { out.push((layer, l, d)); }
        if out.len() > 40 { break; }
    }
    out
}

pub fn layers_text(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (n, label, t) in layers(bytes) {
        s.push_str(&format!("===== layer {} : {} ({} chars) =====\n", n, label, t.chars().count()));
        let head: String = t.chars().take(1500).collect();
        s.push_str(&head); if t.chars().count() > 1500 { s.push_str("\n... (cut)"); }
        s.push_str("\n\n");
    }
    s
}

#[cfg(test)]
mod unpercent_tests {
    #[test]
    fn percent_before_multibyte_char_does_not_panic() {
        let t = format!("{}%迓", "%41".repeat(30));
        let _ = super::unpercent(&t);
        let _ = super::unpercent("%迓%迓%迓");
    }
}

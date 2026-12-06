//! Static scan of script / document-like text files (HTA, JS, VBS, PowerShell, BAT, HTML).
//! The file is only READ as text, never run. Layers of simple encoding (URL %xx escapes,
//! base64 and UTF-16 base64 as used by PowerShell -enc) are decoded up to 3 levels deep and
//! scanned again. Pattern based: it gives leads, not a verdict, and cannot undo real obfuscation.
use crate::capecfg::b64decode;
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct Finding {
    pub kind: String,
    pub severity: String,
    pub layer: usize,
    pub value: String,
    pub note: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ScriptReport {
    pub file_kind: String,
    pub layers: usize,
    pub score: u32,
    pub findings: Vec<Finding>,
}

pub fn looks_like_script(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes.starts_with(b"MZ") { return false; }
    let head = &bytes[..bytes.len().min(4096)];
    let utf16 = head.len() > 4 && head[1] == 0 && head[3] == 0 && head[0] != 0 && head[2] != 0; // zero-filled heads (disc images, padded blobs) are not UTF-16
    if utf16 { return true; }
    let printable = head.iter().filter(|b| **b == b'\n' || **b == b'\r' || **b == b'\t' || (32..127).contains(*b)).count();
    printable * 100 / head.len() >= 90
}

pub fn to_text(bytes: &[u8]) -> String {
    if bytes.len() > 4 && bytes[1] == 0 && bytes[3] == 0 {
        let u: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn percent_decode_runs(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let (mut i, mut n) = (0, 0);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 0 && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3; n += 1;
        } else { out.push(b[i]); i += 1; }
    }
    if n >= 8 { Some(String::from_utf8_lossy(&out).into_owned()) } else { None }
}

pub fn base64_blobs(s: &str) -> Vec<String> {
    let mut res = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, res: &mut Vec<String>| {
        if cur.len() >= 40 {
            if let Some(d) = b64decode(cur) {
                let txt = if d.len() > 4 && d[1] == 0 && d[3] == 0 { to_text(&d) } else { String::from_utf8_lossy(&d).into_owned() };
                let pr = txt.chars().filter(|c| c.is_ascii_graphic() || c.is_whitespace()).count();
                if !txt.is_empty() && pr * 100 / txt.chars().count().max(1) >= 85 { res.push(txt); }
            }
        }
        cur.clear();
    };
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' { cur.push(c); } else { flush(&mut cur, &mut res); }
    }
    flush(&mut cur, &mut res);
    res
}

const PATTERNS: &[(&str, &str, &str, &str)] = &[
    ("wscript.shell", "high", "WScript.Shell", "can run commands / write registry"),
    ("adodb.stream", "high", "ADODB.Stream", "writes downloaded bytes to disk"),
    ("msxml2.xmlhttp", "warn", "XMLHTTP", "HTTP download from script"),
    ("microsoft.xmlhttp", "warn", "XMLHTTP", "HTTP download from script"),
    ("winhttp.winhttprequest", "warn", "WinHttpRequest", "HTTP download from script"),
    ("invoke-expression", "high", "Invoke-Expression", "runs a string as code"),
    ("iex ", "warn", "IEX", "short form of Invoke-Expression"),
    ("iex(", "warn", "IEX", "short form of Invoke-Expression"),
    ("frombase64string", "warn", "FromBase64String", "decodes a base64 payload at runtime"),
    ("downloadstring", "high", "DownloadString", "downloads code to run"),
    ("downloadfile", "high", "DownloadFile", "downloads a file to disk"),
    ("net.webclient", "warn", "Net.WebClient", "PowerShell download client"),
    ("start-process", "info", "Start-Process", "launches a program"),
    ("-encodedcommand", "high", "-EncodedCommand", "PowerShell hides its command in base64"),
    (" -enc ", "high", "-enc", "PowerShell hides its command in base64"),
    ("-windowstyle hidden", "warn", "hidden window", "no visible window"),
    ("-w hidden", "warn", "hidden window", "no visible window"),
    ("-executionpolicy bypass", "warn", "ExecutionPolicy bypass", "skips the script policy"),
    ("-ep bypass", "warn", "ExecutionPolicy bypass", "skips the script policy"),
    ("certutil", "warn", "certutil", "often abused to download/decode files"),
    ("bitsadmin", "warn", "bitsadmin", "often abused to download files"),
    ("mshta", "warn", "mshta", "runs HTA code, often remote"),
    ("regsvr32", "warn", "regsvr32", "can load remote script (squiblydoo)"),
    ("rundll32", "info", "rundll32", "runs a DLL export"),
    ("schtasks", "warn", "schtasks", "scheduled-task persistence"),
    ("currentversion\\run", "warn", "Run key", "autorun persistence"),
    ("activexobject", "warn", "ActiveXObject", "creates COM objects from script"),
    ("createobject(", "info", "CreateObject", "creates COM objects"),
    ("string.fromcharcode", "warn", "fromCharCode", "builds code from character codes (obfuscation)"),
    ("eval(", "warn", "eval", "runs a string as code"),
    ("unescape(", "warn", "unescape", "decodes an escaped payload"),
    ("document.write(", "info", "document.write", "writes generated markup"),
    ("amsiutils", "high", "AMSI reference", "AMSI bypass attempts reference this"),
    ("vssadmin", "high", "vssadmin", "shadow-copy deletion is a ransomware step"),
    ("invoke-webrequest", "warn", "Invoke-WebRequest", "HTTP download from PowerShell"),
    ("invoke-restmethod", "warn", "Invoke-RestMethod", "HTTP request from PowerShell"),
    ("start-bitstransfer", "warn", "Start-BitsTransfer", "BITS download from PowerShell"),
    ("[system.io.file]::writeallbytes", "warn", "WriteAllBytes", "writes decoded bytes to disk"),
    ("rename-item", "info", "Rename-Item", "renames files (bulk renames with a new extension are a ransomware pattern)"),
    ("-recurse", "info", "-Recurse", "walks a folder tree"),
    ("bcdedit", "high", "bcdedit", "boot recovery settings changed by ransomware"),
    ("wmic shadowcopy", "high", "wmic shadowcopy", "shadow-copy deletion is a ransomware step"),
    ("schedule.service", "warn", "Schedule.Service", "scheduled-task persistence through COM"),
];

fn scan_layer(text: &str, layer: usize, out: &mut Vec<Finding>) {
    let low = text.to_ascii_lowercase();
    for (pat, sev, label, note) in PATTERNS {
        if low.contains(pat) && !out.iter().any(|f| f.kind == *label) {
            out.push(Finding { kind: (*label).into(), severity: (*sev).into(), layer, value: (*pat).trim().into(), note: (*note).into() });
        }
    }
    // URLs
    let mut i = 0;
    while let Some(p) = low[i..].find("http") {
        let s = i + p;
        let rest = &text[s..];
        if rest.to_ascii_lowercase().starts_with("http://") || rest.to_ascii_lowercase().starts_with("https://") {
            let end = rest.find(|c: char| c.is_whitespace() || "\"'<>)(;,\\".contains(c)).unwrap_or(rest.len());
            let u = &rest[..end];
            let benign = ["w3.org", "schemas.", "microsoft.com", "xmlsoap", "purl.org"];
            // same hostname rule as the PE IOC list: a bare "http://schema" cut out
            // of a namespace or a decoded blob is not a URL indicator
            if u.len() > 10
                && crate::strings::url_ok(u)
                && !benign.iter().any(|b| u.contains(b))
                && !out.iter().any(|f| f.value == u)
            {
                out.push(Finding { kind: "url".into(), severity: "warn".into(), layer, value: u.chars().take(200).collect(), note: "hard-coded URL".into() });
            }
        }
        i = s + 4;
        if i >= low.len() { break; }
    }
}

pub fn scan(bytes: &[u8]) -> ScriptReport {
    let text = to_text(bytes);
    let low = text.to_ascii_lowercase();
    let file_kind = if low.contains("<hta:application") || (low.contains("<html") && low.contains("script")) { "HTML / HTA with script" }
        else if low.contains("new activexobject") || (low.contains("var ") && low.contains(");") && !low.contains("dim ") && !low.contains("end sub") && !low.contains("$")) { "JScript / JavaScript (probable)" }
        else if low.contains("wscript") || low.contains("createobject") || low.contains("dim ") { "VBScript (probable)" }
        else if low.contains("function ") && (low.contains("var ") || low.contains("document.")) { "JavaScript (probable)" }
        else if low.contains("$") && (low.contains("frombase64string") || low.contains("iex") || low.contains("param(") || low.contains("-eq ") || low.contains("get-") || low.contains("invoke-")) { "PowerShell (probable)" }
        else if low.contains("@echo") || low.contains("cmd /c") { "batch / cmd (probable)" }
        else { "text" };
    let mut findings = Vec::new();
    let mut layers_seen = 1;
    let mut current = vec![text];
    for layer in 0..3 {
        let mut next = Vec::new();
        for t in &current {
            scan_layer(t, layer, &mut findings);
            crate::script_deobf::detect(t, layer, &mut findings);
            for (lab, d) in crate::script_deobf::decode(t) {
                findings.push(Finding { kind: "encoded layer".into(), severity: "warn".into(), layer, value: lab, note: format!("deobfuscated to {} chars and scanned again. Preview: {}", d.len(), d.chars().take(140).collect::<String>().replace('\n', " ")) });
                next.push(d);
            }
            if let Some(d) = percent_decode_runs(t) {
                findings.push(Finding { kind: "encoded layer".into(), severity: "warn".into(), layer, value: "URL-escaped (%xx) payload".into(), note: format!("decoded {} chars and scanned again", d.len()) });
                next.push(d);
            }
            for d in base64_blobs(t) {
                findings.push(Finding { kind: "encoded layer".into(), severity: "warn".into(), layer, value: "base64 text".into(), note: format!("decoded {} chars and scanned again", d.len()) });
                next.push(d);
            }
        }
        if next.is_empty() { break; }
        layers_seen += 1;
        current = next;
    }
    let has = |k: &str| findings.iter().any(|f| f.kind == k);
    let exec = has("IEX") || has("Invoke-Expression") || has("eval");
    let decode = has("FromBase64String") || has("unescape") || has("fromCharCode") || findings.iter().any(|f| f.kind == "encoded layer");
    if exec && decode {
        findings.push(Finding { kind: "decode-and-execute".into(), severity: "high".into(), layer: 0, value: "decoder + code runner together".into(), note: "typical obfuscated loader shape: decode a hidden string, then run it".into() });
    }
    // one point value per finding kind (many URLs or many repeats of one pattern must not stack up), URLs capped together
    let w = |f: &Finding| match f.severity.as_str() { "high" => 25u32, "warn" => 10, _ => 2 };
    let mut seen_kinds: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut url_pts = 0u32; let mut score = 0u32;
    for f in &findings {
        if f.kind.starts_with("encoded layer") { continue; }
        if f.kind == "url" { url_pts = url_pts.max(w(f).min(10)); continue; }
        if seen_kinds.insert(f.kind.as_str()) { score += w(f); }
    }
    let score = (score + url_pts).min(100);
    ScriptReport { file_kind: file_kind.into(), layers: layers_seen, score, findings }
}

pub fn coverage(bytes: usize, r: &ScriptReport) -> String {
    let hits = r.findings.iter().filter(|f| PATTERNS.iter().any(|(pat, _, _, _)| f.value.eq_ignore_ascii_case(pat))).count();
    format!("{hits} of {} pattern(s) appear in the text (each is listed above), {} byte(s) of text", PATTERNS.len(), bytes)
}

pub fn print_human(r: &ScriptReport, coverage: &str) { print!("{}", report_text(r, &mitre(r), coverage)); }

pub fn print_human_with(r: &ScriptReport, m: &[(String, String)], coverage: &str) { print!("{}", report_text(r, m, coverage)); }

pub fn report_text(r: &ScriptReport, m: &[(String, String)], coverage: &str) -> String {
    let mut s = String::new();
    let label = if r.score >= 60 { "high" } else if r.score >= 30 { "suspicious" } else if r.score > 0 { "low" } else { "clean" };
    s.push_str(&format!("script / text file: {} (static text scan, nothing executed)\n", r.file_kind));
    s.push_str(&format!("verdict: {label} (heuristic score {}/100, {} decode layer(s) scanned)\n", r.score, r.layers));
    if r.findings.is_empty() {
        s.push_str(&format!("no script indicators found: {coverage} (a clean result does not prove the file is safe)\n"));
        return s;
    }
    for f in &r.findings { s.push_str(&format!("  [{} / layer {}] {}: {}  - {}\n", f.severity, f.layer, f.kind, f.value, f.note)); }
    s.push_str(&format!("covered: {coverage}\n"));
    if !m.is_empty() { s.push_str("MITRE ATT&CK (capability, not proof):\n"); for (i, n) in m { s.push_str(&format!("  {i}  {n}\n")); } }
    s
}

/// MITRE ATT&CK techniques suggested by the findings (capability, not proof).
pub fn mitre(r: &ScriptReport) -> Vec<(String, String)> {
    const MAP: &[(&str, &str, &str)] = &[
        ("DownloadString", "T1105", "Ingress Tool Transfer"), ("DownloadFile", "T1105", "Ingress Tool Transfer"),
        ("Net.WebClient", "T1105", "Ingress Tool Transfer"), ("url", "T1071.001", "Application Layer Protocol: Web Protocols"),
        ("-EncodedCommand", "T1059.001", "PowerShell"), ("-enc", "T1059.001", "PowerShell"),
        ("Start-Process", "T1059.001", "PowerShell"), ("hidden window", "T1564.003", "Hidden Window"),
        ("ExecutionPolicy bypass", "T1059.001", "PowerShell"), ("certutil", "T1140", "Deobfuscate/Decode Files or Information"),
        ("bitsadmin", "T1197", "BITS Jobs"), ("mshta", "T1218.005", "System Binary Proxy Execution: Mshta"),
        ("regsvr32", "T1218.010", "System Binary Proxy Execution: Regsvr32"), ("rundll32", "T1218.011", "System Binary Proxy Execution: Rundll32"),
        ("schtasks", "T1053.005", "Scheduled Task"), ("Run key", "T1547.001", "Registry Run Keys / Startup Folder"),
        ("ActiveXObject", "T1059.007", "JavaScript"), ("CreateObject", "T1059.005", "Visual Basic"),
        ("fromCharCode", "T1027", "Obfuscated Files or Information"), ("eval", "T1059.007", "JavaScript"),
        ("unescape", "T1027", "Obfuscated Files or Information"), ("encoded layer", "T1027", "Obfuscated Files or Information"),
        ("decode-and-execute", "T1140", "Deobfuscate/Decode Files or Information"), ("AMSI reference", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
        ("vssadmin", "T1490", "Inhibit System Recovery"), ("FromBase64String", "T1140", "Deobfuscate/Decode Files or Information"),
    ];
    let mut set = std::collections::BTreeSet::new();
    for f in &r.findings { for (k, id, n) in MAP { if f.kind == *k { set.insert((id.to_string(), n.to_string())); } } }
    set.into_iter().collect()
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn an_empty_script_scan_says_what_was_matched_against_what() {
        let r = ScriptReport { file_kind: "text".into(), layers: 1, score: 0, findings: vec![] };
        let t = report_text(&r, &[], &coverage(4096, &r));
        let line = format!("no script indicators found: 0 of {} pattern(s) appear in the text (each is listed above), 4096 byte(s) of text", PATTERNS.len());
        assert!(t.contains(&line), "{t}");
    }

    #[test]
    fn a_hit_is_listed_and_the_coverage_line_follows_it() {
        let r = ScriptReport { file_kind: "VBScript (probable)".into(), layers: 2, score: 25, findings: vec![
            Finding { kind: "WScript.Shell".into(), severity: "high".into(), layer: 0, value: "wscript.shell".into(), note: "runs commands".into() },
        ] };
        let t = report_text(&r, &[], &coverage(1000, &r));
        let hit = t.find("WScript.Shell").expect("the hit is listed");
        let cov = t.find(&format!("covered: 1 of {} pattern(s) appear in the text (each is listed above), 1000 byte(s) of text", PATTERNS.len())).expect("the coverage line is printed");
        assert!(cov > hit, "coverage line comes after the hits: {t}");
    }
}

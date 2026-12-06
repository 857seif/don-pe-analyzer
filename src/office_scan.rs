//! Static scan of Office documents: OOXML (docx/xlsm/pptm), legacy OLE (doc/xls) and RTF.
//! Looks for VBA macros (compressed VBA source is recovered with the MS-OVBA algorithm and scanned
//! as text), auto-run entry points, remote template / remote object links, DDE fields, embedded
//! executables and RTF exploit shapes. Files are only READ; macros are never executed.
use crate::java_scan::read_zip;
use crate::script_scan::{Finding, ScriptReport};

pub fn is_office(b: &[u8]) -> bool {
    if b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) { return true; }
    let head = &b[..b.len().min(1024)];
    if head.windows(5).any(|w| w == b"{\\rtf") && head.starts_with(b"{\\rt") { return true; }
    if b.starts_with(b"PK\x03\x04") {
        if let Some(es) = read_zip(b) {
            return es.iter().any(|e| e.name == "[Content_Types].xml") && es.iter().any(|e| e.name.starts_with("word/") || e.name.starts_with("xl/") || e.name.starts_with("ppt/"));
        }
    }
    false
}

/// MS-OVBA decompression of one container starting at a 0x01 signature byte.
pub fn ovba_decompress(d: &[u8]) -> Option<Vec<u8>> {
    if d.first() != Some(&1) { return None; }
    let mut p = 1;
    let mut out: Vec<u8> = Vec::new();
    while p + 2 <= d.len() {
        let h = u16::from_le_bytes([d[p], d[p + 1]]) as usize;
        if (h >> 12) & 7 != 3 { break; }
        let end = (p + (h & 0xFFF) + 3).min(d.len());
        let compressed = h >> 15 == 1;
        p += 2;
        let cstart = out.len();
        if !compressed { out.extend_from_slice(d.get(p..(p + 4096).min(d.len()))?); p += 4096; continue; }
        while p < end {
            let flag = d[p]; p += 1;
            for bit in 0..8 {
                if p >= end { break; }
                if flag >> bit & 1 == 0 { out.push(d[p]); p += 1; } else {
                    if p + 2 > end { return Some(out); }
                    let tok = u16::from_le_bytes([d[p], d[p + 1]]) as usize; p += 2;
                    let diff = out.len() - cstart;
                    let mut bc = 4usize; while (1usize << bc) < diff { bc += 1; }
                    let lmask = 0xFFFFusize >> bc;
                    let len = (tok & lmask) + 3;
                    let off = ((tok & !lmask & 0xFFFF) >> (16 - bc)) + 1;
                    if off > diff { return Some(out); }
                    for _ in 0..len { let c = out[out.len() - off]; out.push(c); }
                }
            }
        }
        if out.len() > 8 * 1024 * 1024 { break; }
    }
    Some(out)
}

/// Find VBA source text inside a vbaProject.bin / OLE file by trying OVBA at each candidate offset.
pub fn find_vba_source(b: &[u8]) -> String {
    let mut res = String::new();
    let mut i = 0;
    while i + 4 < b.len() {
        if b[i] == 1 && (u16::from_le_bytes([b[i + 1], b[i + 2]]) >> 12) & 7 == 3 && b[i + 3] <= 0x20 {
            if let Some(t) = ovba_decompress(&b[i..]) {
                let s = String::from_utf8_lossy(&t).into_owned();
                if s.contains("Attribute VB_") || s.contains("Sub ") || s.contains("Function ") { res.push_str(&s); res.push('\n'); i += 64; }
            }
        }
        i += 1;
        if res.len() > 4 * 1024 * 1024 { break; }
    }
    res
}

fn f(sev: &str, kind: &str, value: String, note: &str) -> Finding { Finding { kind: kind.into(), severity: sev.into(), layer: 0, value, note: note.into() } }

const VBA_PATTERNS: &[(&str, &str, &str, &str)] = &[
            ("autoopen", "high", "auto-run macro", "runs when the document opens"), ("document_open", "high", "auto-run macro", "runs when the document opens"),
            ("workbook_open", "high", "auto-run macro", "runs when the workbook opens"), ("auto_open", "high", "auto-run macro", "runs when the workbook opens"),
            ("autoexec", "high", "auto-run macro", "runs at Word start"), ("document_close", "warn", "auto-run macro", "runs when the document closes"),
            ("shell(", "warn", "VBA Shell", "starts a program"), ("wscript.shell", "warn", "WScript.Shell", "runs commands / writes registry"),
            ("createobject", "info", "CreateObject", "creates COM objects"), ("powershell", "high", "PowerShell in macro", "macro launches PowerShell"),
            ("cmd.exe", "warn", "cmd.exe in macro", "macro launches the command shell"), ("urldownloadtofile", "high", "URLDownloadToFile", "downloads a file"),
            ("msxml2.xmlhttp", "warn", "XMLHTTP", "HTTP request from macro"), ("adodb.stream", "warn", "ADODB.Stream", "writes downloaded bytes to disk"),
            ("environ(", "info", "Environ", "reads environment (temp/appdata paths)"), ("callbyname", "warn", "CallByName", "calls chosen at runtime (obfuscation)"),
            ("virtualalloc", "high", "VirtualAlloc", "shellcode loader shape in VBA"), ("createthread", "high", "CreateThread", "shellcode loader shape in VBA"),
            ("rtlmovememory", "high", "RtlMoveMemory", "shellcode loader shape in VBA"), ("mshta", "warn", "mshta", "runs HTA code"),
];

pub fn coverage(b: &[u8], r: &ScriptReport) -> String {
    let recovered = r.findings.iter().any(|f| f.kind == "VBA source recovered");
    if recovered {
        let hits = r.findings.iter().filter(|f| VBA_PATTERNS.iter().any(|(pat, _, _, _)| f.value == *pat)).count();
        format!("{hits} of {} VBA pattern(s) appear in the recovered VBA source, {} byte(s) of the document searched", VBA_PATTERNS.len(), b.len())
    } else {
        format!("{} byte(s) of the document searched for a VBA project marker; no VBA source was recovered, so the {} VBA pattern(s) had nothing to match", b.len(), VBA_PATTERNS.len())
    }
}

pub fn scan(b: &[u8]) -> ScriptReport {
    let mut findings: Vec<Finding> = Vec::new();
    let mut vba_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut saw_macro = false;
    let mut saw_embed = false;
    let mut encrypted = false;
    let file_kind;
    if b.starts_with(b"PK") {
        file_kind = "Office Open XML document";
        for e in read_zip(b).unwrap_or_default() {
            let l = e.name.to_ascii_lowercase();
            if l.ends_with("vbaproject.bin") { findings.push(f("warn", "VBA macros present", e.name.clone(), "document carries a VBA project")); vba_blobs.push((e.name.clone(), e.data.clone())); saw_macro = true; }
            else if l.starts_with("xl/macrosheets/") { findings.push(f("high", "Excel 4.0 macro sheet", e.name.clone(), "XLM macros run from cells, not VBA, and are a current loader shape")); saw_macro = true; }
            else if l.starts_with("xl/externallinks/") { findings.push(f("warn", "external workbook link", e.name.clone(), "the workbook points at another workbook outside the file")); }
            else if l.contains("/activex/") && l.ends_with(".bin") { findings.push(f("info", "ActiveX control", e.name.clone(), "embedded ActiveX data")); saw_embed = true; }
            else if l.contains("embeddings/") {
                let kind = if e.data.starts_with(b"MZ") { "embedded executable" } else if e.data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) { "embedded OLE document" } else { "embedded object" };
                findings.push(f(if e.data.starts_with(b"MZ") { "high" } else { "warn" }, kind, e.name.clone(), "object packed inside the document"));
                saw_embed = true;
            } else if l.ends_with(".rels") {
                let t = String::from_utf8_lossy(&e.data).into_owned();
                let mut from = 0;
                while let Some(i) = t[from..].find("TargetMode=\"External\"") {
                    let at = from + i;
                    let seg_start = t[..at].rfind("<Relationship").unwrap_or(0);
                    let seg_end = t[at..].find("/>").map(|x| at + x).unwrap_or(t.len());
                    let seg = &t[seg_start..seg_end];
                    if let Some(ti) = seg.find("Target=\"") {
                        let v: String = seg[ti + 8..].chars().take_while(|c| *c != '"').collect();
                        if v.starts_with("http") || v.starts_with("\\\\") || v.starts_with("file:") {
                            if seg.contains("attachedTemplate") { findings.push(f("high", "remote template", v, "template injection: the document pulls a template (and its macros) from a remote location")); }
                            else if seg.contains("oleObject") { findings.push(f("high", "remote OLE object", v, "linked object loaded from a remote location")); }
                            else if seg.contains("hyperlink") { findings.push(f("info", "hyperlink", v, "external link")); }
                            else { findings.push(f("warn", "external relationship", v, "resource fetched from outside the document")); }
                        }
                    }
                    from = at + 10;
                }
            } else if l.ends_with("document.xml") || l.ends_with("sheet1.xml") {
                let t = String::from_utf8_lossy(&e.data).to_ascii_lowercase();
                if t.contains("ddeauto") || t.contains("instrtext") && t.contains(" dde ") { findings.push(f("high", "DDE field", e.name.clone(), "DDE/DDEAUTO can run a command when the document opens")); }
                if t.contains("w:instrtext") && t.contains("includetext") { findings.push(f("warn", "INCLUDETEXT field", e.name.clone(), "pulls text from another file or URL")); }
            }
        }
    } else if b.starts_with(b"{\\rt") || b.starts_with(&[0x7b, 0x5c, 0x72]) {
        file_kind = "RTF document";
        let low = String::from_utf8_lossy(b).to_ascii_lowercase();
        if low.contains("\\objdata") { findings.push(f("warn", "embedded OLE object", "objdata".into(), "RTF carries an embedded object (hex)")); saw_embed = true; }
        if low.contains("\\objupdate") { findings.push(f("high", "auto-updating object", "objupdate".into(), "object is activated when the file opens")); saw_embed = true; }
        if low.contains("equation.3") || low.contains("equation3") { findings.push(f("high", "Equation Editor object", "Equation.3".into(), "classic exploit target (CVE-2017-11882 family)")); saw_embed = true; }
        if low.contains("\\objclass") { findings.push(f("info", "object class set", "objclass".into(), "check which class is embedded")); saw_embed = true; }
        let hexrun = b.windows(64).filter(|w| w.iter().all(|c| c.is_ascii_hexdigit())).count();
        if hexrun > 0 { findings.push(f("info", "large hex blob", format!("{hexrun}+ windows"), "hex-encoded payload data")); }
    } else {
        file_kind = "OLE compound document (doc/xls/ppt)";
        let u16s: Vec<u8> = "_VBA_PROJECT".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let macros: Vec<u8> = "Macros".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        if b.windows(u16s.len()).any(|w| w == &u16s[..]) || b.windows(macros.len()).any(|w| w == &macros[..]) {
            findings.push(f("warn", "VBA macros present", "_VBA_PROJECT".into(), "legacy document carries a VBA project"));
            vba_blobs.push(("ole".into(), b.to_vec()));
            saw_macro = true;
        }
        let enc_pkg: Vec<u8> = "EncryptedPackage".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let enc_info: Vec<u8> = "EncryptionInfo".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        if b.windows(enc_pkg.len()).any(|w| w == &enc_pkg[..]) || b.windows(enc_info.len()).any(|w| w == &enc_info[..]) {
            findings.push(f("warn", "encrypted document", "EncryptionInfo / EncryptedPackage".into(), "the file is password-protected: its contents, including any macros, cannot be inspected statically"));
            encrypted = true;
        }
        let eq: Vec<u8> = "Equation Native".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        if b.windows(eq.len()).any(|w| w == &eq[..]) {
            findings.push(f("high", "Equation Editor object", "Equation Native".into(), "classic exploit target (CVE-2017-11882 family)"));
            saw_embed = true;
        }
    }
    // inspect VBA source
    for (name, blob) in &vba_blobs {
        let src = find_vba_source(blob);
        if src.is_empty() { findings.push(f("info", "VBA source not recovered", name.clone(), "stream may be fragmented, encrypted or stomped: source could not be read statically")); continue; }
        let low = src.to_ascii_lowercase();
        for &(pat, sev, kind, note) in VBA_PATTERNS {
            if low.contains(pat) && !findings.iter().any(|x| x.kind == kind && x.value == pat) { findings.push(f(sev, kind, pat.into(), note)); }
        }
        let chr = low.matches("chr(").count() + low.matches("chrw(").count();
        if chr >= 20 { findings.push(f("warn", "Chr() string building", format!("{chr} calls"), "strings assembled from character codes: obfuscation")); }
        let inner = crate::script_scan::scan(src.as_bytes());
        for x in inner.findings { if x.kind == "url" && !findings.iter().any(|y| y.value == x.value) { findings.push(x); } }
        findings.push(f("info", "VBA source recovered", format!("{} chars", src.len()), "decompressed with MS-OVBA and scanned as text"));
    }
    if !saw_macro && !saw_embed && !encrypted {
        findings.push(f("info", "no macros, no embedded objects", file_kind.to_string(), "nothing in this file runs code on open: no VBA project, no XLM macro sheet, no ActiveX and no embedded object"));
    }
    let mut score = 0u32;
    let mut unclassified: Vec<String> = Vec::new();
    for x in &findings {
        score += match (x.severity.as_str(), x.kind.as_str()) {
            ("high", _) => 25,
            ("warn", _) => 10,
            ("info", "no macros, no embedded objects") => 0,
            ("info", "ActiveX control" | "object class set" | "large hex blob" | "hyperlink" | "CreateObject" | "Environ" | "VBA source recovered" | "VBA source not recovered") => 1,
            ("info", other) => {
                unclassified.push(other.to_string());
                0
            }
            _ => 0,
        };
    }
    if !unclassified.is_empty() {
        unclassified.sort();
        unclassified.dedup();
        findings.push(f("info", "unclassified finding", unclassified.join(", "), "these kinds have no decided weight and score zero: give them one in the scoring match"));
    }
    findings.sort_by_key(|x| match x.severity.as_str() { "high" => 0, "warn" => 1, _ => 2 });
    ScriptReport { file_kind: file_kind.into(), layers: 0, score: score.min(100), findings }
}

pub fn mitre(r: &ScriptReport) -> Vec<(String, String)> {
    let mut s = std::collections::BTreeSet::new();
    for x in &r.findings {
        let t: &[(&str, &str)] = match x.kind.as_str() {
            "VBA macros present" | "VBA Shell" | "WScript.Shell" | "CreateObject" => &[("T1059.005", "Visual Basic")],
            "auto-run macro" => &[("T1204.002", "User Execution: Malicious File")],
            "PowerShell in macro" => &[("T1059.001", "PowerShell")],
            "cmd.exe in macro" => &[("T1059.003", "Windows Command Shell")],
            "URLDownloadToFile" | "XMLHTTP" | "ADODB.Stream" | "url" => &[("T1105", "Ingress Tool Transfer")],
            "remote template" => &[("T1221", "Template Injection")],
            "remote OLE object" | "external relationship" => &[("T1221", "Template Injection")],
            "DDE field" => &[("T1559.002", "Dynamic Data Exchange")],
            "Equation Editor object" | "auto-updating object" => &[("T1203", "Exploitation for Client Execution")],
            "Chr() string building" | "CallByName" => &[("T1027", "Obfuscated Files or Information")],
            "VirtualAlloc" | "CreateThread" | "RtlMoveMemory" => &[("T1055", "Process Injection")],
            "mshta" => &[("T1218.005", "System Binary Proxy Execution: Mshta")],
            "embedded executable" => &[("T1204.002", "User Execution: Malicious File")],
            _ => &[],
        };
        for (i, n) in t { s.insert((i.to_string(), n.to_string())); }
    }
    s.into_iter().collect()
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn report(kinds: &[&str]) -> ScriptReport {
        ScriptReport { file_kind: "Office Open XML document".into(), layers: 0, score: 0, findings: kinds.iter().map(|k| Finding { kind: (*k).into(), severity: "info".into(), layer: 0, value: String::new(), note: String::new() }).collect() }
    }

    #[test]
    fn a_document_with_recovered_vba_names_the_source_it_matched() {
        let mut r = report(&["VBA source recovered"]);
        for (pat, _, kind, _) in VBA_PATTERNS.iter().take(3) {
            r.findings.push(Finding { kind: (*kind).into(), severity: "warn".into(), layer: 0, value: (*pat).into(), note: String::new() });
        }
        let c = coverage(&[0u8; 100], &r);
        assert_eq!(c, format!("3 of {} VBA pattern(s) appear in the recovered VBA source, 100 byte(s) of the document searched", VBA_PATTERNS.len()));
    }

    #[test]
    fn recovered_source_with_no_pattern_hit_points_at_no_list() {
        let r = report(&["VBA source recovered"]);
        let c = coverage(&[0u8; 100], &r);
        assert_eq!(c, format!("0 of {} VBA pattern(s) appear in the recovered VBA source, 100 byte(s) of the document searched", VBA_PATTERNS.len()));
    }

    #[test]
    fn a_document_with_no_recovered_vba_says_the_patterns_had_nothing_to_match() {
        let c = coverage(&[0u8; 100], &report(&["no macros, no embedded objects"]));
        assert_eq!(c, format!("100 byte(s) of the document searched for a VBA project marker; no VBA source was recovered, so the {} VBA pattern(s) had nothing to match", VBA_PATTERNS.len()));
    }
}

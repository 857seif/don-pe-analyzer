//! IOC export (plain JSON and a STIX 2.1 bundle) and YARA rule generation.
//! Works on any file: PE, Java archive, script or unknown bytes. Static only.
//! Generated rules are a starting point: review them against clean files before using them.
use crate::{hashes, pe_info, strings};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize, Debug, Default)]
pub struct IocSet {
    pub file_type: String,
    pub size: usize,
    pub md5: String,
    pub sha256: String,
    pub imphash: Option<String>,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub emails: Vec<String>,
    #[serde(default)]
    pub crypto: Vec<String>,
    pub config: Vec<(String, String)>,
    pub mitre: Vec<(String, String)>,
}

pub fn collect(bytes: &[u8]) -> IocSet {
    let mut s = IocSet { size: bytes.len(), md5: hashes::hex(&hashes::md5(bytes)), sha256: hashes::hex(&hashes::sha256(bytes)), ..Default::default() };
    let found = strings::extract(bytes, 5);
    let io = strings::find_iocs(&found);
    let mut urls: BTreeSet<String> = io.urls.into_iter().collect();
    let mut ips: BTreeSet<String> = io.ips.into_iter().collect();
    let domains: BTreeSet<String> = io.domains.into_iter().collect();
    let emails: BTreeSet<String> = io.emails.into_iter().collect();
    s.config = crate::capecfg::extract(&found).into_iter().map(|c| (c.kind, c.value)).collect();
    let mut mitre: BTreeSet<(String, String)> = BTreeSet::new();
    if crate::java_scan::is_java(bytes) {
        s.file_type = "java".into();
        let r = crate::java_scan::scan(bytes);
        for (k, v) in r.iocs { if k == "url" { urls.insert(v); } else { ips.insert(v); } }
        mitre.extend(r.mitre);
    } else if crate::office_scan::is_office(bytes) {
        s.file_type = "office".into();
        let r = crate::office_scan::scan(bytes);
        mitre.extend(crate::office_scan::mitre(&r));
        for f in r.findings { if f.value.starts_with("http") { urls.insert(f.value.clone()); } }
    } else if let Ok(p) = pe_info::parse(bytes.to_vec()) {
        s.file_type = "pe".into();
        s.imphash = hashes::imphash(&p.imports).map(|x| hashes::hex(&hashes::md5(x.as_bytes())));
        let hits = crate::apis::scan(&p.imports, &p.delay_imports);
        for m in crate::mitre::map(&hits) { mitre.insert((m.technique, m.name)); }
    } else if crate::script_scan::looks_like_script(bytes) {
        s.file_type = "script".into();
        let r = crate::script_scan::scan(bytes);
        mitre.extend(crate::script_scan::mitre(&r));
        for f in r.findings { if f.value.starts_with("http") { urls.insert(f.value.clone()); } }
    } else { s.file_type = "unknown".into(); }
    s.urls = urls.into_iter().collect();
    s.ips = ips.into_iter().collect();
    s.domains = domains.into_iter().collect();
    s.emails = emails.into_iter().collect();
    s.crypto = crate::classify::classify(&found).crypto_addresses;
    s.mitre = mitre.into_iter().collect();
    s
}

fn fake_uuid(seed: &str) -> String {
    let h = hashes::hex(&hashes::sha256(seed.as_bytes()));
    format!("{}-{}-4{}-a{}-{}", &h[0..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
}

fn now_iso() -> String {
    let secs = crate::wallclock::unix_now() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil from days (Howard Hinnant)
    let z = days + 719468; let era = z.div_euclid(146097); let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1; let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

fn pat_escape(s: &str) -> String { s.replace('\\', "\\\\").replace('\'', "\\'") }

pub fn stix(s: &IocSet) -> serde_json::Value {
    let ts = now_iso();
    let mut objs = Vec::new();
    let mut add = |name: &str, pattern: String, desc: &str| {
        objs.push(serde_json::json!({
            "type": "indicator", "spec_version": "2.1", "id": format!("indicator--{}", fake_uuid(&pattern)),
            "created": ts, "modified": ts, "name": name, "description": desc, "pattern": pattern,
            "pattern_type": "stix", "valid_from": ts, "labels": ["malicious-activity"],
        }));
    };
    add("file hash", format!("[file:hashes.'SHA-256' = '{}']", s.sha256), "SHA-256 of the analysed file (static analysis by Don; not a verdict)");
    add("file hash", format!("[file:hashes.MD5 = '{}']", s.md5), "MD5 of the analysed file");
    for u in &s.urls { add("url", format!("[url:value = '{}']", pat_escape(u)), "URL found as a string in the file"); }
    for i in &s.ips {
        // IPv6 addresses go out as ipv6-addr, not ipv4-addr
        if i.contains(':') {
            add("ip", format!("[ipv6-addr:value = '{}']", pat_escape(i)), "IPv6 address found as a string in the file");
        } else {
            add("ip", format!("[ipv4-addr:value = '{}']", pat_escape(i)), "IPv4 address found as a string in the file");
        }
    }
    for d in &s.domains { add("domain", format!("[domain-name:value = '{}']", pat_escape(d)), "domain found as a string in the file"); }
    for e in &s.emails { add("email", format!("[email-addr:value = '{}']", pat_escape(e)), "e-mail address found as a string in the file"); }
    for (k, v) in &s.config { if k == "mutex" { add("mutex", format!("[mutex:name = '{}']", pat_escape(v)), "mutex name found in the file"); } }
    serde_json::json!({"type": "bundle", "id": format!("bundle--{}", fake_uuid(&s.sha256)), "objects": objs})
}

fn yara_str(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() { match c { '\\' => o.push_str("\\\\"), '"' => o.push_str("\\\""), c if (c as u32) < 32 || (c as u32) > 126 => {}, c => o.push(c) } }
    o
}

pub fn yara(bytes: &[u8]) -> String {
    let s = collect(bytes);
    let mut cand: Vec<String> = Vec::new();
    for u in &s.urls { cand.push(u.clone()); }
    for (k, v) in &s.config { if v.len() >= 6 && k != "base64 payload" { cand.push(v.clone()); } }
    for d in &s.domains { cand.push(d.clone()); }
    for i in &s.ips { cand.push(i.clone()); }
    if s.file_type == "java" {
        let r = crate::java_scan::scan(bytes);
        if !r.main_class.is_empty() { cand.push(r.main_class.clone()); }
    }
    let mut seen = BTreeSet::new();
    cand.retain(|c| c.len() >= 6 && c.len() <= 200 && c.is_ascii() && seen.insert(c.clone()));
    cand.truncate(15);
    let name = format!("don_{}_{}", s.file_type, &s.sha256[..12]);
    let mut o = String::new();
    o.push_str(&format!("// Generated by Don from static strings. Review before use: test against clean files.\n// sample sha256: {}\nrule {} {{\n  meta:\n    description = \"auto-generated from static strings (hash {})\"\n    sha256 = \"{}\"\n", s.sha256, name, &s.sha256[..16], s.sha256));
    if cand.is_empty() { o.push_str("    note = \"no strong strings found, no rule body generated\"\n  condition:\n    false\n}\n"); return o; }
    o.push_str("  strings:\n");
    for (i, c) in cand.iter().enumerate() { o.push_str(&format!("    $s{} = \"{}\" ascii wide\n", i, yara_str(c))); }
    let need = if cand.len() >= 4 { 2 } else { 1 };
    let magic = match s.file_type.as_str() { "pe" => "uint16(0) == 0x5A4D and ", "java" => "(uint32(0) == 0x04034b50 or uint32be(0) == 0xCAFEBABE) and ", _ => "" };
    o.push_str(&format!("  condition:\n    {}{} of them\n}}\n", magic, need));
    o
}

/// Write a case folder: IOC json, STIX bundle, YARA rule, a short summary, and the recovered source/layers when the file type has one.
/// Returns the names of the files written. Nothing is executed; the sample itself is NOT copied.
pub fn case(bytes: &[u8], dir: &std::path::Path, label: &str) -> std::io::Result<Vec<String>> {
    std::fs::create_dir_all(dir)?;
    let mut w: Vec<String> = vec![];
    let iocs = collect(bytes);
    let mut put = |name: &str, body: String| -> std::io::Result<()> { std::fs::write(dir.join(name), body)?; w.push(name.to_string()); Ok(()) };
    put("ioc.json", serde_json::to_string_pretty(&iocs).unwrap_or_default())?;
    put("stix.json", serde_json::to_string_pretty(&stix(&iocs)).unwrap_or_default())?;
    put("rule.yar", yara(bytes))?;
    let mut kind = "unknown".to_string(); let mut extra = String::new();
    if crate::apk_scan::is_apk(bytes) || crate::apk_scan::is_dex(bytes) { kind = "android".into(); let r = crate::apk_scan::scan(bytes); extra = format!("score {}/100, {} findings", r.score, r.findings.len()); put("findings.txt", r.findings.iter().map(|f| format!("[{}] {}: {} - {}", f.severity, f.kind, f.value, f.note)).collect::<Vec<_>>().join("\n"))?; }
    else if crate::java_scan::is_java(bytes) { kind = "java".into(); let r = crate::java_scan::scan(bytes); extra = format!("score {}/100, {} findings", r.score, r.findings.len()); put("decompiled.txt", crate::java_dis::render(bytes, false))?; }
    else if crate::python_scan::is_python(bytes) { kind = "python".into(); put("python.txt", crate::python_scan::report(bytes, false))?; }
    else if crate::elf_scan::is_elf(bytes) { kind = "elf".into(); put("elf.txt", crate::elf_scan::report(bytes))?; }
    else if crate::script_scan::looks_like_script(bytes) { kind = "script".into(); let r = crate::script_scan::scan(bytes); extra = format!("score {}/100, {} findings", r.score, r.findings.len()); put("layers.txt", crate::script_deobf::layers_text(bytes))?; }
    else if bytes.starts_with(b"MZ") { kind = "pe".into(); }
    let esc = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let tri = crate::triage::triage(bytes);
    let mut html = format!("<!doctype html><meta charset=utf-8><title>Don case: {}</title><style>body{{background:#0b111a;color:#e6edf3;font:14px/1.5 system-ui,sans-serif;max-width:900px;margin:30px auto;padding:0 16px}}pre{{background:#0d141f;border:1px solid #1c2736;border-radius:8px;padding:12px;overflow:auto}}h1,h2{{color:#00e5ff}}</style><h1>Don case: {}</h1><h2>Triage</h2><pre>{}</pre>", esc(label), esc(label), esc(&tri));
    for name in ["findings.txt", "decompiled.txt", "python.txt", "layers.txt"] {
        if let Ok(t) = std::fs::read_to_string(dir.join(name)) { let cut: String = t.chars().take(60000).collect(); html.push_str(&format!("<h2>{}</h2><pre>{}</pre>", name, esc(&cut))); }
    }
    html.push_str(&format!("<h2>Indicators</h2><pre>{}</pre><p>Static analysis only. The sample was never run and is not copied.</p>", esc(&serde_json::to_string_pretty(&iocs).unwrap_or_default())));
    std::fs::write(dir.join("report.html"), html)?; w.push("report.html".into());
    let summary = format!("Don case: {}\nfile type: {}\nsize: {} bytes\nmd5: {}\nsha256: {}\n{}\nfiles: {}\nstatic analysis only, the sample was never run and is not copied into this folder.\n", label, kind, bytes.len(), iocs.md5, iocs.sha256, extra, w.join(", "));
    std::fs::write(dir.join("SUMMARY.txt"), summary)?; w.push("SUMMARY.txt".into());
    Ok(w)
}

#[derive(Serialize, Debug, Default)]
pub struct FolderIocs {
    pub folder: String,
    pub files: Vec<(String, IocSet)>,
    pub urls: Vec<(String, usize)>,
    pub ips: Vec<(String, usize)>,
    pub domains: Vec<(String, usize)>,
    pub emails: Vec<(String, usize)>,
}

fn tally(map: &mut std::collections::BTreeMap<String, usize>, values: &[String]) {
    for v in values {
        *map.entry(v.clone()).or_insert(0) += 1;
    }
}

pub fn folder_iocs(dir: &std::path::Path) -> std::io::Result<FolderIocs> {
    let mut out = FolderIocs { folder: dir.to_string_lossy().into_owned(), ..Default::default() };
    let mut urls = std::collections::BTreeMap::new();
    let mut ips = std::collections::BTreeMap::new();
    let mut domains = std::collections::BTreeMap::new();
    let mut emails = std::collections::BTreeMap::new();
    for path in crate::triage::list_files(dir)? {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        if bytes.is_empty() {
            continue;
        }
        let set = collect(&bytes);
        tally(&mut urls, &set.urls);
        tally(&mut ips, &set.ips);
        tally(&mut domains, &set.domains);
        tally(&mut emails, &set.emails);
        let name = path.strip_prefix(dir).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        out.files.push((name, set));
    }
    let rank = |m: std::collections::BTreeMap<String, usize>| -> Vec<(String, usize)> {
        let mut v: Vec<(String, usize)> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    };
    out.urls = rank(urls);
    out.ips = rank(ips);
    out.domains = rank(domains);
    out.emails = rank(emails);
    Ok(out)
}

pub fn folder_iocs_text(f: &FolderIocs) -> String {
    let mut o = format!("folder indicators: {} ({} file(s))\n", f.folder, f.files.len());
    for (label, list) in [("URLs", &f.urls), ("IPv4", &f.ips), ("domains", &f.domains), ("emails", &f.emails)] {
        o.push_str(&format!("\n{label} ({}):\n", list.len()));
        if list.is_empty() {
            o.push_str("  none\n");
        }
        for (v, n) in list.iter().take(200) {
            o.push_str(&format!("  {v}  [{} file(s)]\n", n));
        }
        if list.len() > 200 {
            o.push_str(&format!("  ... {} more (use --csv or --json for the full list)\n", list.len() - 200));
        }
    }
    o.push_str("\nper file:\n");
    for (name, s) in f.files.iter().take(500) {
        o.push_str(&format!(
            "  {name}  [{}]  {} url(s), {} ip(s), {} domain(s), {} email(s)  sha256 {}\n",
            if s.file_type.is_empty() { "unknown" } else { &s.file_type },
            s.urls.len(),
            s.ips.len(),
            s.domains.len(),
            s.emails.len(),
            &s.sha256[..16.min(s.sha256.len())]
        ));
    }
    o.push_str("\nstatic extraction from strings and file structure; nothing was executed\n");
    o
}

pub fn folder_iocs_csv(f: &FolderIocs) -> String {
    let mut o = String::from("kind,value,files\n");
    for (kind, list) in [("url", &f.urls), ("ipv4", &f.ips), ("domain", &f.domains), ("email", &f.emails)] {
        for (v, n) in list {
            let esc = if v.contains(',') || v.contains('"') { format!("\"{}\"", v.replace('"', "\"\"")) } else { v.clone() };
            o.push_str(&format!("{kind},{esc},{n}\n"));
        }
    }
    o
}

pub fn folder_iocs_json(f: &FolderIocs) -> String {
    serde_json::to_string_pretty(f).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod folder_tests {
    use super::*;

    #[test]
    fn a_folder_rolls_its_indicators_up_by_count() {
        let d = std::env::temp_dir().join(format!("don_folder_iocs_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.txt"), b"http://shared.test/x http://a.test/1\n").unwrap();
        std::fs::write(d.join("b.txt"), b"http://shared.test/x 10.0.0.5\n").unwrap();
        let f = folder_iocs(&d).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(f.files.len(), 2);
        assert!(f.urls.iter().any(|(v, n)| v.contains("shared.test") && *n == 2), "{:?}", f.urls);
        assert!(f.ips.iter().any(|(v, _)| v.contains("10.0.0.5")), "{:?}", f.ips);
        let csv = folder_iocs_csv(&f);
        assert!(csv.starts_with("kind,value,files\n"), "{csv}");
        assert!(csv.contains("url,http://shared.test/x,2"), "{csv}");
        let j = folder_iocs_json(&f);
        assert!(j.contains("\"files\"") && j.contains("shared.test"), "{j}");
        let t = folder_iocs_text(&f);
        assert!(t.contains("folder indicators") && t.contains("[2 file(s)]"), "{t}");
    }
}

//! Browser extension analysis: Chrome/Edge .crx and Firefox .xpi (static, no execution).
//! Unpacks the archive in memory, scores manifest permissions, and runs the
//! existing script scanner over every JavaScript file inside.
use crate::java_scan::read_zip;
use crate::script_scan::{Finding, ScriptReport};

fn push(out: &mut Vec<Finding>, sev: &str, kind: &str, value: String, note: String) {
    out.push(Finding { kind: kind.into(), severity: sev.into(), layer: 0, value, note });
}

/// CRX3 header: "Cr24", u32 version, u32 header-size, then the zip.
pub fn crx_zip_start(b: &[u8]) -> Option<usize> {
    if b.len() < 16 || !b.starts_with(b"Cr24") { return None; }
    let ver = u32::from_le_bytes(b[4..8].try_into().ok()?);
    if ver != 3 { return None; }
    let hsz = u32::from_le_bytes(b[8..12].try_into().ok()?) as usize;
    let z = 12 + hsz;
    if z + 4 <= b.len() && b[z..].starts_with(b"PK\x03\x04") { Some(z) } else { None }
}

pub fn is_extension(b: &[u8]) -> bool {
    if crx_zip_start(b).is_some() { return true; }
    if !b.starts_with(b"PK") { return false; }
    match read_zip(b) {
        Some(es) => es.iter().any(|e| e.name == "manifest.json") && (es.iter().any(|e| e.name == "manifest.json" && e.data.windows(12).any(|w| w == b"applications") || e.data.windows(16).any(|w| w == b"browser_specific")) || es.iter().any(|e| e.name == "install.rdf")),
        None => false,
    }
}

/// High-risk WebExtension permissions (public documentation).
const RISKY_PERMS: &[(&str, &str)] = &[
    ("<all_urls>", "reads and changes every page on every site"),
    ("*://*/*", "reads and changes every page on every site"),
    ("webRequest", "sees and can modify all network traffic"),
    ("webRequestBlocking", "can block/modify all network traffic in real time"),
    ("cookies", "reads and writes cookies on permitted sites (session theft)"),
    ("tabs", "sees every open tab and URL"),
    ("history", "reads full browsing history"),
    ("bookmarks", "reads and changes bookmarks"),
    ("downloads", "can download files to disk"),
    ("downloads.open", "can open downloaded files"),
    ("nativeMessaging", "talks to a native helper program on the machine"),
    ("management", "can list/enable/disable other extensions"),
    ("proxy", "can route all traffic through a chosen server"),
    ("privacy", "can change browser privacy settings"),
    ("clipboardRead", "reads the clipboard"),
    ("clipboardWrite", "writes the clipboard (address swap)"),
    ("geolocation", "reads device location"),
    ("debugger", "full DevTools debugger access to pages"),
    ("pageCapture", "can save full page contents"),
    ("tabCapture", "can capture tab audio/video"),
    ("webNavigation", "sees every navigation"),
    ("contentSettings", "can change site content settings"),
    ("browsingData", "can delete browsing data (anti-forensics)"),
    ("unlimitedStorage", "stores unlimited local data"),
    ("identity", "OAuth identity access"),
];

pub fn scan_ext(bytes: &[u8]) -> ScriptReport {
    let mut f: Vec<Finding> = vec![];
    let (zip, kind) = match crx_zip_start(bytes) {
        Some(z) => (&bytes[z..], "Chrome/Edge extension (.crx)"),
        None => (bytes, "Firefox/WebExtension (.xpi/.zip)"),
    };
    let Some(es) = read_zip(zip) else {
        return ScriptReport { file_kind: kind.into(), layers: 0, score: 0, findings: vec![Finding { kind: "error".into(), severity: "warn".into(), layer: 0, value: "archive unreadable".into(), note: "zip inside the extension could not be read".into() }] };
    };
    let mut kind = format!("{kind} ({} files)", es.len());
    let mut js_files = 0;
    for e in &es {
        if e.name == "manifest.json" {
            if let Ok(m) = serde_json::from_slice::<serde_json::Value>(&e.data) {
                let mv = m.get("manifest_version").and_then(|v| v.as_u64()).unwrap_or(0);
                let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                let version = m.get("version").and_then(|v| v.as_str()).unwrap_or("?");
                kind = format!("{kind}: \"{name}\" v{version} (manifest v{mv})");
                let mut perms: Vec<String> = vec![];
                for key in ["permissions", "host_permissions", "optional_permissions"] {
                    if let Some(a) = m.get(key).and_then(|v| v.as_array()) {
                        for p in a { if let Some(s) = p.as_str() { perms.push(s.into()); } }
                    }
                }
                if let Some(cs) = m.get("content_scripts").and_then(|v| v.as_array()) {
                    for s in cs {
                        if let Some(matches) = s.get("matches").and_then(|v| v.as_array()) {
                            for mm in matches { if let Some(s) = mm.as_str() { perms.push(format!("content-script:{s}")); } }
                        }
                    }
                }
                for p in &perms {
                    if let Some((_, why)) = RISKY_PERMS.iter().find(|(k, _)| p == k || p.contains(k)) {
                        push(&mut f, "high", "permission", p.clone(), why.to_string());
                    } else if p.starts_with("*://") || p.starts_with("http") || p.starts_with("content-script:") {
                        push(&mut f, if p.contains("*") { "warn" } else { "info" }, "host access", p.clone(), "site the extension can read/change".into());
                    }
                }
                if let Some(u) = m.get("update_url").and_then(|v| v.as_str()) {
                    push(&mut f, "warn", "update_url", u.into(), "self-updates outside the browser store: code can change after review".into());
                }
                if let Some(bg) = m.get("background") {
                    let mut t = String::new();
                    if let Some(a) = bg.get("scripts").and_then(|v| v.as_array()) { t = a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "); }
                    if let Some(s) = bg.get("service_worker").and_then(|v| v.as_str()) { t = s.into(); }
                    if !t.is_empty() { push(&mut f, "info", "background", t, "always-running background code".into()); }
                }
                if m.get("content_security_policy").is_none() && mv == 2 {
                    push(&mut f, "info", "csp", "no content_security_policy".into(), "manifest v2 without CSP allows looser script sources".into());
                }
            }
        } else if e.name.ends_with(".js") && e.data.len() < 8 * 1024 * 1024 {
            js_files += 1;
            let r = crate::script_scan::scan(&e.data);
            for mut x in r.findings {
                x.layer = 1;
                x.value = format!("{}: {}", e.name, x.value);
                f.push(x);
            }
        }
    }
    if js_files > 0 { push(&mut f, "info", "javascript", js_files.to_string(), "JS files scanned for suspicious patterns".into()); }
    let score = f.iter().map(|x| match x.severity.as_str() { "high" => 15, "warn" => 5, _ => 0 }).sum::<u32>().min(100);
    ScriptReport { file_kind: kind, layers: 1, score, findings: f }
}

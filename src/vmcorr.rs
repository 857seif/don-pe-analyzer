//! Correlate a VM run's exported artifacts with Don's static analysis.
//!
//! After the analyst runs the sample inside THEIR OWN isolated VM (see
//! vmhandoff), they export observations: a Process Monitor CSV, a Regshot
//! comparison file, and any dropped files. This module reads those exports
//! (read-only; nothing in them is ever executed) and lines them up against the
//! sample's imports and strings: which static findings the live run confirmed,
//! and which behaviors only showed up dynamically.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::hashes::{hex, sha256};
use crate::pe_info::Parsed;
use crate::strings;

/// Dynamic events parsed from the exported artifacts.
#[derive(Default, Debug, Serialize, Clone)]
pub struct DynEvents {
    /// file paths touched (ProcMon file operations)
    pub files: Vec<String>,
    /// registry keys touched (ProcMon registry operations + Regshot)
    pub registry: Vec<String>,
    /// process/image names seen (ProcMon process operations)
    pub processes: Vec<String>,
    /// dropped files found in the artifacts folder: (name, sha256, size)
    pub dropped: Vec<(String, String, u64)>,
    /// how many artifact files were read
    pub sources: usize,
}

/// Correlation result.
#[derive(Default, Debug, Serialize)]
pub struct Correlation {
    /// static finding confirmed by the run, e.g. "import advapi32!CreateServiceA confirmed by service activity: ..."
    pub confirmed: Vec<String>,
    /// interesting dynamic-only observations (paths/keys not present in the sample's strings)
    pub dynamic_only: Vec<String>,
    /// strings in the sample that look like file paths / registry keys but were NOT touched in the run
    pub static_not_observed: Vec<String>,
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !s.is_empty() && !v.contains(&s) {
        v.push(s);
    }
}

/// Minimal CSV row splitter: handles quoted fields with embedded commas/quotes.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            quoted = true;
        } else if c == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// Parse a Process Monitor CSV export. Expected columns (any order):
/// Process Name, Operation, Path, Result.
pub fn parse_procmon_csv(text: &str, ev: &mut DynEvents) {
    let mut lines = text.lines();
    let Some(header) = lines.next() else { return };
    let cols = csv_fields(header);
    let find = |name: &str| cols.iter().position(|c| c.trim().eq_ignore_ascii_case(name));
    let (Some(op_i), Some(path_i)) = (find("Operation"), find("Path")) else { return };
    let proc_i = find("Process Name");
    ev.sources += 1;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let f = csv_fields(line);
        let get = |i: usize| f.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        let op = get(op_i).to_lowercase();
        let path = get(path_i);
        if path.is_empty() || path == "Path" {
            continue;
        }
        if op.contains("reg") {
            push_unique(&mut ev.registry, path);
        } else if op.contains("process") || op.contains("image") || op.contains("load") {
            let name = proc_i.map(|i| get(i)).unwrap_or_default();
            push_unique(&mut ev.processes, if name.is_empty() { path } else { format!("{name} ({path})") });
        } else {
            push_unique(&mut ev.files, path);
        }
    }
}

/// Parse a Regshot comparison file: lines that look like registry keys or values.
pub fn parse_regshot(text: &str, ev: &mut DynEvents) {
    let mut any = false;
    for line in text.lines() {
        let t = line.trim();
        let upper = t.to_uppercase();
        if upper.starts_with("HKLM") || upper.starts_with("HKCU") || upper.starts_with("HKU")
            || upper.starts_with("HKEY_LOCAL_MACHINE") || upper.starts_with("HKEY_CURRENT_USER")
        {
            push_unique(&mut ev.registry, t.to_string());
            any = true;
        }
    }
    if any {
        ev.sources += 1;
    }
}

/// Gather every artifact in a folder: .csv -> ProcMon, .txt/.log -> Regshot-style,
/// anything else -> dropped file (hashed, never opened for execution).
pub fn gather(dir: &Path) -> Result<DynEvents, String> {
    let mut ev = DynEvents::default();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    while let Some(d) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("cannot read {}: {e}", d.display()))?;
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    files.sort();
    for p in files {
        let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        match ext.as_str() {
            "csv" => {
                let text = std::fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
                parse_procmon_csv(&text, &mut ev);
            }
            "txt" | "log" => {
                let text = std::fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
                parse_regshot(&text, &mut ev);
            }
            _ => {
                let data = std::fs::read(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                ev.dropped.push((name, hex(&sha256(&data)), data.len() as u64));
                ev.sources += 1;
            }
        }
    }
    if ev.sources == 0 {
        return Err(format!("no usable artifacts in {} (want ProcMon .csv, Regshot .txt/.log, or dropped files)", dir.display()));
    }
    Ok(ev)
}

fn looks_like_path(s: &str) -> bool {
    (s.contains(":\\") || s.starts_with("\\\\")) && s.len() > 6 && s.len() < 200
}

fn looks_like_regkey(s: &str) -> bool {
    let u = s.to_uppercase();
    (u.starts_with("HKLM") || u.starts_with("HKCU") || u.contains("\\CURRENTVERSION\\")) && s.len() < 200
}

/// Correlate the run against the static analysis of the sample.
pub fn correlate(p: &Parsed, ev: &DynEvents) -> Correlation {
    let mut c = Correlation::default();
    let dyn_blob = format!(
        "{}\n{}\n{}",
        ev.files.join("\n").to_lowercase(),
        ev.registry.join("\n").to_lowercase(),
        ev.processes.join("\n").to_lowercase()
    );

    // 1. imported DLLs and APIs confirmed by dynamic activity
    let mut seen_dlls: Vec<String> = Vec::new();
    for imp in &p.imports {
        let dll = imp.dll.to_lowercase();
        if !seen_dlls.contains(&dll) {
            seen_dlls.push(dll.clone());
            if dyn_blob.contains(&dll) {
                push_unique(&mut c.confirmed, format!("imported DLL {} appears in the run (loaded/touched)", imp.dll));
            }
        }
    }
    // high-intent API families: import + matching dynamic category
    let families: &[(&str, &[&str], &str)] = &[
        ("service", &["createservice", "openservice", "startservice", "openscmanager"], "service/persistence activity in the run"),
        ("file-drop", &["createfile", "writefile", "copyfile", "movefile"], "file creation activity in the run"),
        ("registry", &["regsetvalue", "regcreatekey", "regopenkey"], "registry writes in the run"),
        ("network", &["urldownloadtofile", "internetopen", "httpopenrequest", "wsastartup", "connect"], "network-capable APIs imported; check for network indicators"),
        ("process", &["createprocess", "shellexecute", "winexec"], "process launch activity in the run"),
        ("injection", &["virtualallocex", "writeprocessmemory", "createremotethread"], "cross-process primitives imported"),
    ];
    let imported: Vec<String> = p.imports.iter().map(|i| i.name.to_lowercase()).collect();
    for (label, needles, desc) in families {
        if imported.iter().any(|n| needles.iter().any(|k| n.contains(k))) {
            // only claim a match when the run actually holds that kind of activity
            let observed = match *label {
                "file-drop" => !ev.files.is_empty(),
                "registry" => !ev.registry.is_empty(),
                "process" => !ev.processes.is_empty(),
                "service" => dyn_blob.contains("\\services\\") || dyn_blob.contains("sc.exe"),
                _ => false,
            };
            if observed {
                push_unique(&mut c.confirmed, format!("static import family '{label}' matches dynamic evidence: {desc}"));
            } else {
                push_unique(&mut c.static_not_observed, format!("import family '{label}' present (capability only), not observed in the run"));
            }
        }
    }

    // 2. strings in the sample that name paths/keys: observed or not
    let strs = strings::extract(&p.bytes, 6);
    for f in &strs {
        let t = f.text.trim();
        if looks_like_path(t) {
            if ev.files.iter().any(|x| x.eq_ignore_ascii_case(t) || x.to_lowercase().contains(&t.to_lowercase())) {
                push_unique(&mut c.confirmed, format!("string path observed in the run: {t}"));
            } else {
                push_unique(&mut c.static_not_observed, format!("path string not touched in the run: {t}"));
            }
        } else if looks_like_regkey(t) {
            if ev.registry.iter().any(|x| x.to_lowercase().contains(&t.to_lowercase())) {
                push_unique(&mut c.confirmed, format!("string registry key observed in the run: {t}"));
            } else {
                push_unique(&mut c.static_not_observed, format!("registry string not touched in the run: {t}"));
            }
        }
    }

    // 3. dynamic-only: touched paths/keys that no string in the sample mentions
    for x in ev.files.iter().chain(ev.registry.iter()) {
        let lx = x.to_lowercase();
        let known = strs.iter().any(|f| !f.text.is_empty() && lx.contains(&f.text.trim().to_lowercase()) && f.text.trim().len() >= 8);
        let boring = lx.contains("\\windows\\") || lx.contains("\\system32\\") || lx.ends_with(".dll");
        if !known && !boring {
            push_unique(&mut c.dynamic_only, format!("touched in the run but not found in the sample's strings: {x}"));
        }
    }
    c.dynamic_only.truncate(50);
    c.static_not_observed.truncate(50);
    c
}

pub fn to_text(sample: &str, ev: &DynEvents, c: &Correlation) -> String {
    let mut o = String::new();
    o.push_str(&format!("VM-run correlation for {sample}\n"));
    o.push_str(&format!("artifacts: {} source(s), {} file ops, {} registry ops, {} process events, {} dropped file(s)\n", ev.sources, ev.files.len(), ev.registry.len(), ev.processes.len(), ev.dropped.len()));
    o.push_str(&format!("\n== Confirmed by the run ({}) ==\n", c.confirmed.len()));
    for x in &c.confirmed {
        o.push_str(&format!("  + {x}\n"));
    }
    o.push_str(&format!("\n== Dynamic-only observations ({}) ==\n", c.dynamic_only.len()));
    for x in &c.dynamic_only {
        o.push_str(&format!("  * {x}\n"));
    }
    o.push_str(&format!("\n== Static strings not observed in the run ({}) ==\n", c.static_not_observed.len()));
    for x in &c.static_not_observed {
        o.push_str(&format!("  - {x}\n"));
    }
    if !ev.dropped.is_empty() {
        o.push_str(&format!("\n== Dropped files ({}) ==\n", ev.dropped.len()));
        for (name, hash, size) in &ev.dropped {
            o.push_str(&format!("  {name} ({size} bytes) sha256 {hash}\n"));
        }
    }
    o.push_str("\nAll artifacts were read only. Nothing was executed by Don; the run happened inside your isolated VM.\n");
    o
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Append an isolated-VM correlation section to an HTML report.
pub fn append_html(html: &str, ev: &DynEvents, c: &Correlation) -> String {
    let mut h = html.to_string();
    h.push_str("<h2>Isolated-VM run correlation</h2><p><em>Artifacts exported from the user's own isolated VM (network off). Read-only; nothing executed by Don.</em></p><ul>");
    for x in &c.confirmed {
        h.push_str(&format!("<li>confirmed: {}</li>", esc(x)));
    }
    for x in &c.dynamic_only {
        h.push_str(&format!("<li>dynamic-only: {}</li>", esc(x)));
    }
    for x in &c.static_not_observed {
        h.push_str(&format!("<li>not observed: {}</li>", esc(x)));
    }
    h.push_str("</ul>");
    if !ev.dropped.is_empty() {
        h.push_str("<h3>Dropped files</h3><ul>");
        for (name, hash, size) in &ev.dropped {
            h.push_str(&format!("<li>{} ({} bytes) {}</li>", esc(name), size, esc(hash)));
        }
        h.push_str("</ul>");
    }
    h
}

/// Append an isolated-VM correlation section to a Markdown report.
pub fn append_markdown(md: &str, ev: &DynEvents, c: &Correlation) -> String {
    let mut m = md.to_string();
    m.push_str("\n## Isolated-VM run correlation\n\n*Artifacts exported from the user's own isolated VM (network off). Read-only; nothing executed by Don.*\n\n");
    for x in &c.confirmed {
        m.push_str(&format!("- confirmed: {x}\n"));
    }
    for x in &c.dynamic_only {
        m.push_str(&format!("- dynamic-only: {x}\n"));
    }
    for x in &c.static_not_observed {
        m.push_str(&format!("- not observed: {x}\n"));
    }
    if !ev.dropped.is_empty() {
        m.push_str("\n### Dropped files\n\n");
        for (name, hash, size) in &ev.dropped {
            m.push_str(&format!("- {name} ({size} bytes) {hash}\n"));
        }
    }
    m
}

pub fn print_human(sample: &str, ev: &DynEvents, c: &Correlation) {
    print!("{}", to_text(sample, ev, c));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn procmon_csv_parses_operations_by_kind() {
        let csv = "\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\"\n\
                   \"1:00:00\",\"evil.exe\",\"100\",\"CreateFile\",\"C:\\Temp\\dropped.exe\",\"SUCCESS\",\"\"\n\
                   \"1:00:01\",\"evil.exe\",\"100\",\"RegSetValue\",\"HKLM\\SOFTWARE\\Evil\\Run\",\"SUCCESS\",\"\"\n\
                   \"1:00:02\",\"evil.exe\",\"100\",\"Process Create\",\"C:\\Windows\\cmd.exe\",\"SUCCESS\",\"\"";
        let mut ev = DynEvents::default();
        parse_procmon_csv(csv, &mut ev);
        assert_eq!(ev.sources, 1);
        assert!(ev.files.iter().any(|f| f.contains("dropped.exe")), "{:?}", ev.files);
        assert!(ev.registry.iter().any(|r| r.contains("Evil\\Run")), "{:?}", ev.registry);
        assert!(ev.processes.iter().any(|p| p.contains("cmd.exe")), "{:?}", ev.processes);
    }

    #[test]
    fn regshot_collects_keys() {
        let txt = "Regshot comparison\nHKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil: C:\\evil.exe\nsome comment\nHKCU\\Software\\Evil\\x: 1\n";
        let mut ev = DynEvents::default();
        parse_regshot(txt, &mut ev);
        assert_eq!(ev.sources, 1);
        assert_eq!(ev.registry.len(), 2, "{:?}", ev.registry);
    }

    #[test]
    fn csv_fields_handles_quotes() {
        let f = csv_fields("\"a, b\",\"c\"\"d\",e");
        assert_eq!(f, vec!["a, b".to_string(), "c\"d".to_string(), "e".to_string()]);
    }
}

//! Full YARA engine, built on yara-x (VirusTotal, BSD-3-Clause).
//!
//! This is the real YARA language: every string modifier, modules, `of` sets,
//! loops, and the standard conditions. The rules live on disk, one file per
//! namespace, and the whole folder is compiled once and reused for every file
//! that is scanned.
//!
//! Why this and not the hand-written matcher in `rules.rs`: `rules.rs` covers a
//! subset (no modules, no loops, limited regex) and exists so Don can run
//! without any third-party engine. When a folder of rules is given, this engine
//! is used instead, because rule authors write for real YARA.

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize, Clone, Debug)]
pub struct StrHit {
    pub id: String,
    pub offset: usize,
    pub data: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Match {
    pub rule: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub severity: String,
    pub description: String,
    pub meta: serde_json::Value,
    pub strings: Vec<StrHit>,
}

/// One scan: the matches plus what was loaded, so the UI can say both.
#[derive(Clone, Debug)]
pub struct ScanResult {
    pub matches: Vec<Match>,
    pub origin: String,
    pub rule_count: usize,
    pub files: usize,
    pub errors: Vec<String>,
}

pub struct Engine {
    rules: yara_x::Rules,
    pub files: usize,
    pub rule_count: usize,
    pub origin: String,
    /// Rule files that failed to compile, with the reason. One bad file does not
    /// stop the rest of the folder.
    pub errors: Vec<String>,
}

fn is_rule_file(p: &Path) -> bool {
    matches!(p.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref(), Some("yar") | Some("yara"))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out);
        } else if is_rule_file(&p) {
            out.push(p);
        }
    }
}

/// Every .yar / .yara file under `dir`, sorted so the load order is stable.
pub fn rule_files(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    walk(dir, &mut v);
    v.sort();
    v
}

fn count_rules(text: &str) -> usize {
    text.lines()
        .map(|l| l.trim_start())
        .filter(|l| {
            let l = l.strip_prefix("private ").unwrap_or(l);
            let l = l.strip_prefix("global ").unwrap_or(l);
            l.starts_with("rule ")
        })
        .count()
}

/// Rule names declared in one block of rule source, for `--list`.
pub fn rule_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim_start();
        let t = t.strip_prefix("private ").unwrap_or(t);
        let t = t.strip_prefix("global ").unwrap_or(t);
        if let Some(rest) = t.strip_prefix("rule ") {
            let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out
}

fn compile(files: &[(String, String)], origin: String) -> Result<Engine, String> {
    let mut c = yara_x::Compiler::new();
    let mut errors = Vec::new();
    let mut rule_count = 0usize;
    let mut used = 0usize;
    for (name, text) in files {
        rule_count += count_rules(text);
        // Our own bundled ruleset (and hand-written rule files that grew up with
        // the subset engine) reach the pe/hash/math modules without the import
        // line, because the subset engine did not need one. Real YARA does, so
        // add it when the source uses a module it never imported.
        let mut text = text.clone();
        for m in ["pe", "hash", "math"] {
            let uses = text.contains(&format!("{m}."));
            let imports = text.contains(&format!("import \"{m}\""));
            if uses && !imports {
                text = format!("import \"{m}\"\n{text}");
            }
        }
        let text = &text;
        // Namespace = the rule file's name, so a match says which file it came from.
        c.new_namespace(name);
        if let Err(e) = c.add_source(text.as_str()) {
            errors.push(format!("{name}: {e}"));
            continue;
        }
        used += 1;
    }
    let rules = c.build();
    if used == 0 {
        return Err(if errors.is_empty() {
            "no rule files found".to_string()
        } else {
            errors.join("\n")
        });
    }
    Ok(Engine { rules, files: used, rule_count, origin, errors })
}

/// Compile every rule file under `dir`.
pub fn load_dir(dir: &Path) -> Result<Engine, String> {
    if !dir.exists() {
        return Err(format!("rule folder {} does not exist", dir.display()));
    }
    let paths = rule_files(dir);
    if paths.is_empty() {
        return Err(format!("no .yar or .yara files under {}", dir.display()));
    }
    let mut files = Vec::new();
    for p in &paths {
        match std::fs::read_to_string(p) {
            Ok(t) => files.push((p.file_name().unwrap_or_default().to_string_lossy().to_string(), t)),
            Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
        }
    }
    compile(&files, format!("{} ({} rule file(s))", dir.display(), files.len()))
}

/// Compile a set of (name, source) pairs, one namespace each.
pub fn load_pairs(files: Vec<(String, String)>, origin: String) -> Result<Engine, String> {
    compile(&files, origin)
}

/// Compile one rule file or one block of rule source.
pub fn load_source(name: &str, text: &str) -> Result<Engine, String> {
    compile(&[(name.to_string(), text.to_string())], name.to_string())
}

fn preview(data: &[u8]) -> String {
    let mut s = String::new();
    for &b in data.iter().take(64) {
        if b.is_ascii_graphic() || b == b' ' {
            s.push(b as char);
        } else if b == b'\n' {
            s.push(' ');
        } else {
            s.push('.');
        }
    }
    if data.len() > 64 {
        s.push_str("...");
    }
    s
}

fn meta_str(meta: &serde_json::Value, keys: &[&str]) -> Option<String> {
    let arr = meta.as_array()?;
    for (k, v) in arr.iter().filter_map(|kv| kv.as_array().and_then(|a| Some((a.first()?, a.get(1)?)))) {
        let k = k.as_str().unwrap_or("");
        if keys.iter().any(|want| k.eq_ignore_ascii_case(want)) {
            return Some(match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            });
        }
    }
    None
}

impl Engine {
    pub fn scan(&self, bytes: &[u8]) -> Result<Vec<Match>, String> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let res = scanner.scan(bytes).map_err(|e| format!("scan failed: {e}"))?;
        let mut out = Vec::new();
        for r in res.matching_rules() {
            let meta = r.metadata().into_json();
            let mut strings = Vec::new();
            for p in r.patterns() {
                for m in p.matches() {
                    strings.push(StrHit { id: p.identifier().to_string(), offset: m.range().start, data: preview(m.data()) });
                }
            }
            strings.sort_by_key(|s| s.offset);
            strings.truncate(64);
            out.push(Match {
                rule: r.identifier().to_string(),
                namespace: r.namespace().to_string(),
                tags: r.tags().map(|t| t.identifier().to_string()).collect(),
                severity: meta_str(&meta, &["severity", "level", "threat_level"]).unwrap_or_else(|| "info".to_string()),
                description: meta_str(&meta, &["description", "desc", "comment"]).unwrap_or_default(),
                meta,
                strings,
            });
        }
        // Highest severity first, then rule name, so the report reads top-down.
        out.sort_by(|a, b| {
            severity_rank(&b.severity).cmp(&severity_rank(&a.severity)).then_with(|| a.rule.cmp(&b.rule))
        });
        Ok(out)
    }
}

/// Read a file and scan it with an already compiled engine.
pub fn scan_path(engine: &Engine, path: &Path) -> Result<ScanResult, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let matches = engine.scan(&bytes)?;
    Ok(ScanResult {
        matches,
        origin: engine.origin.clone(),
        rule_count: engine.rule_count,
        files: engine.files,
        errors: engine.errors.clone(),
    })
}

pub fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" | "moderate" | "warn" | "warning" => 3,
        "low" => 2,
        "info" | "informational" => 1,
        _ => 0,
    }
}

/// One line per match, for the terminal.
pub fn print_human(matches: &[Match], engine: &Engine) {
    if matches.is_empty() {
        println!("no rule matched ({} rule(s) from {})", engine.rule_count, engine.origin);
        return;
    }
    println!("{} rule(s) matched (of {} loaded from {})", matches.len(), engine.rule_count, engine.origin);
    for m in matches {
        let desc = if m.description.is_empty() { String::new() } else { format!(" - {}", m.description) };
        println!("  [{:<8}] {}{}", m.severity, m.rule, desc);
        if !m.tags.is_empty() {
            println!("            tags: {}", m.tags.join(", "));
        }
        for s in m.strings.iter().take(6) {
            println!("            {} at {:#x}: {}", s.id, s.offset, s.data);
        }
        if m.strings.len() > 6 {
            println!("            ... {} more match(es)", m.strings.len() - 6);
        }
    }
    if !engine.errors.is_empty() {
        println!("rule files that did not compile:");
        for e in &engine.errors {
            println!("  {e}");
        }
    }
}

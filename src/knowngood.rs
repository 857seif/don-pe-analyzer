//! Known-good list and rule suppression: the user's way to handle false positives.
//! Plain text file next to don.conf (override with DON_KNOWN_GOOD). Never hides evidence:
//! a known-good file still shows every finding, flagged "known-good (marked by you)".
//! Line format (tab separated):
//!   file <sha256> <unix-time> <note>
//!   rule <rule-name> <unix-time> <note>
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub kind: String, // "file" | "rule"
    pub key: String,  // sha256 or rule name
    pub when: u64,
    pub note: String,
}

pub fn path() -> PathBuf {
    if let Some(p) = std::env::var_os("DON_KNOWN_GOOD") {
        return PathBuf::from(p);
    }
    crate::config::config_path().with_file_name("known_good.txt")
}

fn parse(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.splitn(4, '\t');
            let kind = it.next()?.trim();
            let key = it.next()?.trim();
            if !matches!(kind, "file" | "rule") || key.is_empty() {
                return None;
            }
            let when = it.next().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
            let note = it.next().unwrap_or("").trim().replace('\t', " ");
            Some(Entry { kind: kind.into(), key: key.into(), when, note })
        })
        .collect()
}

pub fn load_from(p: &std::path::Path) -> Vec<Entry> {
    std::fs::read_to_string(p).map(|t| parse(&t)).unwrap_or_default()
}

pub fn load() -> Vec<Entry> {
    load_from(&path())
}

fn save_to(p: &std::path::Path, v: &[Entry]) -> std::io::Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut s = String::new();
    for e in v {
        s.push_str(&format!("{}\t{}\t{}\t{}\n", e.kind, e.key, e.when, e.note.replace(['\t', '\n', '\r'], " ")));
    }
    std::fs::write(p, s)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn add_to(p: &std::path::Path, kind: &str, key: &str, note: &str) -> std::io::Result<()> {
    let mut v = load_from(p);
    v.retain(|e| !(e.kind == kind && e.key.eq_ignore_ascii_case(key)));
    v.push(Entry { kind: kind.into(), key: key.to_string(), when: now(), note: note.to_string() });
    save_to(p, &v)
}

/// Copy the list to another file (for backup or another machine).
pub fn export_to(src: &std::path::Path, dest: &std::path::Path) -> std::io::Result<usize> {
    let v = load_from(src);
    save_to(dest, &v)?;
    Ok(v.len())
}

/// Merge entries from a list file; returns (added, skipped_invalid). Existing entries win.
pub fn import_from(dest: &std::path::Path, from: &std::path::Path) -> std::io::Result<(usize, usize)> {
    let text = std::fs::read_to_string(from)?;
    let mut cur = load_from(dest);
    let (mut added, mut bad) = (0, 0);
    for e in parse(&text) {
        let ok = match e.kind.as_str() {
            "file" => e.key.len() == 64 && e.key.chars().all(|c| c.is_ascii_hexdigit()),
            "rule" => !e.key.is_empty() && e.key.len() < 100,
            _ => false,
        };
        if !ok { bad += 1; continue; }
        if cur.iter().any(|c| c.kind == e.kind && c.key.eq_ignore_ascii_case(&e.key)) { continue; }
        cur.push(e);
        added += 1;
    }
    save_to(dest, &cur)?;
    Ok((added, bad))
}

/// returns true when something was removed
pub fn remove_from(p: &std::path::Path, kind: &str, key: &str) -> std::io::Result<bool> {
    let mut v = load_from(p);
    let n = v.len();
    v.retain(|e| !(e.kind == kind && e.key.eq_ignore_ascii_case(key)));
    let removed = v.len() != n;
    if removed {
        save_to(p, &v)?;
    }
    Ok(removed)
}

pub fn file_entry(entries: &[Entry], sha256: &str) -> Option<Entry> {
    entries.iter().find(|e| e.kind == "file" && e.key.eq_ignore_ascii_case(sha256)).cloned()
}

pub fn ignored_rules(entries: &[Entry]) -> Vec<String> {
    entries.iter().filter(|e| e.kind == "rule").map(|e| e.key.clone()).collect()
}

pub fn when_text(t: u64) -> String {
    // civil date from unix seconds (UTC)
    let days = (t / 86400) as i64;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Rule verdict with the user's ignored rules removed. Returns (weight, label, ignored matches).
pub fn filtered_rule_verdict(
    matches: &[crate::rules::RuleMatch],
    ignored: &[String],
) -> (u32, &'static str, Vec<String>) {
    let kept: Vec<crate::rules::RuleMatch> = matches.iter().filter(|m| !ignored.iter().any(|i| i == &m.rule)).cloned().collect();
    let skipped: Vec<String> = matches.iter().filter(|m| ignored.iter().any(|i| i == &m.rule)).map(|m| m.rule.clone()).collect();
    let (w, l) = crate::rules::verdict(&kept);
    (w, l, skipped)
}

/// The "why" report: every number behind every verdict, so a false positive can be judged.
pub fn why(bytes: &[u8], file_label: &str) -> String {
    let entries = load();
    let sha = crate::hashes::hex(&crate::hashes::sha256(bytes));
    let mut o = String::new();
    o.push_str(&format!("Why Don says what it says about {file_label}\nsha256 {sha}\n\n"));
    match file_entry(&entries, &sha) {
        Some(e) => o.push_str(&format!("KNOWN-GOOD: you marked this exact file on {} ({}). Findings below are still shown in full.\n\n", when_text(e.when), if e.note.is_empty() { "no note" } else { &e.note })),
        None => o.push_str("Known-good: not marked. To mark it: don FILE known-good --add --note \"why\"\n\n"),
    }
    let ignored = ignored_rules(&entries);
    let pe = crate::pe_info::parse(bytes.to_vec()).ok();
    match crate::rules::match_rules(bytes, &crate::rules::default_ruleset(), pe.as_ref()) {
        Ok(ms) => {
            let (w, l) = crate::rules::verdict(&ms);
            o.push_str(&format!("Rules verdict: {l} ({w}/100): sum of the weights of matched rules\n"));
            if ms.is_empty() { o.push_str("  no rule matched\n"); }
            for m in &ms {
                let ign = if ignored.iter().any(|i| i == &m.rule) { "  [IGNORED by you]" } else { "" };
                o.push_str(&format!("  +{:<3} {} ({}){}\n      {}\n", m.weight, m.rule, m.severity, ign, m.description));
                for s in m.matched_strings.iter().take(4) {
                    o.push_str(&format!("      matched: {}\n", s.chars().take(100).collect::<String>()));
                }
            }
            if !ignored.is_empty() {
                let (w2, l2, skipped) = filtered_rule_verdict(&ms, &ignored);
                if !skipped.is_empty() {
                    o.push_str(&format!("  with your ignored rules removed: {l2} ({w2}/100)  [ignored here: {}]\n", skipped.join(", ")));
                }
            }
            if !ms.is_empty() {
                o.push_str("  to stop one rule firing on your files: don FILE known-good --ignore-rule RULE_NAME\n");
            }
        }
        Err(e) => o.push_str(&format!("Rules: could not run ({e})\n")),
    }
    if let Some(p) = &pe {
        let hits = crate::apis::scan(&p.imports, &p.delay_imports);
        let sc = crate::mitre::score(&hits);
        o.push_str(&format!("\nAPI capability score: {}/100 ({}): capability present in the imports, not proof of use\n", sc.score, sc.level));
        for c in &sc.contributions { o.push_str(&format!("  {c}\n")); }
        let v = crate::verdict::analyze(p);
        o.push_str(&format!("\nPacking verdict: {} (score {})\n", v.level, v.score));
        if v.reasons.is_empty() { o.push_str("  no packing signals\n"); }
        for r in &v.reasons { o.push_str(&format!("  {r}\n")); }
        let s = crate::strings::extract(&p.bytes, 5);
        let strs: Vec<String> = s.iter().map(|f| f.text.clone()).collect();
        let pr = crate::profile::build(p, &strs, None);
        o.push_str("\nType guess (heuristic):\n");
        for g in &pr.type_guesses {
            o.push_str(&format!("  {} [{}]\n", g.label, g.confidence));
            for e in g.evidence.iter().take(5) { o.push_str(&format!("      - {e}\n")); }
        }
    } else {
        o.push_str("\n(not a PE file: only the rules verdict applies)\n");
    }
    o.push_str("\nReading this: every line above is a reason, none is a behavior proof. If these are all things your own program legitimately does, mark it known-good; the findings stay visible.\n");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_list_remove_round_trip() {
        let p = std::env::temp_dir().join(format!("don_kg_test_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&p);
        add_to(&p, "file", "AABB", "my tool").unwrap();
        add_to(&p, "rule", "Some_Rule", "noisy").unwrap();
        add_to(&p, "file", "aabb", "updated note").unwrap(); // same key, replaced
        let v = load_from(&p);
        assert_eq!(v.len(), 2);
        assert_eq!(file_entry(&v, "AABB").unwrap().note, "updated note");
        assert_eq!(ignored_rules(&v), vec!["Some_Rule".to_string()]);
        assert!(remove_from(&p, "rule", "some_rule").unwrap());
        assert!(!remove_from(&p, "rule", "some_rule").unwrap());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn date_text() {
        assert_eq!(when_text(0), "1970-01-01");
        assert_eq!(when_text(1_796_000_000), "2026-11-30");
    }
}

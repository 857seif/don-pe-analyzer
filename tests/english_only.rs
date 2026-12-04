//! Guard: user-facing text (GUI, CLI, reports, README, CHANGELOG) stays English.
//! Only src/script_deobf.rs may contain non-Latin characters (detection patterns and test data
//! for kaomoji / percent-encoding obfuscation).
use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().map(|n| n == "fixtures" || n == "target").unwrap_or(false) { continue; }
            walk(&p, out);
        } else if matches!(p.extension().and_then(|x| x.to_str()), Some("rs" | "md" | "txt" | "toml" | "rc")) {
            out.push(p);
        }
    }
}

fn non_english(c: char) -> bool {
    let u = c as u32;
    (0x0370..=0x06FF).contains(&u) || (0x0700..=0x1FFF).contains(&u) || (0x2E80..=0xFFEF).contains(&u)
}

#[test]
fn project_text_is_english() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for d in ["src", "tests"] { walk(&root.join(d), &mut files); }
    for f in ["README.md", "CHANGELOG.md"] { files.push(root.join(f)); }
    let mut bad = Vec::new();
    for f in files {
        let name = f.to_string_lossy().to_string();
        if name.ends_with("script_deobf.rs") || name.ends_with("english_only.rs") { continue; }
        if let Ok(t) = std::fs::read_to_string(&f) {
            if let Some((i, l)) = t.lines().enumerate().find(|(_, l)| l.chars().any(non_english)) {
                bad.push(format!("{}:{}: {}", name, i + 1, l.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "non-English text found:\n{}", bad.join("\n"));
}

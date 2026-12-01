//! Recent files list for the GUI: a small text file, one path per line, newest first. No extra dependencies; works on Windows and Linux.
use std::path::PathBuf;

const MAX: usize = 10;

/// Where the list is stored: DON_RECENT_FILE if set, else %APPDATA%\don\recent.txt (Windows) or ~/.config/don/recent.txt.
pub fn path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("DON_RECENT_FILE") { return Some(PathBuf::from(p)); }
    if let Ok(a) = std::env::var("APPDATA") { return Some(PathBuf::from(a).join("don").join("recent.txt")); }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok()?;
    Some(PathBuf::from(home).join(".config").join("don").join("recent.txt"))
}

pub fn load() -> Vec<String> {
    let Some(p) = path() else { return vec![] };
    std::fs::read_to_string(p).map(|t| t.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).take(MAX).collect()).unwrap_or_default()
}

/// Put `p` first, drop any older copy, keep at most 10.
pub fn push(list: &[String], p: &str) -> Vec<String> {
    let mut v = vec![p.to_string()];
    v.extend(list.iter().filter(|x| x.as_str() != p).cloned());
    v.truncate(MAX);
    v
}

pub fn save(list: &[String]) {
    if let Some(p) = path() {
        if let Some(d) = p.parent() { let _ = std::fs::create_dir_all(d); }
        let _ = std::fs::write(p, list.join("\n"));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn push_moves_to_front_and_caps() {
        let l: Vec<String> = (0..10).map(|i| format!("f{i}")).collect();
        let n = super::push(&l, "f5");
        assert_eq!(n[0], "f5"); assert_eq!(n.len(), 10); assert_eq!(n.iter().filter(|x| *x == "f5").count(), 1);
        let m = super::push(&l, "new");
        assert_eq!(m.len(), 10); assert_eq!(m[0], "new"); assert!(!m.contains(&"f9".to_string()));
    }
}

//! User configuration and external-tool discovery (upx, diec).
//!
//! Resolution order for each tool:
//!   1. environment variable (DON_UPX / DON_DIEC)
//!   2. path saved in the config file (the GUI Settings tab writes it)
//!   3. bundled copy: tools/<name> next to the exe, also ../tools and
//!      ../../tools (covers target/debug and target/release in a repo
//!      checkout), plus tools/die/<name> for the DIE portable folder
//!   4. PATH
//!
//! Config file: %APPDATA%\don\don.conf on Windows,
//! ~/.config/don/don.conf elsewhere; fallback: don.conf next to
//! the exe. Format: `key = "value"` lines, `#` starts a comment.

use std::path::{Path, PathBuf};

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Config {
    pub upx_path: Option<String>,
    pub diec_path: Option<String>,
    /// CAPE analysis mode: "static" (default), "dynamic" or "both"
    pub cape_mode: Option<String>,
    /// base URL of YOUR OWN CAPE server, e.g. http://192.168.56.10:8000
    pub cape_url: Option<String>,
    /// API token (stored in plain text in this file; DON_CAPE_TOKEN env var overrides)
    pub cape_token: Option<String>,
    pub cape_machine: Option<String>,
    /// window theme: "dark" (default) or "light", written by the Settings tab
    pub theme: Option<String>,
}

impl Config {
    pub fn render(&self) -> String {
        let mut s = String::from(
            "# don configuration (written by the Settings tab)\n\
             # Paths to external helper tools. Delete a line to auto-detect.\n",
        );
        let q = |v: &str| format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""));
        if let Some(p) = &self.upx_path {
            s.push_str(&format!("upx_path = {}\n", q(p)));
        }
        if let Some(p) = &self.diec_path {
            s.push_str(&format!("diec_path = {}\n", q(p)));
        }
        for (k, v) in [("theme", &self.theme), ("cape_mode", &self.cape_mode), ("cape_url", &self.cape_url), ("cape_token", &self.cape_token), ("cape_machine", &self.cape_machine)] {
            if let Some(v) = v {
                s.push_str(&format!("{k} = {}\n", q(v)));
            }
        }
        s
    }

    pub fn parse(text: &str) -> Config {
        let mut c = Config::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = unquote(v);
            let v = if v.is_empty() { None } else { Some(v) };
            match k.trim() {
                "upx_path" => c.upx_path = v,
                "diec_path" => c.diec_path = v,
                "cape_mode" => c.cape_mode = v,
                "cape_url" => c.cape_url = v,
                "cape_token" => c.cape_token = v,
                "cape_machine" => c.cape_machine = v,
                "theme" => c.theme = v,
                _ => {}
            }
        }
        c
    }

    /// Settings that would not do what the user expects, in plain words. Empty
    /// means nothing to warn about.
    pub fn validate(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(u) = &self.cape_url {
            let u = u.trim();
            if !u.starts_with("http://") && !u.starts_with("https://") {
                out.push(format!("cape_url '{u}' does not start with http:// (this build has no TLS, so https:// is refused too)"));
            }
            if u.starts_with("https://") {
                out.push("cape_url uses https://, which this build cannot speak: put a local TLS proxy in front or use http:// on an isolated network".into());
            }
        }
        if self.cape_token.as_deref().map(|t| !t.trim().is_empty()).unwrap_or(false) && self.cape_url.as_deref().map(|u| u.trim().is_empty()).unwrap_or(true) {
            out.push("a CAPE token is set but no server URL is: the token has nowhere to go".into());
        }
        if let Some(m) = &self.cape_mode {
            if !matches!(m.to_ascii_lowercase().as_str(), "static" | "dynamic" | "both") {
                out.push(format!("cape_mode '{m}' is not static, dynamic or both: it is treated as static"));
            }
        }
        for (name, p) in [("upx_path", &self.upx_path), ("diec_path", &self.diec_path)] {
            if let Some(p) = p {
                if !p.trim().is_empty() && !Path::new(p).is_file() {
                    out.push(format!("{name} points at '{}', which is not a file: it will be ignored and searched for again", p));
                }
            }
        }
        out
    }

    /// One line for a log or a status bar.
    pub fn describe(&self) -> String {
        let mode = self.mode();
        let server = self.cape_url.as_deref().map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        match (mode, server) {
            ("static", _) => "static analysis only".into(),
            (m, Some(u)) => format!("{m} mode, CAPE server {u}"),
            (m, None) => format!("{m} mode, no CAPE server set"),
        }
    }
}

pub fn config_path() -> PathBuf {
    #[cfg(windows)]
    if let Some(dir) = std::env::var_os("APPDATA") {
        return PathBuf::from(dir).join("don").join("don.conf");
    }
    #[cfg(not(windows))]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config").join("don").join("don.conf");
    }
    exe_dir().unwrap_or_else(|| PathBuf::from(".")).join("don.conf")
}

pub fn load() -> Config {
    load_from(&config_path())
}

pub fn load_from(path: &Path) -> Config {
    std::fs::read_to_string(path)
        .map(|t| Config::parse(&t))
        .unwrap_or_default()
}

pub fn save(cfg: &Config) -> std::io::Result<PathBuf> {
    save_to(&config_path(), cfg)
}

/// Write through a temporary file and keep the previous file as `.bak`, so an
/// interrupted save cannot leave the settings half written.
fn save_to(path: &Path, cfg: &Config) -> std::io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.is_file() {
        let _ = std::fs::copy(path, path.with_extension("bak"));
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, cfg.render())?;
    // The file can hold the CAPE API token, so keep it owner-only on unix, the
    // same way the AI key file is handled.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(path.to_path_buf())
}

/// Read a value the way the config file writes it: a quoted string keeps its
/// content (including '#' and '='), an unquoted one ends at an inline comment.
fn unquote(v: &str) -> String {
    let v = v.trim();
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' {
                    match chars.peek() {
                        Some(&n) if n == '\\' || n == '"' || n == '\'' => {
                            out.push(n);
                            chars.next();
                        }
                        _ => out.push('\\'),
                    }
                } else if c == q {
                    quote = None;
                } else {
                    out.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else if c == '#' {
                    break;
                } else {
                    out.push(c);
                }
            }
        }
    }
    out.trim().to_string()
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(|p| p.to_path_buf())
}

fn exe_names(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(windows) && !name.to_lowercase().ends_with(".exe") {
        v.push(dir.join(format!("{name}.exe")));
    }
    v.push(dir.join(name));
    v
}

fn probe(dir: &Path, name: &str) -> Option<String> {
    for cand in exe_names(dir, name) {
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

/// Resolve an external tool binary by bare name ("upx", "diec").
pub fn find_tool(name: &str, env_var: &str, configured: Option<&str>) -> Option<String> {
    // 1. explicit environment variable
    if let Ok(p) = std::env::var(env_var) {
        if !p.is_empty() && Path::new(&p).is_file() {
            return Some(p);
        }
    }
    // 2. path saved in the config file
    if let Some(p) = configured {
        if !p.is_empty() && Path::new(p).is_file() {
            return Some(p.to_string());
        }
    }
    // 3. bundled copy next to the exe
    if let Some(dir) = exe_dir() {
        let bases = [
            dir.clone(),
            dir.join("tools"),
            dir.join("die"),
            dir.join("../tools"),
            dir.join("../../tools"),
            dir.join("tools/die"),
            dir.join("../../tools/die"),
        ];
        for b in &bases {
            if let Some(p) = probe(b, name) {
                return Some(p);
            }
        }
    }
    // 4. PATH
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            if let Some(p) = probe(&dir, name) {
                return Some(p);
            }
        }
    }
    None
}

pub fn find_upx() -> Option<String> {
    let c = load();
    find_tool("upx", "DON_UPX", c.upx_path.as_deref())
}

pub fn find_diec() -> Option<String> {
    let c = load();
    find_tool("diec", "DON_DIEC", c.diec_path.as_deref())
}

impl Config {
    /// Mode normalised to "static" | "dynamic" | "both". Anything unknown means "static".
    pub fn mode(&self) -> &'static str {
        match self.cape_mode.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("dynamic") => "dynamic",
            Some("both") => "both",
            _ => "static",
        }
    }
    pub fn cape(&self) -> crate::cape_client::CapeConfig {
        let url = self.cape_url.clone().unwrap_or_default();
        let token = std::env::var("DON_CAPE_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty())
            .or_else(|| self.cape_token.clone().filter(|t| !t.trim().is_empty()))
            .or_else(|| crate::keyfile::load("cape_token"));
        crate::cape_client::CapeConfig {
            url: url.trim().trim_end_matches('/').to_string(),
            token,
            machine: self.cape_machine.clone(),
            timeout_secs: 30,
        }
    }

    /// Keep the CAPE token out of don.conf: store it in the key file, which is
    /// DPAPI-protected on Windows, and drop it from the settings file.
    pub fn move_cape_token_to_key_file(&mut self) -> Result<PathBuf, String> {
        let Some(tok) = self.cape_token.clone().filter(|t| !t.trim().is_empty()) else {
            return Err("no token in the settings file to move".into());
        };
        let path = crate::keyfile::store("cape_token", &tok)?;
        self.cape_token = None;
        save(self).map_err(|e| format!("the token was stored in {} but the settings file could not be updated: {e}", path.display()))?;
        Ok(path)
    }
}

#[cfg(test)]
mod cape_cfg_tests {
    use super::*;
    #[test]
    fn cape_fields_roundtrip_and_default_static() {
        assert_eq!(Config::default().mode(), "static");
        let c = Config { cape_mode: Some("both".into()), cape_url: Some("http://10.0.0.5:8000".into()), cape_token: Some("t".into()), ..Default::default() };
        let r = Config::parse(&c.render());
        assert_eq!(r, c);
        assert_eq!(r.mode(), "both");
        assert_eq!(Config { cape_mode: Some("nonsense".into()), ..Default::default() }.mode(), "static");
    }

    #[test]
    fn values_with_quotes_hashes_and_equals_survive() {
        let c = Config {
            upx_path: Some("C:\\tools\\upx.exe".into()),
            cape_url: Some("http://10.0.0.5:8000".into()),
            cape_token: Some("a#b=c\"d".into()),
            ..Default::default()
        };
        let r = Config::parse(&c.render());
        assert_eq!(r, c);
        assert_eq!(r.upx_path.as_deref(), Some("C:\\tools\\upx.exe"), "a windows path keeps its backslashes");
        assert_eq!(r.cape_token.as_deref(), Some("a#b=c\"d"), "a quoted token keeps its punctuation");
    }

    #[test]
    fn an_unquoted_value_stops_at_an_inline_comment() {
        let c = Config::parse("cape_url = http://10.0.0.5:8000  # lab only\n# full line comment\ntheme = light\n");
        assert_eq!(c.cape_url.as_deref(), Some("http://10.0.0.5:8000"));
        assert_eq!(c.theme.as_deref(), Some("light"));
        let old = Config::parse("upx_path = \"C:\\tools\\upx.exe\"\n");
        assert_eq!(old.upx_path.as_deref(), Some("C:\\tools\\upx.exe"), "a file written by an older build still parses");
    }

    #[test]
    fn validate_explains_what_would_not_work() {
        let c = Config { cape_url: Some("10.0.0.5:8000".into()), cape_token: Some("t".into()), cape_mode: Some("dynmic".into()), upx_path: Some("/no/such/upx".into()), ..Default::default() };
        let w = c.validate();
        assert!(w.iter().any(|x| x.contains("does not start with http://")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("cape_mode")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("upx_path")), "{w:?}");
        let tls = Config { cape_url: Some("https://10.0.0.5:8000".into()), ..Default::default() };
        assert!(tls.validate().iter().any(|x| x.contains("https://")), "a TLS url is refused with a reason");
        assert!(Config::default().validate().is_empty());
        assert_eq!(Config::default().describe(), "static analysis only");
        assert_eq!(Config { cape_mode: Some("both".into()), cape_url: Some("http://h:8000".into()), ..Default::default() }.describe(), "both mode, CAPE server http://h:8000");
    }

    #[test]
    fn a_saved_theme_is_read_back_by_the_loader_the_gui_uses() {
        let dir = std::env::temp_dir().join(format!("don_theme_{}", std::process::id()));
        let path = dir.join("don.conf");
        let cfg = Config { theme: Some("light".into()), ..Default::default() };
        save_to(&path, &cfg).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("theme = \"light\""), "the file carries the choice: {text}");
        assert_eq!(load_from(&path).theme.as_deref(), Some("light"), "and the loader reads it back");
        assert_eq!(load_from(&dir.join("missing.conf")).theme, None, "a missing file is not an error");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_save_is_atomic_and_keeps_the_previous_file() {
        let dir = std::env::temp_dir().join(format!("don_conf_{}", std::process::id()));
        let path = dir.join("don.conf");
        let first = Config { theme: Some("dark".into()), ..Default::default() };
        save_to(&path, &first).unwrap();
        let second = Config { theme: Some("light".into()), ..Default::default() };
        save_to(&path, &second).unwrap();
        let back = Config::parse(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(back.theme.as_deref(), Some("light"));
        assert!(dir.join("don.bak").is_file(), "the previous settings are kept as a backup");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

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
        if let Some(p) = &self.upx_path {
            s.push_str(&format!("upx_path = \"{p}\"\n"));
        }
        if let Some(p) = &self.diec_path {
            s.push_str(&format!("diec_path = \"{p}\"\n"));
        }
        for (k, v) in [("theme", &self.theme), ("cape_mode", &self.cape_mode), ("cape_url", &self.cape_url), ("cape_token", &self.cape_token), ("cape_machine", &self.cape_machine)] {
            if let Some(v) = v {
                s.push_str(&format!("{k} = \"{v}\"\n"));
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
            let v = v.trim().trim_matches('"').trim_matches('\'').trim().to_string();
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
    std::fs::read_to_string(config_path())
        .map(|t| Config::parse(&t))
        .unwrap_or_default()
}

pub fn save(cfg: &Config) -> std::io::Result<PathBuf> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, cfg.render())?;
    // The file can hold the CAPE API token, so keep it owner-only on unix, the
    // same way the AI key file is handled.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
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
        crate::cape_client::CapeConfig {
            url: self.cape_url.clone().unwrap_or_default(),
            token: std::env::var("DON_CAPE_TOKEN").ok().filter(|t| !t.is_empty()).or_else(|| self.cape_token.clone()),
            machine: self.cape_machine.clone(),
            timeout_secs: 30,
        }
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
}

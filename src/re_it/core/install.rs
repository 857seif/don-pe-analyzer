use crate::re_it::core::error::{AppError, Result};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// A validated RetDec installation.
#[derive(Debug, Clone)]
pub struct Install {
    pub root: PathBuf,
    pub bin_dir: PathBuf,
    pub decompiler: PathBuf,
    pub fileinfo: PathBuf,
    pub config: Option<PathBuf>,
    pub support_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

impl Install {
    /// Locate the RetDec tree. Order of resolution:
    /// 1. explicit `--retdec-root`
    /// 2. `RETDEC_ROOT` environment variable
    /// 3. walk up from the running executable
    /// 4. walk up from the current working directory
    pub fn locate(explicit: Option<&Path>) -> Result<Self> {
        let mut tried: Vec<PathBuf> = Vec::new();

        if let Some(p) = explicit {
            let p = normalize(&absolutize(p));
            tried.push(p.clone());
            if let Some(found) = probe_root(&p) {
                return Ok(found);
            }
            return Err(AppError::Install(format!(
                "`{}` is not a valid RetDec installation\nExpected: bin/retdec-decompiler.exe + share/retdec/",
                p.display()
            )));
        }

        if let Some(v) = std::env::var_os("RETDEC_ROOT") {
            let p = normalize(&absolutize(&PathBuf::from(v)));
            tried.push(p.clone());
            if let Some(found) = probe_root(&p) {
                return Ok(found);
            }
        }

        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for anc in ancestors_up(dir) {
                    tried.push(anc.clone());
                    if let Some(found) = probe_root(&anc) {
                        return Ok(found);
                    }
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            for anc in ancestors_up(&cwd) {
                tried.push(anc.clone());
                if let Some(found) = probe_root(&anc) {
                    return Ok(found);
                }
            }
        }

        let sample = tried
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<unknown>".into());
        Err(AppError::Install(format!(
            "RetDec installation not found.\n\
             Searched paths including: {}\n\
             Put the executable inside bin/, or use --retdec-root <PATH> or RETDEC_ROOT.",
            sample
        )))
    }

    /// Run a set of structural checks (no process spawning).
    pub fn doctor(&self) -> Vec<Check> {
        let mut out = Vec::new();

        out.push(Check {
            name: "RetDec root",
            ok: self.root.is_dir(),
            detail: self.root.display().to_string(),
        });

        out.push(Check {
            name: "retdec-decompiler",
            ok: self.decompiler.is_file(),
            detail: self.decompiler.display().to_string(),
        });

        out.push(Check {
            name: "retdec-fileinfo",
            ok: self.fileinfo.is_file(),
            detail: self.fileinfo.display().to_string(),
        });

        let cfg = self
            .config
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".into());
        out.push(Check {
            name: "decompiler-config.json",
            ok: self.config.as_ref().map(|p| p.is_file()).unwrap_or(false),
            detail: cfg,
        });

        let sup = self
            .support_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".into());
        out.push(Check {
            name: "support data",
            ok: self
                .support_dir
                .as_ref()
                .map(|p| p.is_dir())
                .unwrap_or(false),
            detail: sup,
        });

        // Critical DLLs shipped next to the binaries on Windows.
        #[cfg(windows)]
        {
            let mut missing = Vec::new();
            for dll in ["libcrypto-1_1-x64.dll", "libssl-1_1-x64.dll"] {
                if !self.bin_dir.join(dll).is_file() {
                    missing.push(dll.to_string());
                }
            }
            out.push(Check {
                name: "OpenSSL DLLs",
                ok: missing.is_empty(),
                detail: if missing.is_empty() {
                    "present".into()
                } else {
                    format!("missing: {}", missing.join(", "))
                },
            });
        }

        let tools = count_tools(&self.bin_dir);
        out.push(Check {
            name: "tools in bin/",
            ok: tools >= 5,
            detail: format!("{} executable files", tools),
        });

        out
    }

    /// Ask the bundled decompiler for its version string.
    pub fn version(&self) -> Result<String> {
        let output = Command::new(&self.decompiler)
            .arg("--version")
            .current_dir(&self.bin_dir)
            .output()
            .map_err(|e| AppError::Install(format!("Failed to run retdec-decompiler: {}", e)))?;

        let mut text = String::new();
        text.push_str(&String::from_utf8_lossy(&output.stdout));
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        let text = text.trim().to_string();
        if !output.status.success() && text.is_empty() {
            return Err(AppError::Install(
                "retdec-decompiler.exe returned an error for --version".into(),
            ));
        }
        Ok(text)
    }

    pub fn command(&self, exe: &Path) -> Command {
        let mut c = Command::new(exe);
        c.current_dir(&self.bin_dir);
        c
    }

    /// Build an `OsString` argv vector from an iterator of string-ish values.
    pub fn args<I, S>(values: I) -> Vec<OsString>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        values.into_iter().map(|s| OsString::from(s.as_ref())).collect()
    }
}

/// Lexically remove `.` and `..` without touching the filesystem.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => { out.pop(); }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}

fn absolutize(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    }
}

fn ancestors_up(start: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let mut cur = Some(start);
    while let Some(p) = cur {
        v.push(p.to_path_buf());
        cur = p.parent();
    }
    v
}

fn probe_root(path: &Path) -> Option<Install> {
    if !path.is_dir() {
        return None;
    }
    let bin_dir = path.join("bin");
    let decompiler = find_binary(&bin_dir, "retdec-decompiler")?;
    let fileinfo = find_binary(&bin_dir, "retdec-fileinfo").unwrap_or_else(|| bin_dir.join("retdec-fileinfo.exe"));

    let config = path.join("share").join("retdec").join("decompiler-config.json");
    let support = path.join("share").join("retdec").join("support");

    Some(Install {
        root: path.to_path_buf(),
        bin_dir,
        decompiler,
        fileinfo,
        config: if config.is_file() { Some(config) } else { None },
        support_dir: if support.is_dir() { Some(support) } else { None },
    })
}

fn find_binary(dir: &Path, stem: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let names = [format!("{}.exe", stem), stem.to_string()];
    #[cfg(not(windows))]
    let names = [stem.to_string(), format!("{}.exe", stem)];

    for n in names {
        let p = dir.join(n);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(windows)]
fn count_tools(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
            })
            .count()
        })
        .unwrap_or(0)
}

#[cfg(not(windows))]
fn count_tools(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
            .filter(|e| {
                let p = e.path();
                p.is_file() && p.extension().is_none()
            })
            .count()
        })
        .unwrap_or(0)
}

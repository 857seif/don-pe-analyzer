//! Optional Detect It Easy CLI (diec) integration (backlog idea: DIE integration).
//! If `diec` is resolvable (DON_DIEC, the config file, a bundled copy in
//! tools/, or PATH - see config.rs), we run `diec --json -d <file>` and
//! surface its detections alongside the built-in ones.
//! Detect It Easy is MIT-licensed: https://github.com/horsicq/Detect-It-Easy
use crate::config;
use serde::Serialize;

#[derive(Serialize, Clone)]
pub struct DieHit {
    pub kind: String,    // "compiler" | "linker" | "packer" | "protector" | ...
    pub name: String,
    pub version: String,
    pub info: String,
}

/// Run diec and parse its JSON detections. None when diec is unavailable or fails.
pub fn run(path: &str) -> Option<Vec<DieHit>> {
    let exe = config::find_diec()?;
    let out = std::process::Command::new(exe)
        .args(["--json", "-d", path])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let mut hits = Vec::new();
    for d in v.get("detects")?.as_array()? {
        let empty = Vec::new();
        let vals = d.get("values").and_then(|x| x.as_array()).unwrap_or(&empty);
        for val in vals {
            let get = |k: &str| val.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            hits.push(DieHit { kind: get("type"), name: get("name"), version: get("version"), info: get("info") });
        }
    }
    Some(hits)
}

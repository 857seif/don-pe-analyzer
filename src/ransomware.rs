use std::path::PathBuf;
use walkdir::WalkDir;
use crate::processes;

const RANSOM_EXTENSIONS: &[&str] = &[
    ".encrypted", ".locked", ".crypt", ".ransom", ".enc",
    ".ryk", ".wncry", ".locky", ".cerber", ".zepto",
    ".odin", ".shit", ".thor", ".aesir",
];

pub fn scan_for_indicators() -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut indicators = Vec::new();

    let paths_to_check: Vec<PathBuf> = [
        dirs::document_dir(),
        dirs::home_dir().map(|h| h.join("Desktop")),
        dirs::download_dir(),
        dirs::picture_dir(),
    ]
    .into_iter()
    .flatten()
    .collect();

    for path in paths_to_check {
        if !path.exists() { continue; }
        for entry in WalkDir::new(&path)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
        {
            let ext = entry
                .path()
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
                .unwrap_or_default();

            if RANSOM_EXTENSIONS.contains(&ext.as_str()) {
                indicators.push(format!(
                    "Ransomware extension detected: {} → {}",
                    ext,
                    entry.path().display()
                ));
            }
        }
    }

    Ok(indicators)
}

pub fn block_ransomware_process(indicator: &str) -> Result<(), Box<dyn std::error::Error>> {
    let procs = processes::get_running_processes_light()?;
    let indicator_lower = indicator.to_lowercase();

    for proc in procs {
        let name_lower = proc.name.to_lowercase();
        if name_lower.contains(&indicator_lower) || name_lower.contains("ransom") {
            let _ = processes::terminate_process(proc.pid);
        }
    }

    Ok(())
}
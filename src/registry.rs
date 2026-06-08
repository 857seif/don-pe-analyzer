use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct RegistryEntry {
    pub name: String,
    pub value: String,
    pub source: String,
}

#[cfg(target_os = "windows")]
pub fn get_run_entries() -> Result<Vec<RegistryEntry>, Box<dyn std::error::Error>> {
    use winreg::{RegKey, enums::*};

    let mut entries = Vec::new();

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(run_key) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") {
        for (name, value) in run_key.enum_values().filter_map(|v| v.ok()) {
            entries.push(RegistryEntry {
                name,
                value: format!("{}", value),
                source: "HKCU".to_string(),
            });
        }
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(run_key) = hklm.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") {
        for (name, value) in run_key.enum_values().filter_map(|v| v.ok()) {
            entries.push(RegistryEntry {
                name,
                value: format!("{}", value),
                source: "HKLM".to_string(),
            });
        }
    }

    Ok(entries)
}

#[cfg(not(target_os = "windows"))]
pub fn get_run_entries() -> Result<Vec<RegistryEntry>, Box<dyn std::error::Error>> {
    Ok(vec![])
}

pub fn get_startup_folder_items() -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut items = Vec::new();

    let startup_paths: Vec<PathBuf> = {
        #[cfg(target_os = "windows")]
        {
            vec![
                dirs::home_dir()
                    .unwrap_or_default()
                    .join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"),
            ]
        }
        #[cfg(not(target_os = "windows"))]
        {
            vec![]
        }
    };

    for startup_path in startup_paths {
        if startup_path.exists() {
            for entry in fs::read_dir(&startup_path)? {
                if let Ok(entry) = entry {
                    items.push(entry.file_name().to_string_lossy().to_string());
                }
            }
        }
    }

    Ok(items)
}

const SUSPICIOUS_RUN_KEYWORDS: &[&str] = &[
    "windowsupdate", "systemhelper", "winupdate", "securityupdate",
    "temp", "crypt", "stealer", "malware", "keylog", "spy",
    "rat", "backdoor", "miner", "worm", "ransom", "payload",
    "dropper", "downloader",
];

pub fn is_suspicious_entry(entry: &RegistryEntry) -> bool {
    let combined = format!("{} {}", entry.name, entry.value).to_lowercase();

    if SUSPICIOUS_RUN_KEYWORDS.iter().any(|n| combined.contains(n)) {
        return true;
    }
    if combined.contains("powershell") && combined.contains("-enc") {
        return true;
    }
    if combined.contains("cmd.exe") && combined.contains("/c") {
        return true;
    }
    false
}

const SUSPICIOUS_STARTUP_EXTS: &[&str] = &[
    ".vbs", ".ps1", ".js", ".jar", ".scr", ".bat", ".cmd",
];

pub fn is_suspicious_startup(item: &str) -> bool {
    let lower = item.to_lowercase();
    SUSPICIOUS_STARTUP_EXTS.iter().any(|ext| lower.ends_with(ext))
}

#[cfg(target_os = "windows")]
pub fn remove_entry(entry: &RegistryEntry) -> Result<(), Box<dyn std::error::Error>> {
    use winreg::{RegKey, enums::*};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(run_key) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        KEY_SET_VALUE,
    ) {
        let _ = run_key.delete_value(&entry.name);
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(run_key) = hklm.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        KEY_SET_VALUE,
    ) {
        let _ = run_key.delete_value(&entry.name);
    }

    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn remove_entry(_entry: &RegistryEntry) -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

pub fn remove_startup_item(item: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    {
        let startup_path = dirs::home_dir()
            .unwrap_or_default()
            .join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
            .join(item);
        if startup_path.exists() {
            let _ = fs::remove_file(startup_path);
        }
        let common = PathBuf::from(
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        )
        .join(item);
        if common.exists() {
            let _ = fs::remove_file(common);
        }
    }
    Ok(())
}
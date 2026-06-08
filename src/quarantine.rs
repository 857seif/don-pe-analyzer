use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use serde::{Serialize, Deserialize};
use sha2::{Sha256, Digest};
use chrono::Local;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QuarantineEntry {
    pub original_path: String,
    pub quarantine_path: String,
    pub timestamp: String,
    pub hash: String,
    pub size: u64,
    pub threat_name: String,
}

fn quarantine_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".antimalware_quarantine")
}

fn index_path() -> PathBuf {
    quarantine_dir().join("index.json")
}

fn load_index() -> Vec<QuarantineEntry> {
    let p = index_path();
    if !p.exists() { return vec![]; }
    File::open(&p)
        .ok()
        .and_then(|f| serde_json::from_reader(f).ok())
        .unwrap_or_default()
}

fn save_index(entries: &[QuarantineEntry]) -> std::io::Result<()> {
    let f = File::create(index_path())?;
    serde_json::to_writer_pretty(f, entries)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
}

pub fn quarantine_file(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let qdir = quarantine_dir();
    if !qdir.exists() { fs::create_dir_all(&qdir)?; }

    let file_name = path
        .file_name()
        .ok_or("invalid filename")?
        .to_string_lossy();
    let timestamp = Local::now().format("%Y%m%d_%H%M%S%3f").to_string();
    let quarantined_name = format!("{}_{}", timestamp, file_name);
    let quarantined_path = qdir.join(&quarantined_name);

    let mut buffer = Vec::new();
    File::open(path)?.read_to_end(&mut buffer)?;

    let mut hasher = Sha256::new();
    hasher.update(&buffer);
    let hash = format!("{:x}", hasher.finalize());
    let size = buffer.len() as u64;

    File::create(&quarantined_path)?.write_all(&buffer)?;

    if quarantined_path.exists() {
        let _ = fs::remove_file(path);
    }

    let entry = QuarantineEntry {
        original_path: path.display().to_string(),
        quarantine_path: quarantined_path.display().to_string(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        hash,
        size,
        threat_name: "Unknown".to_string(),
    };

    let mut entries = load_index();
    entries.push(entry);
    save_index(&entries)?;
    Ok(())
}

pub fn list_quarantine() -> Vec<QuarantineEntry> {
    load_index()
}

pub fn restore_from_quarantine(original_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut entries = load_index();
    if let Some(pos) = entries.iter().position(|e| e.original_path == original_path) {
        let entry = entries[pos].clone();
        fs::copy(&entry.quarantine_path, &entry.original_path)?;
        fs::remove_file(&entry.quarantine_path)?;
        entries.remove(pos);
        save_index(&entries)?;
    }
    Ok(())
}

pub fn delete_permanently(original_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut entries = load_index();
    if let Some(pos) = entries.iter().position(|e| e.original_path == original_path) {
        let entry = entries[pos].clone();
        let _ = fs::remove_file(&entry.quarantine_path);
        entries.remove(pos);
        save_index(&entries)?;
    }
    Ok(())
}
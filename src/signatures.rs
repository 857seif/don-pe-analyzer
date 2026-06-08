use std::collections::HashMap;
use std::fs::File;
use std::time::Duration;
use serde::{Serialize, Deserialize};
use dirs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatSignature {
    pub hash: String,
    pub name: String,
    pub category: String,
    pub critical: bool,
    pub family: String,
}

fn sig_path() -> std::path::PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".antimalware_signatures.json")
}

fn load_local_sigs() -> HashMap<String, ThreatSignature> {
    let p = sig_path();
    if !p.exists() { return builtin_sigs(); }
    File::open(&p)
        .ok()
        .and_then(|f| serde_json::from_reader(f).ok())
        .unwrap_or_else(builtin_sigs)
}

fn builtin_sigs() -> HashMap<String, ThreatSignature> {
    let mut m = HashMap::new();
    m.insert(
        "44d88612fea8a8f36de82e1278abb02f".into(),
        ThreatSignature {
            hash: "44d88612fea8a8f36de82e1278abb02f".into(),
            name: "EICAR Test Virus".into(),
            category: "Test".into(),
            critical: false,
            family: "EICAR".into(),
        },
    );
    m.insert(
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
        ThreatSignature {
            hash: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            name: "EICAR Test Virus".into(),
            category: "Test".into(),
            critical: false,
            family: "EICAR".into(),
        },
    );
    m
}

pub fn is_malicious_hash_detailed(hash: &str) -> Option<ThreatSignature> {
    use std::sync::OnceLock;
    static SIGS: OnceLock<HashMap<String, ThreatSignature>> = OnceLock::new();
    let sigs = SIGS.get_or_init(load_local_sigs);
    sigs.get(&hash.to_lowercase()).cloned()
}

pub fn update_signatures() -> bool {
    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("AntiMalwareProtector/1.0")
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    let sources = [
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hashes.txt",
    ];

    let mut updated_map: HashMap<String, ThreatSignature> = load_local_sigs();
    let mut changed = false;

    for &url in &sources {
        if let Ok(resp) = client.get(url).send() {
            if resp.status().is_success() {
                if let Ok(content) = resp.text() {
                    for line in content.lines() {
                        let line = line.trim();
                        if line.starts_with('#') || line.is_empty() { continue; }
                        if let Some((hash_part, name_part)) = line.split_once(':') {
                            let hash = hash_part.trim().to_lowercase();
                            let name = name_part.trim().to_string();
                            if (hash.len() == 32 || hash.len() == 64) && !hash.is_empty() {
                                updated_map.insert(
                                    hash.clone(),
                                    ThreatSignature {
                                        hash: hash.clone(),
                                        name,
                                        category: "Malware".into(),
                                        critical: false,
                                        family: "Unknown".into(),
                                    },
                                );
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    if changed {
        if let Ok(f) = File::create(sig_path()) {
            let _ = serde_json::to_writer_pretty(f, &updated_map);
        }
    }

    changed
}
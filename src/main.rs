#![windows_subsystem = "windows"]

mod signatures;
mod processes;
mod registry;
mod quarantine;
mod network;
mod ransomware;
mod ml_detector;

use eframe::egui;
use egui::{
    Color32, FontId, RichText, ProgressBar, ScrollArea, Context,
    Layout, Align, Window,
};
use std::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};
use std::thread;
use std::time::{Instant, Duration, SystemTime, UNIX_EPOCH};
use chrono::Local;
use std::sync::mpsc::{self, Sender, Receiver};
use walkdir::WalkDir;
use std::path::{Path, PathBuf};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use regex::Regex;
use serde::{Serialize, Deserialize};
use sha2::{Sha256, Digest};
use dirs;
use rfd::FileDialog;
use rand::Rng;
use std::collections::HashMap;
use std::process::Command;

use reqwest::blocking::Client;
use serde_json::Value;

const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Settings {
    pub realtime_protection: bool,
    pub auto_quarantine: bool,
    pub dark_mode: bool,
    pub heuristic_sensitivity: u8,
    pub entropy_threshold: f64,
    pub scan_folders: Vec<String>,
    pub exclude_folders: Vec<String>,
    pub vt_api_key: String,
    pub ml_csv_path: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            realtime_protection: true,
            auto_quarantine: false,
            dark_mode: true,
            heuristic_sensitivity: 85,
            entropy_threshold: 7.5,
            scan_folders: [
                dirs::desktop_dir(),
                dirs::document_dir(),
                dirs::download_dir(),
            ]
            .iter()
            .flatten()
            .map(|p| p.to_string_lossy().to_string())
            .chain([
                "C:\\Program Files".to_string(),
                "C:\\Program Files (x86)".to_string(),
            ])
            .collect(),
            exclude_folders: vec![
                "C:\\Windows\\System32\\".to_string(),
                "C:\\Windows\\SysWOW64\\".to_string(),
            ],
            vt_api_key: String::new(),
            ml_csv_path: String::new(),
        }
    }
}

fn load_settings() -> Settings {
    fs::read_to_string("settings.json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_settings(s: &Settings) {
    if let Ok(json) = serde_json::to_string_pretty(s) {
        let _ = fs::write("settings.json", json);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub path: PathBuf,
    pub malicious: bool,
    pub critical: bool,
    pub threat_name: Option<String>,
    pub threat_type: String,
    pub hash: String,
    pub details: String,
    pub vt_link: Option<String>,
    pub vt_detections: Option<u32>,
    pub ml_confidence: Option<f32>,
    pub ml_family: Option<String>,
    pub file_size: u64,
    pub modified: SystemTime,
    pub entropy: f64,
    pub imports: Vec<String>,
}

fn query_virustotal_blocking(hash: &str, api_key: &str) -> Option<(String, u32)> {
    let url = format!("https://www.virustotal.com/api/v3/files/{}", hash);
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
    let response = client
        .get(&url)
        .header("x-apikey", api_key)
        .send()
        .ok()?;
    if response.status().is_success() {
        let json: Value = response.json().ok()?;
        let stats = json
            .get("data")?
            .get("attributes")?
            .get("last_analysis_stats")?;
        let malicious = stats.get("malicious")?.as_u64()? as u32;
        let vt_url = format!("https://www.virustotal.com/gui/file/{}", hash);
        Some((vt_url, malicious))
    } else {
        None
    }
}

mod scanner {
    use super::*;

    #[derive(Clone)]
    struct HeuristicRule {
        name: String,
        pattern: Regex,
        weight: u32,
        exceptions: Vec<Regex>,
    }

    #[derive(Clone)]
    pub struct Scanner {
        heuristic_rules: Vec<HeuristicRule>,
        settings: Settings,
    }

    impl Scanner {
        pub fn new(settings: Settings) -> Self {
            Self {
                heuristic_rules: vec![
                    HeuristicRule {
                        name: "Process Injection API".to_string(),
                        pattern: Regex::new(r"(?i)(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx)").unwrap(),
                        weight: 85,
                        exceptions: vec![
                            Regex::new(r"(?i)Microsoft|Windows|Defender|svchost|antimalware").unwrap(),
                        ],
                    },
                    HeuristicRule {
                        name: "Anti-Debug".to_string(),
                        pattern: Regex::new(r"(?i)(IsDebuggerPresent|NtQueryInformationProcess|CheckRemoteDebuggerPresent)").unwrap(),
                        weight: 70,
                        exceptions: vec![
                            Regex::new(r"(?i)Microsoft|Windows|Defender|Visual Studio|LLDB|GDB").unwrap(),
                        ],
                    },
                    HeuristicRule {
                        name: "Persistence Mechanism".to_string(),
                        pattern: Regex::new(r"(?i)(CurrentVersion\\Run|ScheduledTask|sc\.exe.*create)").unwrap(),
                        weight: 65,
                        exceptions: vec![
                            Regex::new(r"(?i)Microsoft|OneDrive|Google|Dropbox|Adobe|Java|Apple").unwrap(),
                        ],
                    },
                    HeuristicRule {
                        name: "Suspicious Network Call".to_string(),
                        pattern: Regex::new(r"(?i)(URLDownloadToFile|WinExec|ShellExecute.*http)").unwrap(),
                        weight: 60,
                        exceptions: vec![
                            Regex::new(r"(?i)Microsoft|Windows|Update|Google|Firefox|Chrome|Edge").unwrap(),
                        ],
                    },
                    HeuristicRule {
                        name: "Credential Theft".to_string(),
                        pattern: Regex::new(r"(?i)(lsass|mimikatz|sekurlsa|wce\.exe|fgdump)").unwrap(),
                        weight: 95,
                        exceptions: vec![],
                    },
                    HeuristicRule {
                        name: "Ransomware Behavior".to_string(),
                        pattern: Regex::new(r"(?i)(CryptEncrypt|CryptAcquireContext|FindFirstFile.*\.doc|\.xls|\.pdf)").unwrap(),
                        weight: 75,
                        exceptions: vec![
                            Regex::new(r"(?i)Microsoft|Adobe|OpenOffice|LibreOffice").unwrap(),
                        ],
                    },
                ],
                settings,
            }
        }

        pub fn scan_file_safe(&self, path: &Path) -> Option<ScanResult> {
            if self.is_excluded(path) { return None; }

            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if crate::ml_detector::is_safe_extension(ext) {
                    return None;
                }
            }

            let meta = path.metadata().ok()?;
            let size = meta.len();
            let modified = meta.modified().unwrap_or(UNIX_EPOCH.into());

            if size > 500_000_000 || size == 0 { return None; }

            let hash = if size < 50_000_000 {
                self.calculate_hash(path)
            } else {
                self.calculate_hash_partial(path)
            };

            let (vt_link_ext, vt_detections) = if !self.settings.vt_api_key.is_empty() {
                match query_virustotal_blocking(&hash, &self.settings.vt_api_key) {
                    Some((url, det)) => (Some(url), Some(det)),
                    None => (None, None),
                }
            } else {
                (None, None)
            };

            if let Some(threat) = signatures::is_malicious_hash_detailed(&hash) {
                let vt = format!("https://www.virustotal.com/gui/file/{}", hash);
                return Some(ScanResult {
                    path: path.to_path_buf(),
                    malicious: true,
                    critical: threat.critical,
                    threat_name: Some(threat.name.clone()),
                    threat_type: threat.category,
                    hash,
                    details: format!("Known signature: {}", threat.name),
                    vt_link: Some(vt),
                    vt_detections,
                    ml_confidence: None,
                    ml_family: None,
                    file_size: size,
                    modified,
                    entropy: self.calculate_entropy(path),
                    imports: self.extract_imports(path),
                });
            }

            let entropy = self.calculate_entropy(path);

            let (score, detections) = self.heuristic_scan(path);
            if score > self.settings.heuristic_sensitivity as u32 {
                let vt = format!("https://www.virustotal.com/gui/file/{}", hash);
                return Some(ScanResult {
                    path: path.to_path_buf(),
                    malicious: true,
                    critical: score > 90,
                    threat_name: Some(format!("Heuristic: {}", detections.join(", "))),
                    threat_type: "Heuristic Detection".to_string(),
                    hash,
                    details: format!("Score: {}% | Triggers: {}", score, detections.join(", ")),
                    vt_link: Some(vt),
                    vt_detections,
                    ml_confidence: None,
                    ml_family: None,
                    file_size: size,
                    modified,
                    entropy,
                    imports: self.extract_imports(path),
                });
            }

            if entropy > self.settings.entropy_threshold && !self.is_signed_path(path) {
                let vt = format!("https://www.virustotal.com/gui/file/{}", hash);
                return Some(ScanResult {
                    path: path.to_path_buf(),
                    malicious: true,
                    critical: false,
                    threat_name: Some("High Entropy – Possible Packed/Encrypted".to_string()),
                    threat_type: "Obfuscation".to_string(),
                    hash,
                    details: format!(
                        "Entropy: {:.2} (threshold {:.2})",
                        entropy, self.settings.entropy_threshold
                    ),
                    vt_link: Some(vt),
                    vt_detections,
                    ml_confidence: None,
                    ml_family: None,
                    file_size: size,
                    modified,
                    entropy,
                    imports: self.extract_imports(path),
                });
            }

            if crate::ml_detector::is_model_loaded() {
                if let Some(pred) = crate::ml_detector::predict_file(path) {
                    let threshold = if pred.source == crate::ml_detector::MlSource::HashLookup {
                        0.5
                    } else {
                        0.65
                    };
                    if pred.is_malicious && pred.confidence >= threshold {
                        let vt = format!("https://www.virustotal.com/gui/file/{}", hash);
                        let src_label = if pred.source == crate::ml_detector::MlSource::HashLookup {
                            "CSV Hash Match"
                        } else {
                            "ML Random Forest"
                        };
                        return Some(ScanResult {
                            path: path.to_path_buf(),
                            malicious: true,
                            critical: pred.confidence >= 0.85,
                            threat_name: Some(format!(
                                "{} ({:.0}% confidence)",
                                src_label,
                                pred.confidence * 100.0
                            )),
                            threat_type: "Machine Learning".to_string(),
                            hash,
                            details: format!(
                                "Source: {} | Confidence: {:.1}% | Family: {}",
                                src_label,
                                pred.confidence * 100.0,
                                pred.family
                            ),
                            vt_link: Some(vt),
                            vt_detections,
                            ml_confidence: Some(pred.confidence),
                            ml_family: Some(pred.family),
                            file_size: size,
                            modified,
                            entropy,
                            imports: self.extract_imports(path),
                        });
                    }
                }
            }

            None
        }

        pub fn scan_directory_yielding(
            &self,
            dir: &str,
            tx: mpsc::Sender<ScanResult>,
            stop: Arc<AtomicBool>,
            files_counter: Arc<AtomicU64>,
        ) {
            for entry in WalkDir::new(dir)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
            {
                if stop.load(Ordering::Relaxed) { break; }
                files_counter.fetch_add(1, Ordering::Relaxed);
                if let Some(result) = self.scan_file_safe(entry.path()) {
                    if tx.send(result).is_err() { break; }
                }
            }
        }

        fn is_excluded(&self, path: &Path) -> bool {
            let s = path.to_string_lossy();
            self.settings.exclude_folders.iter().any(|ex| s.starts_with(ex.as_str()))
        }

        fn is_signed_path(&self, path: &Path) -> bool {
            let s = path.to_string_lossy().to_lowercase();
            ["microsoft", "windows", "adobe", "google", "intel", "nvidia"]
                .iter()
                .any(|kw| s.contains(kw))
        }

        fn heuristic_scan(&self, path: &Path) -> (u32, Vec<String>) {
            let file = match File::open(path) {
                Ok(f) => f,
                Err(_) => return (0, vec![]),
            };
            let mut buf = String::new();
            let _ = file.take(262_144).read_to_string(&mut buf);

            let vendors = ["Microsoft Corporation", "Google Inc.", "Mozilla", "Apple Inc."];
            if vendors.iter().any(|v| buf.contains(v)) {
                return (0, vec![]);
            }

            let mut score = 0u32;
            let mut detections = Vec::new();
            for rule in &self.heuristic_rules {
                if !rule.pattern.is_match(&buf) { continue; }
                let is_exception = rule.exceptions.iter().any(|ex| ex.is_match(&buf));
                if !is_exception {
                    score += rule.weight;
                    detections.push(rule.name.clone());
                }
            }
            (score.min(100), detections)
        }

        fn extract_imports(&self, path: &Path) -> Vec<String> {
            let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase());
            match ext.as_deref() {
                Some("exe") | Some("dll") | Some("sys") => {}
                _ => return vec![],
            }
            let mut imports = Vec::new();
            if let Ok(mut f) = File::open(path) {
                let mut buf = vec![0u8; 8192];
                let _ = f.read(&mut buf);
                let text = String::from_utf8_lossy(&buf);
                let dll_re = Regex::new(r"[A-Za-z0-9_\-]+\.(dll|exe|sys)").unwrap();
                for cap in dll_re.captures_iter(&text) {
                    let dll = cap[0].to_lowercase();
                    if imports.len() < 20 && !imports.contains(&dll) {
                        imports.push(dll);
                    }
                }
            }
            imports
        }

        fn calculate_hash(&self, path: &Path) -> String {
            let mut hasher = Sha256::new();
            if let Ok(mut f) = File::open(path) {
                let mut buf = [0u8; 8192];
                while let Ok(n) = f.read(&mut buf) {
                    if n == 0 { break; }
                    hasher.update(&buf[..n]);
                }
            }
            format!("{:x}", hasher.finalize())
        }

        fn calculate_hash_partial(&self, path: &Path) -> String {
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 65536];
            if let Ok(mut f) = File::open(path) {
                let size = f.metadata().map(|m| m.len()).unwrap_or(0);
                let _ = f.read(&mut buf);
                hasher.update(&buf[..]);
                if size > 131_072 {
                    let _ = f.seek(SeekFrom::End(-65536));
                    let _ = f.read(&mut buf);
                    hasher.update(&buf[..]);
                }
                if size > 1_000_000 {
                    let mut rng = rand::thread_rng();
                    for _ in 0..4 {
                        let off = rng.gen_range(65536..size.saturating_sub(65536));
                        let _ = f.seek(SeekFrom::Start(off));
                        let _ = f.read(&mut buf);
                        hasher.update(&buf[..]);
                    }
                }
            }
            format!("{:x}", hasher.finalize())
        }

        fn calculate_entropy(&self, path: &Path) -> f64 {
            let mut f = match File::open(path) { Ok(f) => f, Err(_) => return 0.0 };
            let size = f.metadata().map(|m| m.len()).unwrap_or(0);
            let sample = std::cmp::min(size, 65536) as usize;
            let mut buf = vec![0u8; sample];
            let _ = f.read_exact(&mut buf);
            if buf.is_empty() { return 0.0; }
            let mut freq = [0u32; 256];
            for &b in &buf { freq[b as usize] += 1; }
            let len = buf.len() as f64;
            freq.iter().fold(0.0, |acc, &c| {
                if c == 0 { acc } else {
                    let p = c as f64 / len;
                    acc - p * p.log2()
                }
            })
        }
    }
}

struct BackgroundState {
    running: AtomicBool,
    process_threats: Mutex<Vec<String>>,
    registry_threats: Mutex<Vec<String>>,
    network_threats: Mutex<Vec<String>>,
    ransomware_indicators: Mutex<Vec<String>>,
}

impl BackgroundState {
    fn new() -> Self {
        Self {
            running: AtomicBool::new(true),
            process_threats: Mutex::new(Vec::new()),
            registry_threats: Mutex::new(Vec::new()),
            network_threats: Mutex::new(Vec::new()),
            ransomware_indicators: Mutex::new(Vec::new()),
        }
    }
}

fn start_background_worker(state: Arc<BackgroundState>, tx: Sender<UIMessage>) {
    thread::spawn(move || {
        let mut last_process = Instant::now() - Duration::from_secs(60);
        let mut last_registry = Instant::now() - Duration::from_secs(120);
        let mut last_network = Instant::now() - Duration::from_secs(90);
        let mut last_ransomware = Instant::now() - Duration::from_secs(180);

        while state.running.load(Ordering::Relaxed) {
            if last_process.elapsed() >= Duration::from_secs(30) {
                last_process = Instant::now();
                if let Ok(procs) = processes::get_running_processes_light() {
                    let mut threats = state.process_threats.lock().unwrap();
                    threats.clear();
                    for p in &procs {
                        if processes::is_suspicious_process(&p.name) {
                            threats.push(format!("⚠️ Suspicious process: {} (PID {})", p.name, p.pid));
                            tx.send(UIMessage::Log(
                                "PROCESS".into(),
                                format!("Suspicious: {} PID={}", p.name, p.pid),
                            )).ok();
                        }
                        if processes::is_keylogger(&p.name) {
                            threats.push(format!("🔑 Keylogger detected: {}", p.name));
                        }
                    }
                }
            }

            if last_registry.elapsed() >= Duration::from_secs(60) {
                last_registry = Instant::now();
                if let Ok(entries) = registry::get_run_entries() {
                    let mut threats = state.registry_threats.lock().unwrap();
                    threats.clear();
                    for entry in &entries {
                        if registry::is_suspicious_entry(entry) {
                            threats.push(format!("🗄️ Suspicious Run key: {} = {}", entry.name, entry.value));
                        }
                    }
                }
            }

            if last_network.elapsed() >= Duration::from_secs(45) {
                last_network = Instant::now();
                if let Ok(conns) = network::get_active_connections() {
                    let mut threats = state.network_threats.lock().unwrap();
                    threats.clear();
                    for conn in &conns {
                        if network::is_malicious_ip(&conn.remote_ip) {
                            threats.push(format!("🌐 Malicious IP: {} (PID {})", conn.remote_ip, conn.pid));
                            let _ = network::block_connection(conn);
                        } else if network::is_c2_server(&conn.remote_ip) {
                            threats.push(format!("💀 C2 Server: {}", conn.remote_ip));
                        }
                    }
                }
            }

            if last_ransomware.elapsed() >= Duration::from_secs(90) {
                last_ransomware = Instant::now();
                if let Ok(indicators) = ransomware::scan_for_indicators() {
                    let mut ind = state.ransomware_indicators.lock().unwrap();
                    *ind = indicators;
                }
            }

            thread::sleep(Duration::from_secs(5));
        }
    });
}

enum UIMessage {
    Log(String, String),
    ThreatIncrement(bool),
    ProgressUpdate(f32, String, Option<Duration>),
    ScanCompleted,
    AddScanResult(ScanResult),
    UpdateBackgroundThreats,
    UpdateSettings(Settings),
    FilesScannedUpdate(usize),
}

struct AntiMalwareApp {
    scan_results: Arc<Mutex<Vec<ScanResult>>>,
    is_scanning: Arc<AtomicBool>,
    stop_flag: Option<Arc<AtomicBool>>,
    progress: f32,
    current_file: String,
    remaining_time: Option<Duration>,
    total_files_scanned: usize,
    threats_found: usize,
    critical_threats: usize,
    log_messages: Arc<Mutex<Vec<String>>>,
    ui_sender: Sender<UIMessage>,
    ui_receiver: Receiver<UIMessage>,
    background_state: Arc<BackgroundState>,
    process_threats_cache: Vec<String>,
    registry_threats_cache: Vec<String>,
    network_threats_cache: Vec<String>,
    last_ui_update: Instant,
    process_list: Vec<processes::ProcessInfo>,
    quarantined_items: Vec<quarantine::QuarantineEntry>,
    settings: Settings,
    selected_tab: usize,
    vt_cache: HashMap<String, String>,
    selected_result_index: Option<usize>,
    show_details_window: bool,
    sig_update_status: String,
}

impl Default for AntiMalwareApp {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        let bg_state = Arc::new(BackgroundState::new());
        start_background_worker(bg_state.clone(), tx.clone());

        let settings = load_settings();

        if !settings.ml_csv_path.is_empty() {
            let p = std::path::PathBuf::from(&settings.ml_csv_path);
            if p.exists() {
                crate::ml_detector::load_model_async(p);
            }
        } else {
            crate::ml_detector::try_auto_load();
        }

        Self {
            scan_results: Arc::new(Mutex::new(Vec::new())),
            is_scanning: Arc::new(AtomicBool::new(false)),
            stop_flag: None,
            progress: 0.0,
            current_file: String::new(),
            remaining_time: None,
            total_files_scanned: 0,
            threats_found: 0,
            critical_threats: 0,
            log_messages: Arc::new(Mutex::new(vec!["✓ System ready".to_string()])),
            ui_sender: tx,
            ui_receiver: rx,
            background_state: bg_state,
            process_threats_cache: Vec::new(),
            registry_threats_cache: Vec::new(),
            network_threats_cache: Vec::new(),
            last_ui_update: Instant::now(),
            process_list: Vec::new(),
            quarantined_items: Vec::new(),
            settings,
            selected_tab: 0,
            vt_cache: HashMap::new(),
            selected_result_index: None,
            show_details_window: false,
            sig_update_status: String::new(),
        }
    }
}

impl AntiMalwareApp {
    fn log(&self, prefix: &str, msg: &str) {
        let mut log = self.log_messages.lock().unwrap();
        let entry = format!("[{}] {} {}", Local::now().format("%H:%M:%S"), prefix, msg);
        log.push(entry);
        if log.len() > 500 { log.remove(0); }
    }

    fn process_ui_messages(&mut self) {
        while let Ok(msg) = self.ui_receiver.try_recv() {
            match msg {
                UIMessage::Log(prefix, text) => self.log(&prefix, &text),
                UIMessage::ThreatIncrement(critical) => {
                    if critical { self.critical_threats += 1; }
                    else { self.threats_found += 1; }
                }
                UIMessage::ProgressUpdate(prog, file, remaining) => {
                    self.progress = prog;
                    self.current_file = file;
                    self.remaining_time = remaining;
                }
                UIMessage::FilesScannedUpdate(n) => {
                    self.total_files_scanned = n;
                }
                UIMessage::ScanCompleted => {
                    self.is_scanning.store(false, Ordering::Relaxed);
                    self.stop_flag = None;
                    self.remaining_time = None;
                    self.progress = 1.0;
                    self.current_file = "Scan finished.".to_string();
                    self.log("✓", "Scan completed.");
                }
                UIMessage::AddScanResult(result) => {
                    let mut guard = self.scan_results.lock().unwrap();
                    guard.push(result);
                }
                UIMessage::UpdateBackgroundThreats => {
                    self.process_threats_cache = self.background_state.process_threats.lock().unwrap().clone();
                    self.registry_threats_cache = self.background_state.registry_threats.lock().unwrap().clone();
                    self.network_threats_cache = self.background_state.network_threats.lock().unwrap().clone();
                }
                UIMessage::UpdateSettings(s) => {
                    self.settings = s.clone();
                    save_settings(&s);
                    self.log("⚙️", "Settings saved.");
                }
            }
        }
    }

    fn start_scan(&mut self, folders: Vec<PathBuf>) {
        if self.is_scanning.load(Ordering::Relaxed) { return; }

        let stop_flag = Arc::new(AtomicBool::new(false));
        self.stop_flag = Some(stop_flag.clone());
        self.is_scanning.store(true, Ordering::Relaxed);
        self.progress = 0.0;
        self.current_file = "Initializing…".to_string();
        self.total_files_scanned = 0;
        self.threats_found = 0;
        self.critical_threats = 0;
        self.scan_results.lock().unwrap().clear();
        self.log("→", &format!("Scanning {} folder(s)…", folders.len()));

        let tx = self.ui_sender.clone();
        let is_scanning = self.is_scanning.clone();
        let settings = self.settings.clone();

        thread::spawn(move || {
            let sc = scanner::Scanner::new(settings);
            let files_counter = Arc::new(AtomicU64::new(0));
            let threats_counter = Arc::new(AtomicU64::new(0));

            let (res_tx, res_rx) = mpsc::channel::<ScanResult>();
            let stop2 = stop_flag.clone();
            let fc = files_counter.clone();
            let tx2 = tx.clone();

            thread::spawn(move || {
                for folder in folders {
                    if stop2.load(Ordering::Relaxed) { break; }
                    let dir = folder.to_string_lossy().to_string();
                    tx2.send(UIMessage::ProgressUpdate(
                        0.0,
                        format!("Scanning: {}", dir),
                        None,
                    )).ok();
                    sc.scan_directory_yielding(&dir, res_tx.clone(), stop2.clone(), fc.clone());
                }
            });

            let start = Instant::now();
            let mut prev_count = 0u64;

            while let Ok(result) = res_rx.recv() {
                if stop_flag.load(Ordering::Relaxed) { break; }

                if result.malicious {
                    tx.send(UIMessage::ThreatIncrement(result.critical)).ok();
                    threats_counter.fetch_add(1, Ordering::Relaxed);
                }
                tx.send(UIMessage::AddScanResult(result)).ok();

                let count = files_counter.load(Ordering::Relaxed);
                if count != prev_count && count % 20 == 0 {
                    prev_count = count;
                    let elapsed = start.elapsed().as_secs_f64();
                    let rate = count as f64 / elapsed.max(0.001);
                    let progress = (count as f32 / 5000.0).min(0.98);
                    let remaining = if rate > 0.0 {
                        Some(Duration::from_secs_f64(
                            ((1.0 - progress as f64) * 5000.0) / rate,
                        ))
                    } else {
                        None
                    };
                    tx.send(UIMessage::ProgressUpdate(
                        progress,
                        format!("Files scanned: {}", count),
                        remaining,
                    )).ok();
                    tx.send(UIMessage::FilesScannedUpdate(count as usize)).ok();
                }
            }

            let total = files_counter.load(Ordering::Relaxed);
            tx.send(UIMessage::FilesScannedUpdate(total as usize)).ok();
            tx.send(UIMessage::ProgressUpdate(1.0, "Done".to_string(), None)).ok();
            tx.send(UIMessage::ScanCompleted).ok();
            is_scanning.store(false, Ordering::Relaxed);
        });
    }

    fn quick_scan(&mut self) {
        let folders = [dirs::desktop_dir(), dirs::download_dir()]
            .into_iter()
            .flatten()
            .collect();
        self.start_scan(folders);
    }

    fn full_scan(&mut self) {
        let folders = self.settings.scan_folders.iter().map(PathBuf::from).collect();
        self.start_scan(folders);
    }

    fn stop_scan(&mut self) {
        if let Some(f) = &self.stop_flag {
            f.store(true, Ordering::Relaxed);
            self.log("⏹", "Scan stopped by user.");
        }
    }

    fn render_scanner_tab(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let scanning = self.is_scanning.load(Ordering::Relaxed);
                let btn = |label: &str| egui::Button::new(
                    RichText::new(label).font(FontId::proportional(14.5))
                );
                if ui.add_enabled(!scanning, btn("🔍 Quick Scan")).clicked() {
                    self.quick_scan();
                }
                if ui.add_enabled(!scanning, btn("🔬 Full Scan")).clicked() {
                    self.full_scan();
                }
                if ui.add_enabled(!scanning, btn("📁 Scan Folder")).clicked() {
                    if let Some(p) = FileDialog::new().pick_folder() {
                        self.start_scan(vec![p]);
                    }
                }
                if ui.add_enabled(!scanning, btn("📄 Scan File")).clicked() {
                    if let Some(p) = FileDialog::new().pick_file() {
                        self.start_scan(vec![p]);
                    }
                }
                if scanning && ui.button(RichText::new("⏹ Stop").color(Color32::from_rgb(255, 80, 80))).clicked() {
                    self.stop_scan();
                }
                if ui.button("🔄 Update Signatures").clicked() {
                    let status_tx = self.ui_sender.clone();
                    thread::spawn(move || {
                        let ok = signatures::update_signatures();
                        let msg = if ok { "Signatures updated ✓" } else { "Update failed ✗" };
                        status_tx.send(UIMessage::Log("SIG".into(), msg.into())).ok();
                    });
                    self.sig_update_status = "Updating…".to_string();
                }
            });

            ui.add_space(8.0);

            if self.is_scanning.load(Ordering::Relaxed) {
                ui.add(
                    ProgressBar::new(self.progress)
                        .text(format!("{:.0}%", self.progress * 100.0))
                        .animate(true),
                );
                ui.label(
                    RichText::new(&self.current_file)
                        .font(FontId::monospace(10.0))
                        .color(Color32::from_rgb(180, 180, 180)),
                );
                if let Some(rem) = self.remaining_time {
                    ui.label(format!("⏱ ETA: {:.0}s", rem.as_secs_f64()));
                }
            } else if self.progress >= 1.0 {
                ui.add(ProgressBar::new(1.0).text("Complete ✓"));
            }

            ui.add_space(6.0);
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(format!("📁 Scanned: {}", self.total_files_scanned));
                ui.separator();
                ui.colored_label(
                    Color32::from_rgb(255, 160, 80),
                    format!("⚠️ Threats: {}", self.threats_found),
                );
                ui.separator();
                ui.colored_label(
                    Color32::from_rgb(255, 60, 60),
                    format!("💀 Critical: {}", self.critical_threats),
                );
            });

            let total_bg = self.process_threats_cache.len()
                + self.registry_threats_cache.len()
                + self.network_threats_cache.len();
            if total_bg > 0 {
                ui.separator();
                ui.colored_label(
                    Color32::from_rgb(255, 100, 100),
                    format!("🛡️ Real-time alerts: {}", total_bg),
                );
                for t in self.process_threats_cache.iter()
                    .chain(&self.registry_threats_cache)
                    .chain(&self.network_threats_cache)
                    .take(5)
                {
                    ui.label(RichText::new(t).color(Color32::from_rgb(255, 180, 80)));
                }
            }

            ui.add_space(6.0);
            ui.separator();
            let log = self.log_messages.lock().unwrap();
            let recent: Vec<_> = log.iter().rev().take(8).collect();
            ScrollArea::vertical().max_height(120.0).id_source("log").show(ui, |ui| {
                for line in recent.iter().rev() {
                    ui.label(RichText::new(line.as_str()).font(FontId::monospace(9.5)).color(Color32::from_rgb(150, 200, 150)));
                }
            });
        });
    }

    fn render_results_tab(&mut self, ui: &mut egui::Ui) {
        let results = self.scan_results.lock().unwrap().clone();

        if results.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(60.0);
                ui.label(RichText::new("No results yet – run a scan first.").color(Color32::from_rgb(140, 140, 140)));
            });
            return;
        }

        let clean = results.iter().filter(|r| !r.malicious).count();
        let threat_count = results.iter().filter(|r| r.malicious).count();

        ui.horizontal(|ui| {
            ui.label(format!("Total: {}", results.len()));
            ui.separator();
            ui.colored_label(Color32::from_rgb(100, 220, 100), format!("✓ Clean: {}", clean));
            ui.separator();
            ui.colored_label(Color32::from_rgb(255, 100, 100), format!("✗ Threats: {}", threat_count));
        });
        ui.separator();

        if threat_count > 0 {
            let threat_paths: Vec<PathBuf> = results.iter()
                .filter(|r| r.malicious)
                .map(|r| r.path.clone())
                .collect();

            if ui.button("📦 Quarantine All Threats").clicked() {
                for p in &threat_paths {
                    let _ = quarantine::quarantine_file(p);
                }
                self.scan_results.lock().unwrap().retain(|r| !r.malicious);
                self.log("📦", "All threats quarantined.");
                return;
            }
        }

        let mut to_quarantine: Vec<PathBuf> = Vec::new();
        let mut to_delete: Vec<PathBuf> = Vec::new();
        let mut open_vt: Option<String> = None;
        let mut show_details: Option<usize> = None;

        ScrollArea::vertical().show(ui, |ui| {
            for (i, res) in results.iter().enumerate() {
                let bg = if res.critical {
                    Color32::from_rgba_unmultiplied(80, 0, 0, 60)
                } else if res.malicious {
                    Color32::from_rgba_unmultiplied(80, 40, 0, 60)
                } else {
                    Color32::TRANSPARENT
                };

                egui::Frame::none().fill(bg).inner_margin(4.0).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (icon, color) = if res.critical {
                            ("💀", Color32::from_rgb(255, 60, 60))
                        } else if res.malicious {
                            ("⚠️", Color32::from_rgb(255, 160, 60))
                        } else {
                            ("✓", Color32::from_rgb(80, 220, 80))
                        };

                        ui.colored_label(color, icon);
                        ui.colored_label(color, res.threat_name.as_deref().unwrap_or("Clean"));
                        ui.label(
                            RichText::new(res.path.display().to_string())
                                .font(FontId::monospace(10.0))
                                .color(Color32::from_rgb(180, 180, 180)),
                        );
                        if let Some(det) = res.vt_detections {
                            ui.label(RichText::new(format!("[🦠 VT: {}/68]", det)).color(Color32::from_rgb(100, 200, 255)));
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if res.malicious {
                                if ui.small_button("🗑 Delete").clicked() {
                                    to_delete.push(res.path.clone());
                                }
                                if ui.small_button("📦 Quarantine").clicked() {
                                    to_quarantine.push(res.path.clone());
                                }
                            }
                            if ui.small_button("🔎 VT").clicked() {
                                if let Some(vt) = &res.vt_link {
                                    open_vt = Some(vt.clone());
                                }
                            }
                            if ui.small_button("📂 Locate").clicked() {
                                if let Some(parent) = res.path.parent() {
                                    #[cfg(target_os = "windows")]
                                    let _ = Command::new("explorer").arg(parent).spawn();
                                    #[cfg(target_os = "macos")]
                                    let _ = Command::new("open").arg(parent).spawn();
                                    #[cfg(target_os = "linux")]
                                    let _ = Command::new("xdg-open").arg(parent).spawn();
                                }
                            }
                            if ui.small_button("ℹ Info").clicked() {
                                show_details = Some(i);
                            }
                        });
                    });
                });
            }
        });

        for p in to_quarantine {
            let _ = quarantine::quarantine_file(&p);
            self.scan_results.lock().unwrap().retain(|r| r.path != p);
            self.log("📦", &format!("Quarantined: {}", p.display()));
        }
        for p in to_delete {
            let _ = fs::remove_file(&p);
            self.scan_results.lock().unwrap().retain(|r| r.path != p);
            self.log("🗑", &format!("Deleted: {}", p.display()));
        }
        if let Some(url) = open_vt {
            let _ = open::that(url);
        }
        if let Some(idx) = show_details {
            self.selected_result_index = Some(idx);
            self.show_details_window = true;
        }
    }

    fn render_processes_tab(&mut self, ui: &mut egui::Ui) {
        if ui.button("🔄 Refresh").clicked() {
            if let Ok(procs) = processes::get_running_processes_light() {
                self.process_list = procs;
            }
        }
        if self.process_list.is_empty() {
            if let Ok(procs) = processes::get_running_processes_light() {
                self.process_list = procs;
            }
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(format!("{} processes", self.process_list.len()));
            let suspicious_count = self.process_list.iter().filter(|p| processes::is_suspicious_process(&p.name)).count();
            if suspicious_count > 0 {
                ui.colored_label(Color32::from_rgb(255, 100, 100), format!("⚠️ {} suspicious", suspicious_count));
            }
        });
        ui.separator();

        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("proc_grid")
                .striped(true)
                .num_columns(5)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Name"); ui.strong("PID"); ui.strong("RAM (KB)"); ui.strong("CPU%"); ui.strong("Actions");
                    ui.end_row();

                    let list = self.process_list.clone();
                    for proc in &list {
                        let suspicious = processes::is_suspicious_process(&proc.name);
                        let color = if suspicious { Color32::from_rgb(255, 120, 80) } else { Color32::from_rgb(220, 220, 220) };

                        ui.colored_label(color, &proc.name);
                        ui.label(proc.pid.to_string());
                        ui.label(proc.memory_kb.to_string());
                        ui.label(format!("{:.1}", proc.cpu_usage));
                        ui.horizontal(|ui| {
                            if ui.small_button("⏸").clicked() { let _ = processes::suspend_process(proc.pid); }
                            if ui.small_button("▶").clicked() { let _ = processes::resume_process(proc.pid); }
                            if ui.small_button("⛔").clicked() { let _ = processes::terminate_process(proc.pid); }
                        });
                        ui.end_row();
                    }
                });
        });
    }

    fn render_quarantine_tab(&mut self, ui: &mut egui::Ui) {
        if ui.button("🔄 Refresh").clicked() {
            self.quarantined_items = quarantine::list_quarantine();
        }
        if self.quarantined_items.is_empty() {
            self.quarantined_items = quarantine::list_quarantine();
        }

        if self.quarantined_items.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.label(RichText::new("🎉 Quarantine is empty").color(Color32::from_rgb(100, 220, 100)));
            });
            return;
        }

        ui.label(format!("{} quarantined file(s)", self.quarantined_items.len()));
        ui.separator();

        let items = self.quarantined_items.clone();
        let mut to_restore = None;
        let mut to_delete = None;

        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("quarantine_grid")
                .striped(true)
                .num_columns(4)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Original Path"); ui.strong("Threat"); ui.strong("Date"); ui.strong("Actions");
                    ui.end_row();

                    for item in &items {
                        ui.label(RichText::new(&item.original_path).font(FontId::monospace(9.5)));
                        ui.label(&item.threat_name);
                        ui.label(&item.timestamp);
                        ui.horizontal(|ui| {
                            if ui.small_button("♻️ Restore").clicked() {
                                to_restore = Some(item.original_path.clone());
                            }
                            if ui.small_button("🗑 Delete").clicked() {
                                to_delete = Some(item.original_path.clone());
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some(path) = to_restore {
            let _ = quarantine::restore_from_quarantine(&path);
            self.quarantined_items = quarantine::list_quarantine();
            self.log("♻️", &format!("Restored: {}", path));
        }
        if let Some(path) = to_delete {
            let _ = quarantine::delete_permanently(&path);
            self.quarantined_items = quarantine::list_quarantine();
            self.log("🗑", &format!("Permanently deleted: {}", path));
        }
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("settings_grid").num_columns(2).spacing([20.0, 8.0]).show(ui, |ui| {
            ui.label("Real-time Protection");
            ui.checkbox(&mut self.settings.realtime_protection, "");
            ui.end_row();

            ui.label("Auto-Quarantine on Detection");
            ui.checkbox(&mut self.settings.auto_quarantine, "");
            ui.end_row();

            ui.label("Dark Mode");
            ui.checkbox(&mut self.settings.dark_mode, "");
            ui.end_row();

            ui.label("Heuristic Sensitivity");
            ui.add(egui::Slider::new(&mut self.settings.heuristic_sensitivity, 10..=100).suffix("%"));
            ui.end_row();

            ui.label("Entropy Threshold");
            ui.add(egui::Slider::new(&mut self.settings.entropy_threshold, 4.0..=8.0).step_by(0.1));
            ui.end_row();

            ui.label("VirusTotal API Key");
            ui.add(egui::TextEdit::singleline(&mut self.settings.vt_api_key).password(true));
            ui.end_row();

            ui.label("ML Training CSV");
            ui.horizontal(|ui| {
                let status = if crate::ml_detector::is_model_loaded() {
                    RichText::new("✅ Model loaded").color(Color32::from_rgb(80, 200, 80))
                } else {
                    RichText::new("⚠️ No model").color(Color32::from_rgb(255, 180, 0))
                };
                ui.label(status);
                let path_display = if self.settings.ml_csv_path.is_empty() {
                    "— not selected —".to_string()
                } else {
                    std::path::Path::new(&self.settings.ml_csv_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default()
                };
                ui.label(RichText::new(path_display).font(FontId::monospace(10.0)));
                if ui.small_button("📂 Browse").clicked() {
                    if let Some(p) = FileDialog::new()
                        .add_filter("CSV files", &["csv"])
                        .pick_file()
                    {
                        self.settings.ml_csv_path = p.to_string_lossy().to_string();
                        crate::ml_detector::load_model_async(p);
                        self.log("🤖", "ML model training started in background…");
                    }
                }
            });
            ui.end_row();
        });

        ui.add_space(8.0);
        ui.separator();

        ui.label(RichText::new("Scan Folders:").strong());
        let mut to_remove = None;
        for (i, folder) in self.settings.scan_folders.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(folder);
                if ui.small_button("✖").clicked() { to_remove = Some(i); }
            });
        }
        if let Some(i) = to_remove { self.settings.scan_folders.remove(i); }
        if ui.button("➕ Add Folder").clicked() {
            if let Some(p) = FileDialog::new().pick_folder() {
                self.settings.scan_folders.push(p.to_string_lossy().to_string());
            }
        }

        ui.add_space(12.0);
        if ui.button(RichText::new("💾 Save Settings").font(FontId::proportional(14.0))).clicked() {
            let s = self.settings.clone();
            let _ = self.ui_sender.send(UIMessage::UpdateSettings(s));
        }
    }

    fn render_info_tab(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(10.0);
            ui.label(RichText::new("🛡️ Anti-Malware Protector Ultimate").font(FontId::proportional(22.0)).color(Color32::from_rgb(100, 180, 255)));
            ui.label(RichText::new("v1.0 – Built in Rust").font(FontId::proportional(13.0)).color(Color32::from_rgb(150, 150, 150)));
            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            let features = [
                ("🤖", "ML detection (Random Forest trained on PE behavioral data)"),
                ("🔍", "Signature-based detection (SHA-256/MD5)"),
                ("🧠", "Heuristic engine with 6 rule categories"),
                ("📊", "Entropy analysis for packed/obfuscated files"),
                ("🌐", "Network monitoring & C2 detection + VT API integration"),
                ("🗄️", "Registry persistence scan (Windows)"),
                ("🦠", "Ransomware indicator detection"),
                ("📦", "Quarantine system with restore/delete"),
                ("⚡", "Multi-threaded scanning engine"),
                ("🛡️", "Real-time background protection"),
                ("🔄", "Live signature updates from threat feeds"),
            ];

            egui::Grid::new("info_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                for (icon, desc) in &features {
                    ui.label(RichText::new(*icon).font(FontId::proportional(16.0)));
                    ui.label(*desc);
                    ui.end_row();
                }
            });
        });
    }
}

impl eframe::App for AntiMalwareApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.process_ui_messages();

        if self.last_ui_update.elapsed() >= Duration::from_secs(2) {
            self.last_ui_update = Instant::now();
            let _ = self.ui_sender.send(UIMessage::UpdateBackgroundThreats);
        }

        ctx.set_visuals(if self.settings.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });

        if self.show_details_window {
            if let Some(idx) = self.selected_result_index {
                let results = self.scan_results.lock().unwrap();
                if let Some(res) = results.get(idx) {
                    let res = res.clone();
                    drop(results);
                    let mut open = true;
                    Window::new("📋 File Details")
                        .open(&mut open)
                        .resizable(true)
                        .show(ctx, |ui| {
                            egui::Grid::new("detail_grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                                ui.strong("Path"); ui.label(res.path.display().to_string()); ui.end_row();
                                ui.strong("Size"); ui.label(format!("{} bytes", res.file_size)); ui.end_row();
                                ui.strong("Entropy"); ui.label(format!("{:.4}", res.entropy)); ui.end_row();
                                ui.strong("SHA-256"); ui.label(RichText::new(&res.hash).font(FontId::monospace(9.0))); ui.end_row();
                                ui.strong("Threat"); ui.label(res.threat_name.as_deref().unwrap_or("None")); ui.end_row();
                                ui.strong("Type"); ui.label(&res.threat_type); ui.end_row();
                                ui.strong("Critical"); ui.label(if res.critical { "YES" } else { "No" }); ui.end_row();
                                ui.strong("Details"); ui.label(&res.details); ui.end_row();
                                if let Some(det) = res.vt_detections {
                                    ui.strong("VT Detections"); ui.label(format!("{}/68", det)); ui.end_row();
                                }
                                if let Some(conf) = res.ml_confidence {
                                    ui.strong("ML Confidence"); ui.label(format!("{:.1}%", conf * 100.0)); ui.end_row();
                                }
                                if let Some(fam) = &res.ml_family {
                                    ui.strong("ML Family"); ui.label(fam.as_str()); ui.end_row();
                                }
                            });
                            if !res.imports.is_empty() {
                                ui.separator();
                                ui.label(RichText::new("Detected DLLs:").strong());
                                for imp in &res.imports {
                                    ui.label(RichText::new(format!("  {}", imp)).font(FontId::monospace(9.5)));
                                }
                            }
                            if let Some(vt) = &res.vt_link {
                                ui.add_space(6.0);
                                ui.hyperlink_to("🔗 Open in VirusTotal", vt);
                            }
                        });
                    if !open { self.show_details_window = false; }
                }
            }
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("🛡️ Anti-Malware Protector")
                        .font(FontId::proportional(18.0))
                        .color(Color32::from_rgb(100, 180, 255)),
                );
                ui.add_space(20.0);
                let tabs = [
                    (0, "🔍 Scanner"),
                    (1, "📋 Results"),
                    (2, "⚙ Processes"),
                    (3, "📦 Quarantine"),
                    (4, "⚙️ Settings"),
                    (5, "ℹ️ Info"),
                ];
                for (idx, label) in tabs {
                    ui.selectable_value(&mut self.selected_tab, idx, label);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(Local::now().format("%H:%M:%S").to_string())
                            .font(FontId::monospace(12.0))
                            .color(Color32::from_rgb(120, 120, 120)),
                    );
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            match self.selected_tab {
                0 => self.render_scanner_tab(ui),
                1 => self.render_results_tab(ui),
                2 => self.render_processes_tab(ui),
                3 => self.render_quarantine_tab(ui),
                4 => self.render_settings_tab(ui),
                5 => self.render_info_tab(ui),
                _ => {}
            }
        });

        let interval = if self.is_scanning.load(Ordering::Relaxed) {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(500)
        };
        ctx.request_repaint_after(interval);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.background_state.running.store(false, Ordering::Relaxed);
        save_settings(&self.settings);
    }
}

fn main() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 650.0])
            .with_title("Anti-Malware Protector Ultimate"),
        ..Default::default()
    };
    eframe::run_native(
        "Anti-Malware Protector Ultimate",
        options,
        Box::new(|_cc| Box::new(AntiMalwareApp::default())),
    )
}
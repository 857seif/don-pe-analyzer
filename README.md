# antimalware_protector
<div align="center">

<br/>

```
█████╗ ███╗   ██╗████████╗██╗      ███╗   ███╗ █████╗ ██╗     ██╗    ██╗ █████╗ ██████╗ ███████╗
██╔══██╗████╗  ██║╚══██╔══╝██║      ████╗ ████║██╔══██╗██║     ██║    ██║██╔══██╗██╔══██╗██╔════╝
███████║██╔██╗ ██║   ██║   ██║      ██╔████╔██║███████║██║     ██║ █╗ ██║███████║██████╔╝█████╗  
██╔══██║██║╚██╗██║   ██║   ██║      ██║╚██╔╝██║██╔══██║██║     ██║███╗██║██╔══██║██╔══██╗██╔══╝  
██║  ██║██║ ╚████║   ██║   ██║      ██║ ╚═╝ ██║██║  ██║███████╗╚███╔███╔╝██║  ██║██║  ██║███████╗
╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚═╝      ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝
```

**PROTECTOR ULTIMATE**

*A high-performance, multi-layered anti-malware engine — written entirely in Rust.*

<br/>

[![Rust](https://img.shields.io/badge/Rust-1.78+-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)
[![GUI](https://img.shields.io/badge/GUI-egui-orange?style=for-the-badge)](https://github.com/emilk/egui)
[![ML](https://img.shields.io/badge/ML-Random_Forest-8b5cf6?style=for-the-badge)](https://en.wikipedia.org/wiki/Random_forest)

<br/>

---

</div>

<br/>

## ⚡ Overview

**Anti-Malware Protector Ultimate** is a fully native, zero-dependency security tool built from scratch in Rust. It combines classical threat detection techniques with a custom-trained machine learning engine — all inside a sleek, real-time GUI.

No Python runtimes. No bloated frameworks. Just raw, memory-safe Rust running at native speed.

<br/>

## 🧠 Detection Engine — 5 Layers Deep

The scanner stacks five independent detection methods. A file must evade **all five** to go undetected.

```
┌─────────────────────────────────────────────────────────────────┐
│                     DETECTION PIPELINE                          │
├──────────────┬──────────────────────────────────────────────────┤
│  Layer 1     │  🔍  Signature Matching  (SHA-256 / MD5)         │
│  Layer 2     │  🤖  ML Random Forest    (PE behavioral features)│
│  Layer 3     │  🧠  Heuristic Engine    (6 weighted rule sets)  │
│  Layer 4     │  📊  Entropy Analysis    (packed/obfuscated EXEs)│
│  Layer 5     │  🌐  VirusTotal API      (68-engine cloud lookup)│
└──────────────┴──────────────────────────────────────────────────┘
```

<br/>

## ✨ Features

### 🔍 Scanner
- **Multi-threaded file scanning** with configurable folder targets and exclusions  
- **SHA-256 & MD5 hash matching** against a local + auto-updated signature database  
- **Entropy analysis** to catch packed, encrypted, or obfuscated payloads  
- **PE import inspection** — detects dangerous DLL imports and API call patterns  
- **Heuristic rules** covering process injection, anti-debug, persistence, credential theft, ransomware behavior, and suspicious network calls  
- **VirusTotal integration** — one API key away from 68-engine cloud validation

### 🤖 Machine Learning
- Built-in **Random Forest classifier** (100 trees, depth 12) trained on PE behavioral CSV datasets  
- Extracts **feature vectors** from binary content: registry ops, network calls, process APIs, file I/O patterns, DLL usage  
- **Hash lookup table** for instant classification of known samples  
- Model trains in the background — zero UI blocking  
- Confidence score and malware family prediction per file

### 🛡️ Real-Time Protection
- Background **watchdog thread** monitors active processes every 2 seconds  
- Flags suspicious process names, keyloggers, and potential code-injected processes  
- Detects active **C2 (Command & Control) connections** via live `netstat` analysis  
- Blocks malicious IPs through Windows Firewall rules automatically  

### 🦠 Ransomware Detection
- Scans Documents, Desktop, Downloads, and Pictures for **14 known ransomware extensions**  
- Targets: `.encrypted`, `.wncry`, `.locky`, `.cerber`, `.zepto`, `.aesir`, and more  
- Can terminate ransomware-associated processes on detection

### 🗄️ Registry & Startup Analysis
- Reads `HKCU` and `HKLM` `CurrentVersion\Run` entries  
- Scans both user and system **startup folders**  
- Flags encoded PowerShell, `cmd.exe /c` tricks, and 18 known malicious keywords  
- One-click removal of suspicious entries

### 📦 Quarantine System
- SHA-256 verified file isolation — original bytes preserved  
- Timestamped quarantine vault with a persistent JSON index  
- **Restore** or **permanently delete** with a single click  
- Auto-removes source file only after confirming quarantine copy exists

### 🌐 Network Monitor
- Live view of all active TCP/UDP connections (non-loopback)  
- IP reputation check against curated **malicious IP prefix lists**  
- **C2 server detection** with one-click firewall block  
- IPv6-aware parsing

<br/>

## 🏗️ Architecture

```
anti-malware-protector/
├── src/
│   ├── main.rs           # GUI (egui/eframe), app state, scanner orchestration
│   ├── ml_detector.rs    # Random Forest engine, feature extraction, model I/O
│   ├── signatures.rs     # Hash database, signature loading, live updates
│   ├── processes.rs      # Process enumeration, suspension, termination
│   ├── network.rs        # Connection listing, IP reputation, firewall blocking
│   ├── registry.rs       # Windows registry & startup folder inspection
│   ├── quarantine.rs     # File isolation, SHA-256 hashing, restore/delete
│   └── ransomware.rs     # Extension scanning, ransomware process blocking
├── data.csv              # (optional) ML training dataset — PE behavioral features
├── settings.json         # Auto-generated user config
└── Cargo.toml
```

<br/>

## 🚀 Getting Started

### Prerequisites

- **Windows 10 or 11 (64-bit)** — this tool is Windows-only  
- [Rust](https://rustup.rs/) 1.78 or later  
- A VirusTotal API key *(free tier works)*  
- A PE behavioral dataset in CSV format *(optional, for ML)*

### Build & Run

```bash
# Clone the repository
git clone https://github.com/your-username/anti-malware-protector.git
cd anti-malware-protector

# Build in release mode (significantly faster scanning)
cargo build --release

# Run
./target/release/anti-malware-protector.exe
```

> **Note:** The application runs without a console window (`#![windows_subsystem = "windows"]`). For debug output, build without `--release` or temporarily remove that attribute.

<br/>

## 🤖 Machine Learning Setup

The ML engine trains directly from a **CSV behavioral dataset** of PE file features.

### Expected CSV Format

| Column | Type | Description |
|--------|------|-------------|
| `md5` | string | File MD5 hash |
| `Class` | string | `benign` or `malware` |
| `Family` | string | Malware family name |
| `registry_read` | numeric | Registry read API call count |
| `network_threats` | numeric | Suspicious network API count |
| `processes_malicious` | numeric | Process injection API count |
| `files_malicious` | numeric | Destructive file API count |
| `dlls_calls` | numeric | Known DLL reference count |
| `apis` | numeric | General suspicious API count |
| *(more feature cols...)* | numeric | Any additional behavioral features |

**Columns `md5`, `sha1`, `Class`, `Category`, `Family` are excluded from training features automatically.**

### Loading the Model

1. Go to **⚙️ Settings** tab  
2. Click **Load ML Dataset (.csv)**  
3. Select your CSV file — training begins in the background  
4. A status message confirms when the model is ready

A compatible dataset can be sourced from [EMBER](https://github.com/elastic/ember) or [CIC-MalMem-2022](https://www.unb.ca/cic/datasets/malmem-2022.html).

<br/>

## ⚙️ Configuration

Settings are saved automatically to `settings.json` in the working directory.

| Setting | Default | Description |
|---------|---------|-------------|
| `realtime_protection` | `true` | Background process & network monitoring |
| `auto_quarantine` | `false` | Automatically quarantine detected threats |
| `dark_mode` | `true` | UI theme |
| `heuristic_sensitivity` | `85` | Score threshold (0–100) to flag heuristic hits |
| `entropy_threshold` | `7.5` | Shannon entropy cutoff for obfuscation detection |
| `scan_folders` | Desktop, Documents, Downloads, Program Files | Directories scanned by default |
| `exclude_folders` | System32, SysWOW64 | Paths skipped during scanning |
| `vt_api_key` | *(empty)* | Your VirusTotal v3 API key |
| `ml_csv_path` | *(empty)* | Path to your ML training dataset |

<br/>

## 📦 Dependencies

| Crate | Purpose |
|-------|---------|
| `eframe` / `egui` | Native GUI framework |
| `sysinfo` | Cross-platform process enumeration |
| `walkdir` | Recursive file system traversal |
| `sha2` | SHA-256 hashing |
| `reqwest` | HTTP client (VirusTotal, signature updates) |
| `serde` / `serde_json` | Settings and quarantine index serialization |
| `regex` | Heuristic pattern matching, netstat parsing |
| `chrono` | Timestamps |
| `dirs` | Platform-specific user directories |
| `rfd` | Native file picker dialogs |
| `rand` | Random Forest bootstrap sampling |
| `csv` | ML dataset parsing |
| `winreg` | Windows registry access |

<br/>

## 🔐 Heuristic Rules

The heuristic engine applies **6 weighted rule categories** to each scanned file:

| Rule | Weight | Triggers On |
|------|--------|-------------|
| Process Injection API | 85 | `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` |
| Anti-Debug Techniques | 70 | `IsDebuggerPresent`, `NtQueryInformationProcess` |
| Persistence Mechanism | 65 | `CurrentVersion\Run`, `ScheduledTask`, `sc.exe create` |
| Suspicious Network Call | 60 | `URLDownloadToFile`, `ShellExecute` + HTTP |
| Credential Theft | 95 | `lsass`, `mimikatz`, `sekurlsa` |
| Ransomware Behavior | 75 | `CryptEncrypt` + file enumeration patterns |

Each rule includes **exception lists** for known-clean vendors (Microsoft, Google, Adobe, etc.) to minimize false positives.

<br/>

## 🗺️ Roadmap

- [ ] YARA rule integration  
- [ ] Scheduled / automatic background scans  
- [ ] Exportable scan reports (PDF / JSON)  
- [ ] Cloud-synced signature updates  
- [ ] Memory scanning (live process injection detection)  
- [ ] Multi-language UI  

<br/>

## ⚠️ Disclaimer

This tool is provided **for educational and research purposes only**. It is not a replacement for a commercial endpoint protection platform. Always keep your system updated and use multiple layers of defense.

The authors are not responsible for any damage caused by misuse of this software.

<br/>

## 📄 License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.

<br/>

---

<div align="center">

*Built with 🦀 Rust — fast, safe, and relentless.*

</div>

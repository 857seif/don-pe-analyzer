//! MITRE ATT&CK technique mapping + capability score. (backlog #59-70 in part)
//! Maps the interesting-API hits to technique IDs. Static analysis: presence of
//! an API means the binary CAN use the technique, not that it does.
use crate::apis::ApiHit;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct MitreHit {
    pub technique: String, // e.g. "T1055"
    pub name: String,      // e.g. "Process Injection"
    pub apis: Vec<String>, // dll!func that suggest it
}

/// category -> [(technique id, technique name)]
const CAT_TECHNIQUES: &[(&str, &str, &str)] = &[
    ("process injection", "T1055", "Process Injection"),
    ("process hollowing", "T1055.012", "Process Injection: Process Hollowing"),
    ("injection / keylogging", "T1056.001", "Input Capture: Keylogging"),
    ("process access", "T1055", "Process Injection"),
    ("memory protection change", "T1055", "Process Injection"),
    ("dynamic resolution", "T1027", "Obfuscated Files or Information"),
    ("anti-debug", "T1622", "Debugger Evasion"),
    ("anti-debug / info", "T1622", "Debugger Evasion"),
    ("anti-analysis / info", "T1497", "Virtualization/Sandbox Evasion"),
    ("crypto", "T1486", "Data Encrypted for Impact / C2 encryption"),
    ("registry", "T1112", "Modify Registry"),
    ("persistence", "T1543.003", "Create or Modify System Process: Windows Service"),
    ("service control", "T1569.002", "System Services: Service Execution"),
    ("network", "T1071", "Application Layer Protocol"),
    ("execution", "T1059", "Command and Scripting Interpreter"),
    ("privilege", "T1134", "Access Token Manipulation"),
    ("keylogging", "T1056.001", "Input Capture: Keylogging"),
    ("screen capture", "T1113", "Screen Capture"),
];

/// specific function -> technique (wins over category mapping)
const FN_TECHNIQUES: &[(&str, &str, &str)] = &[
    ("CreateRemoteThread", "T1055.001", "Process Injection: Dynamic-link Library Injection"),
    ("NtCreateThreadEx", "T1055.001", "Process Injection: Dynamic-link Library Injection"),
    ("QueueUserAPC", "T1055.004", "Process Injection: Asynchronous Procedure Call"),
    ("NtUnmapViewOfSection", "T1055.012", "Process Injection: Process Hollowing"),
    ("SetWindowsHookEx", "T1056.001", "Input Capture: Keylogging"),
    ("GetAsyncKeyState", "T1056.001", "Input Capture: Keylogging"),
    ("GetKeyState", "T1056.001", "Input Capture: Keylogging"),
    ("SetFileTime", "T1070.006", "Indicator Removal: Timestomp"),
    ("RegSetValue", "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys"),
    ("CreateService", "T1543.003", "Create or Modify System Process: Windows Service"),
    ("SchRpcRegisterTask", "T1053.005", "Scheduled Task/Job: Scheduled Task"),
    ("AdjustTokenPrivileges", "T1134", "Access Token Manipulation"),
    ("CryptEncrypt", "T1486", "Data Encrypted for Impact / C2 encryption"),
    ("BCryptEncrypt", "T1486", "Data Encrypted for Impact / C2 encryption"),
    ("URLDownloadToFile", "T1105", "Ingress Tool Transfer"),
    ("InternetOpenUrl", "T1105", "Ingress Tool Transfer"),
    ("HttpSendRequest", "T1071.001", "Application Layer Protocol: Web Protocols"),
    ("WinHttpSendRequest", "T1071.001", "Application Layer Protocol: Web Protocols"),
    ("IsDebuggerPresent", "T1622", "Debugger Evasion"),
    ("CheckRemoteDebuggerPresent", "T1622", "Debugger Evasion"),
];

pub fn map(hits: &[ApiHit]) -> Vec<MitreHit> {
    let mut m: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for h in hits {
        let mut matched = false;
        for (func, tid, tname) in FN_TECHNIQUES {
            if h.function.starts_with(func) {
                m.entry((tid.to_string(), tname.to_string()))
                    .or_default()
                    .push(format!("{}!{}", h.dll, h.function));
                matched = true;
            }
        }
        if !matched {
            for (cat, tid, tname) in CAT_TECHNIQUES {
                if h.category == *cat {
                    m.entry((tid.to_string(), tname.to_string()))
                        .or_default()
                        .push(format!("{}!{}", h.dll, h.function));
                }
            }
        }
    }
    m.into_iter()
        .map(|((technique, name), apis)| MitreHit { technique, name, apis })
        .collect()
}

#[derive(Serialize)]
pub struct CapabilityScore {
    /// 0-100
    pub score: u32,
    pub level: String,
    pub contributions: Vec<String>,
}

const CAT_WEIGHTS: &[(&str, u32)] = &[
    ("process injection", 25),
    ("process hollowing", 30),
    ("injection / keylogging", 20),
    ("keylogging", 20),
    ("anti-debug", 10),
    ("anti-analysis / info", 8),
    ("crypto", 10),
    ("persistence", 15),
    ("registry", 8),
    ("privilege", 12),
    ("network", 6),
    ("dynamic resolution", 5),
    ("memory protection change", 10),
    ("screen capture", 12),
    ("execution", 8),
    ("process access", 10),
    ("service control", 8),
];

pub fn score(hits: &[ApiHit]) -> CapabilityScore {
    // A category carried only by common-capability imports (IsDebuggerPresent,
    // GetProcAddress, VirtualProtect, service plumbing, ...) counts at half
    // weight: those imports are in most modern executables, so on their own they
    // are a capability, not evidence about this file.
    let mut cats: Vec<(&str, bool)> = Vec::new();
    for h in hits {
        match cats.iter_mut().find(|(c, _)| *c == h.category) {
            Some((_, notable)) => *notable |= !h.common,
            None => cats.push((h.category, !h.common)),
        }
    }
    cats.sort();
    let mut total = 0u32;
    let mut contributions = Vec::new();
    for (c, notable) in cats {
        if let Some((_, w)) = CAT_WEIGHTS.iter().find(|(name, _)| *name == c) {
            if notable {
                total += w;
                contributions.push(format!("+{w}  {c}"));
            } else {
                let half = (*w / 2).max(1);
                total += half;
                contributions.push(format!("+{half}  {c}  (common capability only - half weight)"));
            }
        }
    }
    let score = total.min(100);
    let level = match score {
        0..=10 => "low",
        11..=30 => "moderate",
        31..=60 => "high",
        _ => "critical",
    };
    CapabilityScore { score, level: level.into(), contributions }
}

pub fn print_human(hits: &[MitreHit], sc: &CapabilityScore) {
    println!("capability score: {}/100 ({})", sc.score, sc.level);
    for c in &sc.contributions {
        println!("    {c}");
    }
    println!();
    if hits.is_empty() {
        println!("no MITRE ATT&CK techniques suggested by imports");
        return;
    }
    println!("MITRE ATT&CK techniques suggested by imports (static, capability only):");
    for h in hits {
        println!("{}  {}", h.technique, h.name);
        for a in h.apis.iter().take(8) {
            println!("    - {a}");
        }
        if h.apis.len() > 8 {
            println!("    ... +{} more", h.apis.len() - 8);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(cat: &'static str, common: bool) -> ApiHit {
        ApiHit { category: cat, dll: "KERNEL32.dll".into(), function: "X".into(), why: "", common }
    }

    #[test]
    fn common_only_categories_count_half() {
        // IsDebuggerPresent on its own: anti-debug is a capability every release
        // build has, so it counts at half weight
        let only_common = score(&[hit("anti-debug", true)]);
        assert_eq!(only_common.score, 5);
        assert!(only_common.contributions[0].contains("half weight"));
        // the same category backed by a notable import counts in full
        let notable = score(&[hit("anti-debug", true), hit("anti-debug", false)]);
        assert_eq!(notable.score, 10);
        assert!(!notable.contributions[0].contains("half weight"));
    }

    #[test]
    fn notable_apis_are_not_diluted() {
        let s = score(&[hit("process injection", false), hit("anti-debug", true)]);
        assert_eq!(s.score, 25 + 5);
    }
}

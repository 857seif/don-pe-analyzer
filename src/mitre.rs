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
    ("credentials", "T1555", "Credentials from Password Stores"),
    ("reads stored credentials", "T1555", "Credentials from Password Stores"),
    ("reads the clipboard", "T1115", "Clipboard Data"),
    ("surveillance", "T1056", "Input Capture"),
    ("runs a program", "T1106", "Native API"),
    ("runs a shell command", "T1059.003", "Command and Scripting Interpreter: Windows Command Shell"),
    ("runs a thread in another process", "T1055.001", "Process Injection: Dynamic-link Library Injection"),
    ("writes into another process", "T1055.002", "Process Injection: Portable Executable Injection"),
    ("native write into another process", "T1055.002", "Process Injection: Portable Executable Injection"),
    ("native memory allocation", "T1055", "Process Injection"),
    ("native memory protection change", "T1055", "Process Injection"),
    ("memory allocation", "T1055", "Process Injection"),
    ("raw socket", "T1095", "Non-Application Layer Protocol"),
    ("enumeration", "T1082", "System Information Discovery"),
    ("file search", "T1083", "File and Directory Discovery"),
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
    ("MiniDumpWriteDump", "T1003.001", "OS Credential Dumping: LSASS Memory"),
    ("CredEnumerate", "T1555", "Credentials from Password Stores"),
    ("CryptUnprotectData", "T1555.003", "Credentials from Web Browsers"),
    ("GetClipboardData", "T1115", "Clipboard Data"),
    ("SetClipboardData", "T1115", "Clipboard Data"),
    ("BitBlt", "T1113", "Screen Capture"),
    ("PrintWindow", "T1113", "Screen Capture"),
    ("SetWinEventHook", "T1056.001", "Input Capture: Keylogging"),
    ("GetKeyboardState", "T1056.001", "Input Capture: Keylogging"),
    ("SendInput", "T1056", "Input Capture"),
    ("DuplicateTokenEx", "T1134.001", "Access Token Manipulation: Token Impersonation/Theft"),
    ("ImpersonateLoggedOnUser", "T1134.001", "Access Token Manipulation: Token Impersonation/Theft"),
    ("OpenProcessToken", "T1134", "Access Token Manipulation"),
    ("LookupPrivilegeValue", "T1134", "Access Token Manipulation"),
    ("LogonUser", "T1078", "Valid Accounts"),
    ("NtLoadDriver", "T1014", "Rootkit"),
    ("ZwLoadDriver", "T1014", "Rootkit"),
    ("NtShutdownSystem", "T1529", "System Shutdown/Reboot"),
    ("ExitWindowsEx", "T1529", "System Shutdown/Reboot"),
    ("InitiateSystemShutdown", "T1529", "System Shutdown/Reboot"),
    ("WNetAddConnection2", "T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    ("WNetAddConnection", "T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    ("NetUseAdd", "T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    ("waveInOpen", "T1123", "Audio Capture"),
    ("capCreateCaptureWindow", "T1125", "Video Capture"),
    ("CreateToolhelp32Snapshot", "T1057", "Process Discovery"),
    ("EnumProcesses", "T1057", "Process Discovery"),
    ("Process32First", "T1057", "Process Discovery"),
    ("Process32Next", "T1057", "Process Discovery"),
    ("EnumServicesStatusEx", "T1007", "System Service Discovery"),
    ("TerminateProcess", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
    ("FindFirstFile", "T1083", "File and Directory Discovery"),
    ("FindNextFile", "T1083", "File and Directory Discovery"),
    ("GetLogicalDrives", "T1082", "System Information Discovery"),
    ("GetUserName", "T1033", "System Owner/User Discovery"),
    ("GetComputerName", "T1033", "System Owner/User Discovery"),
    ("GetSystemInfo", "T1082", "System Information Discovery"),
    ("GlobalMemoryStatusEx", "T1082", "System Information Discovery"),
    ("MoveFileEx", "T1070.004", "Indicator Removal: File Deletion"),
    ("RegOpenKey", "T1012", "Query Registry"),
    ("CreateFileTransacted", "T1055.013", "Process Injection: Process Doppelganging"),
    ("GlobalAddAtom", "T1055", "Process Injection"),
    ("CreateFiber", "T1055", "Process Injection"),
    ("SuspendThread", "T1055.003", "Process Injection: Thread Execution Hijacking"),
    ("SetThreadContext", "T1055.003", "Process Injection: Thread Execution Hijacking"),
    ("WriteProcessMemory", "T1055.002", "Process Injection: Portable Executable Injection"),
    ("VirtualAllocEx", "T1055.002", "Process Injection: Portable Executable Injection"),
    ("OpenProcess", "T1106", "Native API"),
    ("NtOpenProcess", "T1106", "Native API"),
    ("ReadProcessMemory", "T1106", "Native API"),
    ("StartService", "T1569.002", "System Services: Service Execution"),
    ("OpenSCManager", "T1569.002", "System Services: Service Execution"),
    ("WinExec", "T1059.003", "Command and Scripting Interpreter: Windows Command Shell"),
    ("ShellExecute", "T1204", "User Execution"),
    ("system", "T1059.003", "Command and Scripting Interpreter: Windows Command Shell"),
    ("socket", "T1095", "Non-Application Layer Protocol"),
    ("connect", "T1095", "Non-Application Layer Protocol"),
    ("bind", "T1571", "Non-Standard Port"),
    ("listen", "T1571", "Non-Standard Port"),
    ("accept", "T1571", "Non-Standard Port"),
    ("recv", "T1095", "Non-Application Layer Protocol"),
    ("send", "T1095", "Non-Application Layer Protocol"),
    ("CryptGenKey", "T1486", "Data Encrypted for Impact"),
    ("CryptAcquireContext", "T1486", "Data Encrypted for Impact"),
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
    ("credentials", 20),
    ("reads stored credentials", 20),
    ("reads the clipboard", 8),
    ("surveillance", 8),
    ("runs a program", 4),
    ("runs a shell command", 10),
    ("runs a thread in another process", 25),
    ("writes into another process", 20),
    ("native write into another process", 20),
    ("native memory allocation", 10),
    ("native memory protection change", 8),
    ("memory allocation", 5),
    ("raw socket", 8),
    ("enumeration", 3),
    ("file search", 3),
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

/// Behaviour category -> ATT&CK technique. Every category a detector can emit
/// resolves here, so a new detector always lands on a technique; a category
/// deliberately left without one goes in NO_TECHNIQUE and is asserted in tests.
pub const NO_TECHNIQUE: &[&str] = &[];

const CATEGORY_TECHNIQUE: &[(&str, &str, &str)] = &[
    ("process injection", "T1055", "Process Injection"),
    ("persistence", "T1547", "Boot or Logon Autostart Execution"),
    ("anti-debug", "T1622", "Debugger Evasion"),
    ("anti-VM / anti-sandbox", "T1497", "Virtualization/Sandbox Evasion"),
    ("anti-vm", "T1497", "Virtualization/Sandbox Evasion"),
    ("anti-sandbox", "T1497", "Virtualization/Sandbox Evasion"),
    ("anti-analysis", "T1497", "Virtualization/Sandbox Evasion"),
    ("keylogging", "T1056.001", "Input Capture: Keylogging"),
    ("surveillance", "T1056", "Input Capture"),
    ("screen capture", "T1113", "Screen Capture"),
    ("credential access", "T1003", "OS Credential Dumping"),
    ("collection", "T1005", "Data from Local System"),
    ("exfiltration", "T1041", "Exfiltration Over C2 Channel"),
    ("execution", "T1059", "Command and Scripting Interpreter"),
    ("impact", "T1486", "Data Encrypted for Impact"),
    ("privilege escalation", "T1068", "Exploitation for Privilege Escalation"),
    ("network", "T1071", "Application Layer Protocol"),
    ("lateral movement", "T1021", "Remote Services"),
    ("syscall evasion", "T1106", "Native API"),
    ("api hashing", "T1027.007", "Obfuscated Files or Information: Dynamic API Resolution"),
    ("shellcode shape", "T1027", "Obfuscated Files or Information"),
    ("obfuscation", "T1027", "Obfuscated Files or Information"),
    ("defense evasion", "T1562", "Impair Defenses"),
    ("encoding", "T1132", "Data Encoding"),
    ("crypto", "T1486", "Data Encrypted for Impact"),
];

pub fn category_technique(cat: &str) -> Option<(&'static str, &'static str)> {
    CATEGORY_TECHNIQUE.iter().find(|(c, _, _)| *c == cat).map(|(_, id, name)| (*id, *name))
}

pub fn category_techniques() -> &'static [(&'static str, &'static str, &'static str)] {
    CATEGORY_TECHNIQUE
}

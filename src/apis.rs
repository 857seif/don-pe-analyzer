//! Interesting-API categorization: imports grouped by what they let the program do.
//! Static only: presence of an import means the code CAN do it, not that it does.
use crate::pe_info::Import;
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct ApiHit {
    pub category: &'static str,
    pub dll: String,
    pub function: String,
    pub why: &'static str,
    /// Present in nearly every modern executable: a capability, not a signal on
    /// its own. Kept, but reported apart from the notable APIs and counted at
    /// half weight in the capability score.
    pub common: bool,
}

/// Imports that ship inside ordinary, well-behaved programs: the CRT and
/// Windows runtime, dynamic loading, debugger checks in release builds, file
/// enumeration, service plumbing. A user on a real build made the point that
/// flagging these per-API says almost nothing about a file, so they are grouped
/// as "common capability" instead of being listed as findings.
const COMMON: &[&str] = &[
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "OutputDebugString",
    "GetProcAddress",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryEx",
    "GetModuleHandle",
    "FindFirstFile",
    "FindNextFile",
    "VirtualProtect",
    "VirtualAlloc",
    "CreateThread",
    "CreateProcessA",
    "CreateProcessW",
    "WinExec",
    "ShellExecute",
    "OpenSCManager",
    "CreateService",
    "StartService",
    "RegOpenKey",
    "RegSetValue",
    "RegCreateKey",
    "Process32First",
    "Process32Next",
    "EnumProcesses",
    "GetLogicalDrives",
    "GetKeyState",
    "SetFileTime",
    "MoveFileEx",
];

/// Names that start with a common one but are themselves specific: the "Ex"
/// variants that write into another process are injection primitives, not
/// everyday plumbing, so they stay in the notable list.
const NOT_COMMON: &[&str] = &["VirtualProtectEx", "VirtualAllocEx", "WriteProcessMemory", "ReadProcessMemory"];

/// True when an import is in the common-capability group. Matches the same way
/// the rules table does, by prefix, so RegOpenKeyExA counts as RegOpenKey.
fn is_common(name: &str) -> bool {
    if NOT_COMMON.iter().any(|n| name.starts_with(n)) {
        return false;
    }
    COMMON.iter().any(|c| name.starts_with(c))
}

const RULES: &[(&str, &str, &str)] = &[
    // (function prefix or exact name, category, why)
    // process injection / memory manipulation
    ("VirtualAllocEx", "process injection", "allocates memory in another process"),
    ("VirtualProtectEx", "process injection", "changes protection of another process's memory"),
    ("WriteProcessMemory", "process injection", "writes into another process"),
    ("ReadProcessMemory", "process access", "reads another process's memory"),
    ("CreateRemoteThread", "process injection", "runs a thread in another process"),
    ("NtCreateThreadEx", "process injection", "runs a thread in another process (native API)"),
    ("RtlCreateUserThread", "process injection", "runs a thread in another process"),
    ("QueueUserAPC", "process injection", "queues code to run in another thread (APC injection)"),
    ("SetWindowsHookEx", "injection / keylogging", "installs a hook (DLL injection or key capture)"),
    ("NtMapViewOfSection", "process injection", "maps memory into a process (section injection)"),
    ("NtUnmapViewOfSection", "process hollowing", "unmaps a process image (hollowing)"),
    ("VirtualProtect", "memory protection change", "makes memory executable/writable (shellcode, unpacking)"),
    ("VirtualAlloc", "memory allocation", "raw memory allocation (often shellcode staging)"),
    // dynamic resolution
    ("LoadLibraryA", "dynamic resolution", "loads a DLL by name at runtime"),
    ("LoadLibraryW", "dynamic resolution", "loads a DLL by name at runtime"),
    ("LoadLibraryEx", "dynamic resolution", "loads a DLL by name at runtime"),
    ("LdrLoadDll", "dynamic resolution", "loads a DLL via the native loader"),
    ("GetProcAddress", "dynamic resolution", "resolves a function by name (hides imports)"),
    // anti-analysis
    ("IsDebuggerPresent", "anti-debug", "checks for a debugger"),
    ("CheckRemoteDebuggerPresent", "anti-debug", "checks for a debugger"),
    ("NtQueryInformationProcess", "anti-debug / info", "queries process info (can detect debuggers)"),
    ("NtSetInformationThread", "anti-debug", "can hide a thread from the debugger"),
    ("OutputDebugString", "anti-debug", "can crash/annoy debuggers"),
    ("NtQuerySystemInformation", "anti-analysis / info", "enumerates processes/modules (sandbox checks)"),
    // crypto
    ("CryptAcquireContext", "crypto", "initializes Windows crypto (encryption possible)"),
    ("CryptEncrypt", "crypto", "encrypts data"),
    ("CryptDecrypt", "crypto", "decrypts data"),
    ("CryptHashData", "crypto", "hashes data"),
    ("CryptImportKey", "crypto", "imports an encryption key"),
    ("CryptGenKey", "crypto", "generates an encryption key"),
    ("BCryptEncrypt", "crypto", "encrypts data (CNG)"),
    ("BCryptDecrypt", "crypto", "decrypts data (CNG)"),
    // persistence
    ("RegCreateKey", "registry", "creates a registry key (persistence possible)"),
    ("RegSetValue", "registry", "writes a registry value (autorun persistence possible)"),
    ("RegOpenKey", "registry", "opens a registry key"),
    ("CreateService", "persistence", "installs a Windows service"),
    ("StartService", "service control", "starts a service"),
    ("OpenSCManager", "persistence", "opens the service control manager"),
    ("SchRpcRegisterTask", "persistence", "registers a scheduled task"),
    // process / execution
    ("CreateProcessA", "execution", "starts a new process"),
    ("CreateProcessW", "execution", "starts a new process"),
    ("WinExec", "execution", "runs a program"),
    ("ShellExecute", "execution", "opens/runs files and URLs"),
    ("CreateThread", "threading", "creates a thread"),
    // credential / token abuse
    ("OpenProcessToken", "privilege", "opens a process access token"),
    ("AdjustTokenPrivileges", "privilege", "enables privileges (e.g. SeDebugPrivilege)"),
    ("ImpersonateLoggedOnUser", "privilege", "impersonates another user"),
    ("LogonUser", "credentials", "logs on with a username/password"),
    ("CredEnumerate", "credentials", "reads stored credentials"),
    // surveillance
    ("GetAsyncKeyState", "keylogging", "polls key states (keyloggers use this)"),
    ("GetKeyState", "keylogging", "reads a key state"),
    ("SetWinEventHook", "surveillance", "watches UI events (accessibility abuse)"),
    ("GetClipboardData", "surveillance", "reads the clipboard"),
    ("BitBlt", "screen capture", "can capture the screen"),
    // enumeration
    ("Process32First", "enumeration", "enumerates running processes"),
    ("Process32Next", "enumeration", "enumerates running processes"),
    ("EnumProcesses", "enumeration", "enumerates running processes"),
    ("FindFirstFile", "file search", "searches files (ransomware/espionage pattern)"),
    ("FindNextFile", "file search", "searches files"),
    ("GetLogicalDrives", "enumeration", "lists drives"),
    // defense evasion helpers
    ("NtProtectVirtualMemory", "memory protection change", "native memory protection change"),
    ("NtWriteVirtualMemory", "process injection", "native write into another process"),
    ("NtAllocateVirtualMemory", "memory allocation", "native memory allocation"),
    ("SetFileTime", "defense evasion", "can timestomp files"),
    ("MoveFileEx", "file operation", "moves files (can schedule boot-time moves)"),
];

/// Exact-name-only rules for very common names where prefix matching is too noisy.
const EXACT_RULES: &[(&str, &str, &str)] = &[
    ("socket", "network", "raw socket"),
    ("connect", "network", "outgoing connection"),
    ("bind", "network", "listens on a port"),
    ("listen", "network", "listens for connections"),
    ("accept", "network", "accepts incoming connections"),
    ("send", "network", "sends data"),
    ("recv", "network", "receives data"),
    ("sendto", "network", "sends datagrams"),
    ("recvfrom", "network", "receives datagrams"),
    ("system", "execution", "runs a shell command"),
];

pub fn scan(imports: &[Import], delay: &[Import]) -> Vec<ApiHit> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for i in imports.iter().chain(delay.iter()) {
        for (pat, cat, why) in RULES {
            if i.name.starts_with(pat) {
                let key = format!("{}!{}:{cat}", i.dll, i.name);
                if seen.insert(key) {
                    out.push(ApiHit { category: cat, dll: i.dll.clone(), function: i.name.clone(), why, common: is_common(&i.name) });
                }
            }
        }
        for (name, cat, why) in EXACT_RULES {
            if i.name == *name {
                let key = format!("{}!{}:{cat}", i.dll, i.name);
                if seen.insert(key) {
                    out.push(ApiHit { category: cat, dll: i.dll.clone(), function: i.name.clone(), why, common: is_common(&i.name) });
                }
            }
        }
    }
    out.sort_by(|a, b| a.category.cmp(b.category).then(a.function.cmp(&b.function)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn imp(d: &str, n: &str) -> Import {
        Import { dll: d.into(), name: n.into(), ordinal: 0, iat_rva: 0 }
    }
    #[test]
    fn common_capability_is_marked() {
        let v = scan(
            &[
                imp("KERNEL32.dll", "IsDebuggerPresent"),
                imp("KERNEL32.dll", "GetProcAddress"),
                imp("KERNEL32.dll", "LoadLibraryW"),
                imp("KERNEL32.dll", "FindFirstFileW"),
                imp("KERNEL32.dll", "VirtualProtect"),
                imp("ADVAPI32.dll", "OpenSCManagerW"),
                imp("KERNEL32.dll", "CreateRemoteThread"),
                imp("ADVAPI32.dll", "CryptEncrypt"),
                imp("KERNEL32.dll", "VirtualProtectEx"),
            ],
            &[],
        );
        let common: Vec<&str> = v.iter().filter(|h| h.common).map(|h| h.function.as_str()).collect();
        assert!(common.contains(&"IsDebuggerPresent"));
        assert!(common.contains(&"GetProcAddress"));
        assert!(common.contains(&"LoadLibraryW"));
        assert!(common.contains(&"FindFirstFileW"));
        assert!(common.contains(&"VirtualProtect"));
        assert!(common.contains(&"OpenSCManagerW"));
        assert!(!common.contains(&"CreateRemoteThread"));
        assert!(!common.contains(&"CryptEncrypt"));
        assert!(!common.contains(&"VirtualProtectEx"));
    }
    #[test]
    fn categorizes() {
        let v = scan(&[imp("KERNEL32.dll", "CreateRemoteThread"), imp("ws2_32.dll", "connect"), imp("KERNEL32.dll", "GetCommandLineA")], &[]);
        assert_eq!(v.len(), 2);
        assert!(v.iter().any(|h| h.category == "process injection"));
        assert!(v.iter().any(|h| h.category == "network"));
    }
}

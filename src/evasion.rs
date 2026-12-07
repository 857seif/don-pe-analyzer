//! Evasion / obfuscation / persistence / ransomware-shape detection for PE files.
//! Opcode patterns (in executable sections), imports and string groups, each mapped to a MITRE
//! ATT&CK technique. Static pattern matching only: a hit means the capability or shape is
//! present, not that it runs. Nothing is executed. Benign software (VM tools, debuggers,
//! security products) can match too, so confidence levels say how specific a hit is.
use crate::behavior::Behavior;
use crate::pe_info::Parsed;

fn leak(s: String) -> &'static str { Box::leak(s.into_boxed_str()) }

fn parse_pat(p: &str) -> Vec<Option<u8>> {
    p.split_whitespace().map(|t| if t == "??" { None } else { u8::from_str_radix(t, 16).ok() }).collect()
}

fn matches_at(d: &[u8], i: usize, pat: &[Option<u8>]) -> bool {
    i + pat.len() <= d.len() && pat.iter().enumerate().all(|(k, b)| b.map(|x| x == d[i + k]).unwrap_or(true))
}

/// (count, first offset) of each pattern across the given byte ranges of `bytes`,
/// found in one pass over the ranges instead of one pass per pattern. A pattern is
/// checked at an offset only when its first fixed byte matches there, so a byte that
/// starts no pattern costs one table lookup. A pattern that begins with a wildcard is
/// checked at every offset.
fn count_patterns(bytes: &[u8], ranges: &[(usize, usize)], patterns: &[&str]) -> Vec<(usize, usize)> {
    let pats: Vec<Vec<Option<u8>>> = patterns.iter().map(|p| parse_pat(p)).collect();
    let mut first: [Vec<u16>; 256] = std::array::from_fn(|_| Vec::new());
    let mut always: Vec<u16> = Vec::new();
    for (i, pat) in pats.iter().enumerate() {
        match pat.first() {
            Some(Some(b)) => first[*b as usize].push(i as u16),
            _ => always.push(i as u16),
        }
    }
    let starts: [bool; 256] = std::array::from_fn(|i| !first[i].is_empty());
    let mut out = vec![(0usize, 0usize); pats.len()];
    for &(s, e) in ranges {
        let e = e.min(bytes.len());
        if s >= e { continue; }
        let d = &bytes[s..e];
        for i in 0..d.len() {
            if starts[d[i] as usize] {
                for &pi in &first[d[i] as usize] {
                    let pi = pi as usize;
                    if matches_at(d, i, &pats[pi]) {
                        if out[pi].0 == 0 { out[pi].1 = s + i; }
                        out[pi].0 += 1;
                    }
                }
            }
            for &pi in &always {
                let pi = pi as usize;
                if matches_at(d, i, &pats[pi]) {
                    if out[pi].0 == 0 { out[pi].1 = s + i; }
                    out[pi].0 += 1;
                }
            }
        }
    }
    out
}

/// (count, first offset) of a wildcard pattern across the given byte ranges of `bytes`.
pub fn count_pattern(bytes: &[u8], ranges: &[(usize, usize)], pattern: &str) -> (usize, usize) {
    count_patterns(bytes, ranges, &[pattern])[0]
}

struct Op { name: &'static str, category: &'static str, pats: &'static [&'static str], min: usize, mitre: &'static str, conf: &'static str, why: &'static str }

const OPS: &[Op] = &[
    Op { name: "direct syscall stub (x64)", category: "syscall evasion", pats: &["4C 8B D1 B8 ?? ?? 00 00 0F 05", "49 89 CA B8 ?? ?? 00 00 0F 05", "4C 8B D1 B8 ?? ?? 00 00 F6 04 25 08 03 FE 7F 01"], min: 1, mitre: "T1106", conf: "high",
        why: "mov r10,rcx; mov eax,<syscall number>; syscall inside the program: calls the kernel directly to skip ntdll hooks used by EDR/sandboxes (Hell's Gate / SysWhispers shape)" },
    Op { name: "WoW64 syscall transition call", category: "syscall evasion", pats: &["64 FF 15 C0 00 00 00", "64 A1 C0 00 00 00 FF"], min: 1, mitre: "T1106", conf: "medium",
        why: "calls fs:[0C0h] (the WoW64 transition) from the program itself: x86 direct-syscall technique" },
    Op { name: "Heaven's Gate (x86 to x64 switch)", category: "syscall evasion", pats: &["6A 33 E8 00 00 00 00 83 04 24 05 CB", "EA ?? ?? ?? ?? 33 00", "9A ?? ?? ?? ?? 33 00", "6A 33 E8 ?? ?? ?? ?? 83 04 24"], min: 1, mitre: "T1055", conf: "high",
        why: "far jump / retf to code segment 0x33: runs 64-bit code from a 32-bit process, hiding calls from 32-bit hooks" },
    Op { name: "metasploit-style ROR13 API hash loop", category: "api hashing", pats: &["AC 3C 61 7C 02 2C 20 C1 CF 0D", "AC 84 C0 74 ?? C1 CF 0D", "AC 3C 61 7C 02 2C 20 C1 CA 0D"], min: 1, mitre: "T1027.007", conf: "high",
        why: "lodsb + uppercase + ror 13 + add: the classic hash loop that resolves Windows APIs by hash instead of by name" },
    Op { name: "ROR-13 rotate (API hashing hint)", category: "api hashing", pats: &["C1 CF 0D", "C1 CA 0D", "C1 C8 0D", "C1 C9 0D", "C1 CB 0D", "C1 CE 0D", "C1 CD 0D"], min: 1, mitre: "T1027.007", conf: "low",
        why: "ror r32,13: used by shellcode to hash API names (can also be an ordinary hash)" },
    Op { name: "FNV hash constants (string/API hashing)", category: "api hashing", pats: &["C5 9D 1C 81 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??"], min: 0, mitre: "T1027.007", conf: "low", why: "" },
    Op { name: "PEB.BeingDebugged read", category: "anti-debug", pats: &["64 A1 30 00 00 00 0F B6 ?? 02", "64 A1 30 00 00 00 8A ?? 02", "64 A1 30 00 00 00 80 78 02", "64 8B ?? 30 00 00 00 0F B6 ?? 02", "65 48 8B 04 25 60 00 00 00 0F B6 ?? 02", "65 48 8B 04 25 60 00 00 00 80 78 02", "64 A1 30 00 00 00 83 C0 02"], min: 1, mitre: "T1622", conf: "high",
        why: "reads the BeingDebugged flag straight from the PEB (no API call, so API hooks do not see it)" },
    Op { name: "PEB.NtGlobalFlag check", category: "anti-debug", pats: &["64 A1 30 00 00 00 8B ?? 68", "64 A1 30 00 00 00 83 C0 68", "65 48 8B 04 25 60 00 00 00 8B ?? BC 00 00 00", "64 8B ?? 30 00 00 00 8B ?? 68", "64 A1 30 00 00 00 8A ?? 68"], min: 1, mitre: "T1622", conf: "high",
        why: "reads NtGlobalFlag from the PEB: set to 0x70 when a debugger starts the process" },
    Op { name: "int 2Dh debugger trick", category: "anti-debug", pats: &["CD 2D 90", "CD 2D CC", "CD 2D 40 C3", "CD 2D 90 90"], min: 1, mitre: "T1622", conf: "medium", why: "int 2Dh behaves differently under a debugger" },
    Op { name: "trap-flag single-step trick", category: "anti-debug", pats: &["9C 81 0C 24 00 01 00 00", "9C 48 81 0C 24 00 01 00 00", "9C 58 0D 00 01 00 00"], min: 1, mitre: "T1622", conf: "high",
        why: "sets the CPU trap flag (pushf; or [esp],100h; popf): a debugger swallows the single-step exception" },
    Op { name: "hypervisor-bit CPUID check", category: "anti-vm", pats: &["B8 01 00 00 00 0F A2 ?? ?? 0F BA E1 1F", "B8 01 00 00 00 0F A2 0F BA E1 1F", "B8 01 00 00 00 0F A2 F7 C1 00 00 00 80", "B8 01 00 00 00 0F A2 81 E1 00 00 00 80", "B8 01 00 00 00 0F A2 ?? ?? ?? ?? ?? 00 00 00 80"], min: 1, mitre: "T1497.001", conf: "high",
        why: "CPUID leaf 1, then tests ECX bit 31: the hypervisor-present bit" },
    Op { name: "hypervisor vendor CPUID leaf 0x40000000", category: "anti-vm", pats: &["B8 00 00 00 40 0F A2", "68 00 00 00 40 58 0F A2", "B8 00 00 00 40 33 C9 0F A2", "B8 00 00 00 40 31 C9 0F A2"], min: 1, mitre: "T1497.001", conf: "high",
        why: "asks CPUID for the hypervisor vendor string (VMwareVMware, KVMKVMKVM, Microsoft Hv...)" },
    Op { name: "VMware backdoor port probe", category: "anti-vm", pats: &["B8 68 58 4D 56", "66 BA 58 56 ED", "BA 58 56 00 00 ED"], min: 1, mitre: "T1497.001", conf: "high",
        why: "magic 'VMXh' value or port 0x5658 with IN: the VMware guest backdoor, which only answers inside VMware" },
    Op { name: "Get-PC call/pop thunk", category: "shellcode shape", pats: &["E8 00 00 00 00 58", "E8 00 00 00 00 59", "E8 00 00 00 00 5A", "E8 00 00 00 00 5B", "E8 00 00 00 00 5D", "E8 00 00 00 00 5E", "E8 00 00 00 00 5F"], min: 1, mitre: "T1027", conf: "low",
        why: "call $+5; pop reg: finds its own address, typical of position-independent shellcode" },
    Op { name: "anti-disassembly jump tricks", category: "obfuscation", pats: &["EB FF C0", "EB FF C8", "74 03 75 01 ??", "75 03 74 01 ??", "EB 01 E8", "EB 01 E9", "EB 02 CD 20", "EB 02 CD 03"], min: 2, mitre: "T1027.005", conf: "medium",
        why: "jumps into the middle of an instruction or over junk bytes: breaks linear disassemblers on purpose" },
];

// string groups: (name, category, min hits, mitre, confidence, why, needles lowercase)
struct Grp { name: &'static str, category: &'static str, min: usize, mitre: &'static str, conf: &'static str, why: &'static str, needles: &'static [&'static str] }

const GROUPS: &[Grp] = &[
    Grp { name: "VM / sandbox artefact strings", category: "anti-vm", min: 2, mitre: "T1497.001", conf: "medium", why: "names of virtual machine drivers, services, MAC prefixes or sandbox DLLs: probably checks whether it runs in an analysis VM",
        needles: &["vmware", "vboxservice", "vboxtray", "vboxguest", "vboxmouse", "virtualbox", "qemu", "vmtoolsd", "vmmouse", "vmhgfs", "vmusbmouse", "vmci", "xenvmm", "kvmkvmkvm", "microsoft hv", "prl hyperv", "parallels", "sbiedll", "sandboxie", "cuckoomon", "joeboxserver", "08:00:27", "00:0c:29", "00:50:56", "00:05:69", "wine_get_unix_file_name", "vbox__", "acpi\\dsdt\\vbox"] },
    Grp { name: "analysis tool process names", category: "anti-analysis", min: 2, mitre: "T1057", conf: "medium", why: "names of debuggers, sniffers and monitors: probably hunts for analysis tools and quits or hides",
        needles: &["wireshark", "procmon", "procexp", "processhacker", "x64dbg", "x32dbg", "ollydbg", "idaq", "ida64", "windbg", "fiddler", "tcpview", "autoruns", "pestudio", "dnspy", "ilspy", "regmon", "filemon", "immunitydebugger", "scylla", "apimonitor", "httpdebugger", "dumpcap", "hookexplorer", "sysanalyzer", "lordpe", "importrec"] },
    Grp { name: "debugger device / window names", category: "anti-debug", min: 1, mitre: "T1622", conf: "medium", why: "debugger driver or window class names used to detect a debugger",
        needles: &["\\\\.\\sice", "\\\\.\\siwvid", "\\\\.\\ntice", "\\\\.\\syser", "windbgframeclass", "ollydbg", "ntglobalflag"] },
    Grp { name: "sandbox username / path checks", category: "anti-sandbox", min: 2, mitre: "T1497.001", conf: "low", why: "well-known sandbox user, machine or sample-path names",
        needles: &["sandbox", "malware", "maltest", "virus", "sample.exe", "cuckoo", "currentuser", "john doe", "tequilaboomboom", "c:\\analysis", "\\sample\\", "vmware-user", "wdagutilityaccount"] },
    Grp { name: "run-key persistence", category: "persistence", min: 1, mitre: "T1547.001", conf: "medium", why: "Run / RunOnce / Startup folder autostart", needles: &["currentversion\\run", "currentversion\\runonce", "\\start menu\\programs\\startup", "policies\\explorer\\run"] },
    Grp { name: "Winlogon / logon script persistence", category: "persistence", min: 1, mitre: "T1547.004", conf: "medium", why: "Winlogon Shell/Userinit or logon-script hijack", needles: &["winlogon\\shell", "winlogon\\userinit", "userinitmprlogonscript"] },
    Grp { name: "IFEO debugger hijack", category: "persistence", min: 1, mitre: "T1546.012", conf: "high", why: "Image File Execution Options: a Debugger value launches another program instead", needles: &["image file execution options"] },
    Grp { name: "AppInit / AppCert DLLs", category: "persistence", min: 1, mitre: "T1546.010", conf: "high", why: "DLL injected into every process that loads user32", needles: &["appinit_dlls", "appcertdlls"] },
    Grp { name: "WMI event subscription", category: "persistence", min: 2, mitre: "T1546.003", conf: "high", why: "permanent WMI event filter + consumer", needles: &["__eventfilter", "commandlineeventconsumer", "__filtertoconsumerbinding", "activescripteventconsumer"] },
    Grp { name: "COM hijack", category: "persistence", min: 2, mitre: "T1546.015", conf: "medium", why: "per-user CLSID InprocServer32 override", needles: &["inprocserver32", "classes\\clsid", "treatas"] },
    Grp { name: "scheduled task / service creation", category: "persistence", min: 1, mitre: "T1053.005", conf: "medium", why: "creates a scheduled task or service", needles: &["schtasks /create", "schtasks.exe /create", "sc create", "sc.exe create", "new-scheduledtask", "register-scheduledtask"] },
    Grp { name: "security / auth package persistence", category: "persistence", min: 1, mitre: "T1547.002", conf: "high", why: "LSA security / authentication packages, time provider, print monitor or netsh helper DLL load points",
        needles: &["lsa\\security packages", "authentication packages", "timeproviders", "print\\monitors", "netsh\\helper", "scrnsave.exe", "active setup\\installed components", "office test\\special\\perf"] },
    Grp { name: "boot / MBR access", category: "persistence", min: 1, mitre: "T1542.003", conf: "high", why: "opens the raw disk: bootkit or MBR-wiper shape", needles: &["\\\\.\\physicaldrive0", "\\\\.\\physicaldrive"] },
    Grp { name: "AMSI / ETW tampering strings", category: "defense evasion", min: 1, mitre: "T1562.001", conf: "high", why: "AmsiScanBuffer / EtwEventWrite names: typical of in-memory patching that blinds AMSI or ETW", needles: &["amsiscanbuffer", "amsiinitfailed", "etweventwrite", "nttraceevent", "amsi.dll"] },
    Grp { name: "disable Defender / firewall", category: "defense evasion", min: 1, mitre: "T1562.001", conf: "high", why: "turns off Defender real-time protection or the firewall",
        needles: &["set-mppreference", "disablerealtimemonitoring", "disableantispyware", "netsh advfirewall", "netsh firewall", "add-mppreference -exclusionpath", "disablebehaviormonitoring"] },
    Grp { name: "UAC bypass shapes", category: "privilege escalation", min: 1, mitre: "T1548.002", conf: "high", why: "auto-elevating binaries / registry paths abused to skip the UAC prompt",
        needles: &["fodhelper.exe", "eventvwr.exe", "ms-settings\\shell\\open\\command", "cmstplua", "sdclt.exe", "enablelua", "slui.exe", "computerdefaults.exe"] },
    Grp { name: "log / evidence clearing", category: "defense evasion", min: 1, mitre: "T1070.001", conf: "high", why: "clears event logs or the USN journal", needles: &["wevtutil cl", "wevtutil.exe cl", "clear-eventlog", "fsutil usn deletejournal", "wevtutil clear-log"] },
    Grp { name: "known-DLL / ntdll unhooking", category: "defense evasion", min: 1, mitre: "T1562.001", conf: "medium", why: "refers to a fresh copy of ntdll to remove EDR hooks", needles: &["\\knowndlls\\ntdll.dll", "\\system32\\ntdll.dll"] },
    Grp { name: "credential dumping strings", category: "credential access", min: 1, mitre: "T1003.001", conf: "high", why: "LSASS / SAM dumping tool strings", needles: &["sekurlsa", "logonpasswords", "mimikatz", "lsass.dmp", "procdump -ma lsass", "reg save hklm\\sam", "reg save hklm\\system", "ntds.dit", "comsvcs.dll, minidump"] },
    Grp { name: "inhibit recovery (ransomware step)", category: "impact", min: 1, mitre: "T1490", conf: "high", why: "deletes shadow copies or backups, or disables recovery",
        needles: &["delete shadows", "vssadmin", "bcdedit /set", "recoveryenabled no", "wbadmin delete", "wmic shadowcopy delete", "resize shadowstorage", "ignoreallfailures"] },
    Grp { name: "kills backup / database services", category: "impact", min: 2, mitre: "T1489", conf: "high", why: "stops database or backup services before encrypting",
        needles: &["taskkill /f /im sql", "net stop", "sqlservr", "mysqld", "veeam", "backupexec", "msexchange", "oracle", "vss", "sqlwriter", "wrapper"] },
    Grp { name: "ransom note words", category: "impact", min: 2, mitre: "T1486", conf: "high", why: "ransom-note wording",
        needles: &["your files", "have been encrypted", "bitcoin", "ransom", "restore your files", "how_to_decrypt", "how_to_recover", ".onion", "tor browser", "unique id", "decryptor", "decryption key", "all your data"] },
    Grp { name: "targeted document extensions", category: "impact", min: 5, mitre: "T1486", conf: "medium", why: "a long list of document/database extensions: the file-encryption target list",
        needles: &[".docx", ".xlsx", ".pptx", ".pdf", ".jpg", ".png", ".sql", ".mdb", ".bak", ".pst", ".zip", ".rar", ".txt", ".csv", ".psd", ".dwg", ".sqlite", ".vmdk", ".mp3", ".mp4"] },
    Grp { name: "GPU / drive wiper strings", category: "impact", min: 1, mitre: "T1485", conf: "medium", why: "free-space wiping or secure delete", needles: &["cipher /w", "sdelete", "format /fs", "diskpart"] },
    Grp { name: "packer / obfuscator marker strings", category: "obfuscation", min: 1, mitre: "T1027.002", conf: "low", why: "name of a commercial packer or .NET obfuscator inside the file (possibly: tools sometimes leave their name, and legit tools mention them)",
        needles: &["confuserex", "eazfuscator", "smartassembly", "dotfuscator", ".net reactor", "babelobfuscator", "cryptoobfuscator", "ilprotector", "obfuscar", "koivm", "agile.net", "dnguard", "vmprotect", "enigma protector", "mpress", "pecompact"] },
    Grp { name: "LOLBin download / execute", category: "execution", min: 1, mitre: "T1218", conf: "medium", why: "signed Windows tools abused to download or run code", needles: &["mshta ", "regsvr32 /s /n /u", "rundll32 javascript", "certutil -urlcache", "certutil -decode", "bitsadmin /transfer", "wmic process call create", "installutil", "msbuild.exe", "cscript //e", "forfiles"] },
];

// import groups: (name, category, imports required (all groups must have one hit each), mitre, conf, why)
struct Imp { name: &'static str, category: &'static str, all_of: &'static [&'static [&'static str]], mitre: &'static str, conf: &'static str, why: &'static str }

const IMPS: &[Imp] = &[
    Imp { name: "early-bird APC injection", category: "process injection", all_of: &[&["CreateProcessA", "CreateProcessW", "CreateProcessInternalW"], &["QueueUserAPC", "NtQueueApcThread"], &["ResumeThread", "NtResumeThread"]], mitre: "T1055.004", conf: "medium", why: "creates a process, queues an APC to its main thread and resumes it" },
    Imp { name: "thread-hijack injection", category: "process injection", all_of: &[&["SuspendThread", "NtSuspendThread"], &["SetThreadContext", "NtSetContextThread"], &["ResumeThread", "NtResumeThread"], &["WriteProcessMemory", "NtWriteVirtualMemory"]], mitre: "T1055.003", conf: "high", why: "suspends a thread of another process, rewrites its registers and resumes it" },
    Imp { name: "process doppelganging / transacted section", category: "process injection", all_of: &[&["CreateFileTransactedA", "CreateFileTransactedW"], &["NtCreateSection", "CreateTransaction", "NtCreateTransaction"]], mitre: "T1055.013", conf: "high", why: "transacted file + section object: the doppelganging technique that hides the image from AV" },
    Imp { name: "process ghosting / herpaderping shape", category: "process injection", all_of: &[&["NtCreateProcessEx", "NtCreateProcess"], &["NtCreateSection"], &["NtSetInformationFile", "SetFileInformationByHandle"]], mitre: "T1055", conf: "medium", why: "builds a process from a section after the backing file is changed or deleted" },
    Imp { name: "atom bombing", category: "process injection", all_of: &[&["GlobalAddAtomA", "GlobalAddAtomW", "NtQueueApcThread"], &["NtQueueApcThread", "QueueUserAPC"], &["GlobalGetAtomNameA", "GlobalGetAtomNameW"]], mitre: "T1055", conf: "medium", why: "global atom table used as a covert write channel into another process" },
    Imp { name: "fiber-based execution", category: "process injection", all_of: &[&["CreateFiber", "CreateFiberEx"], &["SwitchToFiber"]], mitre: "T1055", conf: "low", why: "runs code through fibers: a way to start shellcode without CreateThread" },
    Imp { name: "callback-based shellcode execution", category: "process injection", all_of: &[&["VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory", "HeapCreate"], &["EnumSystemLocalesA", "EnumSystemLocalesW", "EnumChildWindows", "CreateTimerQueueTimer", "EnumDesktopsW", "EnumDateFormatsA", "EnumTimeFormatsA", "CertEnumSystemStore", "EnumUILanguagesW", "EnumResourceTypesW", "LineDDA", "GrayStringA", "EnumPropsExA", "CryptEnumOIDInfo"]], mitre: "T1055", conf: "medium", why: "allocates memory and hands it to an enumeration/timer callback API: executes shellcode without CreateThread" },
    Imp { name: "RC4 through advapi32 SystemFunction032", category: "crypto", all_of: &[&["SystemFunction032", "SystemFunction033"]], mitre: "T1027", conf: "medium", why: "undocumented RC4 helper, often used by loaders to decrypt payloads in memory" },
    Imp { name: "in-memory encrypt (sleep obfuscation shape)", category: "defense evasion", all_of: &[&["SystemFunction040", "SystemFunction041", "RtlEncryptMemory"], &["VirtualProtect", "NtProtectVirtualMemory"], &["CreateTimerQueueTimer", "WaitForSingleObject", "NtDelayExecution"]], mitre: "T1027.011", conf: "low", why: "encrypts its own memory and flips page protection around sleeps (sleep-masking shape)" },
    Imp { name: "token theft / impersonation", category: "privilege escalation", all_of: &[&["DuplicateTokenEx", "DuplicateToken"], &["ImpersonateLoggedOnUser", "CreateProcessWithTokenW", "CreateProcessAsUserW", "SetThreadToken", "ImpersonateNamedPipeClient"]], mitre: "T1134.001", conf: "medium", why: "duplicates a token and uses it" },
    Imp { name: "LSASS memory read", category: "credential access", all_of: &[&["MiniDumpWriteDump", "NtReadVirtualMemory", "ReadProcessMemory"], &["OpenProcess", "NtOpenProcess"], &["LookupPrivilegeValueA", "LookupPrivilegeValueW", "AdjustTokenPrivileges", "RtlAdjustPrivilege"]], mitre: "T1003.001", conf: "low", why: "memory reading plus privilege adjustment: shape of a credential dumper (needs 'lsass' string to be strong)" },
    Imp { name: "ransomware file loop shape", category: "impact", all_of: &[&["FindFirstFileA", "FindFirstFileW", "FindFirstFileExW", "NtQueryDirectoryFile"], &["FindNextFileA", "FindNextFileW", "NtQueryDirectoryFile"], &["CryptEncrypt", "BCryptEncrypt", "CryptGenRandom", "BCryptGenRandom", "SystemFunction036", "CryptAcquireContextA", "CryptAcquireContextW"], &["MoveFileExA", "MoveFileExW", "MoveFileA", "MoveFileW", "SetFileAttributesW", "SetFileAttributesA", "DeleteFileW", "DeleteFileA"]], mitre: "T1486", conf: "low", why: "directory walk + crypto + rename/delete: the skeleton of a file encryptor (weak alone; strong with ransom strings / shadow-copy deletion)" },
    Imp { name: "service-stop for impact", category: "impact", all_of: &[&["OpenServiceA", "OpenServiceW"], &["ControlService"], &["EnumServicesStatusExW", "EnumServicesStatusExA", "EnumServicesStatusA", "EnumServicesStatusW"]], mitre: "T1489", conf: "low", why: "enumerates and stops services" },
    Imp { name: "dynamic API resolution only (tiny import table)", category: "api hashing", all_of: &[&["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"], &["GetProcAddress"]], mitre: "T1027.007", conf: "low", why: "LoadLibrary + GetProcAddress: APIs can be chosen at runtime" },
];

fn exec_ranges(p: &Parsed) -> Vec<(usize, usize)> {
    // raw_offset + raw_size is a pair of u32 fields: a hand-made header can give
    // a sum that does not fit, so the extent is computed in 64 bits and clamped
    // to the file. A wrapped range would point the scan at bytes that are not
    // there and the verdict would inherit the result.
    let v: Vec<(usize, usize)> = p
        .sections
        .iter()
        .filter(|s| s.executable && s.raw_size > 0)
        .filter_map(|s| {
            let start = (s.raw_offset as u64).min(p.bytes.len() as u64) as usize;
            let end = (s.raw_offset as u64 + s.raw_size as u64).min(p.bytes.len() as u64) as usize;
            if start < end { Some((start, end)) } else { None }
        })
        .collect();
    if v.is_empty() { vec![(0, p.bytes.len())] } else { v }
}

fn b(category: &'static str, name: &'static str, evidence: Vec<String>, mitre: &str, why: &str, conf: &'static str) -> Behavior {
    Behavior { category, name, evidence, explanation: leak(format!("ATT&CK {mitre}: {why}")), confidence: conf }
}

/// Everything the detector tables need, split out of `Parsed` so the whole
/// table can be driven from synthetic bytes in a test instead of a sample file.
pub struct ScanInput<'a> {
    pub bytes: &'a [u8],
    pub ranges: &'a [(usize, usize)],
    pub strings: &'a [crate::strings::Found],
    /// import names, delay imports included
    pub import_names: &'a [String],
    /// imports in the import directory alone, before delay imports are added
    pub plain_imports: usize,
    pub dotnet: bool,
    pub crypto_present: bool,
}

pub fn scan(p: &Parsed) -> Vec<Behavior> {
    let found = crate::strings::extract(&p.bytes, 4);
    scan_with(p, &found)
}

/// Same as `scan`, reusing strings the caller already extracted at a minimum length
/// of 4 or less, so the file is not walked for strings twice. The needle tables here
/// contain 3- and 4-character entries ("vss", ".bak"), so a coarser list would drop
/// findings: only a list at this length or finer gives the same result.
pub fn scan_with(p: &Parsed, found: &[crate::strings::Found]) -> Vec<Behavior> {
    let names: Vec<String> = p.imports.iter().chain(p.delay_imports.iter()).map(|i| i.name.clone()).collect();
    let ranges = exec_ranges(p);
    let crypto_present = crate::crypto::scan(p).iter().any(|h| h.kind == "constant" || h.kind == "import");
    scan_parts(&ScanInput {
        bytes: &p.bytes,
        ranges: &ranges,
        strings: found,
        import_names: &names,
        plain_imports: p.imports.len(),
        dotnet: p.headers.is_dotnet,
        crypto_present,
    })
}

pub fn scan_parts(i: &ScanInput) -> Vec<Behavior> {
    let mut out = Vec::new();
    let bytes = i.bytes;
    let rng = i.ranges;
    let all = [(0usize, bytes.len())];
    // opcode patterns: every pattern of every enabled op, plus the PEB shapes, in one pass
    let mut want: Vec<&Op> = Vec::new();
    for op in OPS {
        if op.why.is_empty() || i.dotnet { continue; }
        want.push(op);
    }
    let peb_pats = [
        "64 A1 30 00 00 00 8B ?? 0C",
        "64 8B ?? 30 8B ?? 0C",
        "64 8B ?? 30 00 00 00 8B ?? 0C",
        "65 48 8B 04 25 60 00 00 00 48 8B ?? 18",
        "65 48 8B ?? 25 60 00 00 00 48 8B ?? 18",
    ];
    let mut pats: Vec<&str> = Vec::new();
    let mut owner: Vec<usize> = Vec::new();
    for (oi, op) in want.iter().enumerate() {
        for p in op.pats { pats.push(p); owner.push(oi); }
    }
    let peb_base = pats.len();
    pats.extend_from_slice(&peb_pats);
    let res = count_patterns(bytes, rng, &pats);
    let mut per_op: Vec<(usize, usize, Vec<String>)> = vec![(0, 0, Vec::new()); want.len()];
    for (k, &oi) in owner.iter().enumerate() {
        let (n, at) = res[k];
        if n > 0 {
            let (total, first, ev) = &mut per_op[oi];
            if *total == 0 { *first = at; }
            *total += n;
            if ev.len() < 3 { ev.push(format!("{} x{n}", pats[k])); }
        }
    }
    for (oi, op) in want.iter().enumerate() {
        let (total, first, mut ev) = std::mem::take(&mut per_op[oi]);
        if total >= op.min && total > 0 {
            ev.insert(0, format!("first at file offset {first:#x}"));
            out.push(b(op.category, op.name, ev, op.mitre, op.why, op.conf));
        }
    }
    // FNV: both constants anywhere
    let fnv = count_patterns(bytes, &all, &["C5 9D 1C 81", "93 01 00 01"]);
    let fnv1 = fnv[0].0 > 0;
    let fnv2 = fnv[1].0 > 0;
    if fnv1 && fnv2 { out.push(b("api hashing", "FNV-1a constants (string / API hashing)", vec!["0x811C9DC5".into(), "0x01000193".into()], "T1027.007", "FNV offset basis and prime: often used to hash API or string names; also common in ordinary hash tables", "low")); }
    // PEB walk (module list)
    let peb_x86 = res[peb_base].0 + res[peb_base + 1].0 + res[peb_base + 2].0;
    let peb_x64 = res[peb_base + 3].0 + res[peb_base + 4].0;
    if peb_x86 + peb_x64 > 0 {
        out.push(b("api hashing", "PEB loader-list walk", vec![format!("{} site(s)", peb_x86 + peb_x64)], "T1027.007", "reads the PEB module list directly to find kernel32/ntdll without imports: classic shellcode and hash-resolver front end", "high"));
    }
    // strings
    let found = i.strings;
    let lower: Vec<String> = found.iter().map(|f| f.text.to_ascii_lowercase()).collect();
    let hay = lower.join("\n");
    for g in GROUPS {
        let hits: Vec<&str> = g.needles.iter().copied().filter(|n| needle_hit(&hay, n)).collect();
        if hits.len() >= g.min && !hits.is_empty() {
            out.push(b(g.category, g.name, hits.iter().take(6).map(|s| s.to_string()).collect(), g.mitre, g.why, g.conf));
        }
    }
    // custom base64 / base32 / base58 alphabets
    for f in found {
        let t = f.text.trim_end_matches('=');
        if t.len() == 64 && t.chars().all(|c| c.is_ascii_graphic()) {
            let mut seen: Vec<char> = t.chars().collect(); seen.sort(); seen.dedup();
            let std_b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            if seen.len() == 64 && t != std_b64 {
                if t.ends_with("-_") || t.starts_with("./") || t.starts_with("-_") || t.starts_with("0123456789") || t.starts_with("abcdefghijklmnopqrstuvwxyz") || t.starts_with("+/") { continue; } // url-safe, bcrypt/crypt, common ordered variants
                let kind = "custom base64 alphabet";
                out.push(b("encoding", kind, vec![f.text.chars().take(70).collect()], "T1132.002", "64 distinct characters in a non-standard order: data encoded with a private base64 table so that standard decoders fail", "high"));
                break;
            }
        }
        if t == "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" { out.push(b("encoding", "base32 alphabet", vec![t.into()], "T1132.001", "base32 encoding table", "low")); break; }
        if t == "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" { out.push(b("encoding", "base58 alphabet", vec![t.into()], "T1132.001", "base58 table: Bitcoin-style addresses (wallet or ransom payment address handling)", "medium")); break; }
    }
    // imports
    let names: &[String] = i.import_names;
    for im in IMPS {
        let mut ev = Vec::new();
        let ok = im.all_of.iter().all(|grp| { match grp.iter().find(|g| names.iter().any(|n| n.starts_with(*g))) { Some(g) => { ev.push(g.to_string()); true } None => false } });
        if ok {
            if im.name.starts_with("dynamic API resolution") && i.plain_imports > 25 { continue; }
            out.push(b(im.category, im.name, ev, im.mitre, im.why, im.conf));
        }
    }
    // ransomware shape: combine signals
    let has = |n: &str| out.iter().any(|x| x.name == n);
    let signals = ["inhibit recovery (ransomware step)", "ransom note words", "targeted document extensions", "ransomware file loop shape", "kills backup / database services"].iter().filter(|n| has(n)).count();
    let crypto_c = i.crypto_present;
    if signals >= 2 && crypto_c || signals >= 3 {
        out.push(b("impact", "ransomware shape (combined)", vec![format!("{signals} independent signals"), if crypto_c { "crypto present".into() } else { "no crypto constants".into() }], "T1486", "several independent ransomware traits together (file loop, ransom text, target extensions, recovery deletion, crypto). A shape, not proof of encryption", if signals >= 3 { "high" } else { "medium" }));
    }
    out
}

/// A needle only counts when it is not glued to surrounding letters. Without
/// this, "mpress" hits inside "traceCompressStackSize" and every Go binary
/// looks like an MPRESS packer. Digits are allowed next to a needle because
/// real markers carry versions: ".MPRESS1", "VMProtect3", "dotfuscator4".
fn needle_hit(hay: &str, needle: &str) -> bool {
    // A needle that ends in punctuation ("mshta ", "\\sample\\") already carries its
    // own separation, so only its left edge is checked.
    let ends_open = !needle.as_bytes().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
    hay.match_indices(needle).any(|(p, _)| {
        let before_ok = p == 0 || !hay.as_bytes()[p - 1].is_ascii_alphabetic();
        let e = p + needle.len();
        let after_ok = ends_open || e >= hay.len() || !hay.as_bytes()[e].is_ascii_alphabetic();
        before_ok && after_ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wildcard_pattern_counts() {
        let d = [0x90, 0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0x4C, 0x8B, 0xD1, 0xB8, 0x3A, 0x00, 0x00, 0x00, 0x0F, 0x05];
        let (n, at) = count_pattern(&d, &[(0, d.len())], "4C 8B D1 B8 ?? ?? 00 00 0F 05");
        assert_eq!((n, at), (2, 1));
        assert_eq!(count_pattern(&d, &[(0, 5)], "0F 05").0, 0);
    }
    #[test]
    fn needle_boundaries_stop_substring_hits() {
        // "mpress" sits inside ordinary words; a real packer marker is a standalone token.
        assert!(!needle_hit("runtime.tracecompressstacksize", "mpress"));
        assert!(needle_hit("this file was mpress packed", "mpress"));
        assert!(needle_hit("mpress", "mpress"));
        // real markers carry a version digit right after the name
        assert!(needle_hit(".mpress1", "mpress"));
        assert!(needle_hit(".m press2", "mpress") == false);
        // trailing-space needles still match before a command word
        assert!(needle_hit("mshta http://x", "mshta "));
        assert!(!needle_hit("aschtml mshta", "mshta "));
        // leading-dot needles must not hit inside longer names
        assert!(!needle_hit("myfile.docx", ".doc"));
    }

    #[test]
    fn op_table_is_well_formed() {
        for o in OPS { for p in o.pats { assert!(!parse_pat(p).is_empty(), "{}", o.name); assert!(parse_pat(p).iter().all(|x| x.is_some() || p.contains("??"))); } assert!(o.mitre.starts_with('T')); }
        for g in GROUPS { assert!(g.mitre.starts_with('T')); assert!(g.needles.iter().all(|n| *n == n.to_ascii_lowercase()), "{}", g.name); }
        for i in IMPS { assert!(i.mitre.starts_with('T') && !i.all_of.is_empty()); }
    }
}

/// Every category the evasion tables can emit, for technique and scoring coverage.
pub fn categories() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    v.extend(OPS.iter().map(|o| o.category));
    v.extend(GROUPS.iter().map(|g| g.category));
    v.extend(IMPS.iter().map(|i| i.category));
    v.extend_from_slice(&INLINE_CATEGORIES);
    v.sort();
    v.dedup();
    v
}

const INLINE_CATEGORIES: &[&str] = &["api hashing", "encoding", "impact", "obfuscation"];

/// Detectors written straight into scan_parts instead of a table row. Each one
/// needs its own input shape, so the coverage test drives them from its own list.
pub const INLINE_NAMES: &[&str] = &[
    "FNV-1a constants (string / API hashing)",
    "PEB loader-list walk",
    "custom base64 alphabet",
    "base32 alphabet",
    "base58 alphabet",
    "ransomware shape (combined)",
];

pub struct OpSpec {
    pub name: &'static str,
    pub category: &'static str,
    pub patterns: &'static [&'static str],
    pub min: usize,
    pub confidence: &'static str,
    /// empty for the row whose pattern is only a placeholder
    pub why: &'static str,
}

pub struct GroupSpec {
    pub name: &'static str,
    pub category: &'static str,
    pub needles: &'static [&'static str],
    pub min: usize,
    pub confidence: &'static str,
}

pub struct ImportSpec {
    pub name: &'static str,
    pub category: &'static str,
    pub all_of: &'static [&'static [&'static str]],
    pub confidence: &'static str,
}

pub struct Specs {
    pub opcodes: Vec<OpSpec>,
    pub strings: Vec<GroupSpec>,
    pub imports: Vec<ImportSpec>,
}

/// Every row of every detector table, so a test can enumerate what exists
/// instead of trusting a hand-kept list.
pub fn specs() -> Specs {
    Specs {
        opcodes: OPS
            .iter()
            .map(|o| OpSpec { name: o.name, category: o.category, patterns: o.pats, min: o.min, confidence: o.conf, why: o.why })
            .collect(),
        strings: GROUPS
            .iter()
            .map(|g| GroupSpec { name: g.name, category: g.category, needles: g.needles, min: g.min, confidence: g.conf })
            .collect(),
        imports: IMPS
            .iter()
            .map(|i| ImportSpec { name: i.name, category: i.category, all_of: i.all_of, confidence: i.conf })
            .collect(),
    }
}

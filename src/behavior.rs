//! Behavior-level patterns: combinations of imports, strings and opcodes that
//! together describe what a sample is built to do. apis.rs lists single
//! imports; this module only fires on COMBINATIONS or corroborating evidence.
//! Static only: a hit means the capability is present, not that it is used.
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct Behavior {
    pub category: &'static str,
    pub name: &'static str,
    pub evidence: Vec<String>,
    pub explanation: &'static str,
    pub confidence: &'static str, // "high" | "medium" | "low"
}

#[derive(Default, Debug, Clone, Copy, Serialize)]
pub struct OpcodeCounts {
    pub cpuid: usize,
    /// cpuid sites that load a hypervisor leaf (0x40000000 and up) into eax first
    pub cpuid_hv: usize,
    pub rdtsc: usize,
}

/// Count CPUID (0F A2) and RDTSC (0F 31) opcodes in executable sections.
/// CPUID is the classic hypervisor fingerprint; RDTSC is the classic
/// timing/anti-emulation check. Raw byte scan - a few false positives are
/// possible inside data, so counts are evidence, not proof.
pub fn count_marker_opcodes(p: &Parsed) -> OpcodeCounts {
    let mut c = OpcodeCounts::default();
    for s in p.sections.iter().filter(|s| s.executable) {
        let start = s.raw_offset as usize;
        let end = (start + s.raw_size as usize).min(p.bytes.len());
        if start >= end {
            continue;
        }
        // compressed / encrypted data contains 0f a2 and 0f 31 by chance (a packed 500 KB
        // file "has" several); only count in sections that look like code
        if s.entropy > 7.2 {
            continue;
        }
        let buf = &p.bytes[start..end];
        for (i, w) in buf.windows(2).enumerate() {
            if w[0] == 0x0f && w[1] == 0xa2 {
                // cpuid is always preceded by loading the leaf into eax: mov eax, imm32 / xor eax, eax
                let pre = &buf[i.saturating_sub(12)..i];
                let leaf_set = pre.iter().enumerate().any(|(k, &b)| {
                    (b == 0xb8 && pre.len() - k >= 5) || (matches!(b, 0x31 | 0x33) && pre.get(k + 1) == Some(&0xc0))
                });
                if leaf_set {
                    c.cpuid += 1;
                    // A hypervisor probe loads a leaf in 0x40000000..0x4fffffff. Anything else is
                    // ordinary feature detection, which the Go and Rust runtimes do constantly.
                    if let Some(k) = (0..pre.len()).rev().find(|&k| pre[k] == 0xb8 && pre.len() - k >= 5) {
                        let leaf = u32::from_le_bytes([pre[k + 1], pre[k + 2], pre[k + 3], pre[k + 4]]);
                        if leaf >= 0x4000_0000 {
                            c.cpuid_hv += 1;
                        }
                    }
                }
            } else if w[0] == 0x0f && w[1] == 0x31 {
                c.rdtsc += 1;
            }
        }
    }
    c
}

fn has(names: &[String], pat: &str) -> Option<String> {
    names.iter().find(|n| n.starts_with(pat)).cloned()
}

fn any(names: &[String], pats: &[&str]) -> Vec<String> {
    pats.iter().filter_map(|p| has(names, p)).collect()
}

struct Det {
    category: &'static str,
    name: &'static str,
    explanation: &'static str,
    confidence: &'static str,
    groups: &'static [&'static [&'static str]],
    needles: &'static [&'static str],
    min_needles: usize,
}

const DETS: &[Det] = &[
    Det {
        category: "credential access",
        name: "browser credential and cookie store access",
        explanation: "the file references the files where Chrome, Edge and Firefox keep saved passwords, cookies and session keys - stealing those gives logins without any keylogging",
        confidence: "high",
        groups: &[&["CopyFile", "CreateFile", "ReadFile", "_wfopen", "fopen"]],
        needles: &["login data", "web data", "\\user data\\default", "\\local state", "\\cookies", "cookies.sqlite", "logins.json", "key4.db", "\\network\\cookies"],
        min_needles: 2,
    },
    Det {
        category: "credential access",
        name: "crypto wallet file access",
        explanation: "names the files that hold cryptocurrency keys: taking them moves the funds with no password needed",
        confidence: "high",
        groups: &[&["CreateFile", "CopyFile", "ReadFile", "FindFirstFile"]],
        needles: &["wallet.dat", "electrum\\wallets", "exodus.wallet", "keystore\\utc--", "metamask", "\\wallets\\", "\\nano\\wallets.ldb"],
        min_needles: 1,
    },
    Det {
        category: "credential access",
        name: "LSASS memory read",
        explanation: "opens another process and reads or dumps its memory while naming lsass: that is where Windows keeps logon credentials in memory",
        confidence: "high",
        groups: &[&["OpenProcess", "NtOpenProcess"], &["ReadProcessMemory", "MiniDumpWriteDump", "NtReadVirtualMemory"]],
        needles: &["lsass"],
        min_needles: 1,
    },
    Det {
        category: "credential access",
        name: "DPAPI blob decryption",
        explanation: "decrypts Windows DPAPI blobs: browser passwords, saved tokens and Wi-Fi keys are stored that way",
        confidence: "medium",
        groups: &[&["CryptUnprotectData", "CryptDecrypt"]],
        needles: &["dpapi", "masterkey", "protect\\s-1-5-18", "cryptunprotectdata"],
        min_needles: 1,
    },
    Det {
        category: "collection",
        name: "clipboard read / overwrite",
        explanation: "opens the clipboard and reads or replaces its content - used to lift copied passwords and to swap copied wallet addresses",
        confidence: "medium",
        groups: &[&["OpenClipboard"], &["GetClipboardData", "SetClipboardData"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "execution",
        name: "download then execute",
        explanation: "fetches a file over the network and starts a process in the same program: the two halves of a downloader",
        confidence: "high",
        groups: &[&["URLDownloadToFile", "InternetReadFile", "WinHttpReadData", "InternetOpenUrl", "HttpSendRequest", "WinHttpSendRequest"], &["CreateProcess", "ShellExecute", "WinExec"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "execution",
        name: "command shell execution",
        explanation: "starts a process and names a command interpreter or an encoded command line: running commands instead of calling APIs",
        confidence: "medium",
        groups: &[&["CreateProcess", "ShellExecute", "WinExec", "system"]],
        needles: &["cmd.exe /c", "cmd /c", "powershell", "-enc ", "-encodedcommand", "invoke-expression", "frombase64string", "wscript", "cscript", "mshta ", "certutil"],
        min_needles: 1,
    },
    Det {
        category: "process injection",
        name: "shellcode staging in its own process",
        explanation: "allocates memory, changes its protection and starts a thread on it: the standard way to run shellcode inside the current process",
        confidence: "medium",
        groups: &[&["VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory"], &["VirtualProtect", "NtProtectVirtualMemory"], &["CreateThread", "NtCreateThreadEx", "CreateThreadpoolWork"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "execution",
        name: "drops and runs an embedded resource",
        explanation: "reads a resource out of its own image, writes it to disk and starts it: the next stage never has to exist as a separate file",
        confidence: "medium",
        groups: &[&["FindResource", "LoadResource", "SizeofResource"], &["CreateFile", "WriteFile"], &["CreateProcess", "ShellExecute", "WinExec", "LoadLibrary"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "privilege escalation",
        name: "kernel driver load",
        explanation: "loads a kernel driver: kernel code can hide files, processes and network traffic from every user-mode tool",
        confidence: "high",
        groups: &[&["NtLoadDriver", "ZwLoadDriver"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "persistence",
        name: "service created from a driver image",
        explanation: "registers and starts a service whose image is a .sys driver: the usual way to get a driver loaded at boot",
        confidence: "medium",
        groups: &[&["CreateService", "OpenSCManager"], &["StartService"]],
        needles: &[".sys"],
        min_needles: 1,
    },
    Det {
        category: "privilege escalation",
        name: "token privilege adjustment",
        explanation: "enables a powerful token privilege by name (debug, backup, restore, take-ownership): the step before reading another process or another user's files",
        confidence: "high",
        groups: &[&["LookupPrivilegeValue", "AdjustTokenPrivileges"]],
        needles: &["sedebugprivilege", "sebackupprivilege", "serestoreprivilege", "setakeownershipprivilege", "seloaddriverprivilege"],
        min_needles: 1,
    },
    Det {
        category: "impact",
        name: "terminates other processes",
        explanation: "opens a process and terminates it, naming security products: the sample clears protection before it acts",
        confidence: "medium",
        groups: &[&["OpenProcess", "NtOpenProcess"], &["TerminateProcess", "NtTerminateProcess"]],
        needles: &["taskkill", "msmpeng", "windefend", "avast", "avp.exe", "kaspersky", "360tray", "mcafee", "sophos", "eset"],
        min_needles: 1,
    },
    Det {
        category: "network",
        name: "HTTP client capability",
        explanation: "builds and sends HTTP requests itself: command-and-control over the web, or an update check - the strings around it decide which",
        confidence: "low",
        groups: &[&["InternetOpen", "WinHttpOpen", "HttpOpenRequest", "WinHttpConnect"], &["HttpSendRequest", "WinHttpSendRequest", "InternetWriteFile"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "network",
        name: "listening socket",
        explanation: "opens, binds, listens on and accepts a socket: the program can be connected to from outside - a backdoor listener",
        confidence: "medium",
        groups: &[&["WSAStartup"], &["bind"], &["listen"], &["accept"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "exfiltration",
        name: "uploads data to a remote server",
        explanation: "writes to a remote FTP or HTTP endpoint: how collected data leaves the machine",
        confidence: "medium",
        groups: &[&["FtpPutFile", "FtpOpenFile", "InternetWriteFile", "HttpSendRequest", "WinHttpSendRequest"]],
        needles: &["ftp://", "upload", "post /", "gate.php", "panel", "bot"],
        min_needles: 1,
    },
    Det {
        category: "execution",
        name: "WMI call",
        explanation: "talks to WMI: running a process or subscribing to an event through WMI leaves far less behind than CreateProcess",
        confidence: "medium",
        groups: &[&["CoCreateInstance", "CoInitializeEx", "CoInitialize", "IWbemLocator"]],
        needles: &["win32_process", "wbemlocator", "root\\cimv2", "__eventfilter", "commandlineeventconsumer"],
        min_needles: 1,
    },
    Det {
        category: "lateral movement",
        name: "network share connection",
        explanation: "mounts a network share with supplied credentials: moving to another machine on the same network",
        confidence: "medium",
        groups: &[&["WNetAddConnection", "WNetAddConnection2", "NetUseAdd", "NetShareAdd"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "persistence",
        name: "copies itself into a user-writable directory",
        explanation: "copies or moves a file into AppData, ProgramData or Users\\Public: where a dropped copy survives without administrator rights",
        confidence: "medium",
        groups: &[&["CopyFile", "MoveFileEx", "MoveFile"]],
        needles: &["\\appdata\\roaming\\", "\\appdata\\local\\temp\\", "\\programdata\\", "\\users\\public\\"],
        min_needles: 1,
    },
    Det {
        category: "collection",
        name: "microphone capture",
        explanation: "opens a recording device and starts capturing: audio surveillance",
        confidence: "medium",
        groups: &[&["waveInOpen", "waveInStart", "IAudioCaptureClient", "AudioCaptureClient"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "collection",
        name: "camera capture",
        explanation: "opens a video capture window and connects a capture driver: webcam surveillance",
        confidence: "medium",
        groups: &[&["capCreateCaptureWindow", "capDriverConnect", "capCaptureSequence"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "impact",
        name: "system shutdown / reboot",
        explanation: "shuts the machine down or forces a reboot: used to finish an install, and used by destructive samples to force a restart mid-damage",
        confidence: "low",
        groups: &[&["ExitWindowsEx", "InitiateSystemShutdown", "InitiateSystemShutdownEx", "NtShutdownSystem"]],
        needles: &[],
        min_needles: 0,
    },
    Det {
        category: "surveillance",
        name: "synthetic input injection",
        explanation: "injects keyboard or mouse input: remote-control capability, and the way a sample drives another program's dialogs",
        confidence: "low",
        groups: &[&["SendInput", "keybd_event", "mouse_event", "SetCursorPos"]],
        needles: &[],
        min_needles: 0,
    },
];

fn extra(imports: &[String], hay: &str) -> Vec<Behavior> {
    let hay = &hay.to_ascii_lowercase();
    let mut out = Vec::new();
    for d in DETS {
        let mut ev: Vec<String> = Vec::new();
        let mut all = true;
        for grp in d.groups.iter().copied() {
            let hit = grp.iter().copied().find_map(|alt| imports.iter().find(|n| n.starts_with(alt)));
            match hit {
                Some(n) => ev.push(n.clone()),
                None => {
                    all = false;
                    break;
                }
            }
        }
        if !all {
            continue;
        }
        let mut needle_hits = 0usize;
        for n in d.needles.iter().copied() {
            if hay.contains(n) {
                needle_hits += 1;
                if needle_hits <= 4 {
                    ev.push(format!("string: {n}"));
                }
            }
        }
        if needle_hits < d.min_needles || (d.min_needles > 0 && needle_hits == 0) {
            continue;
        }
        out.push(Behavior {
            category: d.category,
            name: d.name,
            evidence: ev,
            explanation: d.explanation,
            confidence: d.confidence,
        });
    }
    out
}

/// strings_l: every extracted string, lowercased.
pub fn scan(import_names: &[String], strings_l: &[String], ops: OpcodeCounts) -> Vec<Behavior> {
    let mut out = Vec::new();
    let hay = strings_l.join("\n");
    let contains = |needle: &str| hay.contains(needle);

    // ---- process injection ----
    let open = any(import_names, &["OpenProcess", "NtOpenProcess"]);
    let alloc = any(import_names, &["VirtualAllocEx", "NtAllocateVirtualMemory"]);
    let write = any(import_names, &["WriteProcessMemory", "NtWriteVirtualMemory"]);
    let thread = any(import_names, &["CreateRemoteThread", "RtlCreateUserThread", "NtCreateThreadEx"]);
    if !open.is_empty() && !alloc.is_empty() && !write.is_empty() && !thread.is_empty() {
        out.push(Behavior {
            category: "process injection",
            name: "classic remote-thread injection",
            evidence: [open, alloc, write.clone(), thread].concat(),
            explanation: "open a target process, allocate memory in it, write code, start a remote thread - the standard shellcode/DLL injection chain",
            confidence: "high",
        });
    }
    let apc = any(import_names, &["QueueUserAPC", "NtQueueApcThread"]);
    if !apc.is_empty() && !write.is_empty() {
        out.push(Behavior {
            category: "process injection",
            name: "APC injection",
            evidence: [apc, write.clone()].concat(),
            explanation: "writes into a process and queues an APC so the target executes it - a stealthier injection variant",
            confidence: "medium",
        });
    }
    let unmap = any(import_names, &["NtUnmapViewOfSection", "ZwUnmapViewOfSection"]);
    let ctx = any(import_names, &["SetThreadContext", "GetThreadContext", "NtSetContextThread", "NtGetContextThread"]);
    let resume = any(import_names, &["ResumeThread", "NtResumeThread"]);
    if !unmap.is_empty() && !ctx.is_empty() {
        out.push(Behavior {
            category: "process injection",
            name: "process hollowing",
            evidence: [unmap, ctx, resume].concat(),
            explanation: "start a suspended process, unmap its image, write a new one, redirect the thread - runs malware under a legitimate process name",
            confidence: "high",
        });
    }
    let sect = any(import_names, &["NtCreateSection"]);
    let map = any(import_names, &["NtMapViewOfSection"]);
    if !sect.is_empty() && !map.is_empty() {
        out.push(Behavior {
            category: "process injection",
            name: "section-mapping injection",
            evidence: [sect, map].concat(),
            explanation: "shares code with another process through a mapped section instead of WriteProcessMemory",
            confidence: "medium",
        });
    }

    // ---- persistence ----
    let regwrite = any(import_names, &["RegSetValue", "RegCreateKey"]);
    if !regwrite.is_empty() && contains("currentversion\\run") {
        out.push(Behavior {
            category: "persistence",
            name: "registry Run key autostart",
            evidence: regwrite,
            explanation: "writes to a ...\\CurrentVersion\\Run key so Windows starts it on every login",
            confidence: "high",
        });
    }
    let svc = any(import_names, &["CreateService", "OpenSCManager"]);
    let svcstart = any(import_names, &["StartService"]);
    if !svc.is_empty() && !svcstart.is_empty() {
        out.push(Behavior {
            category: "persistence",
            name: "Windows service install",
            evidence: [svc, svcstart].concat(),
            explanation: "installs and starts a service - survives reboots and runs with system privileges",
            confidence: "high",
        });
    }
    let task_imp = any(import_names, &["SchRpcRegisterTask"]);
    if !task_imp.is_empty() || contains("schtasks") || contains("task scheduler") {
        let mut ev = task_imp;
        if contains("schtasks") {
            ev.push("string: schtasks".into());
        }
        out.push(Behavior {
            category: "persistence",
            name: "scheduled task",
            evidence: ev,
            explanation: "registers a scheduled task to re-run itself on a timer or at logon",
            confidence: "medium",
        });
    }

    // ---- anti-debug ----
    let dbg = any(import_names, &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtSetInformationThread", "NtQueryInformationProcess", "KdDebuggerEnabled"]);
    if !dbg.is_empty() {
        out.push(Behavior {
            category: "anti-debug",
            name: "debugger detection",
            evidence: dbg,
            explanation: "checks whether a debugger is attached and typically changes behavior or exits when one is found",
            confidence: "medium",
        });
    }

    // ---- anti-VM / anti-sandbox ----
    const VM_STRINGS: &[&str] = &[
        "vmware", "vbox", "virtualbox", "qemu", "vmwaretray", "vmtoolsd", "vboxservice",
        "vboxtray", "sandboxie", "sbiedll", "wireshark", "procmon", "procexp", "fakenet",
        "xenservice", "prl_cc", "vagrant", "cuckoo",
    ];
    let vm_hits: Vec<String> = VM_STRINGS.iter().filter(|s| contains(s)).map(|s| format!("string: {s}")).collect();
    let vm_empty = vm_hits.is_empty();
    if !vm_hits.is_empty() {
        out.push(Behavior {
            category: "anti-VM / anti-sandbox",
            name: "VM and sandbox artifact checks",
            evidence: vm_hits,
            explanation: "references virtualization or analysis-tool names - the sample likely refuses to run (or behaves) under VMs and sandboxes",
            confidence: "medium",
        });
    }
    if ops.cpuid_hv > 0 {
        out.push(Behavior {
            category: "anti-VM / anti-sandbox",
            name: "CPUID hypervisor fingerprinting",
            evidence: vec![format!("{} cpuid opcode(s), {} loading a hypervisor leaf (0x40000000+)", ops.cpuid, ops.cpuid_hv)],
            explanation: "cpuid with hypervisor leaves reveals VMware/Hyper-V/KVM - a common VM escape check",
            confidence: if vm_empty { "low" } else { "medium" },
        });
    } else if ops.cpuid > 0 {
        // No hypervisor leaf anywhere: this is feature detection, not a VM probe.
        out.push(Behavior {
            category: "anti-VM / anti-sandbox",
            name: "CPUID feature detection (no hypervisor leaf)",
            evidence: vec![format!("{} cpuid opcode(s), none loading a hypervisor leaf", ops.cpuid)],
            explanation: "ordinary CPU feature detection, as the Go and Rust runtimes do; not a VM check",
            confidence: "low",
        });
    }
    let timing = any(import_names, &["GetTickCount", "QueryPerformanceCounter", "NtQueryPerformanceCounter"]);
    if ops.rdtsc > 0 || !timing.is_empty() {
        let mut ev = timing;
        if ops.rdtsc > 0 {
            ev.push(format!("{} rdtsc opcode(s)", ops.rdtsc));
        }
        out.push(Behavior {
            category: "anti-VM / anti-sandbox",
            name: "timing checks",
            evidence: ev,
            explanation: "reads the cycle counter or a tick count: used for timing checks against emulators, but the same instructions are ordinary timing in the Go runtime, in profilers and in retry loops",
            confidence: "low",
        });
    }

    // ---- surveillance ----
    let hook = any(import_names, &["SetWindowsHookEx"]);
    let keys = any(import_names, &["GetAsyncKeyState", "GetKeyState"]);
    if !hook.is_empty() && !keys.is_empty() {
        out.push(Behavior {
            category: "keylogging",
            name: "keylogger pattern",
            evidence: [hook, keys].concat(),
            explanation: "a keyboard hook plus key-state polling - the two standard ways to record keystrokes",
            confidence: "high",
        });
    } else if !keys.is_empty() {
        out.push(Behavior {
            category: "keylogging",
            name: "key-state polling",
            evidence: keys,
            explanation: "polls keyboard state; used by keyloggers, also by legitimate hotkey handling",
            confidence: "low",
        });
    }
    let blt = any(import_names, &["BitBlt", "PrintWindow"]);
    let dc = any(import_names, &["GetDC", "GetWindowDC"]);
    if !blt.is_empty() && !dc.is_empty() {
        out.push(Behavior {
            category: "screen capture",
            name: "screenshot capture",
            evidence: [blt, dc].concat(),
            explanation: "reads the screen's device context and copies pixels - takes screenshots of the victim's desktop",
            confidence: "medium",
        });
    }
    for b in extra(import_names, &hay) {
        if !out.iter().any(|x| x.name == b.name) {
            out.push(b);
        }
    }
    out
}

/// Convenience wrapper for a parsed PE: import names + extracted strings + opcodes.
pub fn scan_parsed(p: &Parsed, strings: &[String]) -> Vec<Behavior> {
    let names: Vec<String> = p
        .imports
        .iter()
        .chain(p.delay_imports.iter())
        .map(|i| i.name.clone())
        .collect();
    let lower: Vec<String> = strings.iter().map(|s| s.to_lowercase()).collect();
    let mut v = scan(&names, &lower, count_marker_opcodes(p));
    v.extend(crate::evasion::scan(p));
    v
}

/// Same as `scan_parsed`, reusing strings the caller already extracted at a minimum
/// length of 4, so the file is not walked for strings a second time inside
/// evasion::scan. The detectors in this module only look at strings of 5 characters
/// or more, so the caller's coarser list is filtered to exactly the set scan_parsed
/// would have seen; evasion keeps the 4-character strings its own tables need.
pub fn scan_parsed_found(p: &Parsed, found: &[crate::strings::Found]) -> Vec<Behavior> {
    let names: Vec<String> = p
        .imports
        .iter()
        .chain(p.delay_imports.iter())
        .map(|i| i.name.clone())
        .collect();
    let lower: Vec<String> = found
        .iter()
        .filter(|f| f.text.len() >= 5)
        .map(|f| f.text.to_lowercase())
        .collect();
    let mut v = scan(&names, &lower, count_marker_opcodes(p));
    v.extend(crate::evasion::scan_with(p, found));
    v
}

/// Every behaviour category a detector can emit, so technique coverage and the
/// scoring table can be checked without running a file.
pub fn categories() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = DETS.iter().map(|d| d.category).collect();
    v.extend_from_slice(&HAND_CATEGORIES);
    v.sort();
    v.dedup();
    v
}

pub const HAND_CATEGORIES: &[&str] = &[
    "anti-VM / anti-sandbox",
    "anti-debug",
    "collection",
    "credential access",
    "execution",
    "exfiltration",
    "impact",
    "keylogging",
    "lateral movement",
    "network",
    "persistence",
    "privilege escalation",
    "process injection",
    "screen capture",
    "surveillance",
];

/// One row of the detector table, exposed so a test can drive every detector
/// with synthetic input instead of a sample file.
pub struct DetectorSpec {
    pub category: &'static str,
    pub name: &'static str,
    pub confidence: &'static str,
    pub groups: &'static [&'static [&'static str]],
    pub needles: &'static [&'static str],
    pub min_needles: usize,
}

pub fn detectors() -> Vec<DetectorSpec> {
    DETS.iter()
        .map(|d| DetectorSpec {
            category: d.category,
            name: d.name,
            confidence: d.confidence,
            groups: d.groups,
            needles: d.needles,
            min_needles: d.min_needles,
        })
        .collect()
}

/// Names of the hand-written detectors in scan(). Each one needs a specific
/// input shape, so the test drives them from its own table.
pub const HAND_NAMES: &[&str] = &[
    "classic remote-thread injection",
    "APC injection",
    "process hollowing",
    "section-mapping injection",
    "registry Run key autostart",
    "Windows service install",
    "scheduled task",
    "debugger detection",
    "VM and sandbox artifact checks",
    "CPUID hypervisor fingerprinting",
    "CPUID feature detection (no hypervisor leaf)",
    "timing checks",
    "keylogger pattern",
    "key-state polling",
    "screenshot capture",
];

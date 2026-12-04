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

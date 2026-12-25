//! The anti-debug and anti-VM patch set the emulator answers with.
//!
//! A sample that finds a debugger or a virtual machine usually stops doing
//! anything interesting: it exits, it sleeps, or it decrypts a different
//! payload. The emulator is both of those things at once - it is a debugger and
//! it is not the machine the sample expects - so without a patch set the run
//! ends before the analyst sees the part worth seeing.
//!
//! Each patch is a pair of answers for one check: the answer an analysed
//! process gives (unpatched) and the answer a clean machine gives (patched).
//! The emulator's report records which check fired, what the sample asked, what
//! the unpatched answer would have been, what the patched answer is, and what
//! this run actually returned. A comparison run executes the same file twice,
//! once with the patches off and once with them on, so the difference is a
//! measurement rather than a claim.
//!
//! WHAT IS MODELLED AND WHAT IS NOT. A patch is only listed as modelled when the
//! emulator really produces the value: the PEB it builds carries the flag, the
//! API stub writes the field, CPUID returns the leaf. Where the emulator cannot
//! produce a value - the SMBIOS table behind GetSystemFirmwareTable, the WMI
//! classes behind COM, the device stack behind SetupAPI, the process list behind
//! a toolhelp snapshot, the last-error value a real debugger leaves after
//! OutputDebugString - the patch is listed as not measured and the report says
//! so. A check that reads not measured is a gap in the emulator, never evidence
//! that the sample found nothing.

use serde::Serialize;

/// Whether the emulator produces this check's value at all.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Modelled {
    /// the emulator produces the value the sample reads
    Yes,
    /// the emulator cannot produce the value; the report says so instead of
    /// inventing one
    NotMeasured,
}

impl Modelled {
    pub fn label(self) -> &'static str {
        match self {
            Modelled::Yes => "modelled",
            Modelled::NotMeasured => "not measured",
        }
    }
}

/// One check, with the two answers the patch set switches between.
#[derive(Serialize, Clone, Debug)]
pub struct Patch {
    /// stable id, used in the JSON report and in the tests
    pub id: &'static str,
    /// "anti-debug", "timing" or "anti-vm"
    pub category: &'static str,
    /// what the sample asks, in the sample's terms
    pub check: &'static str,
    /// what an analysed process answers
    pub unpatched: &'static str,
    /// what a clean machine answers
    pub patched: &'static str,
    pub modelled: Modelled,
    /// how the value is produced, or why it cannot be
    pub note: &'static str,
    pub mitre: &'static str,
}

/// Every check the patch set knows about.
///
/// The order is the order the report prints them: debugger checks first, then
/// timing, then the virtual-machine fingerprints.
pub const PATCHES: &[Patch] = &[
    Patch {
        id: "debug.is_debugger_present",
        category: "anti-debug",
        check: "IsDebuggerPresent()",
        unpatched: "1",
        patched: "0",
        modelled: Modelled::Yes,
        note: "the kernel32 stub writes the return value; the emulator is the only process, so the value is the patch itself",
        mitre: "T1622",
    },
    Patch {
        id: "debug.check_remote_debugger",
        category: "anti-debug",
        check: "CheckRemoteDebuggerPresent(GetCurrentProcess(), &b)",
        unpatched: "*b = 1, returns 1",
        patched: "*b = 0, returns 1",
        modelled: Modelled::Yes,
        note: "the BOOL the stub writes at the caller's pointer, in the process width the image declares",
        mitre: "T1622",
    },
    Patch {
        id: "debug.nt_query_debug_port",
        category: "anti-debug",
        check: "NtQueryInformationProcess(ProcessDebugPort = 7)",
        unpatched: "0xffffffffffffffff",
        patched: "0",
        modelled: Modelled::Yes,
        note: "the port value is written at the caller's buffer; -1 is what a debugged process reports",
        mitre: "T1622",
    },
    Patch {
        id: "debug.nt_query_debug_object",
        category: "anti-debug",
        check: "NtQueryInformationProcess(ProcessDebugObjectHandle = 30)",
        unpatched: "0x4 (a non-null handle)",
        patched: "0",
        modelled: Modelled::Yes,
        note: "a debugged process holds a debug object handle; the emulator reports a small fixed handle, not a kernel value it cannot know",
        mitre: "T1622",
    },
    Patch {
        id: "debug.nt_query_debug_flags",
        category: "anti-debug",
        check: "NtQueryInformationProcess(ProcessDebugFlags = 31)",
        unpatched: "0",
        patched: "1",
        modelled: Modelled::Yes,
        note: "ProcessDebugFlags is inverted: 1 means no debugger, which is why a sample that reads it as a boolean gets it backwards",
        mitre: "T1622",
    },
    Patch {
        id: "debug.peb_being_debugged",
        category: "anti-debug",
        check: "PEB->BeingDebugged, read directly at fs:[0x30]+2 or gs:[0x60]+2",
        unpatched: "1",
        patched: "0",
        modelled: Modelled::Yes,
        note: "the PEB the emulator builds carries the byte, so a sample that reads it without calling any API sees the same value as one that calls IsDebuggerPresent",
        mitre: "T1622",
    },
    Patch {
        id: "debug.peb_nt_global_flag",
        category: "anti-debug",
        check: "PEB->NtGlobalFlag at +0x68 (32-bit) or +0xBC (64-bit)",
        unpatched: "0x70",
        patched: "0",
        modelled: Modelled::Yes,
        note: "0x70 is FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS, the mask a debugger-started process carries",
        mitre: "T1622",
    },
    Patch {
        id: "debug.heap_flags",
        category: "anti-debug",
        check: "heap header Flags and ForceFlags at (heap - 0x10)",
        unpatched: "Flags 0x50000062, ForceFlags 0x40000060",
        patched: "Flags 2, ForceFlags 0",
        modelled: Modelled::Yes,
        note: "the emulator's heap header already carries the clean values; the unpatched values are the bits a debugged heap sets, and the header is written before the first instruction",
        mitre: "T1622",
    },
    Patch {
        id: "debug.output_debug_string",
        category: "anti-debug",
        check: "SetLastError(x); OutputDebugString(s); GetLastError()",
        unpatched: "not measured",
        patched: "not measured",
        modelled: Modelled::NotMeasured,
        note: "the last error a debugger leaves after OutputDebugString depends on the Windows build and on whether the debugger handled the exception; the stub leaves the last error unchanged and the report does not claim a detection either way",
        mitre: "T1622",
    },
    Patch {
        id: "debug.thread_hide_from_debugger",
        category: "anti-debug",
        check: "NtSetInformationThread(ThreadHideFromDebugger = 17)",
        unpatched: "returns 0, the thread stays visible",
        patched: "returns 0, the thread stays visible",
        modelled: Modelled::Yes,
        note: "this one is not a detection but a hardening step: the report records that the sample asked to be hidden, and the emulator keeps tracing regardless",
        mitre: "T1622",
    },
    Patch {
        id: "timing.rdtsc",
        category: "timing",
        check: "rdtsc delta across a block of code",
        unpatched: "the modelled debugger rate, 0x10000 ticks per instruction",
        patched: "1 tick per instruction",
        modelled: Modelled::Yes,
        note: "the delta the sample measures is printed as measured; the rate is a model of the shape of the check (single-step overhead grows with the instruction count), not a measurement of any particular debugger",
        mitre: "T1497.003",
    },
    Patch {
        id: "timing.qpc",
        category: "timing",
        check: "QueryPerformanceCounter delta",
        unpatched: "the modelled debugger rate, 0x1000 ticks per instruction",
        patched: "0x3e8 ticks per instruction (the stub's 10 MHz clock)",
        modelled: Modelled::Yes,
        note: "the counter keeps advancing from the step count, so a delta is a function of how many instructions ran; the multiplier is the model",
        mitre: "T1497.003",
    },
    Patch {
        id: "timing.tick_count",
        category: "timing",
        check: "GetTickCount / GetTickCount64 delta",
        unpatched: "the modelled debugger rate, 0x400 milliseconds per instruction",
        patched: "1 millisecond per instruction",
        modelled: Modelled::Yes,
        note: "same shape as rdtsc, at the millisecond granularity the API reports; a check that compares a sleep against elapsed milliseconds reads a rate, not a wall clock",
        mitre: "T1497.003",
    },
    Patch {
        id: "vm.cpuid_hypervisor_bit",
        category: "anti-vm",
        check: "cpuid leaf 1, ecx bit 31 (hypervisor present)",
        unpatched: "set",
        patched: "clear",
        modelled: Modelled::Yes,
        note: "leaf 1 returns the same feature words in both modes; only bit 31 changes",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.cpuid_hypervisor_vendor",
        category: "anti-vm",
        check: "cpuid leaf 0x40000000 (hypervisor vendor string)",
        unpatched: "max leaf 0x40000010, vendor \"VMwareVMware\"",
        patched: "0 (leaf not supported)",
        modelled: Modelled::Yes,
        note: "the vendor is written into ebx, ecx and edx in the leaf's documented order, and leaf 0x40000001 answers with the VMware backdoor magic 0x564d5868, so a sample that reads either leaf sees a consistent machine",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.service_name",
        category: "anti-vm",
        check: "a service or driver name from a virtual machine's guest additions",
        unpatched: "the service opens",
        patched: "ERROR_SERVICE_DOES_NOT_EXIST",
        modelled: Modelled::Yes,
        note: "the name table is in this module; OpenService and CreateService consult it, and the report names the artifact and its vendor",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.driver_file",
        category: "anti-vm",
        check: "a driver or guest-tool file path (CreateFile, GetFileAttributes)",
        unpatched: "the file exists",
        patched: "ERROR_FILE_NOT_FOUND",
        modelled: Modelled::Yes,
        note: "the path table is in this module; a matching path resolves in the fake filesystem with the vendor's name as its content",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.registry_key",
        category: "anti-vm",
        check: "a registry key under HKLM\\SYSTEM or HKLM\\HARDWARE that only a virtual machine has",
        unpatched: "the key opens",
        patched: "ERROR_FILE_NOT_FOUND",
        modelled: Modelled::Yes,
        note: "RegOpenKeyEx consults the artifact table; a non-matching key keeps the old behaviour of opening",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.registry_value",
        category: "anti-vm",
        check: "a value under one of those keys (RegQueryValueEx)",
        unpatched: "the vendor string",
        patched: "ERROR_FILE_NOT_FOUND",
        modelled: Modelled::Yes,
        note: "the value is served only for a key the same run opened as an artifact, so an unrelated query is unaffected",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.mac_prefix",
        category: "anti-vm",
        check: "the first three bytes of an adapter's MAC (GetAdaptersInfo)",
        unpatched: "08:00:27 (VirtualBox)",
        patched: "3c:97:0e (a real vendor's OUI)",
        modelled: Modelled::Yes,
        note: "one adapter record in the process width, with AddressLength 6; the offsets used are printed in the report so a reader can check them against the SDK header",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.disk_string",
        category: "anti-vm",
        check: "the volume label (GetVolumeInformation)",
        unpatched: "\"VBOX HARDDISK\"",
        patched: "\"Samsung SSD 870\"",
        modelled: Modelled::Yes,
        note: "the label and the filesystem name are written at the caller's buffers, in the process width",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.bios_vendor",
        category: "anti-vm",
        check: "the BIOS or system vendor under HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS",
        unpatched: "\"innotek GmbH\"",
        patched: "\"ASUSTeK COMPUTER INC.\"",
        modelled: Modelled::Yes,
        note: "served through RegQueryValueEx like any other artifact value",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.smbios_table",
        category: "anti-vm",
        check: "the raw SMBIOS table (GetSystemFirmwareTable 'RSMB')",
        unpatched: "not measured",
        patched: "not measured",
        modelled: Modelled::NotMeasured,
        note: "the table is not built: the stub returns 0, which a sample reads as an unsupported query, so this check tells the analyst nothing about the machine",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.device_stack",
        category: "anti-vm",
        check: "the storage device's own strings (SetupAPI, DeviceIoControl)",
        unpatched: "not measured",
        patched: "not measured",
        modelled: Modelled::NotMeasured,
        note: "SetupAPI and the storage ioctls are not stubbed, so a device enumeration returns failure; the disk label through GetVolumeInformation is the modelled half of this check",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.wmi",
        category: "anti-vm",
        check: "a WMI class (Win32_ComputerSystem, Win32_DiskDrive)",
        unpatched: "not measured",
        patched: "not measured",
        modelled: Modelled::NotMeasured,
        note: "COM is not emulated, so CoCreateInstance fails and the query never happens; the registry values those classes read are modelled instead",
        mitre: "T1497.001",
    },
    Patch {
        id: "vm.process_list",
        category: "anti-vm",
        check: "the process list for an analysis tool (CreateToolhelp32Snapshot)",
        unpatched: "not measured",
        patched: "not measured",
        modelled: Modelled::NotMeasured,
        note: "the snapshot is empty, which reads as a machine with no processes rather than as a clean one; the emulator does not claim the check passed",
        mitre: "T1497.001",
    },
];

/// The patch with this id, or None when the id is not in the table.
pub fn find(id: &str) -> Option<&'static Patch> {
    PATCHES.iter().find(|p| p.id == id)
}

/// Every patch id, in table order.
pub fn ids() -> Vec<&'static str> {
    PATCHES.iter().map(|p| p.id).collect()
}

/// A check that fired during a run.
#[derive(Serialize, Clone, Debug)]
pub struct Hit {
    pub id: String,
    pub step: u64,
    /// the concrete call, leaf or path the sample used
    pub check: String,
    pub unpatched: String,
    pub patched: String,
    /// what this run returned
    pub returned: String,
    pub modelled: Modelled,
    pub note: String,
}

/// Build a hit from the table, so a recorded hit cannot drift from the patch it
/// names: the two answers always come from the table entry.
pub fn hit(id: &str, step: u64, check: String, returned: String) -> Hit {
    match find(id) {
        Some(p) => Hit {
            id: p.id.to_string(),
            step,
            check,
            unpatched: p.unpatched.to_string(),
            patched: p.patched.to_string(),
            returned,
            modelled: p.modelled,
            note: p.note.to_string(),
        },
        None => Hit {
            id: id.to_string(),
            step,
            check,
            unpatched: "unknown".into(),
            patched: "unknown".into(),
            returned,
            modelled: Modelled::NotMeasured,
            note: "this id is not in the patch table".into(),
        },
    }
}

/// The patch table as text: one block per check, in table order.
pub fn table_text() -> String {
    let mut out = String::new();
    out.push_str("anti-debug and anti-VM patch set: each check has the answer an analysed\n");
    out.push_str("process gives (unpatched) and the answer a clean machine gives (patched).\n");
    out.push_str("A check marked not measured is one the emulator cannot produce a value for;\n");
    out.push_str("it is reported as a gap, never as a pass.\n\n");
    for p in PATCHES {
        out.push_str(&format!("{} [{} / {}] {}\n", p.id, p.category, p.modelled.label(), p.mitre));
        out.push_str(&format!("  check:     {}\n", p.check));
        out.push_str(&format!("  unpatched: {}\n", p.unpatched));
        out.push_str(&format!("  patched:   {}\n", p.patched));
        out.push_str(&format!("  note:      {}\n\n", p.note));
    }
    out
}

/// One row of the comparison: the same check in both runs.
struct Row {
    id: String,
    check: String,
    unpatched: String,
    patched: String,
    verdict: &'static str,
}

fn rows(off: &crate::emu::EmuReport, on: &crate::emu::EmuReport) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::new();
    for p in PATCHES {
        let a = off.anti_analysis.iter().find(|h| h.id == p.id);
        let b = on.anti_analysis.iter().find(|h| h.id == p.id);
        if a.is_none() && b.is_none() {
            continue;
        }
        let check = a.or(b).map(|h| h.check.clone()).unwrap_or_default();
        let unpatched = a.map(|h| h.returned.clone()).unwrap_or_else(|| "did not fire".into());
        let patched = b.map(|h| h.returned.clone()).unwrap_or_else(|| "did not fire".into());
        let verdict = if p.modelled == Modelled::NotMeasured {
            "not measured"
        } else if a.is_some() && b.is_some() {
            if a.map(|h| h.returned.clone()) != b.map(|h| h.returned.clone()) {
                "patched: the answer changed"
            } else {
                "patched: same answer in both runs"
            }
        } else if a.is_some() {
            "fired only without the patches"
        } else {
            "fired only with the patches"
        };
        out.push(Row {
            id: p.id.to_string(),
            check,
            unpatched,
            patched,
            verdict,
        });
    }
    out
}

/// The comparison as text: the two runs side by side, then the checks that
/// fired, one row each, with what each run returned.
pub fn compare_text(off: &crate::emu::EmuReport, on: &crate::emu::EmuReport) -> String {
    let mut s = String::new();
    s.push_str("anti-analysis comparison: the same file, twice, in this emulator\n");
    s.push_str(&format!(
        "  unpatched run: {} steps, stopped: {}\n",
        off.steps, off.stop_reason
    ));
    s.push_str(&format!(
        "  patched run:   {} steps, stopped: {}\n\n",
        on.steps, on.stop_reason
    ));
    let r = rows(off, on);
    if r.is_empty() {
        s.push_str("no anti-debug or anti-VM check fired in either run: this file did not\n");
        s.push_str("ask the questions the patch set answers. That is a fact about this file,\n");
        s.push_str("not a pass for the emulator.\n");
        return s;
    }
    let w = r.iter().map(|x| x.id.len()).max().unwrap_or(8).max(8);
    s.push_str(&format!("{:<w$}  {:<34}  {}\n", "patch", "check", "verdict", w = w));
    for row in &r {
        let check: String = if row.check.chars().count() > 34 {
            row.check.chars().take(31).collect::<String>() + "..."
        } else {
            row.check.clone()
        };
        s.push_str(&format!("{:<w$}  {:<34}  {}\n", row.id, check, row.verdict, w = w));
    }
    s.push('\n');
    for row in &r {
        s.push_str(&format!("{}\n", row.id));
        s.push_str(&format!("  check:              {}\n", row.check));
        s.push_str(&format!("  unpatched returned: {}\n", row.unpatched));
        s.push_str(&format!("  patched returned:   {}\n", row.patched));
    }
    let fired_off = r.iter().filter(|x| x.unpatched != "did not fire").count();
    let fired_on = r.iter().filter(|x| x.patched != "did not fire").count();
    let unmeasured = r.iter().filter(|x| x.verdict == "not measured").count();
    s.push_str(&format!(
        "\nchecks that fired: {fired_off} without the patches, {fired_on} with them; {unmeasured} of the rows are not measured by the emulator\n"
    ));
    s
}

/// A virtual-machine artifact the guest leaves on a real machine.
///
/// The name is what the sample searches for; it is matched case-insensitively
/// against registry key paths, value names, file paths and service names.
pub struct Artifact {
    /// lowercase needle
    pub needle: &'static str,
    pub vendor: &'static str,
    /// what a detected machine answers with when the sample reads a value
    pub value: &'static str,
}

/// The artifact table: guest additions, drivers, services, disk and firmware
/// names, per vendor.
pub const ARTIFACTS: &[Artifact] = &[
    Artifact { needle: "vboxguest", vendor: "VirtualBox", value: "VBoxGuest" },
    Artifact { needle: "vboxservice", vendor: "VirtualBox", value: "VBoxService" },
    Artifact { needle: "vboxmouse", vendor: "VirtualBox", value: "VBoxMouse" },
    Artifact { needle: "vboxsf", vendor: "VirtualBox", value: "VBoxSF" },
    Artifact { needle: "vboxvideo", vendor: "VirtualBox", value: "VBoxVideo" },
    Artifact { needle: "vboxtray", vendor: "VirtualBox", value: "VBoxTray" },
    Artifact { needle: "vboxmini", vendor: "VirtualBox", value: "VBoxMiniRdr" },
    Artifact { needle: "vbox harddisk", vendor: "VirtualBox", value: "VBOX HARDDISK" },
    Artifact { needle: "innotek", vendor: "VirtualBox", value: "innotek GmbH" },
    Artifact { needle: "vmware", vendor: "VMware", value: "VMware, Inc." },
    Artifact { needle: "vmci", vendor: "VMware", value: "vmci" },
    Artifact { needle: "vmmouse", vendor: "VMware", value: "vmmouse" },
    Artifact { needle: "vmhgfs", vendor: "VMware", value: "vmhgfs" },
    Artifact { needle: "vmscsi", vendor: "VMware", value: "vmscsi" },
    Artifact { needle: "vmx86", vendor: "VMware", value: "vmx86" },
    Artifact { needle: "vmusb", vendor: "VMware", value: "vmusbmouse" },
    Artifact { needle: "vmware virtual", vendor: "VMware", value: "VMware Virtual S" },
    Artifact { needle: "vmicheartbeat", vendor: "Hyper-V", value: "vmicheartbeat" },
    Artifact { needle: "vmicvss", vendor: "Hyper-V", value: "vmicvss" },
    Artifact { needle: "vmicrdv", vendor: "Hyper-V", value: "vmicrdv" },
    Artifact { needle: "vmbus", vendor: "Hyper-V", value: "vmbus" },
    Artifact { needle: "hvservice", vendor: "Hyper-V", value: "HvService" },
    Artifact { needle: "qemu", vendor: "QEMU", value: "QEMU HARDDISK" },
    Artifact { needle: "qemufwcfg", vendor: "QEMU", value: "qemufwcfg" },
    Artifact { needle: "spice", vendor: "QEMU", value: "spicevmc" },
    Artifact { needle: "prl_", vendor: "Parallels", value: "prl_cc" },
    Artifact { needle: "parallels", vendor: "Parallels", value: "Parallels" },
    Artifact { needle: "sandboxie", vendor: "Sandboxie", value: "SbieDll" },
    Artifact { needle: "sbiedll", vendor: "Sandboxie", value: "SbieDll" },
    Artifact { needle: "bochs", vendor: "Bochs", value: "Bochs" },
    Artifact { needle: "xen", vendor: "Xen", value: "Xen" },
];

/// The artifact a name belongs to, or None. The needle is looked for anywhere in
/// the lowercased name, because a path puts it behind a directory and a key puts
/// it behind its hive.
pub fn artifact(name: &str) -> Option<&'static Artifact> {
    let low = name.to_ascii_lowercase();
    ARTIFACTS.iter().find(|a| low.contains(a.needle))
}

/// The CPUID leaf-1 feature word's hypervisor-present bit.
pub const CPUID_HYPERVISOR_BIT: u32 = 1 << 31;

/// The vendor string leaf 0x40000000 returns when the patches are off, split
/// into the three words the leaf returns: ebx, ecx, edx, little-endian.
pub const VM_VENDOR_WORDS: [u32; 3] = [
    u32::from_le_bytes(*b"VMwa"),
    u32::from_le_bytes(*b"reVM"),
    u32::from_le_bytes(*b"ware"),
];

/// The highest hypervisor leaf the unpatched CPUID reports.
pub const VM_MAX_HYPERVISOR_LEAF: u32 = 0x4000_0010;

/// The interface magic leaf 0x40000001 returns: "VMXh", the VMware backdoor.
pub const VM_INTERFACE_MAGIC: u32 = 0x564d_5868;

/// How many ticks one emulated instruction advances each clock when the patches
/// are on (the clean rate) and off (the modelled debugger rate).
pub fn ticks_per_step(source: &str, patched: bool) -> u64 {
    match (source, patched) {
        ("rdtsc", true) => 1,
        ("rdtsc", false) => 0x1_0000,
        ("qpc", true) => 0x3e8,
        ("qpc", false) => 0x3e8 * 0x1_000,
        ("tick", true) => 1,
        ("tick", false) => 0x400,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_patch_id_is_unique_and_findable() {
        let mut seen = std::collections::HashSet::new();
        for p in PATCHES {
            assert!(seen.insert(p.id), "duplicate patch id {}", p.id);
            assert!(find(p.id).is_some(), "{} not findable", p.id);
            assert!(!p.check.is_empty() && !p.note.is_empty(), "{} has an empty field", p.id);
            assert!(matches!(p.category, "anti-debug" | "timing" | "anti-vm"), "{} category {}", p.id, p.category);
        }
    }

    #[test]
    fn a_not_measured_patch_never_carries_a_plausible_value() {
        for p in PATCHES.iter().filter(|p| p.modelled == Modelled::NotMeasured) {
            assert_eq!(p.unpatched, "not measured", "{} claims an unpatched value it cannot produce", p.id);
            assert_eq!(p.patched, "not measured", "{} claims a patched value it cannot produce", p.id);
        }
    }

    #[test]
    fn a_hit_takes_its_two_answers_from_the_table() {
        let h = hit("debug.is_debugger_present", 7, "IsDebuggerPresent()".into(), "0".into());
        assert_eq!(h.unpatched, "1");
        assert_eq!(h.patched, "0");
        assert_eq!(h.modelled, Modelled::Yes);
        assert_eq!(h.step, 7);
    }

    #[test]
    fn an_unknown_id_reads_as_unmeasured_instead_of_guessing() {
        let h = hit("debug.not_a_patch", 1, "?".into(), "0".into());
        assert_eq!(h.modelled, Modelled::NotMeasured);
        assert_eq!(h.unpatched, "unknown");
    }

    #[test]
    fn the_table_text_names_every_check_with_both_answers() {
        let t = table_text();
        for p in PATCHES {
            assert!(t.contains(p.id), "{} missing from the table text", p.id);
        }
        assert!(t.contains("not measured"));
    }

    #[test]
    fn the_artifact_table_matches_paths_keys_and_service_names() {
        assert_eq!(artifact("C:\\Windows\\System32\\drivers\\VBoxMouse.sys").map(|a| a.vendor), Some("VirtualBox"));
        assert_eq!(artifact("SYSTEM\\CurrentControlSet\\Services\\vmci").map(|a| a.vendor), Some("VMware"));
        assert_eq!(artifact("\\Device\\VBOX HARDDISK").map(|a| a.vendor), Some("VirtualBox"));
        assert_eq!(artifact("SYSTEM\\CurrentControlSet\\Services\\Tcpip").map(|a| a.vendor), None);
        assert_eq!(artifact("C:\\Windows\\System32\\kernel32.dll").map(|a| a.vendor), None);
    }

    #[test]
    fn the_debugger_rate_is_slower_than_the_clean_rate_for_every_clock() {
        for source in ["rdtsc", "qpc", "tick"] {
            assert!(
                ticks_per_step(source, false) > ticks_per_step(source, true),
                "{source}: the unpatched rate must show the overhead"
            );
        }
    }
}

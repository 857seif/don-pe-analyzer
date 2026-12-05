//! Stub section identification: which sections hold the packer stub/loader
//! vs the packed payload, from structural evidence (entry point location,
//! entropy, raw vs virtual size, permissions, unusual names).
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct StubFinding {
    pub section: String,
    pub role: String, // "likely stub/loader" | "likely packed payload" | "suspicious"
    pub evidence: Vec<String>,
}

const COMMON_NAMES: &[&str] = &[
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".edata", ".tls",
    ".pdata", ".debug", ".code", ".bss", ".textbss", ".managed", ".bind", ".crt", ".xdata", ".sdata", ".symtab", ".strtab", ".eh_fram", ".ctors", ".dtors", ".didat", ".rodata", ".gfids", ".00cfg",
];

pub fn identify(p: &Parsed) -> Vec<StubFinding> {
    let entry_rva = p.headers.entry_rva;
    let mut out: Vec<StubFinding> = Vec::new();
    for s in &p.sections {
        let mut ev: Vec<String> = Vec::new();
        let mut stub_score = 0i32;
        let mut payload_score = 0i32;
        let in_entry = entry_rva >= s.virtual_address
            && entry_rva < s.virtual_address + s.virtual_size.max(s.raw_size).max(1);
        if in_entry {
            ev.push("contains the entry point".into());
            stub_score += 2;
        }
        let lname0 = s.name.to_lowercase();
        let plain_bss = matches!(lname0.as_str(), ".bss" | ".tls" | ".textbss") || lname0.starts_with(".debug");
        // Go (and some GCC builds) store compressed DWARF in .zdebug_*: high entropy there is expected
        let zdebug = lname0.starts_with(".zdebug_") || lname0.starts_with(".debug_");
        if s.raw_size == 0 && s.virtual_size > 0 && plain_bss {
            // .bss is uninitialized data by definition: not a sign of packing
        } else if s.raw_size == 0 && s.virtual_size > 0 {
            ev.push(format!(
                "raw size 0 but virtual size {:#x} (uninitialized, filled at load time)",
                s.virtual_size
            ));
            payload_score += 2;
        } else if s.raw_size > 0 && s.virtual_size > s.raw_size.saturating_mul(3) && s.virtual_size > 0x1000 {
            ev.push(format!(
                "raw size {:#x} much smaller than virtual size {:#x} (expands at load time)",
                s.raw_size, s.virtual_size
            ));
            payload_score += 1;
        }
        if zdebug {
            // compressed debug info, not a packed payload
        } else if s.entropy >= 7.2 {
            ev.push(format!("very high entropy {:.2} (compressed or encrypted data)", s.entropy));
            payload_score += 2;
        } else if s.entropy >= 6.5 {
            ev.push(format!("high entropy {:.2}", s.entropy));
            payload_score += 1;
        }
        if s.writable && s.executable {
            ev.push("writable+executable".into());
            stub_score += 1;
        }
        let lname = s.name.to_lowercase();
        if !s.name.is_empty() && !COMMON_NAMES.contains(&lname.as_str()) && !lname.starts_with(".debug_") && !lname.starts_with(".zdebug_") {
            ev.push(format!("unusual section name \"{}\"", s.name));
            if in_entry {
                stub_score += 1;
            } else {
                payload_score += 1;
            }
        }
        // containing the entry point is normal for a plain compiler binary;
        // it only matters combined with packer-like traits (WX, high entropy, unusual name).
        // Likewise, BSS expansion in a normally-named data section is not suspicious on its own.
        let bss_only = payload_score == 1 && s.entropy < 6.5
            && COMMON_NAMES.contains(&s.name.to_lowercase().as_str());
        if ev.is_empty() || (in_entry && stub_score <= 2 && payload_score == 0) || bss_only {
            continue;
        }
        let role = if in_entry && stub_score > 2 {
            "likely stub/loader"
        } else if payload_score >= 2 {
            "likely packed payload"
        } else {
            "suspicious"
        };
        out.push(StubFinding { section: s.name.clone(), role: role.into(), evidence: ev });
    }
    out.sort_by_key(|f| match f.role.as_str() {
        "likely stub/loader" => 0,
        "likely packed payload" => 1,
        _ => 2,
    });
    out
}

pub fn section_label(name: &str) -> String {
    if name.is_empty() {
        "(blank name, zero bytes)".into()
    } else if name.trim().is_empty() {
        "(blank name, spaces)".into()
    } else {
        name.to_string()
    }
}

pub fn print_human(finds: &[StubFinding]) {
    if finds.is_empty() {
        println!("no suspicious section roles detected");
        return;
    }
    for f in finds {
        println!("{} [{}]", section_label(&f.section), f.role);
        for e in &f.evidence {
            println!("    - {e}");
        }
    }
}

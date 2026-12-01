//! ELF deep analysis (build 103): dependencies (DT_NEEDED), RPATH/RUNPATH
//! with $ORIGIN / writable-path hijack warnings, per-section entropy,
//! imported/exported dynamic symbols, stripped check, entry-point section.
//! Complements the heuristic `triage` view. Static only; files are never run.

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() { return 0.0; }
    let mut f = [0u64; 256];
    for &x in b { f[x as usize] += 1; }
    let n = b.len() as f64;
    f.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

pub struct ElfReport {
    pub class: String,
    pub elf_type: String,
    pub machine: String,
    pub entry: u64,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub soname: Option<String>,
    pub imported: Vec<String>,
    pub exported: Vec<String>,
    pub stripped: bool,
    pub entry_section: Option<String>,
    pub sections: Vec<(String, u64, u64, f64)>, // name, addr, size, entropy
    pub findings: Vec<(String, String)>,        // (severity, text)
}

pub fn is_elf(b: &[u8]) -> bool {
    b.len() > 0x34 && &b[..4] == b"\x7fELF"
}

pub fn scan(b: &[u8]) -> Result<ElfReport, String> {
    use goblin::elf::{section_header, Elf};
    if !is_elf(b) { return Err("not an ELF file".into()); }
    let e = Elf::parse(b).map_err(|x| format!("ELF parse: {x}"))?;
    let class = if e.is_64 { "ELF64" } else { "ELF32" };
    let elf_type = match e.header.e_type { 1 => "REL (relocatable)", 2 => "EXEC", 3 => "DYN (shared object / PIE)", 4 => "CORE", t => return Err(format!("unknown ELF type {t}")) }.to_string();
    let machine = match e.header.e_machine { 62 => "x86-64", 3 => "i386", 40 => "ARM", 183 => "AArch64", 8 => "MIPS", 243 => "RISC-V", m => return Err(format!("unusual machine {m}")) }.to_string();

    let mut sections = vec![];
    let mut entry_section = None;
    let mut stripped = true;
    for s in &e.section_headers {
        let name = e.shdr_strtab.get_at(s.sh_name).unwrap_or("").to_string();
        if s.sh_type == section_header::SHT_SYMTAB { stripped = false; }
        let data = &b[s.sh_offset as usize..(s.sh_offset + s.sh_size).min(b.len() as u64) as usize];
        let ent = if s.sh_type == section_header::SHT_PROGBITS && s.sh_size > 0 { entropy(data) } else { 0.0 };
        if e.entry >= s.sh_addr && e.entry < s.sh_addr + s.sh_size.max(1) && s.sh_size > 0 && entry_section.is_none() {
            entry_section = Some(if name.is_empty() { "<unnamed>".into() } else { name.clone() });
        }
        sections.push((name, s.sh_addr, s.sh_size, ent));
    }

    let needed: Vec<String> = e.libraries.iter().map(|s| s.to_string()).collect();
    let rpath = e.rpaths.first().map(|s| s.to_string());
    let runpath = e.runpaths.first().map(|s| s.to_string());
    let soname = e.soname.map(|s| s.to_string());
    let mut imported = vec![];
    let mut exported = vec![];
    for s in e.dynsyms.iter() {
        let Some(name) = e.dynstrtab.get_at(s.st_name) else { continue };
        if name.is_empty() { continue; }
        if s.st_value == 0 { imported.push(name.to_string()); } else { exported.push(name.to_string()); }
    }

    let mut findings: Vec<(String, String)> = vec![];
    for rp in [&rpath, &runpath].into_iter().flatten() {
        if rp.contains("$ORIGIN") || rp.contains("${ORIGIN}") {
            findings.push(("medium".into(), format!("$ORIGIN in RPATH/RUNPATH ({rp}) - libraries load relative to the executable; hijackable if its directory is writable")));
        }
        if rp.contains("/tmp") || rp.contains("/var/tmp") || rp.starts_with("/home/") || rp.contains(":/home/") {
            findings.push(("medium".into(), format!("RPATH/RUNPATH points into a writable/user directory ({rp}) - possible library hijack")));
        }
    }
    for (name, _, size, ent) in &sections {
        if *ent > 7.2 && *size > 4096 {
            findings.push(("medium".into(), format!("section {name} has very high entropy ({ent:.2}) - packed or encrypted content")));
        }
    }
    if e.interpreter.is_none() && elf_type.starts_with("DYN") {
        findings.push(("info".into(), "no PT_INTERP - statically linked or a shared library".into()));
    }
    if stripped {
        findings.push(("info".into(), "stripped: no full symbol table".into()));
    }

    Ok(ElfReport {
        class: class.into(), elf_type, machine, entry: e.entry,
        interpreter: e.interpreter.map(|s| s.to_string()),
        needed, rpath, runpath, soname, imported, exported, stripped, entry_section, sections, findings,
    })
}

pub fn report(b: &[u8]) -> String {
    match scan(b) {
        Ok(r) => {
            let mut o = format!("ELF {}, {}, {}, entry {:#x}\n", r.class, r.elf_type, r.machine, r.entry);
            if let Some(i) = &r.interpreter { o.push_str(&format!("interpreter: {i}\n")); }
            o.push_str(&format!("stripped: {}\n", if r.stripped { "yes" } else { "no" }));
            if let Some(es) = &r.entry_section { o.push_str(&format!("entry in: {es}\n")); }
            if !r.needed.is_empty() { o.push_str(&format!("needed ({}): {}\n", r.needed.len(), r.needed.join(", "))); }
            if let Some(s) = &r.soname { o.push_str(&format!("soname: {s}\n")); }
            if let Some(s) = &r.rpath { o.push_str(&format!("rpath: {s}\n")); }
            if let Some(s) = &r.runpath { o.push_str(&format!("runpath: {s}\n")); }
            o.push_str(&format!("sections ({}):\n", r.sections.len()));
            for (name, addr, size, ent) in r.sections.iter().filter(|s| s.2 > 0).take(40) {
                o.push_str(&format!("  {name:<20} {addr:#x} {size} bytes entropy {ent:.2}\n"));
            }
            o.push_str(&format!("imported symbols ({}): {}\n", r.imported.len(), r.imported.iter().take(30).cloned().collect::<Vec<_>>().join(", ")));
            o.push_str(&format!("exported symbols ({}): {}\n", r.exported.len(), r.exported.iter().take(30).cloned().collect::<Vec<_>>().join(", ")));
            for (sev, f) in &r.findings { o.push_str(&format!("[{sev}] {f}\n")); }
            o
        }
        Err(e) => format!("ELF analysis: {e}"),
    }
}

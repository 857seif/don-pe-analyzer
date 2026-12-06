//! ELF deep analysis: dependencies (DT_NEEDED), RPATH/RUNPATH with $ORIGIN and
//! writable-path hijack warnings, per-section entropy, imported/exported dynamic
//! symbols, stripped check, entry-point section, and the hardening picture a
//! verdict needs: PIE, NX, RELRO/BIND_NOW, stack canary, FORTIFY, W^X violations,
//! appended data, runtime fingerprints (Go, Rust, musl) and the layout anomalies a
//! packer or a hand-built binary leaves behind. Static only; files are never run.

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() { return 0.0; }
    let mut f = [0u64; 256];
    for &x in b { f[x as usize] += 1; }
    let n = b.len() as f64;
    f.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

fn at(b: &[u8], off: u64, size: u64) -> &[u8] {
    let start = (off as usize).min(b.len());
    let end = start.saturating_add((size as usize).min(b.len() - start));
    &b[start..end]
}

fn has(b: &[u8], n: &[u8]) -> bool {
    !n.is_empty() && b.len() >= n.len() && b.windows(n.len()).any(|w| w == n)
}

fn hexs(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b { s.push_str(&format!("{x:02x}")); }
    s
}

fn printable_name(n: &str) -> bool {
    !n.is_empty() && n.chars().all(|c| c.is_ascii_graphic())
}

pub struct ElfReport {
    pub class: String,
    pub elf_type: String,
    pub machine: String,
    pub osabi: String,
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
    pub sections: Vec<(String, u64, u64, f64)>,
    pub findings: Vec<(String, String)>,
    pub pie: bool,
    pub nx: Option<bool>,
    pub relro: bool,
    pub bind_now: bool,
    pub canary: bool,
    pub fortified: usize,
    pub rwx_segments: usize,
    pub wxe_sections: Vec<String>,
    pub has_sections: bool,
    pub overlay: u64,
    pub build_id: Option<String>,
    pub runtime: Option<String>,
    pub libc: Option<String>,
    pub risky_imports: Vec<String>,
}

pub fn is_elf(b: &[u8]) -> bool {
    b.len() > 0x34 && &b[..4] == b"\x7fELF"
}

const RISKY: &[&str] = &[
    "ptrace", "dlopen", "dlsym", "execve", "execvp", "execl", "system", "popen", "fork", "vfork",
    "setuid", "setgid", "unshare", "memfd_create", "prctl", "mprotect", "mmap", "socket", "connect",
    "sendto", "chmod", "chown", "unlink", "symlink", "kill", "pthread_create", "clone", "iopl", "ioperm",
];

fn build_id_of(b: &[u8], e: &goblin::elf::Elf) -> Option<String> {
    for s in &e.section_headers {
        let name = e.shdr_strtab.get_at(s.sh_name).unwrap_or("");
        if name != ".note.gnu.build-id" { continue; }
        let d = at(b, s.sh_offset, s.sh_size);
        if d.len() < 12 { return None; }
        let namesz = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize;
        let descsz = u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize;
        let desc = 12usize.checked_add(namesz)?;
        let end = desc.checked_add(descsz)?;
        if end > d.len() || descsz == 0 { return None; }
        return Some(hexs(&d[desc..end]));
    }
    None
}

fn runtime_of(b: &[u8], names: &[String]) -> Option<String> {
    if names.iter().any(|n| n == ".gopclntab" || n == ".gosymtab" || n == ".note.go.buildid")
        || has(b, b".gopclntab") || has(b, b"go.buildid") || has(b, b"runtime.main") {
        return Some("Go (runtime tables present)".into());
    }
    if names.iter().any(|n| n == ".rustc") || has(b, b"rust_begin_unwind") || has(b, b"rust_eh_personality") || has(b, b"/rustc/") {
        return Some("Rust (panic/unwind symbols present)".into());
    }
    None
}

pub fn scan(b: &[u8]) -> Result<ElfReport, String> {
    use goblin::elf::{program_header, section_header, Elf};
    if !is_elf(b) { return Err("not an ELF file".into()); }
    let e = Elf::parse(b).map_err(|x| format!("ELF parse: {x}"))?;
    let class = if e.is_64 { "ELF64" } else { "ELF32" };
    let elf_type = match e.header.e_type {
        1 => "REL (relocatable)",
        2 => "EXEC",
        3 => "DYN (shared object / PIE)",
        4 => "CORE",
        t => return Err(format!("unknown ELF type {t}")),
    }.to_string();
    let machine = match e.header.e_machine {
        62 => "x86-64", 3 => "i386", 40 => "ARM", 183 => "AArch64", 8 => "MIPS", 243 => "RISC-V",
        m => return Err(format!("unusual machine {m}")),
    }.to_string();
    let osabi = match e.header.e_ident[7] {
        0 => "SysV", 3 => "Linux", 6 => "Solaris", 9 => "FreeBSD", 12 => "OpenBSD", 2 => "NetBSD",
        v => return Err(format!("unusual OS ABI {v}")),
    }.to_string();

    let mut sections = vec![];
    let mut entry_section = None;
    let mut stripped = true;
    let mut names: Vec<String> = vec![];
    let mut bad_names = 0usize;
    for s in &e.section_headers {
        let name = e.shdr_strtab.get_at(s.sh_name).unwrap_or("").to_string();
        if s.sh_type == section_header::SHT_SYMTAB { stripped = false; }
        if s.sh_type != section_header::SHT_NOBITS && !name.is_empty() {
            if !printable_name(&name) { bad_names += 1; }
            names.push(name.clone());
        }
        let data = at(b, s.sh_offset, s.sh_size);
        let ent = if s.sh_type == section_header::SHT_PROGBITS && s.sh_size > 0 { entropy(data) } else { 0.0 };
        if e.entry >= s.sh_addr && e.entry < s.sh_addr + s.sh_size.max(1) && s.sh_size > 0 && entry_section.is_none() {
            entry_section = Some(if name.is_empty() { "<unnamed>".into() } else { name.clone() });
        }
        sections.push((name, s.sh_addr, s.sh_size, ent));
    }
    let has_sections = !e.section_headers.is_empty();

    let needed: Vec<String> = e.libraries.iter().map(|s| s.to_string()).collect();
    let rpath = e.rpaths.first().map(|s| s.to_string());
    let runpath = e.runpaths.first().map(|s| s.to_string());
    let soname = e.soname.map(|s| s.to_string());
    let mut imported = vec![];
    let mut exported = vec![];
    let mut fortified = 0usize;
    for s in e.dynsyms.iter() {
        let Some(name) = e.dynstrtab.get_at(s.st_name) else { continue };
        if name.is_empty() { continue; }
        if name.ends_with("_chk") { fortified += 1; }
        if s.st_value == 0 { imported.push(name.to_string()); } else { exported.push(name.to_string()); }
    }
    let mut risky_imports: Vec<String> = vec![];
    for n in &imported {
        if RISKY.contains(&n.as_str()) && !risky_imports.contains(n) { risky_imports.push(n.clone()); }
    }

    let mut rwx_segments = 0usize;
    let mut nx: Option<bool> = None;
    let mut relro = false;
    let mut end: u64 = 0;
    for p in &e.program_headers {
        if p.p_type == program_header::PT_LOAD {
            if p.p_flags & program_header::PF_W != 0 && p.p_flags & program_header::PF_X != 0 { rwx_segments += 1; }
            end = end.max(p.p_offset.saturating_add(p.p_filesz));
        }
        if p.p_type == program_header::PT_GNU_STACK { nx = Some(p.p_flags & program_header::PF_X == 0); }
        if p.p_type == program_header::PT_GNU_RELRO { relro = true; }
    }
    for s in &e.section_headers {
        if s.sh_type != section_header::SHT_NOBITS { end = end.max(s.sh_offset.saturating_add(s.sh_size)); }
    }
    if e.header.e_shoff != 0 {
        end = end.max(e.header.e_shoff.saturating_add(e.header.e_shnum as u64 * e.header.e_shentsize as u64));
    }
    if e.header.e_phoff != 0 {
        end = end.max(e.header.e_phoff.saturating_add(e.header.e_phnum as u64 * e.header.e_phentsize as u64));
    }
    let overlay = (b.len() as u64).saturating_sub(end);

    let wxe_sections: Vec<String> = e.section_headers.iter()
        .filter(|s| s.sh_flags & section_header::SHF_WRITE as u64 != 0 && s.sh_flags & section_header::SHF_EXECINSTR as u64 != 0)
        .map(|s| { let n = e.shdr_strtab.get_at(s.sh_name).unwrap_or(""); if n.is_empty() { "<unnamed>".into() } else { n.to_string() } })
        .collect();

    let mut bind_now = false;
    if let Some(d) = e.dynamic.as_ref() {
        for x in &d.dyns {
            match x.d_tag {
                24 => bind_now = true,
                30 if x.d_val & 0x8 != 0 => bind_now = true,
                0x6ffffffb if x.d_val & 0x1 != 0 => bind_now = true,
                _ => {}
            }
        }
    }

    let pie = elf_type.starts_with("DYN") && e.interpreter.is_some();
    let canary = has(b, b"__stack_chk_fail");
    let build_id = build_id_of(b, &e);
    let runtime = runtime_of(b, &names);
    let libc = match &e.interpreter {
        Some(i) if i.contains("ld-musl") => Some("musl (static-ish libc)".to_string()),
        Some(_) => Some("glibc (dynamic loader)".to_string()),
        None if needed.is_empty() => Some("none: statically linked".to_string()),
        None => None,
    };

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
    if rwx_segments > 0 {
        findings.push(("medium".into(), format!("{rwx_segments} loadable segment(s) are writable and executable at once (W^X violation)")));
    }
    if !wxe_sections.is_empty() {
        findings.push(("medium".into(), format!("writable+executable section(s): {}", wxe_sections.join(", "))));
    }
    if nx == Some(false) {
        findings.push(("medium".into(), "stack is executable (PT_GNU_STACK carries PF_X) - shellcode runs on the stack".into()));
    }
    if !has_sections {
        findings.push(("medium".into(), "no section headers - the layout is hand-built, packed or stripped past the point of a normal build".into()));
    }
    if has_sections && entry_section.is_none() && e.entry != 0 {
        findings.push(("medium".into(), format!("entry point {:#x} sits outside every section - the code starts in bytes no section claims", e.entry)));
    }
    if e.entry == 0 && !elf_type.starts_with("REL") {
        findings.push(("medium".into(), "entry point is zero for an executable/shared object".into()));
    }
    if bad_names > 0 {
        findings.push(("medium".into(), format!("{bad_names} section name(s) are not printable - names stripped or obfuscated")));
    }
    if overlay > 0 && elf_type != "CORE" {
        findings.push(("info".into(), format!("{overlay} byte(s) after the last section and segment (appended data, often a second file")));
    }
    if !relro {
        findings.push(("info".into(), "no PT_GNU_RELRO - the GOT stays writable after load".into()));
    } else if !bind_now {
        findings.push(("info".into(), "RELRO is partial: no BIND_NOW, so lazy binding leaves GOT entries writable".into()));
    }
    if e.interpreter.is_none() && elf_type.starts_with("DYN") {
        findings.push(("info".into(), "no PT_INTERP - statically linked or a shared library".into()));
    }
    if stripped {
        findings.push(("info".into(), "stripped: no full symbol table".into()));
    }
    if !risky_imports.is_empty() {
        findings.push(("info".into(), format!("process/privilege/network imports: {}", risky_imports.join(", "))));
    }
    if let Some(rt) = &runtime {
        findings.push(("info".into(), format!("runtime fingerprint: {rt}")));
    }

    Ok(ElfReport {
        class: class.into(), elf_type, machine, osabi, entry: e.entry,
        interpreter: e.interpreter.map(|s| s.to_string()),
        needed, rpath, runpath, soname, imported, exported, stripped, entry_section, sections, findings,
        pie, nx, relro, bind_now, canary, fortified, rwx_segments, wxe_sections, has_sections, overlay,
        build_id, runtime, libc, risky_imports,
    })
}

fn yn(v: bool) -> &'static str { if v { "yes" } else { "no" } }

pub fn coverage(r: &ElfReport) -> String {
    if r.findings.is_empty() {
        format!(
            "findings : none across {} section(s), {} imported and {} exported symbol(s) read; the hardening flags above are the whole of what was judged",
            r.sections.len(), r.imported.len(), r.exported.len()
        )
    } else {
        format!(
            "findings : {} across {} section(s), {} imported and {} exported symbol(s) read",
            r.findings.len(), r.sections.len(), r.imported.len(), r.exported.len()
        )
    }
}

pub fn findings_line(r: &ElfReport) -> String { coverage(r) }

pub fn report(b: &[u8]) -> String {
    match scan(b) {
        Ok(r) => {
            let mut o = format!("ELF {}, {}, {}, entry {:#x}\n", r.class, r.elf_type, r.machine, r.entry);
            o.push_str(&format!("abi       : {}\n", r.osabi));
            if let Some(i) = &r.interpreter { o.push_str(&format!("interpreter: {i}\n")); }
            o.push_str(&format!("stripped: {}\n", if r.stripped { "yes" } else { "no" }));
            if let Some(es) = &r.entry_section { o.push_str(&format!("entry in: {es}\n")); }
            o.push_str(&format!(
                "hardening : PIE {}, NX {}, RELRO {}{}, stack canary {}, FORTIFY {}\n",
                yn(r.pie),
                match r.nx { Some(true) => "yes", Some(false) => "NO (executable stack)", None => "unknown (no PT_GNU_STACK)" },
                yn(r.relro),
                if r.relro && r.bind_now { " + BIND_NOW" } else { "" },
                yn(r.canary),
                r.fortified,
            ));
            if let Some(l) = &r.libc { o.push_str(&format!("libc      : {l}\n")); }
            if let Some(rt) = &r.runtime { o.push_str(&format!("runtime   : {rt}\n")); }
            if let Some(id) = &r.build_id { o.push_str(&format!("build-id  : {id}\n")); }
            o.push_str(&format!("layout    : {} segment(s), {} section(s), W^X violations {}, overlay {} byte(s)\n",
                if r.has_sections { "sectioned" } else { "sectionless" }, r.sections.len(), r.rwx_segments, r.overlay));
            if !r.wxe_sections.is_empty() { o.push_str(&format!("w+x       : {}\n", r.wxe_sections.join(", "))); }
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
            o.push_str(&coverage(&r));
            o.push('\n');
            for (sev, f) in &r.findings { o.push_str(&format!("[{sev}] {f}\n")); }
            o
        }
        Err(e) => format!("ELF analysis: {e} ({} byte(s) read, ELF signature {})\n", b.len(), if is_elf(b) { "present" } else { "missing" }),
    }
}

#[cfg(test)]
mod findings_line_tests {
    use super::*;

    fn report_with(sections: usize, imported: usize, exported: usize) -> ElfReport {
        ElfReport {
            class: "ELF64".into(), elf_type: "EXEC".into(), machine: "x86-64".into(), osabi: "System V".into(), entry: 0,
            interpreter: None, needed: vec![], rpath: None, runpath: None, soname: None,
            imported: vec!["read".to_string()].into_iter().cycle().take(imported).collect(),
            exported: vec!["main".to_string()].into_iter().cycle().take(exported).collect(),
            stripped: false, entry_section: None,
            sections: vec![("text".to_string(), 0u64, 0u64, 0.0f64)].into_iter().cycle().take(sections).collect(),
            findings: vec![], pie: true, nx: Some(true), relro: true, bind_now: true, canary: true, fortified: 0,
            rwx_segments: 0, wxe_sections: vec![], has_sections: true, overlay: 0, build_id: None, runtime: None, libc: None, risky_imports: vec![],
        }
    }

    #[test]
    fn an_elf_with_findings_counts_them_instead_of_saying_none() {
        let mut r = report_with(4, 7, 2);
        r.findings.push(("medium".into(), "stack is executable".into()));
        r.findings.push(("medium".into(), "no section headers".into()));
        let l = coverage(&r);
        assert_eq!(l, "findings : 2 across 4 section(s), 7 imported and 2 exported symbol(s) read");
        assert!(!l.contains("none"), "{l}");
    }

    #[test]
    fn a_quiet_elf_names_the_populations_it_judged() {
        let l = findings_line(&report_with(4, 7, 2));
        assert_eq!(l, "findings : none across 4 section(s), 7 imported and 2 exported symbol(s) read; the hardening flags above are the whole of what was judged");
    }
}

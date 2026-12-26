//! Packer / protector detection: section-name + content signatures and
//! structural heuristics. (backlog #16-24, #91)
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Clone)]
pub struct PackerHit {
    pub name: String,
    pub kind: String,       // "packer" | "protector" | "heuristic"
    pub confidence: String, // "high" | "medium" | "low"
    pub evidence: Vec<String>,
}

/// (needles, matched against lowercase section names) -> (name, kind)
const SECTION_SIGS: &[(&[&str], &str, &str)] = &[
    (&["upx0", "upx1", "upx2", "upx!", ".upx"], "UPX", "packer"),
    (&[".themida", "themida", ".winlice", ".oreans", ".twin", ".vlizer", ".vdata", ".boot"], "Themida / WinLicense (Oreans)", "protector"),
    (&[".vmp0", ".vmp1", ".vmp2"], "VMProtect", "protector"),
    (&[".enigma1", ".enigma2", ".enigma", ".epbox", "epbox0"], "Enigma Protector", "protector"),
    (&[".aspack", ".adata"], "ASPack", "packer"),
    (&[".aspr"], "ASProtect", "protector"),
    (&["mpress1", "mpress2"], "MPRESS", "packer"),
    (&["pec1", "pec2", "pec2to", ".packed"], "PECompact", "packer"),
    (&[".nsp0", ".nsp1", ".nsp2"], "NsPack", "packer"),
    (&[".petite"], "Petite", "packer"),
    (&[".upack", ".bydwing"], "WinUpack", "packer"),
    (&[".obsidium"], "Obsidium", "protector"),
    (&[".rlp", ".rlpack"], "RLPack", "packer"),
    (&[".mew"], "MEW", "packer"),
    (&[".fsg", "fsg!"], "FSG", "packer"),
    (&[".armadillo", ".adr", ".nanomite"], "Armadillo", "protector"),
    (&[".securom", ".stxt371", ".stxt774"], "SecuROM", "protector"),
    (&[".svkp"], "SVKP", "packer"),
    (&[".pelock", ".pelocknt"], "PELock", "protector"),
    (&[".pklite"], "PKLITE", "packer"),
    (&[".wwpack"], "WWPack32", "packer"),
    (&[".neolite", ".neolit"], "NeoLite", "packer"),
    (&[".rick", "kkrunchy"], "kkrunchy", "packer"),
    (&[".pespin"], "PESpin", "packer"),
    (&[".pebundl"], "PEBundle", "packer"),
];

/// ASCII markers in the file body -> (.NET protectors etc.)
const BODY_SIGS: &[(&[u8], &str, &str, &str)] = &[
    (b"ConfusedByAttribute", "ConfuserEx (.NET)", "protector", "high"),
    (b"ConfuserEx", "ConfuserEx (.NET)", "protector", "medium"),
    (b".NET Reactor", ".NET Reactor", "protector", "high"),
    (b"Eazfuscator", "Eazfuscator.NET", "protector", "high"),
    (b"DotfuscatorAttribute", "Dotfuscator", "protector", "high"),
    (b"SmartAssembly.Attributes", "SmartAssembly", "protector", "high"),
    (b"Powered by SmartAssembly", "SmartAssembly", "protector", "high"),
    (b"Themida", "Themida / WinLicense (Oreans)", "protector", "medium"),
    (b"VMProtect", "VMProtect", "protector", "medium"),
    (b"Obsidium", "Obsidium", "protector", "medium"),
    (b"Armadillo", "Armadillo", "protector", "low"),
    (b"UPX!", "UPX marker string", "heuristic", "low"),
    (b"yoda's Protector", "yoda's Protector", "protector", "high"),
    (b"yoda's Crypter", "yoda's Crypter", "packer", "high"),
    (b"PEBundle", "PEBundle", "packer", "medium"),
    (b"PESpin", "PESpin", "packer", "medium"),
    (b"WinUpack", "WinUpack", "packer", "medium"),
];

/// Entry-point byte prefixes (protector stubs), like DIE's compareEP rules.
const EP_SIGS: &[(&[u8], &str, &str)] = &[
    (&[0xE8, 0xAB, 0x1C], "Obsidium", "protector"),               // 1.0.0.59
    (&[0xE8, 0xAF, 0x1C, 0x00, 0x00], "Obsidium", "protector"),   // 1.0.0.61
    (&[0xE8, 0x47, 0x19], "Obsidium", "protector"),
];

/// Which body signatures occur in `bytes`, found in one pass over the file
/// instead of one full-file scan per signature. The first byte of a signature
/// indexes the signatures that can start at that byte, so a byte that starts no
/// signature costs one table lookup. The result is the same set of signatures a
/// per-signature substring search would find, in signature order.
fn body_markers(bytes: &[u8]) -> Vec<bool> {
    let mut found = vec![false; BODY_SIGS.len()];
    let mut first: [Vec<u16>; 256] = std::array::from_fn(|_| Vec::new());
    for (i, (needle, ..)) in BODY_SIGS.iter().enumerate() {
        if let Some(&b) = needle.first() {
            first[b as usize].push(i as u16);
        }
    }
    let starts: [bool; 256] = std::array::from_fn(|i| !first[i].is_empty());
    let mut left = BODY_SIGS.len();
    for i in 0..bytes.len() {
        if left == 0 {
            break;
        }
        if !starts[bytes[i] as usize] {
            continue;
        }
        for &si in &first[bytes[i] as usize] {
            let si = si as usize;
            if !found[si] && bytes[i..].starts_with(BODY_SIGS[si].0) {
                found[si] = true;
                left -= 1;
            }
        }
    }
    found
}

pub fn detect(p: &Parsed) -> Vec<PackerHit> {
    let mut hits: Vec<PackerHit> = Vec::new();
    // 1. section-name signatures
    for (needles, name, kind) in SECTION_SIGS {
        let matched: Vec<String> = p
            .sections
            .iter()
            .filter(|s| {
                let n = s.name.to_lowercase();
                let n = n.strip_prefix('.').unwrap_or(&n);
                needles.iter().any(|nd| {
                    let nd = nd.strip_prefix('.').unwrap_or(nd);
                    n.starts_with(nd) || n == nd
                })
            })
            .map(|s| format!("section name \"{}\"", s.name))
            .collect();
        if !matched.is_empty() {
            let mut ev = matched.clone();
            for sec in p.sections.iter() {
                let n = sec.name.to_lowercase();
                let n = n.strip_prefix('.').unwrap_or(&n);
                let named = needles.iter().any(|nd| {
                    let nd = nd.strip_prefix('.').unwrap_or(nd);
                    n.starts_with(nd) || n == nd
                });
                if named && (sec.entropy >= 7.0 || (sec.writable && sec.executable)) {
                    ev.push(format!(
                        "section shape: \"{}\" entropy {:.2}, writable {}, executable {}",
                        sec.name, sec.entropy, sec.writable, sec.executable
                    ));
                }
            }
            hits.push(PackerHit {
                name: name.to_string(),
                kind: kind.to_string(),
                confidence: "high".into(),
                evidence: ev,
            });
        }
    }
    // 2. body content signatures (.NET protectors and friends)
        // 1b. entry-point stub bytes (Obsidium & co., per DIE compareEP signatures)
    if let Some(ep_off) = p.rva_to_offset(p.headers.entry_rva) {
        let ep = &p.bytes[ep_off.min(p.bytes.len())..];
        for (sig, name, kind) in EP_SIGS {
            if ep.len() >= sig.len() && &ep[..sig.len()] == *sig {
                let hex: Vec<String> = sig.iter().map(|b| format!("{:02X}", b)).collect();
                hits.push(PackerHit {
                    name: name.to_string(),
                    kind: kind.to_string(),
                    confidence: "high".into(),
                    evidence: vec![format!(
                        "entry-point bytes {} at file offset {:#x} (protector stub)",
                        hex.join(" "), ep_off
                    )],
                });
                break;
            }
        }
    }
let body_found = body_markers(&p.bytes);
    for si in 0..BODY_SIGS.len() {
        if body_found[si] {
            let (needle, name, kind, conf) = BODY_SIGS[si];
            let ev = format!("file contains marker string \"{}\"", String::from_utf8_lossy(needle));
            if let Some(h) = hits.iter_mut().find(|h| h.name == name) {
                h.evidence.push(ev);
            } else {
                hits.push(PackerHit {
                    name: name.to_string(),
                    kind: kind.to_string(),
                    confidence: conf.to_string(),
                    evidence: vec![ev],
                });
            }
        }
    }
    // 2a. VMProtect 3.x with randomized section names. From 3.10 the protector
    // renames its sections (.awC / .h#o / .XOl in the public demo corpus), each
    // sits at entropy 5.8-6.0, under the 7.2 custom-packer line, and no name
    // matches a signature - so a 3.10 file reads as normal. What survives the
    // rename is the layout and the loader cluster the stub resolves.
    let already_vmp = hits.iter().any(|h| h.name.contains("VMProtect") && h.confidence != "low");
    if !already_vmp && !p.headers.is_dotnet {
        let (ev, signals) = vmprotect_layout_evidence(p);
        if signals >= 2 {
            hits.push(PackerHit {
                name: "VMProtect".into(),
                kind: "protector".into(),
                confidence: if signals >= 3 { "high" } else { "medium" }.into(),
                evidence: ev,
            });
        }
    }
    // 2b. ported Detect It Easy signature subset (MIT, see die_sigs.rs header)
    for h in crate::die_sigs::detect(p) {
        if let Some(existing) = hits.iter_mut().find(|x| x.name == h.name) {
            existing.evidence.extend(h.evidence);
            if h.confidence == "high" { existing.confidence = "high".into(); }
        } else {
            hits.push(h);
        }
    }
    // 2b. PECompact v2 vendor identification (bitsum.com/pec2av.htm): the
    // SEH-entry loader pattern at the entry point with the 'PECompact2'/'PEC2'
    // signature behind it, and/or '2CEP' in the first section's
    // PointerToRelocations (a normally-zero field the vendor sets on purpose).
    if let Some((ev, strong)) = pecompact2_evidence(p) {
        hits.push(PackerHit {
            name: "PECompact v2".into(),
            kind: "packer".into(),
            confidence: if strong { "high" } else { "medium" }.into(),
            evidence: ev,
        });
    }
    // 3. scrambled UPX: PackHeader magic destroyed (UPX$HIT / UPX PRIME
    // family). A structurally valid magic-less PackHeader is strong evidence
    // on its own; `unpack` proves it by full decode before recovering.
    let mut named_upx = hits.iter().any(|h| h.name == "UPX" && h.confidence == "high");
    if crate::gpl::upx::find_pack_header(&p.bytes).is_none() {
        if let Some(ph) = crate::gpl::upx::scrambled_pack_header_candidates(&p.bytes).first() {
            // Plausibility gate. A destroyed-magic header found by scanning 2 MB of Go code can be
            // chance: tests/fixtures/go-hello.exe produced "1.3 MB -> 50 MB (38x)" and the tool's
            // own decoder then rejected it. Only report when the file also looks like a UPX target
            // (a UPX section name, an empty-on-disk section, or a writable+executable one) and the
            // claimed expansion is within what UPX really does.
            let upx_shaped = p.sections.iter().any(|s| {
                let l = s.name.to_ascii_lowercase();
                l.starts_with("upx") || (s.raw_size == 0 && s.virtual_size > 0x1000)
            });
            let ratio_ok = ph.u_len >= ph.c_len && ph.c_len >= 64 && ph.u_len / ph.c_len.max(1) <= 32 && ph.u_len <= 512 * 1024 * 1024;
            if upx_shaped && ratio_ok {
            hits.push(PackerHit {
                name: "UPX (scrambled PackHeader)".into(),
                kind: "packer".into(),
                confidence: "medium".into(),
                evidence: vec![
                    format!("valid UPX PackHeader with destroyed magic at file offset {:#x}", ph.magic_off),
                    format!("method {}, {} -> {} bytes (UPX$HIT / UPX PRIME style scrambler)", ph.method, ph.c_len, ph.u_len),
                ],
            });
            named_upx = true;
            }
        }
    }
    // 3b. modified UPX (#16): entry stub starts with pushad (0x60) + high entropy, no UPX names
    if !named_upx && !p.headers.is_dotnet {
        if let Some(entry) = p.bytes_at_rva(p.headers.entry_rva) {
            if entry.first() == Some(&0x60) {
                if let Some(es) = p.section_of_rva(p.headers.entry_rva) {
                    if es.entropy >= 7.0 {
                        hits.push(PackerHit {
                            name: "modified UPX? (or another pushad-stub packer)".into(),
                            kind: "heuristic".into(),
                            confidence: "low".into(),
                            evidence: vec![
                                "entry point starts with pushad (UPX stub shape)".into(),
                                format!("entry section \"{}\" entropy {:.2}", es.name, es.entropy),
                                "no UPX section names — stub renamed?".into(),
                            ],
                        });
                    }
                }
            }
        }
    }
    // 4. custom/unknown packer heuristics (#23, #24 partial)
    let mut ev: Vec<String> = Vec::new();
    let entry_sec = p.section_of_rva(p.headers.entry_rva);
    if let Some(es) = entry_sec {
        if es.writable {
            ev.push(format!("entry section \"{}\" is writable", es.name));
        }
        if es.entropy >= 7.2 {
            ev.push(format!("entry section \"{}\" entropy {:.2} (>= 7.2)", es.name, es.entropy));
        }
        if es.name != ".text" && !es.name.eq_ignore_ascii_case("code") {
            ev.push(format!("entry point in unusual section \"{}\"", es.name));
        }
        if let Some(last) = p.sections.last() {
            if last.name == es.name && p.sections.len() > 1 {
                ev.push("entry point in the last section".into());
            }
        }
    } else {
        ev.push("entry point outside all sections".into());
    }
    if p.headers.file_entropy >= 7.2 {
        ev.push(format!("whole-file entropy {:.2} (>= 7.2)", p.headers.file_entropy));
    }
    let tiny_loader_imports = !p.imports.is_empty()
        && p.imports.len() <= 6
        && p.imports.iter().all(|i| {
            i.dll.to_lowercase().starts_with("kernel32")
                && matches!(
                    i.name.to_ascii_lowercase().as_str(),
                    "loadlibrarya" | "loadlibraryw" | "getprocaddress" | "virtualprotect"
                        | "virtualalloc" | "virtualfree" | "getmodulehandlea" | "getmodulehandlew"
                        | "exitprocess" | "virtualquery" | "virtualprotectex"
                )
        });
    if tiny_loader_imports {
        ev.push(format!(
            "only {} import(s), all loader APIs (LoadLibrary/GetProcAddress/Virtual*) — classic unpacker stub",
            p.imports.len()
        ));
    }
    for s in &p.sections {
        if s.raw_size == 0 && s.virtual_size >= 0x10000 {
            ev.push(format!(
                "section \"{}\" has no raw data but virtual size {:#x} (filled at runtime)",
                s.name, s.virtual_size
            ));
        }
    }
    if let Some(ov) = &p.overlay {
        if ov.size >= 0x10000 && ov.entropy >= 7.0 {
            ev.push(format!(
                "large high-entropy overlay ({:#x} bytes, entropy {:.2}) — payload appended after the PE?",
                ov.size, ov.entropy
            ));
        }
    }
    // A named family at medium or better already answers the question the
    // generic heuristic asks, so the two do not both fire on the same file.
    let has_named = hits
        .iter()
        .any(|h| (h.kind == "packer" || h.kind == "protector") && (h.confidence == "high" || h.confidence == "medium"));
    if ev.len() >= 3 && !has_named {
        hits.push(PackerHit {
            name: "custom / unknown packer?".into(),
            kind: "heuristic".into(),
            confidence: if ev.len() >= 5 { "medium".into() } else { "low".into() },
            evidence: ev,
        });
    }
    for h in hits.iter_mut() {
        if h.kind == "compiler" || h.kind == "linker" {
            continue;
        }
        let mut classes: Vec<u8> = Vec::new();
        for e in &h.evidence {
            let c = if e.starts_with("section name") || e.starts_with("DIE sig: section name") {
                0
            } else if e.starts_with("file contains marker string") {
                1
            } else if e.starts_with("entry-point bytes") || e.starts_with("DIE sig: EP bytes") || e.starts_with("entry point RVA") {
                2
            } else if e.starts_with("section shape") || e.starts_with("renamed sections") {
                4
            } else if e.starts_with("import table resolves") {
                5
            } else {
                3
            };
            if !classes.contains(&c) {
                classes.push(c);
            }
        }
        if classes.len() < 2 && h.confidence == "high" {
            h.confidence = "low".into();
            h.evidence.push(
                "one signal only: naming a family needs two independent signals, so this is a lead, not a name"
                    .into(),
            );
        }
    }
    hits
}

pub fn print_human(hits: &[PackerHit]) {
    if hits.is_empty() {
        println!("no packer/protector signatures or heuristics matched");
        return;
    }
    for h in hits {
        println!("{} [{} | {} confidence]", h.name, h.kind, h.confidence);
        for e in &h.evidence {
            println!("    - {e}");
        }
    }
}

/// Entry-point pattern match for the PECompact v2 SEH-entry loader, per the
/// vendor's AV-interop document: SEH frame setup via fs:[0], an intentional
/// exception (xor eax,eax; mov [eax],ecx), then the 'PECompact2',0 / 'PEC2',0
/// signature. Variable address-correction instructions are allowed between
/// the pieces, so the anchors are matched in order within bounded windows.
pub fn pecompact2_ep_matches(entry: &[u8]) -> bool {
    let anchors: [&[u8]; 3] = [
        b"\x64\xff\x35\x00\x00\x00\x00", // push dword ptr fs:[0]
        b"\x64\x89\x25\x00\x00\x00\x00", // mov fs:[0], esp
        b"\x33\xc0\x89\x08",             // xor eax,eax ; mov [eax],ecx
    ];
    let mut at = 0usize;
    for a in anchors {
        let end = (at + 48).min(entry.len());
        let Some(rel) = entry.get(at..end).and_then(|w| w.windows(a.len()).position(|x| x == a)) else { return false };
        at += rel + a.len();
        if at > entry.len() { return false; }
    }
    entry[at..entry.len().min(at + 48)]
        .windows(11)
        .any(|w| w == b"PECompact2\0")
        || entry[at..entry.len().min(at + 48)].windows(5).any(|w| w == b"PEC2\0")
}

/// PECompact v2 evidence from the vendor-documented markers. Returns the
/// evidence list and whether it is strong (full EP pattern + signature).
fn pecompact2_evidence(p: &crate::pe_info::Parsed) -> Option<(Vec<String>, bool)> {
    let mut ev = Vec::new();
    if let Some(entry) = p.bytes_at_rva(p.headers.entry_rva) {
        if pecompact2_ep_matches(entry) {
            ev.push("entry point matches the PECompact2 SEH-entry loader (fs:[0] frame, intentional exception, 'PECompact2'/'PEC2' signature) per the vendor's AV-interop document".to_string());
        }
    }
    // first section header's PointerToRelocations == '2CEP'
    let b = &p.bytes;
    if b.len() > 0x40 {
        let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().ok()?) as usize;
        if pe + 26 < b.len() {
            let optsz = u16::from_le_bytes([b[pe + 20], b[pe + 21]]) as usize;
            let sh = pe + 24 + optsz;
            if sh + 20 <= b.len() && &b[sh + 16..sh + 20] == b"2CEP" {
                ev.push("first section's PointerToRelocations holds '2CEP' (PECompact's own identification marker per the vendor document)".to_string());
            }
        }
    }
    if ev.is_empty() { None } else { let strong = ev.len() == 2 || ev[0].starts_with("entry point"); Some((ev, strong)) }
}

/// Section names a normal toolchain produces. A protector that renames its
/// sections leaves names outside this set; a linker does not invent them.
const STANDARD_SECTIONS: &[&str] = &[
    ".text", "text", "code", ".code", ".itext", ".textbss", ".rdata", "rdata", "rodata",
    ".data", "data", ".bss", "bss", ".pdata", "pdata", ".xdata", "xdata", ".reloc",
    "reloc", ".rsrc", "rsrc", ".idata", "idata", ".edata", "edata", ".tls", "tls",
    ".crt", "crt", ".sdata", "sdata", ".srdata", ".didat", "didat", ".gfids", "gfids",
    ".00cfg", "00cfg", ".voltbl", "voltbl", ".detourc", ".detourd", ".mrdata",
    ".debug", "debug", ".symtab", ".strtab", ".comment", "comment", ".ndata", "ndata",
    ".orpc", ".shared", "shared", ".buildid", ".note", ".got", ".got.plt", ".plt",
    ".init", ".fini", ".tdata", ".tbss", ".gcc_except_table", ".ctors", ".dtors",
    ".jcr", ".sxdata", ".impdata", ".iname", ".giats", ".a64xrm", ".rodata1",
    ".rela.dyn", ".rela.plt", ".hash", ".dynsym", ".dynstr", ".interp",
    ".eh_frame", ".eh_frame_hdr", ".gnu.hash", ".gnu.version",
];

fn is_standard_section(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return false;
    }
    STANDARD_SECTIONS.contains(&n.as_str())
}

/// The loader APIs a VM-based protector's stub resolves. VMProtect 3.x walks its
/// own resource entries (FindResourceEx / EnumResourceTypes) to find the data it
/// was packed with and checks for debuggers through the thread cluster; ordinary
/// programs do not import that combination.
const VMP_LOADER_APIS: &[&str] = &[
    "virtualalloc",
    "loadlibrarya",
    "loadlibraryw",
    "getprocaddress",
    "findresourceexw",
    "findresourceexa",
    "enumresourcetypesw",
    "enumresourcetypesa",
    "enumresourcenamesw",
    "enumresourcenamesa",
    "enumresourcelanguagesw",
    "enumresourcelanguagesa",
    "loadresource",
    "isdebuggerpresent",
    "writeprocessmemory",
    "createtoolhelp32snapshot",
    "thread32first",
    "thread32next",
    "openthread",
    "suspendthread",
    "resumethread",
];

/// Evidence that survives a protector renaming its sections, and how many
/// independent signals it found. Each signal stands on its own; the caller
/// names a family only at two or more, because any single one of them is also
/// what some other protector leaves behind.
fn vmprotect_layout_evidence(p: &Parsed) -> (Vec<String>, u8) {
    let mut ev: Vec<String> = Vec::new();
    let mut signals: u8 = 0;
    if let Some(es) = p.section_of_rva(p.headers.entry_rva) {
        if !is_standard_section(&es.name) {
            signals += 1;
            ev.push(format!(
                "entry point RVA {:#x} is inside \"{}\", a section name no linker produces (entropy {:.2}, {:#x} bytes on disk, executable {})",
                p.headers.entry_rva, es.name, es.entropy, es.raw_size, es.executable
            ));
        }
    }
    let renamed: Vec<&crate::pe_info::Section> =
        p.sections.iter().filter(|s| !is_standard_section(&s.name)).collect();
    let shaped: Vec<&&crate::pe_info::Section> = renamed
        .iter()
        .filter(|s| {
            (4.5..=7.0).contains(&s.entropy)
                && (s.executable || s.writable)
                && (s.raw_size > 0 || s.virtual_size > 0x1000)
        })
        .collect();
    if shaped.len() >= 2 {
        signals += 1;
        let names: Vec<String> = renamed.iter().map(|s| format!("\"{}\"", s.name)).collect();
        let shapes: Vec<String> = shaped
            .iter()
            .map(|s| {
                format!(
                    "\"{}\" {:.2}{}{}",
                    s.name,
                    s.entropy,
                    if s.executable { " exec" } else { "" },
                    if s.writable { " write" } else { "" }
                )
            })
            .collect();
        ev.push(format!(
            "renamed sections: {} outside the standard set ({}), {} of them at entropy 4.5-7.0 with code or write flags ({})",
            renamed.len(),
            names.join(" "),
            shaped.len(),
            shapes.join(", ")
        ));
    }
    let mut found: Vec<&'static str> = Vec::new();
    for i in p.imports.iter().chain(p.delay_imports.iter()) {
        let n = i.name.to_ascii_lowercase();
        if let Some(a) = VMP_LOADER_APIS.iter().find(|a| **a == n.as_str()) {
            if !found.contains(a) {
                found.push(a);
            }
        }
    }
    let resource_walk = found.iter().any(|a| {
        a.starts_with("findresourceex")
            || a.starts_with("enumresourcetype")
            || a.starts_with("enumresourcename")
            || a.starts_with("enumresourcelanguage")
    });
    if found.len() >= 5 && resource_walk {
        signals += 1;
        ev.push(format!(
            "import table resolves a protector loader cluster, {} of the APIs a VM-based stub needs ({}), including the resource walk it uses to find its own packed data",
            found.len(),
            found.join(", ")
        ));
    }
    (ev, signals)
}

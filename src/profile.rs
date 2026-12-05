//! Behavior and family guess (HEURISTIC). Combines imports, strings, crypto constants and,
//! optionally, the fake-environment emulator trace into a plain-language answer to
//! "what does this file do, how does it encrypt, where does it write, what might it be".
//! Static evidence only: a guess is a lead for the analyst, never a verdict.
use crate::pe_info::{DebugFacts, DelayImportFacts, DllImportStats, ExceptionFacts, LoadConfigFacts, Parsed, PdbFact, Presence, RelocFacts, ResourceFact, RichFacts, SectionFact, TlsFacts};
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct Guess {
    pub label: String,
    /// "high" | "medium" | "low" - confidence in the heuristic, not in maliciousness
    pub confidence: &'static str,
    pub evidence: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct OverlayFact {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
    pub embedded: Vec<OverlayEmbedded>,
}

#[derive(Serialize, Debug, Clone)]
pub struct OverlayEmbedded {
    pub offset: usize,
    pub kind: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct CertFact {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub ekus: Vec<String>,
    pub self_signed: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct SigningFacts {
    pub signer_digest: String,
    pub signing_time: Option<String>,
    pub chain: Vec<String>,
    pub chain_complete: bool,
    pub root_trust: String,
    pub certificates: Vec<CertFact>,
}

/// One line of the profile screen: what was looked for, what state it was found in,
/// what was seen, and how it was looked for. The method travels with the finding so
/// a state of absent can be told apart from a search that never ran.
#[derive(Serialize, Debug, Clone)]
pub struct Finding {
    pub name: String,
    pub state: Presence,
    pub evidence: String,
    pub method: String,
}

/// Work the tool deliberately did not do, with the reason. Built here so every
/// surface that shows the profile reads one list.
#[derive(Serialize, Debug, Clone)]
pub struct NotAttempted {
    pub what: String,
    pub why: String,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Profile {
    pub heuristic: bool,
    /// The structural reason the program's own code is not readable here, when the sections show one
    pub packing: Option<String>,
    /// Whether the section table was read at all. False means nothing about the sections was measured
    pub structure_read: bool,
    /// How much the guess was based on: imports and extracted strings
    pub imports_examined: usize,
    pub strings_examined: usize,
    pub type_guesses: Vec<Guess>,
    pub family_guesses: Vec<Guess>,
    pub encryption: Vec<String>,
    pub writes: Vec<String>,
    pub network: Vec<String>,
    pub persistence: Vec<String>,
    pub does: Vec<String>,
    pub structure: Vec<String>,
    pub resources: Vec<ResourceFact>,
    pub imports: Vec<DllImportStats>,
    pub delay_imports: DelayImportFacts,
    pub debug: DebugFacts,
    pub tls: TlsFacts,
    pub exceptions: ExceptionFacts,
    pub load_config: LoadConfigFacts,
    pub relocations: RelocFacts,
    pub sections: Vec<SectionFact>,
    pub overlay: Option<OverlayFact>,
    pub signing: Option<SigningFacts>,
    pub pdb: PdbFact,
    pub rich: RichFacts,
    pub findings: Vec<Finding>,
    pub not_attempted: Vec<NotAttempted>,
    pub sections_total: usize,
    pub sections_on_disk: usize,
    pub sections_hot: usize,
    pub hot_bytes: u64,
    pub reserved_sections: usize,
    pub reserved_virtual_bytes: u64,
    pub blank_named_sections: usize,
    pub blank_named_bytes: u64,
    pub entry_section: String,
    pub entry_section_on_disk: bool,
    pub decode_attempted: bool,
}

/// Well-known family or tool markers. A marker string match is a lead (strings can be copied,
/// renamed or planted), so these are reported as "marker found", medium confidence at best.
const FAMILY_MARKERS: &[(&str, &str, &str)] = &[
    ("wanacrypt0r", "WannaCry-style ransomware", "ransomware"),
    ("wncry", "WannaCry-style ransomware", "ransomware"),
    ("your files have been encrypted", "ransomware note text", "ransomware"),
    ("all your files are encrypted", "ransomware note text", "ransomware"),
    ("lockbit", "LockBit-style ransomware", "ransomware"),
    ("sekurlsa", "Mimikatz-style credential dumper", "credential theft"),
    ("mimikatz", "Mimikatz-style credential dumper", "credential theft"),
    ("stratum+tcp", "cryptocurrency miner (stratum pool)", "miner"),
    ("xmrig", "XMRig-style miner", "miner"),
    ("cobaltstrike", "Cobalt Strike-style beacon", "remote access"),
    ("beacon.dll", "Cobalt Strike-style beacon", "remote access"),
    ("meterpreter", "Metasploit Meterpreter-style payload", "remote access"),
    ("njrat", "njRAT-style remote access trojan", "remote access"),
    ("darkcomet", "DarkComet-style remote access trojan", "remote access"),
    ("asyncrat", "AsyncRAT-style remote access trojan", "remote access"),
    ("remcos", "Remcos-style remote access trojan", "remote access"),
    ("agent tesla", "Agent Tesla-style stealer", "stealer"),
    ("redline", "RedLine-style stealer", "stealer"),
    ("raccoon", "Raccoon-style stealer", "stealer"),
    ("emotet", "Emotet-style loader", "loader"),
    ("trickbot", "TrickBot-style banking trojan", "stealer"),
    ("qakbot", "QakBot-style loader", "loader"),
];

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}


/// What the sections say about whether the program's own code is in this file.
/// Structural facts only: a section that reserves virtual space with nothing on
/// disk, most of the bytes at or above 7.0 bits/byte, or an entry point inside a
/// high-entropy section. None of that is a claim about what the file does.
pub fn packing_fact(p: &Parsed) -> Option<String> {
    packing_fact_of(&p.section_facts(), p)
}

/// The hot-section tally and the population it is a fraction of: the sections that
/// hold bytes on disk, since a section with nothing on disk has nothing to measure.
/// The packing fact and the structure line both read this, so the two cannot
/// disagree about the denominator for the same file.
pub fn hot_tally(facts: &[SectionFact]) -> (usize, usize) {
    let mut hot = 0usize;
    let mut measurable = 0usize;
    for s in facts.iter().filter(|s| !s.no_bytes_on_disk) {
        measurable += 1;
        if s.high_entropy {
            hot += 1;
        }
    }
    (hot, measurable)
}

/// Whether a section can hold code in the loaded image. Entropy in a section that
/// cannot (compressed debug info, relocations, unwind and metadata tables) is not
/// evidence that the program's own code is unreadable, so it never enters a packing
/// claim. The name check is belt and braces: a debug section marked executable is
/// still a debug section.
fn can_hold_code(s: &SectionFact) -> bool {
    let n = s.name.trim().to_ascii_lowercase();
    let not_code = n.starts_with(".zdebug")
        || n.starts_with(".debug")
        || n.starts_with(".reloc")
        || n.starts_with(".pdata")
        || n.starts_with(".xdata")
        || n.starts_with(".comment")
        || n.starts_with(".note")
        || n == ".eh_frame"
        || n == ".gcc_except_table"
        || n == ".drectve";
    !not_code && (s.code || s.executable)
}

/// A section the packing claim may draw on: one that can hold code, or the section
/// the entry point lands in. The entry point counts even when the flags do not say
/// executable, because that is exactly the case where the stub hides the real code.
fn holds_code(s: &SectionFact, entry_name: Option<&str>) -> bool {
    can_hold_code(s) || entry_name.map(|n| n == s.name.as_str()).unwrap_or(false)
}

/// The hot-section count over the population that can carry the claim: sections
/// that can hold code and have bytes on disk to measure. The packing fact prints
/// these numbers and names this population, so it cannot be read as a statement
/// about every section in the file.
fn code_tally(facts: &[SectionFact], entry_name: Option<&str>) -> (usize, usize) {
    let mut hot = 0usize;
    let mut total = 0usize;
    for s in facts.iter().filter(|s| holds_code(s, entry_name) && !s.no_bytes_on_disk) {
        total += 1;
        if s.high_entropy {
            hot += 1;
        }
    }
    (hot, total)
}

fn packing_fact_of(facts: &[SectionFact], p: &Parsed) -> Option<String> {
    if facts.is_empty() {
        let reason = p
            .parse_notes
            .iter()
            .find(|n| n.contains("section"))
            .cloned()
            .unwrap_or_else(|| "the file carries no section table".to_string());
        return Some(format!("no section was read ({reason}), so the file's own structure was not measured"));
    }
    let entry = p.headers.entry_rva;
    let entry_name = p.section_of_rva(entry).map(|s| s.name.clone());
    let entry_sec = entry_name.as_ref().and_then(|n| facts.iter().find(|f| &f.name == n));
    let entry_no_disk = entry_sec.map(|f| f.no_bytes_on_disk).unwrap_or(false);
    let entry_hot = entry_sec.map(|f| f.high_entropy && !f.no_bytes_on_disk).unwrap_or(false);
    let (hot_n, code_n) = code_tally(facts, entry_name.as_deref());
    let mut reserved: Vec<String> = vec![];
    let mut hot: Vec<String> = vec![];
    for s in facts.iter().filter(|s| holds_code(s, entry_name.as_deref())) {
        if s.raw_size == 0 && s.virtual_size > 0 {
            reserved.push(format!("{} reserves {} bytes with nothing on disk", s.name, s.virtual_size));
        }
        if s.high_entropy && !s.no_bytes_on_disk {
            let nm = if s.name.trim().is_empty() { "<blank name>".to_string() } else { s.name.clone() };
            hot.push(format!("{nm} at {:.2} bits/byte", s.entropy));
        }
    }
    let named: Vec<String> = facts
        .iter()
        .filter(|s| {
            let n = s.name.trim().to_ascii_lowercase();
            [".vmp0", ".vmp1", ".vmp2", ".themida", ".enigma1", ".enigma2", ".aspack", ".adata", ".mpress1", ".mpress2", ".petite", ".boom", ".nsp0", ".wwpack", ".upx0", ".upx1", ".pec", ".pec1"]
                .iter()
                .any(|m| n == *m)
        })
        .map(|s| format!("section {} carries a protector's name", s.name.trim()))
        .collect();
    if reserved.is_empty() && hot.is_empty() && !entry_hot && !entry_no_disk && named.is_empty() { return None; }
    let mut out: Vec<String> = vec![];
    if !reserved.is_empty() { out.push(reserved.join("; ")); }
    if !hot.is_empty() { out.push(format!("{hot_n} of {code_n} code-bearing section(s) with bytes on disk sit at or above 7.0 bits per byte: {}", hot.join(", "))); }
    if entry_no_disk { out.push(format!("the entry point rva 0x{entry:x} lands in a section with nothing on disk to read")); }
    else if entry_hot { out.push(format!("the entry point rva 0x{entry:x} sits in a high-entropy code-bearing section")); }
    for n in &named { out.push(n.clone()); }
    Some(out.join("; "))
}

pub fn build(p: &Parsed, strings: &[String], emu: Option<&crate::emu::EmuReport>) -> Profile {
    let imps: Vec<String> = p.imports.iter().chain(p.delay_imports.iter()).map(|i| i.name.to_lowercase()).collect();
    let low: Vec<String> = strings.iter().map(|s| s.to_lowercase()).collect();
    let imp = |pat: &str| imps.iter().find(|n| n.contains(pat)).cloned();
    let any_imp = |pats: &[&str]| -> Vec<String> { pats.iter().filter_map(|x| imp(x)).collect() };
    let strip = |n: &str| -> String { let n = n.to_string(); if (n.ends_with('a') || n.ends_with('w')) && n.len() > 3 { n[..n.len() - 1].to_string() } else { n } };
    let imp_exact = |pat: &str| imps.iter().any(|n| n == pat || strip(n) == pat);
    let sfind = |pat: &str| low.iter().find(|s| s.contains(pat)).cloned();
    let mut pr = Profile { heuristic: true, ..Default::default() };
    pr.imports_examined = p.imports.len() + p.delay_imports.len();
    pr.strings_examined = strings.len();
    let section_facts = p.section_facts();
    pr.structure_read = !section_facts.is_empty();
    pr.packing = packing_fact_of(&section_facts, p);
    // Go and Rust runtimes statically embed crypto/hash tables from their standard libraries
    let runtime_embeds = low.iter().any(|s| s.contains("runtime.goexit") || s.contains("go build id") || s.contains("rust_begin_unwind") || s.contains("core::panicking") || s.contains("\\.cargo\\registry"));

    // ---- encryption
    let crypto = crate::crypto::scan(p);
    if runtime_embeds {
        push_unique(&mut pr.encryption, "this is a Go/Rust program: its runtime embeds standard-library crypto tables, so constants below are weak evidence of use".into());
    }
    for h in &crypto {
        match h.kind {
            "constant" => push_unique(&mut pr.encryption, format!("{} constants present in the file ({})", h.algo, h.detail)),
            "import" => push_unique(&mut pr.encryption, format!("imports crypto API: {}", h.detail)),
            _ => {}
        }
    }
    let enc_apis = any_imp(&["cryptencrypt", "bcryptencrypt", "cryptgenkey", "cryptimportkey", "cryptderivekey", "bcryptgenerate", "cryptgenrandom", "rtlgenrandom"]);
    for a in &enc_apis {
        push_unique(&mut pr.encryption, format!("calls {a}"));
    }
    let has_rsa = crypto.iter().any(|h| h.algo.to_lowercase().contains("rsa")) || sfind("begin public key").is_some() || sfind("rsa1").is_some();
    let has_aes = crypto.iter().any(|h| h.algo.to_lowercase().contains("aes"));
    if runtime_embeds && enc_apis.is_empty() {
        // no Windows crypto API and a runtime that embeds tables: do not claim a scheme
    } else if has_rsa && has_aes {
        pr.encryption.push("pattern: AES constants plus RSA material - consistent with hybrid encryption (symmetric file key wrapped by a public key)".into());
    } else if has_aes {
        pr.encryption.push("pattern: AES constants without RSA material - symmetric encryption with a key held or derived locally".into());
    }

    // ---- file activity: APIs and string paths
    let file_enum = any_imp(&["findfirstfile", "findnextfile"]);
    let file_write = any_imp(&["writefile", "createfile", "movefile", "copyfile", "deletefile", "setfileattributes"]);
    if !file_enum.is_empty() && !file_write.is_empty() {
        pr.writes.push("enumerates files and rewrites/moves/deletes them (FindFirstFile/FindNextFile with WriteFile/MoveFile/DeleteFile)".into());
    } else if !file_write.is_empty() {
        pr.writes.push(format!("file output APIs: {}", file_write.join(", ")));
    }
    for s in strings.iter().filter(|s| {
        let l = s.to_lowercase();
        (l.contains("\\appdata\\") || l.contains("%appdata%") || l.contains("%temp%") || l.contains("\\temp\\") || l.contains("\\programdata\\") || l.contains("\\startup\\") || l.contains("c:\\users\\public") || l.contains("\\windows\\system32\\drivers\\etc\\hosts"))
            && s.len() < 200
    }).take(8) {
        push_unique(&mut pr.writes, format!("path string: {s}"));
    }
    if let Some(e) = emu {
        for f in e.files.iter().filter(|f| matches!(f.op.as_str(), "write" | "create" | "delete" | "open")).take(12) {
            push_unique(&mut pr.writes, format!("emulated {} {} (fake file system)", f.op, f.path));
        }
        for r in e.registry.iter().take(8) {
            push_unique(&mut pr.persistence, format!("emulated registry {} {} (fake registry)", r.op, r.key));
        }
        for n in e.network.iter().take(8) {
            push_unique(&mut pr.network, format!("emulated {} {} (faked)", n.op, n.target));
        }
        for c in &e.chains {
            push_unique(&mut pr.does, format!("emulated behavior chain: {c}"));
        }
        // Code written into memory and then executed is the signature of a
        // packed or encrypted payload, and it is invisible to strings and rules.
        for u in e.unpack_events.iter().take(4) {
            push_unique(&mut pr.does, format!("emulated in-memory code write: {u}"));
        }
    }

    // ---- persistence + network from imports/strings
    for s in ["currentversion\\run", "currentversion\\runonce", "schtasks", "\\startup\\", "winlogon\\shell", "image file execution options"] {
        if let Some(x) = sfind(s) {
            push_unique(&mut pr.persistence, format!("string: {}", x.chars().take(100).collect::<String>()));
        }
    }
    let run_key = pr.persistence.iter().any(|x| x.contains("currentversion") || x.contains("winlogon") || x.contains("startup") || x.contains("schtasks"));
    for a in any_imp(&["createservice"]) {
        push_unique(&mut pr.persistence, format!("imports {a}"));
    }
    if run_key {
        for a in any_imp(&["regsetvalue", "regcreatekey"]) {
            push_unique(&mut pr.persistence, format!("imports {a} (with an autorun location string)"));
        }
    }
    for a in ["internetopen", "internetconnect", "httpsendrequest", "winhttpopen", "urldownloadtofile", "wsastartup", "connect", "send", "recv", "gethostbyname", "dnsquery", "getaddrinfo"] {
        if imp_exact(a) { push_unique(&mut pr.network, format!("imports {a}")); }
    }
    for s in strings.iter().filter(|s| s.starts_with("http://") || s.starts_with("https://") || s.starts_with("tcp://")).take(6) {
        push_unique(&mut pr.network, format!("URL string: {s}"));
    }

    // ---- type guesses
    let inject_all = any_imp(&["writeprocessmemory", "createremotethread", "virtualallocex", "ntunmapviewofsection", "queueuserapc", "setthreadcontext"]);
    // SetThreadContext/VirtualAllocEx alone are used by ordinary runtimes (Go preempts threads with SetThreadContext);
    // require a core cross-process write/start API plus at least one more
    let core_inject = any_imp(&["writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc"]);
    let inject = if !core_inject.is_empty() && inject_all.len() >= 2 { inject_all } else { Vec::new() };
    let ransom_strings: Vec<String> = ["your files", "bitcoin", " btc", "ransom", ".locked", ".encrypted", "how_to_decrypt", "tor browser", "vssadmin", "delete shadows", "decrypt your", "decrypt files", "unlock your files", ".wncry"]
        .iter().filter_map(|k| sfind(k)).collect();
    if (!enc_apis.is_empty() || has_aes || !crypto.is_empty()) && ransom_strings.len() >= 2 {
        let mut ev: Vec<String> = Vec::new();
        if !file_enum.is_empty() { ev.push("file enumeration APIs".to_string()); }
        ev.extend(enc_apis.iter().map(|a| format!("crypto API {a}")));
        let mut seen = std::collections::HashSet::new();
        ev.extend(ransom_strings.iter().filter(|s| seen.insert((*s).clone())).take(4).map(|s| format!("string: {}", s.chars().take(80).collect::<String>())));
        let rr = crate::ransom::analyze(p, strings);
        let label = if rr.present && rr.variant != "no ransomware signals" { format!("ransomware-like: {}", rr.variant) } else { "ransomware-like".to_string() };
        pr.type_guesses.push(Guess { label, confidence: if ransom_strings.len() >= 3 { "high" } else { "medium" }, evidence: ev });
        pr.does.push("looks for files on disk, encrypts them, and shows or drops a ransom note".into());
    }
    let browser_paths: Vec<String> = ["login data", "\\google\\chrome", "\\mozilla\\firefox", "cookies.sqlite", "wallet.dat", "key4.db", "logins.json", "\\microsoft\\edge", "metamask", "passwords.txt"]
        .iter().filter_map(|k| sfind(k)).collect();
    if browser_paths.len() >= 2 || (browser_paths.len() == 1 && imp("cryptunprotectdata").is_some()) {
        let mut ev: Vec<String> = browser_paths.iter().take(5).map(|s| format!("string: {}", s.chars().take(80).collect::<String>())).collect();
        if imp("cryptunprotectdata").is_some() { ev.push("imports CryptUnprotectData (decrypts saved browser secrets)".into()); }
        pr.type_guesses.push(Guess { label: "information stealer-like".into(), confidence: if browser_paths.len() >= 3 { "high" } else { "medium" }, evidence: ev });
        pr.does.push("reads browser profile and wallet files and collects credentials".into());
    }
    if !inject.is_empty() {
        pr.type_guesses.push(Guess { label: "process injector / loader-like".into(), confidence: if inject.len() >= 3 { "high" } else { "medium" }, evidence: inject.iter().map(|a| format!("imports {a}")).collect() });
        pr.does.push("writes code into another process and starts it there".into());
    }
    let keylog = any_imp(&["setwindowshookex", "getasynckeystate", "getkeyboardstate", "getforegroundwindow"]);
    if keylog.len() >= 2 && (imp("setwindowshookex").is_some() || imp("getasynckeystate").is_some()) {
        pr.type_guesses.push(Guess { label: "keylogger-like".into(), confidence: "medium", evidence: keylog.iter().map(|a| format!("imports {a}")).collect() });
        pr.does.push("watches keyboard input and the active window".into());
    }
    let dl = any_imp(&["urldownloadtofile", "internetreadfile", "winhttpreaddata"]);
    let run = any_imp(&["createprocess", "shellexecute", "winexec"]);
    if !dl.is_empty() && !run.is_empty() {
        let mut ev: Vec<String> = dl.iter().map(|a| format!("imports {a}")).collect();
        ev.extend(run.iter().map(|a| format!("imports {a}")));
        pr.type_guesses.push(Guess { label: "downloader / dropper-like".into(), confidence: "medium", evidence: ev });
        pr.does.push("fetches a file from the network and starts it".into());
    }
    let sock: Vec<String> = ["wsastartup", "socket", "connect", "recv"].iter().filter(|a| imp_exact(a)).map(|a| a.to_string()).collect();
    if sock.len() >= 3 && (imp("createprocess").is_some() || sfind("cmd.exe").is_some()) && (imp("createpipe").is_some() || sfind("cmd.exe").is_some()) {
        pr.type_guesses.push(Guess { label: "remote shell / backdoor-like".into(), confidence: "medium", evidence: sock.iter().map(|a| format!("imports {a}")).chain(std::iter::once("starts cmd.exe or a child process".to_string())).collect() });
        pr.does.push("opens a network connection and runs commands received over it".into());
    }
    if sfind("stratum+tcp").is_some() || sfind("xmrig").is_some() || (sfind("monero").is_some() && sfind("pool").is_some()) {
        pr.type_guesses.push(Guess { label: "cryptocurrency miner-like".into(), confidence: "high", evidence: vec!["mining pool / miner strings".into()] });
        pr.does.push("uses the CPU to mine cryptocurrency for a pool".into());
    }
    if sfind("sekurlsa").is_some() || (imp("lsass").is_some() || sfind("lsass.exe").is_some()) && imp("minidumpwritedump").is_some() {
        pr.type_guesses.push(Guess { label: "credential dumper-like".into(), confidence: "medium", evidence: vec!["LSASS / MiniDumpWriteDump or sekurlsa strings".into()] });
        pr.does.push("reads credentials out of the LSASS process".into());
    }
    // Write-then-execute outranks the "ordinary program" fallback: a file whose
    // payload only exists after it decrypts itself is not an ordinary program,
    // it is one we could not read statically.
    let unpack_events: Vec<String> = emu.map(|e| e.unpack_events.clone()).unwrap_or_default();
    if !unpack_events.is_empty() {
        pr.type_guesses.push(Guess {
            label: "unpacks or decrypts code in memory".into(),
            confidence: "medium",
            evidence: unpack_events.iter().take(3).cloned().collect(),
        });
        pr.does.push("writes code into memory and jumps into it - the payload is not visible until it decodes itself".into());
    }
    if pr.type_guesses.is_empty() {
        match (&pr.packing, pr.structure_read) {
            (Some(fact), false) => pr.type_guesses.push(Guess {
                label: "structure not read: the section table could not be parsed".into(),
                confidence: "high",
                evidence: vec![fact.clone()],
            }),
            (Some(fact), true) => {
                let facts = p.section_facts();
                let entry_name = p.section_of_rva(p.headers.entry_rva).map(|s| s.name.clone());
                let hot_code = code_tally(&facts, entry_name.as_deref()).0;
                pr.type_guesses.push(Guess {
                    label: "packed or encrypted: the program's own code is not readable in this file".into(),
                    confidence: if hot_code > 0 { "high" } else { "medium" },
                    evidence: vec![fact.clone()],
                });
            }
            (None, _) => pr.type_guesses.push(Guess { label: "ordinary program: no malicious pattern matched".into(), confidence: "low", evidence: vec!["no combination of imports/strings matched a known behavior class (a miss is not proof of safety)".into()] }),
        }
    }

    // ---- family markers
    for (m, label, class) in FAMILY_MARKERS {
        let word = |s: &String| -> bool {
            s.match_indices(m).any(|(i, _)| {
                let before = s[..i].chars().next_back().map(|c| c.is_alphanumeric()).unwrap_or(false);
                let after = s[i + m.len()..].chars().next().map(|c| c.is_alphanumeric()).unwrap_or(false);
                !before && !after
            })
        };
        if let Some(s) = low.iter().find(|s| word(s)).cloned() {
            if pr.family_guesses.iter().any(|g| g.label == *label) { continue; }
            let corroborated = pr.type_guesses.iter().any(|g| g.label.starts_with(class) || g.label.contains(class.split(' ').next().unwrap_or("")));
            pr.family_guesses.push(Guess {
                label: (*label).to_string(),
                confidence: if corroborated { "medium" } else { "low" },
                evidence: vec![format!("marker string found: {}", s.chars().take(80).collect::<String>()), if corroborated { "agrees with the behavior class above".into() } else { "no matching behavior class corroborates it".into() }],
            });
        }
    }
    if let Some(line) = p.checksum_line() {
        pr.structure.push(line);
    }
    pr.structure.extend(p.parse_facts());
    for w in &p.warnings {
        push_unique(&mut pr.structure, w.clone());
    }
    if !p.resources.is_empty() {
        for line in p.resource_summary() {
            pr.structure.push(line);
        }
        if !p.string_tables.is_empty() {
            pr.structure.push(format!("{} string-table strings decoded", p.string_tables.len()));
        }
        if !p.version_infos.is_empty() {
            let langs: Vec<String> = p.version_infos.iter().map(|(l, _)| l.clone()).collect();
            pr.structure.push(format!("version information present for: {}", langs.join(", ")));
        }
    }
    let entry = p.headers.entry_rva;
    match p.section_of_rva(entry) {
        Some(sec) => pr.structure.push(format!("entry point rva 0x{entry:x} in section {}", sec.name)),
        None => pr.structure.push(format!("entry point rva 0x{entry:x} is outside every section")),
    }
    pr.tls = p.tls_facts();
    pr.structure.extend(pr.tls.lines());
    pr.exceptions = p.exception_facts();
    pr.structure.extend(pr.exceptions.lines());
    pr.load_config = p.load_config_facts();
    pr.structure.extend(pr.load_config.lines());
    pr.relocations = p.reloc_facts();
    pr.structure.extend(pr.relocations.lines());
    if let Some(o) = &p.overlay {
        pr.structure.push(format!("{} bytes of overlay after the last section (entropy {:.2})", o.size, o.entropy));
    }
    if !p.bound_imports.is_empty() {
        pr.structure.push(format!("{} bound import entries", p.bound_imports.len()));
    }
    if !p.certs.is_empty() {
        pr.structure.push(format!("{} embedded certificate(s)", p.certs.len()));
    }
    pr.sections = p.section_facts();
    for s in &pr.sections {
        let label = if s.blank_name {
            format!("with a blank name ({})", s.blank_name_kind)
        } else {
            s.name.clone()
        };
        if s.no_bytes_on_disk {
            pr.structure.push(format!(
                "section {label}: no bytes on disk to measure (virtual size {})",
                s.virtual_size
            ));
        } else {
            pr.structure.push(format!(
                "section {label}: {:.2} bits/byte over {} bytes on disk (virtual size {})",
                s.entropy, s.raw_size, s.virtual_size
            ));
        }
        if s.disk_beyond_virtual > 0 {
            pr.structure.push(format!(
                "section {label}: {} bytes on disk beyond its virtual size",
                s.disk_beyond_virtual
            ));
        }
        if s.virtual_not_on_disk > 0 {
            pr.structure.push(format!(
                "section {label}: {} bytes of virtual space with nothing on disk",
                s.virtual_not_on_disk
            ));
        }
        for u in &s.flag_words {
            pr.structure.push(format!("section {label} is {u}"));
        }
    }
    // 7.0 bits/byte is the profile's question: is this section hot enough that its own
    // code is probably not readable here. The report asks a different question at 7.2,
    // so the two thresholds are meant to differ (see src/report.rs).
    if pr.sections.is_empty() {
        pr.structure.push("sections: none were read, so nothing about them was measured - a count of zero here would be a claim about a table we never had".to_string());
    } else {
        let (hot, measurable) = hot_tally(&pr.sections);
        if measurable == 0 {
            pr.structure.push(format!(
                "none of the {} section(s) in this file have bytes on disk, so none of them could be measured",
                pr.sections.len()
            ));
        } else {
            pr.structure.push(format!(
                "{} of {} section(s) with bytes on disk sit at or above 7.0 bits per byte",
                hot, measurable
            ));
        }
    }
    pr.structure.push(p.overlay_line());
    if let Some(o) = &pr.overlay {
        if o.embedded.is_empty() {
            pr.structure.push("no file signature we look for appears in those bytes".to_string());
        } else {
            let hits: Vec<String> = o
                .embedded
                .iter()
                .map(|e| format!("{} at file offset 0x{:x}", e.kind, e.offset))
                .collect();
            pr.structure.push(format!(
                "the bytes after the last section carry {} recognised file signature(s): {}",
                hits.len(),
                hits.join(", ")
            ));
        }
    }
    if let Some(o) = &p.overlay {
        pr.overlay = Some(OverlayFact {
            offset: o.offset,
            size: o.size,
            entropy: o.entropy,
            embedded: o
                .embedded
                .iter()
                .map(|(offset, kind)| OverlayEmbedded { offset: *offset, kind: kind.clone() })
                .collect(),
        });
    }
    pr.resources = p.resource_facts();
    pr.imports = p.import_stats();
    if !pr.imports.is_empty() {
        let named: usize = pr.imports.iter().map(|s| s.by_name).sum();
        let ord: usize = pr.imports.iter().map(|s| s.by_ordinal).sum();
        pr.structure.push(format!(
            "imports: {} by name, {} by ordinal across {} DLL(s)",
            named,
            ord,
            pr.imports.len()
        ));
        for s in pr.imports.iter().filter(|s| s.ordinal_only) {
            pr.structure.push(format!(
                "{} imports only by ordinal ({} call(s), no names in the import table)",
                s.dll, s.by_ordinal
            ));
        }
    }
    for n in &p.parse_notes {
        pr.structure.push(format!("file: {n}"));
    }
    pr.delay_imports = p.delay_import_facts();
    pr.structure.extend(pr.delay_imports.lines());
    pr.debug = p.debug_facts();
    pr.structure.extend(pr.debug.lines());
    pr.pdb = p.pdb_facts();
    pr.structure.extend(pr.pdb.lines());
    pr.rich = p.rich_facts();
    pr.structure.extend(pr.rich.lines());
    if let Some(c) = p.certs.iter().find(|c| c.cert_type.starts_with("PKCS#7")) {
        let start = c.file_offset as usize + 8;
        let end = (c.file_offset as usize + c.length as usize).min(p.bytes.len());
        if let Some(blob) = p.bytes.get(start..end) {
            let cr = crate::certparse::parse_pkcs7(blob);
            if !cr.certs.is_empty() {
                for line in &cr.chain {
                    pr.structure.push(format!("certificate {line}"));
                }
                pr.structure.push(cr.root_trust.clone());
                if let Some(t) = &cr.signing_time {
                    pr.structure.push(format!("signature carries a signing time of {t}"));
                }
                pr.signing = Some(SigningFacts {
                    signer_digest: cr.signer_digest.clone(),
                    signing_time: cr.signing_time.clone(),
                    chain: cr.chain,
                    chain_complete: cr.chain_complete,
                    root_trust: cr.root_trust,
                    certificates: cr
                        .certs
                        .iter()
                        .map(|c| CertFact {
                            subject: c.subject.clone(),
                            issuer: c.issuer.clone(),
                            not_before: c.not_before.clone(),
                            not_after: c.not_after.clone(),
                            ekus: c.extended_key_usage.clone(),
                            self_signed: c.self_signed,
                        })
                        .collect(),
                });
            }
        }
    }
    pr.decode_attempted = emu.is_some();
    screen_facts(&mut pr, p);
    pr
}

fn screen_facts(pr: &mut Profile, p: &Parsed) {
    let secs = &pr.sections;
    pr.sections_total = secs.len();
    pr.sections_on_disk = secs.iter().filter(|s| !s.no_bytes_on_disk).count();
    pr.sections_hot = hot_tally(secs).0;
    pr.hot_bytes = secs.iter().filter(|s| s.high_entropy && !s.no_bytes_on_disk).map(|s| s.raw_size as u64).sum();
    pr.reserved_sections = secs.iter().filter(|s| s.no_bytes_on_disk).count();
    pr.reserved_virtual_bytes = secs.iter().filter(|s| s.no_bytes_on_disk).map(|s| s.virtual_not_on_disk as u64).sum();
    pr.blank_named_sections = secs.iter().filter(|s| s.blank_name).count();
    pr.blank_named_bytes = secs.iter().filter(|s| s.blank_name).map(|s| s.raw_size as u64).sum();

    let entry = p.headers.entry_rva;
    match p.section_of_rva(entry) {
        Some(s) => {
            pr.entry_section = if s.name.trim().is_empty() { "<blank name>".to_string() } else { s.name.clone() };
            pr.entry_section_on_disk = s.raw_size > 0;
        }
        None => pr.entry_section = "no section".to_string(),
    }

    let method = "raw size vs virtual size, entropy per section, entry point vs section ranges";
    let mut f: Vec<Finding> = Vec::new();
    f.push(if !pr.structure_read {
        Finding {
            name: "Packing (structure)".into(),
            state: Presence::Unreadable,
            evidence: "the section table was not read, so nothing about the sections was measured".into(),
            method: method.into(),
        }
    } else if let Some(pk) = pr.packing.clone() {
        Finding { name: "Packing (structure)".into(), state: Presence::Present, evidence: pk, method: method.into() }
    } else {
        Finding {
            name: "Packing (structure)".into(),
            state: Presence::Absent,
            evidence: format!("none of the {} section(s) shows a reason for the code to be missing", pr.sections_total),
            method: method.into(),
        }
    });

    let guess_method = format!("{} import(s) and {} string(s) examined", pr.imports_examined, pr.strings_examined);
    match pr.type_guesses.first() {
        Some(g) => f.push(Finding {
            name: "Type guess".into(),
            state: Presence::Present,
            evidence: format!("{} [{} confidence]", g.label, g.confidence),
            method: guess_method.clone(),
        }),
        None => f.push(Finding {
            name: "Type guess".into(),
            state: Presence::Absent,
            evidence: "no guess cleared the evidence bar".into(),
            method: guess_method.clone(),
        }),
    }

    let (fam_state, fam_ev) = if pr.strings_examined == 0 {
        (Presence::Unreadable, "no strings were extracted, so the marker strings were not searched for".to_string())
    } else if pr.family_guesses.is_empty() {
        (Presence::Absent, "none of the marker strings is in this file".to_string())
    } else {
        (Presence::Present, pr.family_guesses.iter().map(|g| g.label.clone()).collect::<Vec<_>>().join("; "))
    };
    f.push(Finding {
        name: "Family markers".into(),
        state: fam_state,
        evidence: fam_ev,
        method: format!("marker table against {} string(s) examined", pr.strings_examined),
    });

    let fact = |f: &mut Vec<Finding>, name: &str, state: Presence, present: String, absent: &str, method: &str| {
        let evidence = match state {
            Presence::Present => present,
            Presence::Unreadable => "the directory entry is set and its data could not be read".to_string(),
            Presence::Absent => absent.to_string(),
        };
        f.push(Finding { name: name.into(), state, evidence, method: method.into() });
    };

    fact(&mut f, "Imports", if pr.imports.is_empty() { Presence::Absent } else { Presence::Present }, format!("{} DLL(s)", pr.imports.len()), "the import directory entry is zero", "import directory as-is");
    fact(&mut f, "Delay-load imports", pr.delay_imports.state, format!("{} DLL(s)", pr.delay_imports.dlls.len()), "the delay-load directory entry is zero", "delay-load import directory");
    fact(&mut f, "Resources", if pr.resources.is_empty() { Presence::Absent } else { Presence::Present }, format!("{} entr(ies)", pr.resources.len()), "the resource directory entry is zero", "resource directory walk");
    fact(&mut f, "Debug directory", pr.debug.state, format!("{} entr(ies)", pr.debug.entries), "the debug directory entry is zero", "debug data directory");
    fact(&mut f, "PDB path", pr.pdb.state, pr.pdb.path.clone().unwrap_or_else(|| "read, no path string in the CodeView entry".to_string()), "the debug directory entry is zero", "debug directory, CodeView entry");
    fact(&mut f, "TLS callbacks", pr.tls.state, format!("{} callback(s)", pr.tls.callbacks.len()), "the TLS directory entry is zero", "TLS data directory");
    fact(&mut f, "Exception directory", pr.exceptions.state, format!("{} entr(ies)", pr.exceptions.entries), "the exception directory entry is zero", "exception data directory");
    fact(&mut f, "Load configuration", pr.load_config.state, format!("declared size {} byte(s)", pr.load_config.declared_size), "the load config directory entry is zero", "load config data directory");
    fact(&mut f, "Base relocations", pr.relocations.state, format!("{} block(s), {} entr(ies)", pr.relocations.blocks, pr.relocations.entries), "the relocation directory entry is zero", "base relocation directory");
    fact(&mut f, "Rich header", pr.rich.state, format!("{} build tool entr(ies)", pr.rich.entries.len()), "no Rich header between the DOS stub and the PE header", "scan from the DOS header");
    fact(&mut f, "Overlay", if pr.overlay.is_some() { Presence::Present } else { Presence::Absent }, pr.overlay.as_ref().map(|o| format!("{} byte(s) at {:#x}", o.size, o.offset)).unwrap_or_default(), "no bytes after the last section", "file size vs last section end");
    let sign_state = if p.certs.is_empty() { Presence::Absent } else if pr.signing.is_some() { Presence::Present } else { Presence::Unreadable };
    fact(&mut f, "Signing", sign_state, pr.signing.as_ref().map(|s| format!("signer digest {}", s.signer_digest)).unwrap_or_default(), "no certificate table in the file", "certificate table, PKCS#7");
    pr.findings = f;

    let mut na: Vec<NotAttempted> = Vec::new();
    if !pr.decode_attempted {
        na.push(NotAttempted {
            what: "Decoding the program's own code".into(),
            why: "no decode pass was run on this file, so nothing here is reported as undecoded".into(),
        });
    }
    if pr.packing.is_some() {
        na.push(NotAttempted {
            what: "Disassembly of protected code".into(),
            why: format!("{} of {} section(s) hold bytes on disk, and the rest reserve space with nothing to read", pr.sections_on_disk, pr.sections_total),
        });
    }
    na.push(NotAttempted { what: "Running the file".into(), why: "static analysis only: the file is never executed".into() });
    na.push(NotAttempted {
        what: "A debugger on an isolated machine".into(),
        why: "outside what this tool does; the VM hand-off page packages the file and a checklist for you".into(),
    });
    if pr.strings_examined == 0 {
        na.push(NotAttempted { what: "The marker table".into(), why: "no strings were extracted, so the marker strings were not searched for".into() });
    }
    pr.not_attempted = na;
}

pub fn print_human(pr: &Profile) {
    println!("Behavior and family guess (HEURISTIC - static evidence, a lead not a verdict)\n");
    if let Some(pk) = &pr.packing {
        println!("Packing (structure): {pk}");
        if pr.structure_read {
            println!("  empty lines below are expected for a file in this state, not evidence that it is clean\n");
        } else {
            println!("  empty lines below were not measured: the section table could not be read, so their absence says nothing about the file\n");
        }
    }
    println!("Looks like:");
    for g in &pr.type_guesses {
        println!("  * {} [{} confidence]", g.label, g.confidence);
        for e in &g.evidence { println!("      - {e}"); }
    }
    println!("\nFamily / tool markers:");
    if pr.family_guesses.is_empty() {
        if pr.packing.is_some() && pr.structure_read {
            println!("  none found - the marker strings are not in this file either, and a file whose code is not in it cannot carry them: this is about what we could search, not about the family");
        } else {
            println!("  none found - {} marker strings searched as whole words against {} extracted string(s)", FAMILY_MARKERS.len(), pr.strings_examined);
        }
    }
    for g in &pr.family_guesses {
        println!("  * {} [{} confidence]", g.label, g.confidence);
        for e in &g.evidence { println!("      - {e}"); }
    }
    let empty = match (&pr.packing, pr.structure_read) {
        (Some(_), true) => "nothing found - expected here: the code that would produce it is not in this file in readable form",
        (Some(_), false) => "nothing found - not measured: the section table could not be read, so this line says nothing about the file",
        (None, _) => "nothing found",
    };
    let sect = |title: &str, v: &Vec<String>, method: &str| {
        println!("\n{title}:");
        if v.is_empty() {
            if pr.packing.is_some() { println!("  {empty}"); } else { println!("  nothing found{method}"); }
        }
        for s in v { println!("  - {s}"); }
    };
    let im = pr.imports_examined;
    let st = pr.strings_examined;
    sect("What it does", &pr.does, &format!(" - no behaviour class matched over {im} import(s) and {st} string(s)"));
    sect("How it encrypts", &pr.encryption, &format!(" - no crypto constant table and no crypto API among {im} import(s) and {st} string(s)"));
    sect("Where it writes", &pr.writes, &format!(" - no file-write API and no path string among {im} import(s) and {st} string(s)"));
    sect("Network", &pr.network, &format!(" - no network import and no URL among {im} import(s) and {st} string(s)"));
    sect("Persistence", &pr.persistence, &format!(" - no autorun path in {st} string(s) and no service API among {im} import(s)"));
    sect("Structure and integrity", &pr.structure, " - no structural line came out of the parsed headers");
}

pub fn to_markdown(pr: &Profile) -> String {
    let mut s = String::from("## Behavior and family guess (heuristic)\n\nStatic evidence only: a lead for the analyst, not a verdict.\n\n");
    if let Some(pk) = &pr.packing {
        let tail = if pr.structure_read {
            "Empty lines below are expected for a file in this state, not evidence that it is clean."
        } else {
            "Empty lines below were not measured: the section table could not be read, so their absence says nothing about the file."
        };
        s.push_str(&format!("**Packing (structure):** {pk}\n\n{tail}\n\n"));
    }
    s.push_str("**Looks like:**\n");
    for g in &pr.type_guesses {
        s.push_str(&format!("- {} ({} confidence): {}\n", g.label, g.confidence, g.evidence.join("; ")));
    }
    s.push_str("\n**Family / tool markers:**\n");
    if pr.family_guesses.is_empty() {
        if pr.packing.is_some() && pr.structure_read {
            s.push_str("- none found - the marker strings are not in this file either, and a file whose code is not in it cannot carry them: this is about what we could search, not about the family\n");
        } else {
            s.push_str(&format!("- none found - {} marker strings searched as whole words against {} extracted string(s)\n", FAMILY_MARKERS.len(), pr.strings_examined));
        }
    }
    for g in &pr.family_guesses {
        s.push_str(&format!("- {} ({} confidence): {}\n", g.label, g.confidence, g.evidence.join("; ")));
    }
    let im = pr.imports_examined;
    let st = pr.strings_examined;
    let rows: Vec<(&str, &Vec<String>, String)> = vec![
        ("What it does", &pr.does, format!(" - no behaviour class matched over {im} import(s) and {st} string(s)")),
        ("How it encrypts", &pr.encryption, format!(" - no crypto constant table and no crypto API among {im} import(s) and {st} string(s)")),
        ("Where it writes", &pr.writes, format!(" - no file-write API and no path string among {im} import(s) and {st} string(s)")),
        ("Network", &pr.network, format!(" - no network import and no URL among {im} import(s) and {st} string(s)")),
        ("Persistence", &pr.persistence, format!(" - no autorun path in {st} string(s) and no service API among {im} import(s)")),
        ("Structure and integrity", &pr.structure, " - no structural line came out of the parsed headers".to_string()),
    ];
    for (t, v, method) in rows {
        s.push_str(&format!("\n**{t}:**\n"));
        if v.is_empty() {
            let line: String = match (&pr.packing, pr.structure_read) {
                (Some(_), true) => "- nothing found - expected here: the code that would produce it is not in this file in readable form\n".to_string(),
                (Some(_), false) => "- nothing found - not measured: the section table could not be read, so this line says nothing about the file\n".to_string(),
                (None, _) => format!("- nothing found{method}\n"),
            };
            s.push_str(&line);
        }
        for x in v { s.push_str(&format!("- {x}\n")); }
    }
    s
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn vt_md(v: &crate::vt::VtReport) -> String {
    if !v.found {
        return format!("## VirusTotal (hash lookup)\n\nVirusTotal does not know this file (sha256 {}). Nothing was uploaded.\n", v.sha256);
    }
    let mut s = format!("## VirusTotal (hash lookup)\n\n**{}/{}** engines flag this file as malicious ({} suspicious). Looked up by sha256 only; the file was not uploaded.\n\n", v.malicious, v.total, v.suspicious);
    if !v.threat_label.is_empty() { s.push_str(&format!("- threat label: {}\n", v.threat_label)); }
    if !v.names.is_empty() { s.push_str(&format!("- names: {}\n", v.names.iter().take(6).cloned().collect::<Vec<_>>().join(", "))); }
    if !v.tags.is_empty() { s.push_str(&format!("- tags: {}\n", v.tags.join(", "))); }
    s.push_str(&format!("- first seen: {}, last seen: {}\n- community votes: {} harmless / {} malicious\n", v.first_seen, v.last_seen, v.votes_harmless, v.votes_malicious));
    for x in v.vendors.iter().filter(|x| x.category == "malicious").take(30) {
        s.push_str(&format!("- {}: {}\n", x.engine, x.result));
    }
    s.push_str(&format!("\n{}\n", v.gui_link));
    s
}

/// Sections added to every report: heuristic profile, ransomware variant (only when present),
/// and the VirusTotal hash lookup when the user asked for it. No API key is ever included.
pub fn append_markdown(md: &str, pr: &Profile, rr: &crate::ransom::RansomReport, vt: Option<&crate::vt::VtReport>) -> String {
    let mut s = md.to_string();
    s.push_str("\n");
    s.push_str(&to_markdown(pr));
    if rr.present { s.push('\n'); s.push_str(&crate::ransom::to_markdown(rr)); }
    if let Some(v) = vt { s.push('\n'); s.push_str(&vt_md(v)); }
    s
}

pub fn append_html(html: &str, pr: &Profile, rr: &crate::ransom::RansomReport, vt: Option<&crate::vt::VtReport>) -> String {
    let mut body = to_markdown(pr);
    if rr.present { body.push('\n'); body.push_str(&crate::ransom::to_markdown(rr)); }
    if let Some(v) = vt { body.push('\n'); body.push_str(&vt_md(v)); }
    let mut h = html.to_string();
    h.push_str(&format!("<h2>Behavior, family guess and lookups</h2><pre style=\"white-space:pre-wrap\">{}</pre>", esc(&body)));
    h
}

pub fn merge_json(json: &str, pr: &Profile, rr: &crate::ransom::RansomReport, vt: Option<&crate::vt::VtReport>) -> String {
    let mut j: serde_json::Value = serde_json::from_str(json).unwrap_or(serde_json::Value::Null);
    if j.is_null() { return json.to_string(); }
    j["profile"] = serde_json::to_value(pr).unwrap_or_default();
    j["ransomware_variant"] = serde_json::to_value(rr).unwrap_or_default();
    if let Some(v) = vt { j["virustotal"] = serde_json::to_value(v).unwrap_or_default(); }
    serde_json::to_string_pretty(&j).unwrap_or_else(|_| json.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_section_says_what_was_examined_and_how() {
        let pr = Profile { imports_examined: 5, strings_examined: 15, ..Default::default() };
        let md = to_markdown(&pr);
        assert!(md.contains("nothing found - no network import and no URL among 5 import(s) and 15 string(s)"), "{md}");
        assert!(md.contains("nothing found - no behaviour class matched over 5 import(s) and 15 string(s)"), "{md}");
    }

    #[test]
    fn a_packed_profile_says_why_the_empty_lines_are_empty() {
        let pr = Profile {
            packing: Some("section .vmp0 carries a protector's name".to_string()),
            structure_read: true,
            does: vec![],
            ..Default::default()
        };
        let md = to_markdown(&pr);
        assert!(md.contains("Packing (structure):** section .vmp0 carries a protector's name"), "{md}");
        assert!(md.contains("Empty lines below are expected"), "{md}");
        assert!(md.contains("nothing found - expected here"), "{md}");
    }

    #[test]
    fn a_structure_we_could_not_read_is_not_reported_as_an_empty_one() {
        let pr = Profile {
            packing: Some("no section was read, so the file's own structure was not measured".to_string()),
            structure_read: false,
            does: vec![],
            ..Default::default()
        };
        let md = to_markdown(&pr);
        assert!(md.contains("were not measured"), "{md}");
        assert!(!md.contains("expected here"), "{md}");
        assert!(md.contains("nothing found - not measured"), "{md}");
    }

    #[test]
    fn a_packed_file_says_the_family_marker_absence_is_about_our_search() {
        let pr = Profile {
            packing: Some("section .vmp0 carries a protector's name".to_string()),
            structure_read: true,
            ..Default::default()
        };
        let md = to_markdown(&pr);
        assert!(md.contains("about what we could search, not about the family"), "{md}");
        let clean = to_markdown(&Profile { packing: None, ..Default::default() });
        assert!(!clean.contains("about what we could search"), "{clean}");
    }

    #[test]
    fn a_clean_profile_still_says_plainly_that_nothing_was_found() {
        let pr = Profile { packing: None, does: vec![], ..Default::default() };
        let md = to_markdown(&pr);
        assert!(!md.contains("Packing (structure)"), "{md}");
        assert!(md.contains("- nothing found"), "{md}");
        assert!(!md.contains("expected here"), "{md}");
    }

    #[test]
    fn the_structure_section_reaches_the_markdown() {
        let pr = Profile {
            structure: vec![
                "entry point is 0".to_string(),
                "2 TLS callback(s) run before the entry point: 0x401000".to_string(),
            ],
            ..Default::default()
        };
        let md = to_markdown(&pr);
        assert!(md.contains("Structure and integrity"), "{md}");
        assert!(md.contains("entry point is 0"));
        assert!(md.contains("0x401000"));
    }

    #[test]
    fn sections_and_overlay_reach_the_json_and_the_prose() {
        let pr = Profile {
            sections: vec![SectionFact {
                name: ".rsrc".to_string(),
                raw_size: 2048,
                virtual_size: 1024,
                entropy: 7.9,
                high_entropy: true,
                disk_beyond_virtual: 1024,
                virtual_not_on_disk: 0,
                ..Default::default()
            }],
            overlay: Some(OverlayFact {
                offset: 0x1e000,
                size: 20480,
                entropy: 7.4,
                embedded: vec![OverlayEmbedded { offset: 0x1e000, kind: "PE executable (MZ)".to_string() }],
            }),
            structure: vec![
                "section .rsrc: 7.90 bits/byte over 2048 bytes on disk (virtual size 1024)".to_string(),
                "section .rsrc: 1024 bytes on disk beyond its virtual size".to_string(),
                "20480 bytes after the last section, starting at file offset 0x1e000 (entropy 7.40 bits/byte)".to_string(),
            ],
            ..Default::default()
        };
        let v = serde_json::to_value(&pr).expect("json");
        assert_eq!(v["sections"][0]["name"], ".rsrc");
        assert_eq!(v["sections"][0]["entropy"], 7.9);
        assert_eq!(v["sections"][0]["disk_beyond_virtual"], 1024);
        assert_eq!(v["overlay"]["size"], 20480);
        assert_eq!(v["overlay"]["embedded"][0]["kind"], "PE executable (MZ)");
        assert_eq!(v["overlay"]["embedded"][0]["offset"], 0x1e000);
        let md = to_markdown(&pr);
        assert!(md.contains("7.90 bits/byte"), "{md}");
        assert!(md.contains("0x1e000"));
    }

    #[test]
    fn the_pdb_path_and_the_rich_header_reach_the_prose() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe"))
            .expect("fixture");
        let p = crate::pe_info::parse(bytes).expect("parse");
        let pr = build(&p, &[], None);
        let text = pr.structure.join("\n");
        assert!(
            text.contains("PDB path: C:\\Users\\Vinay\\Projects\\simple_launcher\\dist\\t64.pdb"),
            "{text}"
        );
        assert!(text.contains("the PDB path names a user profile folder, a project folder"), "{text}");
        assert!(text.contains("Rich header starts at file offset 0x80 and holds 9 build tool entries"), "{text}");
        assert!(text.contains("Rich header checksum matches the stored key"), "{text}");
        assert!(
            text.contains("no delay-loaded imports: the delay-load import data directory entry is zero"),
            "{text}"
        );
        let v = serde_json::to_value(&pr).expect("json");
        assert_eq!(v["rich"]["state"], "present");
        assert_eq!(v["rich"]["checksum_match"], true);
        assert_eq!(v["pdb"]["state"], "present");
        assert_eq!(v["debug"]["state"], "present");
        assert_eq!(v["rich"]["entries"].as_array().map(|a| a.len()), Some(9));
        assert_eq!(v["pdb"]["path_names_a_local_folder"], true);
        assert_eq!(v["pdb"]["age"], 1);
    }

    #[test]
    fn an_overlay_with_an_embedded_file_says_so_in_a_sentence() {
        let pr = Profile {
            structure: vec![
                "20480 bytes after the last section, starting at file offset 0x1e000 (entropy 7.40 bits/byte)"
                    .to_string(),
                "the bytes after the last section carry 1 recognised file signature(s): PE executable (MZ) at file offset 0x1e000"
                    .to_string(),
            ],
            overlay: Some(OverlayFact {
                offset: 0x1e000,
                size: 20480,
                entropy: 7.4,
                embedded: vec![OverlayEmbedded { offset: 0x1e000, kind: "PE executable (MZ)".to_string() }],
            }),
            ..Default::default()
        };
        let md = to_markdown(&pr);
        assert!(md.contains("recognised file signature"), "{md}");
        let v = serde_json::to_value(&pr).expect("json");
        assert_eq!(v["overlay"]["embedded"][0]["offset"], 0x1e000);
    }

    #[test]
    fn ordinal_only_imports_are_counted_per_dll() {
        let mk = |dll: &str, name: &str, ordinal: u16| crate::pe_info::Import {
            dll: dll.to_string(),
            name: name.to_string(),
            ordinal,
            iat_rva: 0,
        };
        let imports = vec![
            mk("KERNEL32.dll", "CreateFileW", 0),
            mk("WS2_32.dll", "ordinal#23", 23),
            mk("WS2_32.dll", "ordinal#115", 115),
            mk("msvcrt.dll", "ordinal#42", 42),
            mk("msvcrt.dll", "printf", 0),
        ];
        let stats = crate::pe_info::import_stats(&imports, &[]);
        let ws = stats.iter().find(|s| s.dll == "WS2_32.dll").expect("ws2_32");
        assert_eq!((ws.by_name, ws.by_ordinal, ws.ordinal_only), (0, 2, true));
        let crt = stats.iter().find(|s| s.dll == "msvcrt.dll").expect("msvcrt");
        assert_eq!((crt.by_name, crt.by_ordinal, crt.ordinal_only), (1, 1, false));
        let k = stats.iter().find(|s| s.dll == "KERNEL32.dll").expect("kernel32");
        assert_eq!((k.by_name, k.by_ordinal, k.ordinal_only), (1, 0, false));
    }

    #[test]
    fn the_json_carries_resources_and_signing_as_fields() {
        let pr = Profile {
            resources: vec![ResourceFact {
                kind: "MANIFEST".to_string(),
                name: "1".to_string(),
                language: "en-US".to_string(),
                size: 2_097_152,
                size_limit: 1_048_576,
                flags: vec!["above the size mark for that resource type".to_string()],
            }],
            signing: Some(SigningFacts {
                signer_digest: "SHA-256".to_string(),
                signing_time: Some("2024-01-01 00:00:00 UTC".to_string()),
                chain: vec!["0: CN=Leaf valid 2024-01-01 .. 2025-01-01 [EKU: codeSigning]".to_string()],
                chain_complete: false,
                root_trust: "the chain does not end at a self-signed certificate here".to_string(),
                certificates: vec![CertFact {
                    subject: "CN=Leaf".to_string(),
                    issuer: "CN=Issuer".to_string(),
                    not_before: "2024-01-01 00:00:00 UTC".to_string(),
                    not_after: "2025-01-01 00:00:00 UTC".to_string(),
                    ekus: vec!["codeSigning".to_string()],
                    self_signed: false,
                }],
            }),
            ..Default::default()
        };
        let v = serde_json::to_value(&pr).expect("json");
        assert_eq!(v["resources"][0]["kind"], "MANIFEST");
        assert_eq!(v["resources"][0]["language"], "en-US");
        assert_eq!(v["resources"][0]["size"], 2_097_152);
        assert_eq!(v["resources"][0]["flags"][0], "above the size mark for that resource type");
        assert_eq!(v["resources"][0]["size_limit"], 1_048_576);
        assert_eq!(v["signing"]["root_trust"], "the chain does not end at a self-signed certificate here");
        assert_eq!(v["signing"]["certificates"][0]["ekus"][0], "codeSigning");
        assert_eq!(v["signing"]["signing_time"], "2024-01-01 00:00:00 UTC");
        let md = to_markdown(&Profile {
            structure: vec![
                "MANIFEST/1 is 2097152 bytes, above the 1048576-byte mark we treat as large for that resource type"
                    .to_string(),
            ],
            ..Default::default()
        });
        assert!(md.contains("above the 1048576-byte mark"));
        let html = append_html(
            "<html>",
            &Profile { structure: vec!["certificate 0: CN=Leaf [EKU: codeSigning]".to_string()], ..Default::default() },
            &crate::ransom::RansomReport { present: false, ..Default::default() },
            None,
        );
        assert!(html.contains("codeSigning"), "{html}");
    }

    #[test]
    fn an_empty_structure_says_nothing_found() {
        let pr = Profile::default();
        assert!(to_markdown(&pr).contains("nothing found"));
    }
}

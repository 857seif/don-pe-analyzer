//! Static reference of every CLI command, shown in the GUI "CLI" tab so users
//! can learn the commands and copy them with one click. `don <FILE> <name> <args>`.

pub struct CliCmd {
    pub name: &'static str,
    pub args: &'static str,
    pub desc: &'static str,
    pub cat: &'static str,
}

pub const CATEGORIES: &[&str] = &[
    "Basics",
    "Structure",
    "Code",
    "Detection",
    "Indicators & network",
    "Other formats",
    "Compare & hashes",
    "Dynamic",
];

pub const COMMANDS: &[CliCmd] = &[
    // Basics
    CliCmd { name: "info", args: "", desc: "Everything except disassembly/pseudo-C (default report)", cat: "Basics" },
    CliCmd { name: "triage", args: "", desc: "One-screen triage: type, verdict, top reasons, next commands. Any file type", cat: "Basics" },
    CliCmd { name: "case", args: "--out DIR [--single HTML] [--unpack]", desc: "Write a case folder (IOC json, STIX, YARA, summary). The sample is not copied", cat: "Basics" },
    CliCmd { name: "report", args: "--html F | --md F | --json-file F [--vm-artifacts DIR] [--vt]", desc: "Full self-contained report as HTML and/or Markdown", cat: "Basics" },
    CliCmd { name: "batch", args: "[--html-file F] [--baseline FILE]", desc: "Analyze every PE in a directory (pass the directory as the file), JSON summary + index", cat: "Basics" },
    CliCmd { name: "ai-summary", args: "[--set-key|--forget-key] [--provider NAME]", desc: "AI summary of the static report through your own provider. The key is stored locally", cat: "Basics" },
    // Structure
    CliCmd { name: "headers", args: "", desc: "File header, optional header, flags", cat: "Structure" },
    CliCmd { name: "sections", args: "", desc: "Sections with entropy and flags", cat: "Structure" },
    CliCmd { name: "imports", args: "", desc: "Imported functions grouped by DLL (includes delay-load)", cat: "Structure" },
    CliCmd { name: "exports", args: "", desc: "Exported functions", cat: "Structure" },
    CliCmd { name: "pdb", args: "", desc: "PDB path / GUID / age from the debug directory", cat: "Structure" },
    CliCmd { name: "resources", args: "", desc: "Resources: tree, version info, manifest", cat: "Structure" },
    CliCmd { name: "tls", args: "", desc: "TLS callbacks (code that runs BEFORE the entry point)", cat: "Structure" },
    CliCmd { name: "relocs", args: "", desc: "Base relocation table summary", cat: "Structure" },
    CliCmd { name: "cert", args: "", desc: "Authenticode certificates + signed-digest check", cat: "Structure" },
    CliCmd { name: "overlay", args: "", desc: "Data appended after the last section", cat: "Structure" },
    CliCmd { name: "loadconfig", args: "", desc: "Load Config directory: security cookie, SEH table, CFG flags", cat: "Structure" },
    CliCmd { name: "exceptions", args: "", desc: "Exception directory (.pdata RUNTIME_FUNCTION entries, x64)", cat: "Structure" },
    CliCmd { name: "timeline", args: "", desc: "Build timeline: compile stamp, Rich tools, certs, manifest, overlay", cat: "Structure" },
    CliCmd { name: "entropy", args: "", desc: "Where high-entropy (packed/encrypted) regions live. Any file type", cat: "Structure" },
    // Code
    CliCmd { name: "disasm", args: "[--func NAME|0xADDR] [--all]", desc: "Disassemble (default: entry point)", cat: "Code" },
    CliCmd { name: "functions", args: "[--with-apis] [--max N]", desc: "List functions found by recursive descent", cat: "Code" },
    CliCmd { name: "graph", args: "[--func NAME|0xADDR] [--dot]", desc: "Basic blocks and control-flow graph (text or Graphviz)", cat: "Code" },
    CliCmd { name: "pseudo", args: "[--func NAME|0xADDR] [--out FILE]", desc: "Simplified pseudo-C with structure recovery", cat: "Code" },
    CliCmd { name: "xrefs", args: "[--to ADDR] [--max N]", desc: "Cross-references (code + data)", cat: "Code" },
    CliCmd { name: "callgraph", args: "[--dot] [--max N]", desc: "Whole-file direct-call graph (text or Graphviz)", cat: "Code" },
    CliCmd { name: "switches", args: "", desc: "Jump-table / switch-table recovery", cat: "Code" },
    CliCmd { name: "deadcode", args: "", desc: "Executable bytes no discovered function covers", cat: "Code" },
    CliCmd { name: "emulate", args: "[--steps N] [--trace] [--dump VA:LEN] [--watch-addr VA]", desc: "Interpreted mini-VM + fake Windows API layer (never runs natively)", cat: "Code" },
    CliCmd { name: "anti-analysis", args: "[--steps N] [--list]", desc: "Run the file twice, answering anti-debug/anti-VM checks as an analysed process and as a clean machine, and compare the two runs: which checks fired, what each returned, where they diverge", cat: "Dynamic" },
    // Detection
    CliCmd { name: "packed", args: "", desc: "Packed/encrypted heuristics with reasons", cat: "Detection" },
    CliCmd { name: "packers", args: "", desc: "Packer/protector detection (UPX, Themida, VMProtect, ...)", cat: "Detection" },
    CliCmd { name: "unpack", args: "[--emu] [--steps N] [--output DIR]", desc: "Static unpacking for open formats (UPX decoded natively; upx -d fallback)", cat: "Detection" },
    CliCmd { name: "compiler", args: "", desc: "Which language / compiler built this file (with evidence)", cat: "Detection" },
    CliCmd { name: "behavior", args: "", desc: "Behavior patterns: injection, persistence, anti-debug, keylogging", cat: "Detection" },
    CliCmd { name: "profile", args: "[--emulate]", desc: "Heuristic behavior and family guess: what it does, how it encrypts, where it writes", cat: "Detection" },
    CliCmd { name: "why", args: "", desc: "Explain every number behind the verdicts (false-positive review)", cat: "Detection" },
    CliCmd { name: "known-good", args: "[--add|--remove|--list] [--note T] [--ignore-rule NAME] [--unignore-rule NAME]", desc: "Mark this file known-good or ignore a noisy rule; findings stay visible", cat: "Detection" },
    CliCmd { name: "ransom", args: "", desc: "Ransomware variant report: extension, note, crypto scheme, sabotage, payment (heuristic)", cat: "Detection" },
    CliCmd { name: "vt", args: "[--relations] [--upload --yes] [--set-key|--forget-key]", desc: "VirusTotal lookup by hash (default), explicit upload with --yes, API key kept locally", cat: "Detection" },
    CliCmd { name: "anomalies", args: "", desc: "Structural oddities (WX sections, odd entry point, ...)", cat: "Detection" },
    CliCmd { name: "apis", args: "", desc: "Interesting API imports grouped by capability", cat: "Detection" },
    CliCmd { name: "crypto", args: "", desc: "Crypto identification: constant tables, base64, crypto API imports", cat: "Detection" },
    CliCmd { name: "rules", args: "[RULES_FILE] [--dir DIR] [--list] [--yara]", desc: "YARA-style matching, own engine. Any file type", cat: "Detection" },
    CliCmd { name: "capa", args: "[--rules DIR] [--list]", desc: "Match capa rule files against the file. Static only, no code runs", cat: "Detection" },
    CliCmd { name: "diedb", args: "[--stats]", desc: "Bundled DIE signature database: packers, protectors, compilers, linkers", cat: "Detection" },
    CliCmd { name: "yara", args: "", desc: "Generate a YARA rule from the file's static strings. Any file type", cat: "Detection" },
    CliCmd { name: "yara-export", args: "", desc: "Starter YARA rule from IOCs and hashes. Any file type", cat: "Detection" },
    CliCmd { name: "classify", args: "", desc: "String classification: registry keys, paths, mutexes, emails, ...", cat: "Detection" },
    CliCmd { name: "xstrings", args: "", desc: "Single-byte-XOR encrypted string discovery. Any file type", cat: "Detection" },
    CliCmd { name: "mitre", args: "", desc: "MITRE ATT&CK techniques suggested by imports + capability score", cat: "Detection" },
    // Indicators & network
    CliCmd { name: "strings", args: "[--min-len N]", desc: "Extract strings (ASCII + UTF-16LE). Any file type", cat: "Indicators & network" },
    CliCmd { name: "net", args: "", desc: "Network imports + URLs / IPs / domains in strings. Any file type", cat: "Indicators & network" },
    CliCmd { name: "ioc", args: "[--stix]", desc: "IOC export as JSON or a STIX 2.1 bundle. Any file type", cat: "Indicators & network" },
    CliCmd { name: "config-extract", args: "", desc: "CAPE-style static config/indicator extraction (C2, mutexes, persistence)", cat: "Indicators & network" },
    CliCmd { name: "live", args: "", desc: "LIVE: network connections of running processes (your machine, not the file)", cat: "Indicators & network" },
    // Other formats
    CliCmd { name: "archive", args: "", desc: "Scan every file inside a ZIP archive in memory (nothing executed)", cat: "Other formats" },
    CliCmd { name: "asar", args: "[--extract DIR]", desc: "Electron asar archive: list the files, or extract with --extract DIR", cat: "Other formats" },
    CliCmd { name: "decode", args: "[--out DIR]", desc: "Decode an unknown payload: compression, base64/hex, XOR, RC4, AES, ChaCha, TEA, layer after layer", cat: "Other formats" },
    CliCmd { name: "decompile", args: "[--raw]", desc: "Java bytecode to pseudo-source (class or jar)", cat: "Other formats" },
    CliCmd { name: "py", args: "[--raw]", desc: "Python: PyInstaller listing + .pyc bytecode to pseudo-source", cat: "Other formats" },
    CliCmd { name: "elf", args: "", desc: "ELF: dependencies, RPATH hijack checks, symbols, section entropy", cat: "Other formats" },
    CliCmd { name: "deobf", args: "", desc: "Script: peel obfuscation layer by layer, print each layer", cat: "Other formats" },
    CliCmd { name: "il", args: "[--raw]", desc: ".NET: CIL method bodies as instruction list or pseudo-C#", cat: "Other formats" },
    CliCmd { name: "dotnet", args: "", desc: ".NET metadata overview: streams, names, string literals", cat: "Other formats" },
    CliCmd { name: "carve", args: "[--out DIR]", desc: "Find embedded PE/archive/document payloads. Any file type", cat: "Other formats" },
    // Compare & hashes
    CliCmd { name: "diff", args: "<other.exe>", desc: "Diff against another PE (imports/exports/sections/IOCs/toolchain)", cat: "Compare & hashes" },
    CliCmd { name: "similar", args: "<other file>", desc: "Fuzzy-hash similarity 0-100. Any file type", cat: "Compare & hashes" },
    CliCmd { name: "hashes", args: "", desc: "MD5, SHA-256 and imphash. Any file type", cat: "Compare & hashes" },
    // Dynamic
    CliCmd { name: "dynamic", args: "--yes [--server URL] [--token T] [--task ID] [--shots DIR]", desc: "Run on YOUR OWN CAPE server (upload, poll, fetch report). Never runs it locally", cat: "Dynamic" },
    CliCmd { name: "vm-handoff", args: "--i-have-an-isolated-offline-vm [--out DIR]", desc: "Package the file for YOUR OWN isolated offline VM (checklist + sha256 manifest). Don never touches a VM", cat: "Dynamic" },
    CliCmd { name: "vm-correlate", args: "--artifacts DIR", desc: "Correlate VM-run artifacts (ProcMon CSV / Regshot / dropped files) with the static analysis. Read-only", cat: "Dynamic" },
];

#[cfg(test)]
mod tests {
    use super::*;

    // The commands themselves are declared in the binary crate (src/main.rs), which a
    // library test cannot import, so the table is checked against that file's text.
    const MAIN_RS: &str = include_str!("main.rs");

    fn enum_body() -> &'static str {
        let start = MAIN_RS.find("enum Cmd {").expect("enum Cmd in src/main.rs");
        let rest = &MAIN_RS[start..];
        let end = rest.find("\n}").expect("end of enum Cmd in src/main.rs");
        &rest[..end]
    }

    fn kebab(name: &str) -> String {
        let mut out = String::new();
        for (i, ch) in name.chars().enumerate() {
            if ch.is_ascii_uppercase() {
                if i > 0 {
                    out.push('-');
                }
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn declared_commands() -> Vec<String> {
        let mut names = Vec::new();
        for line in enum_body().lines() {
            if !line.starts_with("    ") || line.starts_with("     ") {
                continue;
            }
            let trimmed = line.trim_start();
            let ident: String = trimmed.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
            if ident.is_empty() || !ident.starts_with(|c: char| c.is_ascii_uppercase()) {
                continue;
            }
            names.push(kebab(&ident));
        }
        names
    }

    fn declared_flags() -> Vec<String> {
        let mut flags = Vec::new();
        let mut lines = MAIN_RS.lines();
        while let Some(line) = lines.next() {
            if !line.contains("#[arg(long") {
                continue;
            }
            if let Some(at) = line.find("long = \"") {
                let rest = &line[at + 8..];
                if let Some(end) = rest.find('"') {
                    flags.push(rest[..end].to_string());
                }
                continue;
            }
            if let Some(close) = line.find(']') {
                let field = line[close + 1..].trim();
                if !field.is_empty() {
                    let name: String = field.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if !name.is_empty() {
                        flags.push(name.replace('_', "-"));
                    }
                    continue;
                }
            }
            for next in lines.by_ref() {
                let field = next.trim();
                if field.is_empty() || field.starts_with("#[") || field.starts_with("///") {
                    continue;
                }
                let name: String = field.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                if !name.is_empty() {
                    flags.push(name.replace('_', "-"));
                }
                break;
            }
        }
        flags
    }

    #[test]
    fn table_is_sane() {
        assert!(COMMANDS.len() >= 55, "expected all CLI commands, got {}", COMMANDS.len());
        let mut seen = std::collections::HashSet::new();
        for c in COMMANDS {
            assert!(!c.name.is_empty() && !c.desc.is_empty(), "empty field in {:?}", c.name);
            assert!(seen.insert(c.name), "duplicate command {}", c.name);
            assert!(CATEGORIES.contains(&c.cat), "unknown category {}", c.cat);
        }
        for must in ["info", "triage", "rules", "dynamic", "emulate", "carve"] {
            assert!(seen.contains(must), "missing {must}");
        }
        for cat in CATEGORIES {
            assert!(COMMANDS.iter().any(|c| c.cat == *cat), "empty category {cat}");
        }
    }

    #[test]
    fn every_command_the_cli_has_is_in_the_table() {
        let mut missing = Vec::new();
        for name in declared_commands() {
            if !COMMANDS.iter().any(|c| c.name == name) {
                missing.push(name);
            }
        }
        assert!(missing.is_empty(), "the CLI has these commands and the CLI tab does not show them: {missing:?}");
    }

    #[test]
    fn every_row_names_a_real_command() {
        let real = declared_commands();
        let mut fake = Vec::new();
        for c in COMMANDS {
            if !real.iter().any(|r| r == c.name) {
                fake.push(c.name);
            }
        }
        assert!(fake.is_empty(), "the CLI tab offers commands the CLI does not accept: {fake:?}");
    }

    #[test]
    fn every_flag_in_the_table_exists() {
        let real = declared_flags();
        let mut fake = Vec::new();
        for c in COMMANDS {
            let mut rest = c.args;
            while let Some(at) = rest.find("--") {
                let tail = &rest[at + 2..];
                let flag: String = tail.chars().take_while(|ch| ch.is_ascii_lowercase() || *ch == '-').collect();
                rest = &tail[flag.len()..];
                if flag.is_empty() {
                    continue;
                }
                if !real.iter().any(|f| f == &flag) {
                    fake.push(format!("{} --{}", c.name, flag));
                }
            }
        }
        assert!(fake.is_empty(), "the CLI tab shows flags the CLI does not have: {fake:?}");
    }
}

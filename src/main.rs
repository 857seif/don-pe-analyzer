#![cfg_attr(all(windows, not(debug_assertions), feature = "gui"), windows_subsystem = "windows")]
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use don::{memtrace, vmcorr, vmhandoff, authenticode, carve, anomaly, behavior, crypto, deobf, die, emu, entropy, fuzzy, keyscan, ordinals, stackstr, stub, unpack, apis, classify, compiler, deadcode, diff, disasm, hashes, mitre, netscan, packers, pe_info, pseudo, report, rules, strings, switch, sys, verdict, xrefs, xstrings};
use serde_json::json;

#[derive(Parser)]
#[command(name = "don", version = env!("CARGO_PKG_VERSION"), about = "Static PE analyzer. Never executes the file.")]
struct Cli {
    /// Path to the PE file (.exe / .dll / .sys)
    file: String,
    /// Print JSON instead of text
    #[arg(long, global = true)]
    json: bool,
    /// Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE
    /// server (configured in the Settings tab / don.conf) and need --yes to confirm the upload.
    /// Applies to `report` and `dynamic`. Don itself never runs the file.
    #[arg(long, global = true, value_parser = ["static", "dynamic", "both"])]
    mode: Option<String>,
    /// Confirm that the sample may be uploaded to the configured CAPE server
    #[arg(long, global = true)]
    yes: bool,
    /// With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
    #[arg(long, global = true)]
    csv: bool,
    /// With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
    #[arg(long, short = 'r', global = true)]
    recursive: bool,
    /// With `triage`: add a plain-language "meaning" line under each known reason
    #[arg(long, global = true)]
    explain: bool,
    /// With a folder and `triage`: only show files whose score is at least N
    #[arg(long, global = true)]
    min_score: Option<u32>,
    /// With `triage`: print the result as a Markdown report (single file or folder)
    #[arg(long, global = true)]
    markdown: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Everything except disassembly/pseudo-C (default)
    Info,
    /// Scan a whole ZIP archive: every file inside extracted in memory and statically scanned (nothing executed)
    Archive,
    /// Electron asar archive: list files, or extract with --extract DIR (static, nothing executed)
    Asar {
        /// Extract every file to this directory
        #[arg(long)]
        extract: Option<String>,
    },
    /// File header, optional header, flags
    Headers,
    /// Sections with entropy and flags
    Sections,
    /// Imported functions grouped by DLL (includes delay-load imports)
    Imports,
    /// Exported functions
    Exports,
    /// PDB path / GUID / age from the debug directory
    Pdb,
    /// Resources: tree, version info, manifest
    Resources,
    /// TLS callbacks (code that runs BEFORE the entry point)
    Tls,
    /// Base relocation table summary
    Relocs,
    /// Authenticode certificates + signed-digest check (chain/RSA signature/timestamp NOT verified)
    Cert,
    /// Run the file on YOUR OWN CAPE server (upload, poll, fetch report). Needs --yes. Never runs it locally
    Dynamic {
        /// server URL (default: cape_url from the config file)
        #[arg(long)]
        server: Option<String>,
        /// API token (default: DON_CAPE_TOKEN env var or cape_token from the config file)
        #[arg(long)]
        token: Option<String>,
        /// analysis VM name (optional)
        #[arg(long)]
        machine: Option<String>,
        /// give up after this many seconds
        #[arg(long, default_value_t = 1800)]
        max_wait: u64,
        /// collect an ALREADY-SUBMITTED task id instead of uploading again (no upload, no --yes needed)
        #[arg(long)]
        task: Option<u64>,
        /// save the guest VM's screenshots (PNG) into this folder
        #[arg(long)]
        shots: Option<String>,
        /// only test the connection and the token (nothing is uploaded, no --yes needed)
        #[arg(long)]
        test: bool,
        /// look for a CAPEv2 on this machine and on the local network, on --port (nothing is uploaded)
        #[arg(long)]
        discover: bool,
        /// port used by --discover
        #[arg(long, default_value_t = 8000)]
        port: u16,
        /// write the summarized dynamic result as JSON to this file
        #[arg(long)]
        json_file: Option<String>,
    },
    /// IOC export: JSON (default) or --stix for a STIX 2.1 bundle. Works on PE, Java, script and unknown files
    Ioc { #[arg(long)] stix: bool },
    /// Generate a YARA rule from the file's static strings (review before use)
    Yara,
    /// One-screen triage: type, verdict, top reasons, next commands. Works on any file type
    Triage,
    /// Write a case folder (IOC json, STIX, YARA, summary, recovered source/layers). The sample is not copied
    Case {
        #[arg(long)]
        out: String,
        /// write one self-contained HTML report to this file instead of a folder of files
        #[arg(long)]
        single: Option<String>,
        /// also unpack in the interpreter and include what it recovered
        #[arg(long)]
        unpack: bool,
    },
    /// .NET: CIL method bodies as instruction list (--raw) or approximate pseudo-C#. Static only
    Il { #[arg(long)] raw: bool },
    /// Script: peel obfuscation layer by layer and print the readable text of each layer (static, nothing runs)
    Deobf,
    /// Python: PyInstaller archive listing + .pyc/marshal bytecode to pseudo-source. Static only. --raw for the opcode listing
    Py { #[arg(long)] raw: bool },
    /// ELF: dependencies, RPATH checks, symbols, section entropy
    Elf,
    /// Java bytecode to pseudo-source (class or jar). Static only. --raw for the instruction listing
    Decompile { #[arg(long)] raw: bool },
    /// CAPE-style static config/indicator extraction (C2-like endpoints, mutexes, persistence, commands, base64 payloads). Pattern based, nothing executed
    ConfigExtract,
    /// .NET metadata overview: streams, identifier names, hard-coded string literals (no IL decompile)
    Dotnet,
    /// Find embedded PE/archive/document payloads (and single-byte-XOR PEs); optional --out DIR writes them as .bin files
    Carve {
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Data appended after the last section (overlay), if any
    Overlay,
    /// Where high-entropy (packed/encrypted) regions actually live
    Entropy,
    /// Build timeline: compile stamp, Rich tools, certs, manifest, overlay
    Timeline,
    /// Emit a starter YARA rule from this file's IOCs and hashes. Works on PE (richer rule) and any other file (strings/hashes rule)
    YaraExport,
    /// Fuzzy-hash similarity (ssdeep-style) between the file and another file
    Similar {
        /// The other file to compare against
        other: String,
    },
    /// MD5, SHA-256 and imphash
    Hashes,
    /// Which language / compiler built this file (with evidence)
    Compiler,
    /// Interesting API imports grouped by capability (injection, anti-debug, crypto...)
    Apis,
    /// Packed/encrypted heuristics with reasons
    Packed,
    /// Extract strings (ASCII + UTF-16LE)
    Strings {
        #[arg(long, default_value_t = 6)]
        min_len: usize,
    },
    /// Static network analysis: network imports + URLs / IPs / domains in strings
    Net,
    /// LIVE: network connections of running processes (does not run the file)
    Live,
    /// Disassemble (default: entry point). --func accepts a name or hex address
    Disasm {
        #[arg(long)]
        func: Option<String>,
        /// Disassemble every discovered function
        #[arg(long)]
        all: bool,
    },
    /// List functions found by recursive descent (--with-apis: only those referencing an interesting API)
    Functions {
        #[arg(long, default_value_t = 500)]
        max: usize,
        #[arg(long)]
        with_apis: bool,
    },
    /// Basic blocks and control-flow graph (text, or Graphviz with --dot)
    Graph {
        #[arg(long)]
        func: Option<String>,
        #[arg(long)]
        dot: bool,
    },
    /// Simplified pseudo-C with structure recovery (if/while, stack vars, call args)
    Pseudo {
        #[arg(long)]
        func: Option<String>,
        #[arg(long)]
        all: bool,
        /// export EVERY function as pseudo-C into this folder (one .c per function + all_functions.c + index.txt)
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Packer/protector detection (UPX, Themida, VMProtect, Enigma, ASPack, ... + heuristics)
    Packers,
    /// Static unpacking for open/documented formats (UPX decoded natively in Rust; official `upx -d` as fallback).
    /// Commercial protectors (Themida, VMProtect, Denuvo, HWID licensing) are not unpacked.
    Unpack {
        /// Output path (default: <file>.unpacked)
        #[arg(long)]
        output: Option<String>,
        /// Initial instruction budget for `--emu` (default 20000000). While the stub is
        /// still writing memory the emulator may raise it, up to 5x and never above
        /// 100,000,000; the report always states the budget it actually ran.
        #[arg(long)]
        steps: Option<u64>,
        /// Generic sandbox unpacking: run the stub in the CPU interpreter, take the
        /// original entry point from the first executed byte the stub wrote, dump the
        /// live image, rebuild a PE from it (with a real import directory) and re-read
        /// that file statically. 32-bit and 64-bit PEs; nothing is ever run on your computer
        #[arg(long)]
        emu: bool,
    },
    /// Crypto algorithm identification: constant tables (AES, SHA-256, MD5, ChaCha...), base64, crypto API imports
    Crypto,
    /// Behavior patterns: injection chains, persistence, anti-debug / anti-VM, keylogging (capability, not proof)
    Behavior,
    /// Heuristic behavior and family guess: what the file does, how it encrypts, where it writes, which family markers it carries. --emulate adds the fake-environment trace
    Profile {
        #[arg(long)]
        emulate: bool,
    },
    /// VirusTotal: hash lookup (sends only the sha256). --relations adds contacted domains/IPs/dropped files. --upload sends the FILE (needs --yes). --set-key reads the API key from stdin; --forget-key deletes it
    Vt {
        #[arg(long)]
        relations: bool,
        #[arg(long)]
        upload: bool,
        #[arg(long)]
        set_key: bool,
        #[arg(long)]
        forget_key: bool,
    },
    /// AI summary of the static analysis: sends the report text to YOUR chosen LLM provider (OpenRouter / OpenAI-compatible / Anthropic / Gemini). Key stored locally only; the configured model is used exactly as written, never a paid fallback
    AiSummary {
        /// openrouter | openai | anthropic | gemini
        #[arg(long)]
        provider: String,
        /// exact model id, e.g. nvidia/nemotron-3-ultra-550b-a55b:free - used verbatim
        #[arg(long)]
        model: String,
        /// endpoint URL (only needed for an OpenAI-compatible provider)
        #[arg(long)]
        base: Option<String>,
        /// read the API key from stdin and store it locally for this provider
        #[arg(long)]
        set_key: bool,
        /// delete this provider's locally stored key
        #[arg(long)]
        forget_key: bool,
    },
    /// Ransomware variant report: extension, note, crypto scheme, recovery sabotage, targets, payment - each with evidence
    Ransom,
    /// Explain every number behind the verdicts (rules, API score, packing, type guess) so a false positive can be judged
    Why,
    /// Known-good list for false positives: --add/--remove this exact file (sha256), --ignore-rule/--unignore-rule NAME, --list. Findings stay visible
    KnownGood {
        #[arg(long)]
        add: bool,
        #[arg(long)]
        remove: bool,
        #[arg(long)]
        list: bool,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        ignore_rule: Option<String>,
        #[arg(long)]
        unignore_rule: Option<String>,
        /// Save the whole list to this file (backup / move to another machine)
        #[arg(long)]
        export_list: Option<String>,
        /// Merge entries from a list file made by --export-list (existing entries win)
        #[arg(long)]
        import_list: Option<String>,
    },
    /// Detect It Easy database: runs the bundled DIE PE scripts (packers, protectors, compilers, linkers, installers) in an embedded JS engine. Nothing from the file is executed. --stats prints script coverage
    Diedb {
        #[arg(long)]
        stats: bool,
    },
    /// PE anomalies: structural oddities (WX sections, odd entry point, high-entropy overlay, ...)
    Anomalies,
    /// Cross-references (code + data). --to <addr> filters to one target
    Xrefs {
        #[arg(long)]
        to: Option<String>,
        /// Show what one instruction or one function references
        #[arg(long)]
        from: Option<String>,
        #[arg(long, default_value_t = 500)]
        max: usize,
    },
    /// Whole-file direct-call graph (text summary, or Graphviz with --dot)
    Callgraph {
        #[arg(long)]
        dot: bool,
        #[arg(long, default_value_t = 500)]
        max: usize,
    },
    /// MITRE ATT&CK techniques suggested by the imports + capability score
    Mitre,
    /// String classification: registry keys, paths, mutexes, user-agents, emails, crypto addresses, base64/hex blobs
    Classify,
    /// Load Config directory: security cookie, SEH table, Control Flow Guard flags
    Loadconfig,
    /// Exception directory (.pdata RUNTIME_FUNCTION entries, x64)
    Exceptions,
    /// Full self-contained report: --html out.html and/or --md out.md
    Report {
        #[arg(long)]
        html: Option<String>,
        #[arg(long)]
        md: Option<String>,
        /// compact machine-readable JSON report
        #[arg(long = "json-file")]
        json_file: Option<String>,
        /// also correlate artifacts exported from YOUR isolated VM run and fold them into the report + verdict
        #[arg(long = "vm-artifacts")]
        vm_artifacts: Option<String>,
        /// also add a VirusTotal hash lookup (sends only the sha256; needs your saved API key)
        #[arg(long)]
        vt: bool,
    },
    /// Jump-table / switch-table recovery (tables of code pointers found via rip-relative reads)
    Switches,
    /// Executable bytes no discovered function covers (dead code / indirect-only code)
    Deadcode,
    /// Correlate VM-run artifacts (ProcMon CSV / Regshot / dropped files) with the static analysis. Read-only
    VmCorrelate {
        /// folder with artifacts exported from YOUR isolated VM run
        #[arg(long)]
        artifacts: String,
    },
    /// Package the file for YOUR OWN isolated offline VM (checklist + sha256 manifest). Don never touches a VM
    VmHandoff {
        /// required every time: confirms the VM is isolated and its network is OFF
        #[arg(long)]
        i_have_an_isolated_offline_vm: bool,
        /// folder to write the hand-off package into (default: next to the file)
        #[arg(long)]
        out: Option<String>,
    },
    /// Emulate the file in don's own user-mode "mini VM": interpreted x86-64
    /// (never runs natively) + fake Windows API layer (fake files/registry/network).
    /// Step-limited. Coverage is a documented subset; unsupported instructions stop the run.
    Emulate {
        /// max instructions to execute
        #[arg(long, default_value_t = 1_000_000)]
        steps: u64,
        /// print the last 256 instructions before the stop, with disassembly and
        /// registers, to stderr
        #[arg(long)]
        trace: bool,
        /// print the last executions of one address instead of the last steps
        #[arg(long, value_name = "VA")]
        trace_at: Option<String>,
        /// with --trace, also print one line per string-copy instruction
        #[arg(long)]
        trace_copy: bool,
        /// disassemble COUNT instructions at VA in the live image when the run stops
        #[arg(long, value_name = "VA:COUNT")]
        asm: Option<String>,
        /// dump LEN bytes at VA from the live image when the run stops
        #[arg(long, value_name = "VA:LEN")]
        dump: Option<String>,
        /// report every write and read of one address, with the step and the rip
        #[arg(long, value_name = "VA")]
        watch_addr: Option<String>,
        /// report every change of one register, with the step and the rip
        #[arg(long, value_name = "NAME")]
        watch_reg: Option<String>,
        /// stop the run after N writes to the address given to --watch-addr, so
        /// the provenance ring still holds the write when the run ends
        #[arg(long, value_name = "N")]
        watch_stop: Option<u64>,
        /// how many writes the provenance ring keeps while watching an address
        /// (default 8192). Raise it when a copy chain is longer than the ring:
        /// the report says when the ring dropped history.
        #[arg(long, value_name = "N")]
        prov_depth: Option<usize>,
        /// answer anti-debug and anti-VM checks as a clean machine (on, the
        /// default) or as an analysed process (off), so a sample that detects
        /// analysis still runs. `anti-analysis` runs both and compares them.
        #[arg(long, value_name = "on|off", default_value = "on", value_parser = ["on", "off"])]
        anti_analysis: String,
    },
    /// Run the file twice - once answering anti-debug and anti-VM checks as an
    /// analysed process, once as a clean machine - and compare them: which
    /// checks fired, what each run returned, and where the runs diverge. Same
    /// emulator, same steps, nothing executed natively
    AntiAnalysis {
        /// max instructions each run may execute
        #[arg(long, default_value_t = 1_000_000)]
        steps: u64,
        /// print the patch table and exit without running the file
        #[arg(long)]
        list: bool,
    },
    /// Try to decode an unknown payload automatically: compression (zlib, gzip,
    /// raw deflate, LZMA), base64/hex, single-byte and repeating-key XOR (including
    /// a repeating key under a single-byte one), RC4, AES-128/192/256 in ECB, CBC
    /// and CTR, ChaCha20 and TEA/XTEA/XXTEA - layer after layer - and report the
    /// method, the key and what came out. Bounded in time and depth. Nothing is
    /// executed
    Decode {
        /// write the recovered blob here (default: not written)
        #[arg(long)]
        out: Option<String>,
    },
    /// Match Mandiant capa rules (YAML) against the file. Static only: no code runs
    Capa {
        /// folder of capa rule files (.yml, searched recursively); defaults to rules/capa
        #[arg(long)]
        rules: Option<String>,
        /// list the rules that would run, then exit
        #[arg(long)]
        list: bool,
    },
    /// Match YARA rules: a rule file, a folder of rule files, or the bundled set.
    /// Add --yara to compile them with yara-x (the real YARA language) instead of
    /// the built-in subset matcher
    Rules {
        /// path to a rules file (.yar/.rules); omit to use the bundled set
        rules_file: Option<String>,
        /// just list the rules in the set that would run
        #[arg(long)]
        list: bool,
        /// folder of rule files (.yar/.yara, searched recursively) to compile and run
        #[arg(long)]
        dir: Option<String>,
        /// use the full YARA engine (yara-x) instead of the built-in subset engine
        #[arg(long)]
        yara: bool,
    },
    /// Diff against another PE file (imports/exports/sections/IOCs/toolchain/verdict)
    Diff {
        other: String,
    },
    /// Single-byte-XOR encrypted string discovery (tries all 255 keys)
    Xstrings,
    /// Batch: analyze every PE in a directory (pass the directory as <file>), one JSON summary per file + index
    Batch {
        /// also write an HTML table report here
        #[arg(long)]
        html_file: Option<std::path::PathBuf>,
        /// earlier batch output (JSON lines saved from stdout); marks files as new / changed / unchanged by SHA-256 and lists removed ones
        #[arg(long)]
        baseline: Option<std::path::PathBuf>,
    },
}

fn print_watch(r: &emu::EmuReport, want: u64) {
    println!("\nwatch {want:#x}: {} write(s) landed on it over the whole run", r.watch_count);
    for (step, rip, va, v, len) in &r.watch_hits {
        println!("  step {step} {rip:#x} wrote {v:#x} at {va:#x} ({len} byte(s))");
    }
    if !r.prov_chain.is_empty() {
        println!("  where the value came from, newest first:");
        for (step, rip, addr, value, src, _) in &r.prov_chain {
            println!("  step {step} {rip:#x} wrote {value:#x} at {addr:#x} from {src:#x}");
        }
        if let Some(rip) = r.prov_origin {
            println!("  the value was produced by the instruction at {rip:#x}");
            println!("  the chain ends on {}", r.prov_end);
        } else if r.prov_truncated {
            println!(
                "  the chain stops here because the ring dropped {} earlier write(s), not because the value had no producer: rerun with --prov-depth {}",
                r.prov_dropped,
                r.prov_dropped.saturating_add(r.prov_chain.len() as u64).max(65536)
            );
        }
    }
    if !r.watch_reads.is_empty() {
        println!("  reads of {want:#x}:");
        for (step, rip, va) in &r.watch_reads {
            println!("  step {step} {rip:#x} read {va:#x}");
        }
    }
}

fn print_reg_watch(r: &emu::EmuReport, i: usize) {
    let name = emu::REG_NAMES.get(i).copied().unwrap_or("?");
    println!("\nwatch {name}: {} change(s) kept, most recent last", r.reg_watch.len());
    for (step, rip, before, after) in &r.reg_watch {
        println!("  step {step} {rip:#x} {name} {before:#x} -> {after:#x}");
    }
}

fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim_start_matches("0x").trim_start_matches("sub_");
    u64::from_str_radix(t, 16).ok()
}

fn parse_span(spec: &str, flag: &str) -> Result<(u64, usize)> {
    let (a, b) = spec
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("{flag} needs VA:COUNT, got {spec}"))?;
    let va = parse_addr(a).ok_or_else(|| anyhow::anyhow!("{flag} needs a hex address, got {a}"))?;
    let n: usize = b
        .trim()
        .parse()
        .or_else(|_| usize::from_str_radix(b.trim().trim_start_matches("0x"), 16))
        .map_err(|_| anyhow::anyhow!("{flag} needs a decimal or hex count, got {b}"))?;
    Ok((va, n))
}

fn pick(d: &disasm::Disassembler, funcs: &[disasm::Function], sel: &Option<String>) -> Result<disasm::Function> {
    let want = match sel {
        None => d.base + d.p.headers.entry_rva as u64,
        Some(s) => {
            if let Some((a, _)) = d.names.iter().find(|(_, n)| n.as_str() == s) {
                *a
            } else {
                let a = parse_addr(s).with_context(|| format!("unknown function '{s}'"))?;
                // allow RVA or VA
                if a < d.base { a + d.base } else { a }
            }
        }
    };
    if let Some(f) = funcs.iter().find(|f| f.start == want) {
        return Ok(f.clone());
    }
    // An address named outright is decoded here when recursive descent never
    // reached it: a stub that runs from a handler the entry point does not fall
    // through to is real code in an executable section, and refusing it would be
    // the tool's limit rather than the file's.
    if let Some(f) = d.function_at(want) {
        return Ok(f);
    }
    bail!("no function decoded at 0x{want:x} (not executable or undecodable)")
}

fn print_table_sections(p: &pe_info::Parsed) {
    println!("{:<10} {:>10} {:>10} {:>10} {:>10} {:<4} {:>7}", "name", "vaddr", "vsize", "raw_off", "raw_size", "flag", "entropy");
    for s in &p.sections {
        println!(
            "{:<10} {:>#10x} {:>#10x} {:>#10x} {:>#10x} {:<4} {:>7.3}",
            s.name, s.virtual_address, s.virtual_size, s.raw_offset, s.raw_size, s.flags, s.entropy
        );
    }
}

fn print_headers(h: &pe_info::Headers) {
    println!("Machine        : {}", h.machine);
    println!("Bits           : {}", h.bits);
    println!("Type           : {}", if h.is_dll { "DLL" } else { "EXE/other" });
    if h.is_dotnet {
        println!("NOTE           : this is a .NET assembly (IL bytecode, not native code)");
    }
    println!("Subsystem      : {}", h.subsystem);
    println!("Timestamp      : {} ({})  (can be forged / zeroed by the build)", h.timestamp_utc, h.timestamp);
    println!("Sections       : {}", h.num_sections);
    println!("Entry point RVA: {:#x}", h.entry_rva);
    println!("Image base     : {:#x}", h.image_base);
    println!("Size of image  : {:#x}", h.size_of_image);
    println!("Checksum       : {:#x}", h.checksum);
    println!("Linker version : {}", h.linker_version);
    println!("File flags     : {}", h.characteristics.join(", "));
    println!("DLL flags      : {}", h.dll_characteristics.join(", "));
    println!("File size      : {} bytes, entropy {:.3}", h.file_size, h.file_entropy);
}

fn print_imports(p: &pe_info::Parsed) {
    let mut cur = "";
    for i in &p.imports {
        if i.dll != cur {
            println!("\n{}", i.dll);
            cur = &i.dll;
        }
        println!("    {}", ordinals::display_name(&i.dll, &i.name, i.ordinal));
    }
    println!("\n({} imports)", p.imports.len());
    if !p.delay_imports.is_empty() {
        println!("\nDELAY-LOAD (loaded at runtime on first use):");
        let mut cur = "";
        for i in &p.delay_imports {
            if i.dll != cur {
                println!("\n{}", i.dll);
                cur = &i.dll;
            }
            println!("    {}", ordinals::display_name(&i.dll, &i.name, i.ordinal));
        }
        println!("\n({} delay-load imports)", p.delay_imports.len());
        for d in &p.delay_dlls {
            println!("    {} [{} funcs, attrs {:#x}{}{}]", d.dll, d.functions, d.attributes,
                if d.bound_iat_rva != 0 { ", bound IAT" } else { "" },
                if d.unload_iat_rva != 0 { ", unload IAT" } else { "" });
        }
    }
    let flagged: Vec<_> = p.import_bindings.iter().filter(|b| b.differing > 0 || b.time_date_stamp != 0).collect();
    if !flagged.is_empty() {
        println!("\nIAT vs ILT ({} of {} DLLs differ or carry a timestamp):", flagged.len(), p.import_bindings.len());
        for b in flagged {
            println!("    {}: {} of {} thunks differ, timestamp {:#010x}{}",
                b.dll, b.differing, b.entries, b.time_date_stamp,
                if b.time_date_stamp != 0 { " (bound import marker)" } else { "" });
        }
    }
}

fn print_resources(p: &pe_info::Parsed) {
    println!("Resource tree ({} entries):", p.resources.len());
    let mut by_type: std::collections::BTreeMap<&str, Vec<&pe_info::Resource>> = std::collections::BTreeMap::new();
    for r in &p.resources {
        by_type.entry(Box::leak(r.type_name.clone().into_boxed_str())).or_default().push(r);
    }
    for (t, rs) in &by_type {
        // A resource directory is attacker-shaped input: its sizes can add past 4 GiB
        // (crypt-xoralloc-upx.exe.recovered1.exe.unpacked.bin does). Sum in 64 bits and
        // say so when the printed u32 total had to be clamped.
        let total: u64 = rs.iter().fold(0u64, |a, r| a.saturating_add(r.size as u64));
        if total > u32::MAX as u64 {
            println!("  {:<12} {:>3} entries, {} bytes total (clamped at 4 GiB: the sizes add past what a u32 holds)", t, rs.len(), u32::MAX);
        } else {
            println!("  {:<12} {:>3} entries, {} bytes total", t, rs.len(), total);
        }
    }
    if let Some(vi) = &p.version_info {
        println!("\nVersion info:");
        if let Some(fv) = &vi.file_version {
            println!("  File version   : {fv}");
        }
        if let Some(pv) = &vi.product_version {
            println!("  Product version: {pv}");
        }
        for (k, v) in &vi.strings {
            println!("  {k:<16}: {v}");
        }
    } else {
        println!("\nNo version info resource.");
    }
    if let Some(m) = &p.manifest {
        println!("\nManifest:\n{m}");
    }
}

fn print_tls(p: &pe_info::Parsed) {
    match &p.tls {
        None => println!("No TLS directory."),
        Some(t) if t.callbacks.is_empty() => println!("TLS directory present, no callbacks."),
        Some(t) => {
            println!("{} TLS callback(s) - these run BEFORE the entry point:", t.callbacks.len());
            for (i, cb) in t.callbacks.iter().enumerate() {
                println!("  tls_callback_{i} @ {cb:#x}");
            }
        }
    }
}

fn print_relocs(p: &pe_info::Parsed) {
    let Some(r) = &p.relocs else { return };
    if r.relocs_stripped {
        println!("Relocations STRIPPED (file can only load at its preferred base - no ASLR).");
    }
    if r.blocks == 0 {
        println!("No base relocation table.");
    } else {
        println!("{} relocation blocks, {} entries:", r.blocks, r.entries);
        for (t, c) in &r.by_type {
            println!("  {:<18} {}", t, c);
        }
        let show = r.block_detail.len().min(12);
        for b in &r.block_detail[..show] {
            let sample: Vec<String> = b.sample_rvas.iter().map(|v| format!("{v:#x}")).collect();
            println!("  page {:#x}: {} fixups ({} ...)", b.page_rva, b.entries, sample.join(" "));
        }
        if r.block_detail.len() > show {
            println!("  ... {} more blocks (use --json for all)", r.block_detail.len() - show);
        }
    }
}

fn print_certs(p: &pe_info::Parsed) {
    if p.certs.is_empty() {
        println!("No certificate table: the file is NOT signed (or the signature was stripped).");
        return;
    }
    println!("Certificate table ({} entries). NOTE: listed only - the signature is NOT verified; CN strings are parsed from the blob, not authenticated:", p.certs.len());
    for c in &p.certs {
        println!("  offset {:#x}: {} bytes, revision {}, {}", c.file_offset, c.length, c.revision, c.cert_type);
        for cn in &c.cns {
            println!("    CN: {cn}");
        }
    }
    let v = authenticode::check(p);
    println!("Digest check: {}", v.note);
    if let (Some(a), Some(e), Some(c)) = (&v.algorithm, &v.embedded_digest, &v.computed_digest) {
        println!("  {a} signed:   {e}\n  {a} computed: {c}");
    }
    for (i, c) in v.certs.iter().enumerate() {
        println!("Certificate #{}{}:", i + 1, if i == 0 { " (signer)" } else { "" });
        println!("  subject:     {}", c.subject);
        println!("  issuer:      {}", c.issuer);
        println!("  serial:      {}", c.serial_hex);
        println!("  valid:       {} -> {}{}", c.not_before, c.not_after,
            if c.expired == Some(true) { " (EXPIRED)" } else if c.not_yet_valid == Some(true) { " (not yet valid)" } else { "" });
        println!("  thumbprint:  sha1 {} sha256 {}", c.sha1_thumbprint, c.sha256_thumbprint);
        println!("  self-signed: {}", if c.self_signed { "yes" } else { "no" });
    }
    println!("Timestamp countersignature: {}", if v.timestamp_countersignature { "present" } else { "absent" });
    for f in &v.flags {
        println!("FLAG: {f}");
    }
}

/// Starter YARA rule from the file's own indicators. Auto-generated triage
/// material - a human analyst still has to decide what is actually unique.
fn run_capa(bytes: &[u8], dir: &std::path::Path, list: bool, json: bool) -> anyhow::Result<()> {
    if list {
        let (rules, errors) = don::capa::load_dir(dir);
        if rules.is_empty() {
            anyhow::bail!("no capa rules found under {} ({})", dir.display(), errors.join("; "));
        }
        let mut ns: std::collections::BTreeMap<String, usize> = Default::default();
        for r in &rules {
            *ns.entry(r.namespace.split('/').next().unwrap_or("(none)").to_string()).or_insert(0) += 1;
        }
        for (k, v) in ns {
            println!("{v:>4}  {k}");
        }
        println!("{} rule(s) under {}", rules.len(), dir.display());
        return Ok(());
    }
    // The shared entry point does the work, so the GUI and the CLI cannot drift.
    let v = don::capa::run_bytes(bytes, Some(dir)).map_err(|e| anyhow::anyhow!("{e}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&json!({
            "engine": "capa-rules (static, file-level evaluation)",
            "rules_dir": v.dir,
            "rules_loaded": v.loaded,
            "rules_skipped": v.skipped.len(),
            "parse_errors": v.errors,
            "matches": v.hits.iter().map(|h| json!({
                "name": h.name, "namespace": h.namespace, "scope": h.scope,
                "description": h.description, "mbc": h.mbc, "rule_file": h.path,
            })).collect::<Vec<_>>(),
            "skipped": v.skipped,
        }))?);
        return Ok(());
    }
    println!(
        "{} capa rule(s) matched ({} loaded from {}, {} skipped: needs a feature this build cannot compute)",
        v.hits.len(), v.loaded, v.dir, v.skipped.len()
    );
    for h in &v.hits {
        let d = if h.description.is_empty() { String::new() } else { format!(" - {}", h.description) };
        println!("  [{}] {}{}", h.namespace, h.name, d);
        for m in &h.mbc {
            println!("        mbc: {m}");
        }
    }
    if !v.skipped.is_empty() {
        println!("skipped rules (first 10 of {}):", v.skipped.len());
        for s in v.skipped.iter().take(10) {
            println!("  {s}");
        }
    }
    if !v.errors.is_empty() {
        println!("{} rule file(s) could not be parsed (first 10):", v.errors.len());
        for e in v.errors.iter().take(10) {
            println!("  {e}");
        }
    }
    Ok(())
}

pub fn yara_export(p: &pe_info::Parsed, path: &str) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let s = strings::extract(&p.bytes, 6);
    let io = strings::find_iocs(&s);
    let h = hashes::compute(&p.bytes, &p.imports.iter().chain(p.delay_imports.iter()).cloned().collect::<Vec<_>>(), &p.sections);
    let mut conds: Vec<String> = Vec::new();
    let mut out = String::new();
    out.push_str("// AUTO-GENERATED by don - triage starter, NOT a detection-quality rule.\n");
    out.push_str("// Review every string: common runtime paths and generic words will match clean files.\n");
    let stem = std::path::Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or("sample");
    let ident: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    out.push_str(&format!("rule don_{ident} {{\n    meta:\n        description = \"auto-generated from {stem} by don\"\n        sha256 = \"{}\"\n", h.sha256));
    let mut n = 0;
    let mut strs = String::from("    strings:\n");
    for u in io.urls.iter().take(4) {
        strs.push_str(&format!("        $url{n} = \"{}\" ascii wide\n", esc(u)));
        conds.push(format!("$url{n}"));
        n += 1;
    }
    for d in io.domains.iter().take(4) {
        strs.push_str(&format!("        $dom{n} = \"{}\" ascii wide\n", esc(d)));
        conds.push(format!("$dom{n}"));
        n += 1;
    }
    for ip in io.ips.iter().take(3) {
        let ip = ip.split("  (").next().unwrap_or(ip); // strip verify-annotations baked into the IOC string
        strs.push_str(&format!("        $ip{n} = \"{}\" ascii wide\n", esc(ip)));
        conds.push(format!("$ip{n}"));
        n += 1;
    }
    if n == 0 {
        let mut cand: Vec<&strings::Found> = s.iter().filter(|f| f.encoding == "ascii" && f.text.len() >= 12).collect();
        cand.sort_by_key(|f| std::cmp::Reverse(f.text.len()));
        for f in cand.into_iter().take(2) {
            strs.push_str(&format!("        $s{n} = \"{}\" ascii\n", esc(&f.text.chars().take(80).collect::<String>())));
            conds.push(format!("$s{n}"));
            n += 1;
        }
    }
    if let Some(ih) = &h.imphash {
        out.push_str(&format!("        imphash = \"{ih}\"\n"));
    }
    out.push_str(&strs);
    out.push_str("    condition:\n");
    if conds.is_empty() {
        out.push_str("        uint16(0) == 0x5A4D and filesize < 100MB // no distinctive strings found; hash-match instead\n");
    } else {
        out.push_str("        uint16(0) == 0x5A4D and any of them\n");
    }
    out.push_str("}\n");
    out
}

fn print_timeline(p: &pe_info::Parsed, json: bool) -> Result<()> {
    let h = &p.headers;
    let mut events: Vec<(String, String)> = Vec::new();
    events.push(("compile timestamp".into(), format!("{} (forgeable - packers wipe or fake it)", h.timestamp_utc)));
    if !p.rich.is_empty() {
        let tools: Vec<String> = p.rich.iter().map(|r| format!("{} build {} x{}", r.tool, r.build, r.count)).collect();
        events.push(("Rich header toolchain".into(), tools.join(", ")));
    } else {
        events.push(("Rich header".into(), "absent (non-MSVC linker, or wiped)".into()));
    }
    if let Some(mi) = &p.manifest_info {
        if let Some(l) = &mi.requested_level {
            events.push(("manifest".into(), format!("requestedExecutionLevel={l}")));
        }
    }
    events.push(("signature".into(), if p.certs.is_empty() {
        "no certificate table - NOT signed (or signature stripped)".into()
    } else {
        format!("{} certificate entr{} (listed only, NOT verified)", p.certs.len(), if p.certs.len() == 1 { "y" } else { "ies" })
    }));
    if let Some(o) = &p.overlay {
        events.push(("overlay".into(), format!("{} bytes appended after the last section (entropy {:.2})", o.size, o.entropy)));
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&json!(events.iter().map(|(k, v)| json!({"fact": k, "value": v})).collect::<Vec<_>>() ))?);
    } else {
        println!("Build story:\n");
        for (k, v) in &events {
            println!("  {k:<22} {v}");
        }
    }
    Ok(())
}

fn print_overlay(p: &pe_info::Parsed) {
    match &p.overlay {
        None => println!("No overlay (nothing appended after the last section)."),
        Some(o) => {
            println!(
                "Overlay: {} bytes at file offset {:#x}, entropy {:.3}{}",
                o.size,
                o.offset,
                o.entropy,
                if o.entropy > 7.0 { "  (high entropy - possibly a hidden payload)" } else { "" }
            );
            for (off, kind) in &o.embedded {
                println!("  embedded: {kind} at file offset {off:#x}");
            }
        }
    }
}

fn print_die(hits: &Option<Vec<die::DieHit>>) {
    match hits {
        Some(hs) if !hs.is_empty() => {
            println!();
            println!("detect-it-easy (diec):");
            for h in hs {
                let label = if h.version.is_empty() { h.name.clone() } else { format!("{} ({})", h.name, h.version) };
                let suffix = if h.info.is_empty() { String::new() } else { format!(" [{}]", h.info) };
                println!("    {}: {}{}", h.kind, label, suffix);
            }
        }
        Some(_) => println!("diec: no detections"),
        None => println!("diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)"),
    }
}

fn print_compiler(p: &pe_info::Parsed, dets: &[compiler::Detection]) {
    if dets.is_empty() {
        println!("No strong toolchain markers found.");
        return;
    }
    for d in dets {
        println!("{} [{} confidence]", d.toolchain, d.confidence);
        for e in &d.evidence {
            println!("    - {e}");
        }
        println!();
    }
    if !p.rich.is_empty() {
        println!("Rich header entries (Microsoft tool usage per object file):");
        for r in &p.rich {
            println!("  {:<32} build {:<7} used {} times", r.tool, r.build, r.count);
        }
    }
}

fn print_apis(hits: &[apis::ApiHit]) {
    if hits.is_empty() {
        println!("No interesting API imports found.");
        return;
    }
    // Imports that sit in most modern executables are listed apart: on their own
    // they say a program CAN do something, not that this file does it.
    let (common, notable): (Vec<&apis::ApiHit>, Vec<&apis::ApiHit>) = hits.iter().partition(|h| h.common);
    let mut cur = "";
    for h in &notable {
        if h.category != cur {
            println!("\n[{}]", h.category);
            cur = h.category;
        }
        println!("  {:<32} {}", format!("{}!{}", h.dll, h.function), h.why);
    }
    if !common.is_empty() {
        println!(
            "\n[common capability] {} import(s) found in most modern executables - low signal on their own:",
            common.len()
        );
        for h in &common {
            println!("  {:<32} {}", format!("{}!{}", h.dll, h.function), h.why);
        }
    }
}

fn looks_like_pe(b: &[u8]) -> bool {
    if b.len() < 0x40 || !b.starts_with(b"MZ") {
        return false;
    }
    let off = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    b.len() >= off.saturating_add(4) && &b[off..off + 4] == b"PE\0\0"
}

fn read_line(bytes: usize, strings: usize, floor: usize) -> String {
    format!("read      : {bytes} byte(s) read, {strings} string(s) at a floor of {floor}, before what is listed below")
}

fn print_net(p: &pe_info::Parsed, ni: &[netscan::NetImport], io: &strings::Iocs, ep: &netscan::EndpointScan) {
    println!("Network-related imports ({}):", ni.len());
    for n in ni {
        println!("  {:<14} {:<28} [{}]", n.dll, n.function, n.category);
    }
    for (title, v) in [("URLs", &io.urls), ("IP addresses", &io.ips), ("Domains", &io.domains), ("Emails", &io.emails)] {
        println!("\n{title} found in strings ({}):", v.len());
        for x in v {
            println!("  {x}");
        }
    }
    println!();
    print!("{}", netscan::report_text(ep, 60));
    let v = verdict::analyze(p);
    if v.level != "normal" {
        println!("\nNOTE: file looks {} (score {}). Strings may be hidden/encrypted, so an empty result above does NOT mean the file is clean. Run `packed` for reasons.", v.level, v.score);
    } else if io.urls.is_empty() && io.ips.is_empty() && io.domains.is_empty() && ni.is_empty() {
        println!("\nNo static network indicators. (Static analysis cannot see strings built or decrypted at runtime.)");
    }
}

fn all_imports(p: &pe_info::Parsed) -> Vec<pe_info::Import> {
    p.imports.iter().chain(p.delay_imports.iter()).cloned().collect()
}

/// Upload to the user's own CAPE server and wait for the report. Never runs the file locally.
fn run_dynamic(
    file: &str,
    bytes: &[u8],
    server: Option<&str>,
    token: Option<&str>,
    machine: Option<&str>,
    yes: bool,
    max_wait: u64,
    task: Option<u64>,
    shots_dir: Option<&str>,
) -> Result<don::cape_client::DynamicSummary> {
    let mut c = don::config::load().cape();
    if let Some(s) = server { c.url = s.to_string(); }
    if let Some(t) = token { c.token = Some(t.to_string()); }
    if let Some(m) = machine { c.machine = Some(m.to_string()); }
    if c.url.is_empty() { bail!("no CAPE server configured: use --server URL or set cape_url in {}", don::config::config_path().display()); }
    let id = match task {
        // collecting an existing task: nothing is uploaded, so no --yes needed
        Some(id) => {
            eprintln!("collecting CAPE task {id} (nothing is uploaded)");
            id
        }
        None => {
            eprintln!("{}\nserver: {}", don::cape_client::UPLOAD_WARNING, c.url);
            if !yes { bail!("not uploaded: re-run with --yes to confirm you control that server and the network is isolated"); }
            let name = std::path::Path::new(file).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "sample.bin".into());
            let id = don::cape_client::submit(&c, &name, bytes).map_err(|e| anyhow::anyhow!(e))?;
            eprintln!("submitted, CAPE task {id}; polling... (if this times out, re-run with --task {id} to collect it without uploading again)");
            id
        }
    };
    let rep = don::cape_client::wait_for_report(&c, id, max_wait, 10, |s| eprintln!("  status: {s}")).map_err(|e| {
        // only a wait that ran out leaves a task behind worth collecting
        if e.contains("timed out") {
            anyhow::anyhow!("{e} (CAPE task {id} is still running on the server: re-run with --task {id} to collect it without uploading the file again)")
        } else {
            anyhow::anyhow!(e)
        }
    })?;
    if let Some(dir) = shots_dir {
        match don::cape_client::screenshots(&c, id, 8) {
            Ok(v) if !v.is_empty() => {
                std::fs::create_dir_all(dir)?;
                for (i, png) in v.iter().enumerate() {
                    let p = std::path::Path::new(dir).join(format!("shot-{:02}.png", i + 1));
                    std::fs::write(&p, png)?;
                }
                eprintln!("saved {} screenshot(s) to {dir}", v.len());
            }
            Ok(_) => eprintln!("the server returned no screenshots for task {id}"),
            Err(e) => eprintln!("screenshots: {e}"),
        }
    }
    Ok(don::cape_client::summarize(&rep, Some(id)))
}

// Built as a Windows GUI app (so a double-click never flashes a console) but started from cmd or
// PowerShell with arguments: borrow the caller's console and give this process working std handles,
// otherwise the CLI prints into nothing.
#[cfg(all(windows, not(debug_assertions), feature = "gui"))]
fn attach_parent_console() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{AllocConsole, AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    unsafe {
        // attach to the console that launched us; if there is none, make one
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            AllocConsole();
        }
        // a handle that already points somewhere (a console, a pipe, a redirected file) is left
        // alone: only fill in the ones this GUI-subsystem process never got
        for (which, name, write) in [
            (STD_OUTPUT_HANDLE, "CONOUT$", true),
            (STD_ERROR_HANDLE, "CONOUT$", true),
            (STD_INPUT_HANDLE, "CONIN$", false),
        ] {
            let current = GetStdHandle(which);
            if !current.is_null() && current != INVALID_HANDLE_VALUE {
                continue;
            }
            let opened = if write {
                std::fs::OpenOptions::new().write(true).open(name)
            } else {
                std::fs::OpenOptions::new().read(true).open(name)
            };
            if let Ok(handle) = opened {
                SetStdHandle(which, handle.as_raw_handle() as _);
                std::mem::forget(handle);
            }
        }
    }
}

fn main() -> Result<()> {
    // `don FILE cmd | head` closes stdout early: exit quietly instead of printing a panic message
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.to_string();
        if msg.contains("Broken pipe") || msg.contains("failed printing to stdout") { std::process::exit(0); }
        default_hook(info);
    }));
    // no arguments (e.g. double-click): open the GUI
    #[cfg(feature = "gui")]
    if std::env::args_os().len() <= 1 {
        if let Err(e) = don::gui::run(None, None) {
            eprintln!("gui failed: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // built as a Windows GUI app but invoked as CLI: attach to the caller's console so output prints
    #[cfg(all(windows, not(debug_assertions), feature = "gui"))]
    attach_parent_console();
    let cli = Cli::parse();
    if let Some(Cmd::Batch { html_file, baseline }) = &cli.cmd {
        return run_batch(&cli.file, html_file.as_deref(), baseline.as_deref());
    }
    if matches!(cli.cmd, Some(Cmd::Ioc { .. })) && std::path::Path::new(&cli.file).is_dir() {
        don::triage::RECURSIVE.store(cli.recursive, std::sync::atomic::Ordering::Relaxed);
        let f = don::export::folder_iocs(std::path::Path::new(&cli.file))?;
        if cli.csv { print!("{}", don::export::folder_iocs_csv(&f)); } else if cli.json { println!("{}", don::export::folder_iocs_json(&f)); } else { print!("{}", don::export::folder_iocs_text(&f)); }
        return Ok(());
    }
    if matches!(cli.cmd, Some(Cmd::Triage)) && std::path::Path::new(&cli.file).is_dir() {
        don::triage::RECURSIVE.store(cli.recursive, std::sync::atomic::Ordering::Relaxed);
        let min = cli.min_score.unwrap_or(0);
        if cli.markdown { print!("{}", don::triage::batch_md(std::path::Path::new(&cli.file), min)); } else if cli.json { print!("{}", don::triage::batch_json_min(std::path::Path::new(&cli.file), cli.explain, min)); } else if cli.csv { print!("{}", don::triage::batch_csv_min(std::path::Path::new(&cli.file), min)); } else { print!("{}", don::triage::batch_min(std::path::Path::new(&cli.file), min)); }
        return Ok(());
    }
    let bytes = std::fs::read(&cli.file).with_context(|| format!("cannot read {}", cli.file))?;
    match &cli.cmd {
        Some(Cmd::Ioc { stix }) => {
            let s = don::export::collect(&bytes);
            if *stix { println!("{}", serde_json::to_string_pretty(&don::export::stix(&s))?); } else { println!("{}", serde_json::to_string_pretty(&s)?); }
            return Ok(());
        }
        Some(Cmd::Decompile { raw }) => { print!("{}", don::java_dis::render(&bytes, *raw)); return Ok(()); }
        Some(Cmd::Py { raw }) => { print!("{}", don::python_scan::report(&bytes, *raw)); return Ok(()); }
        Some(Cmd::Elf) => { print!("{}", don::elf_scan::report(&bytes)); return Ok(()); }
        Some(Cmd::Deobf) => {
            if looks_like_pe(&bytes) {
                println!("deobf: this is a Windows PE file, not a script. The script deobfuscator does not apply here and nothing was attempted.");
                println!("for a PE, the commands that read it are: profile, packed, unpack, pseudo, sections.");
                return Ok(());
            }
            print!("{}", don::script_deobf::layers_text(&bytes));
            return Ok(());
        }
        Some(Cmd::Case { out, single, unpack }) => {
            let label = std::path::Path::new(&cli.file).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            if let Some(target) = single {
                let mut unpacked = None;
                if *unpack {
                    let mut facts = don::unpack::UnpackFacts::default();
                    match don::unpack::unpack_emu_facts(&cli.file, None, 400_000, &mut facts) {
                        Ok(text) => unpacked = Some((text, facts.recovered.iter().map(|(p, n, _)| (p.clone(), *n)).collect::<Vec<_>>())),
                        Err(e) => unpacked = Some((format!("unpacking was requested and did not produce a report: {e}"), Vec::new())),
                    }
                }
                let facts = don::casereport::facts(&label, &bytes, unpacked);
                if let Some(dir) = std::path::Path::new(target).parent() {
                    if !dir.as_os_str().is_empty() {
                        std::fs::create_dir_all(dir)?;
                    }
                }
                std::fs::write(target, don::casereport::html(&facts))?;
                println!("wrote one self-contained HTML report to {target} ({} bytes, nothing embedded but text and numbers)", std::fs::metadata(target).map(|m| m.len()).unwrap_or(0));
                return Ok(());
            }
            let w = don::export::case(&bytes, std::path::Path::new(out), &label)?;
            println!("wrote {} files to {}: {}", w.len(), out, w.join(", "));
            return Ok(());
        }
        Some(Cmd::Asar { extract }) => {
            let Some((entries, _)) = don::asar::parse(&bytes) else {
                println!("not an Electron asar archive (true type: {})", don::filetype::true_type(&bytes));
                return Ok(());
            };
            if let Some(dir) = extract {
                std::fs::create_dir_all(dir)?;
                let mut n = 0;
                for e in &entries {
                    let rel = e.path.replace(['/', '\\'], "_");
                    if let Some(d) = don::asar::read_entry(&bytes, e) {
                        std::fs::write(format!("{dir}/{rel}"), d)?;
                        n += 1;
                    }
                }
                println!("extracted {n} files to {dir} (static extraction - nothing executed)");
            } else {
                println!("Electron asar archive: {} files", entries.len());
                for e in &entries {
                    println!("  {:>9}  {}{}{}", e.size, e.path, if e.executable { " (executable)" } else { "" }, if e.unpacked { " (unpacked)" } else { "" });
                }
                println!("--extract DIR to unpack; scan extracted .js files with `don FILE` (script scan)");
            }
            return Ok(());
        }
        Some(Cmd::Archive) => {
            match don::archive::scan_archive(&bytes, &cli.file) {
                Some(r) => { if cli.json { println!("{}", serde_json::to_string_pretty(&r)?); } else { don::archive::print_human(&r, &cli.file, bytes.len()); } }
                None => { println!("not a ZIP archive (this command scans ZIP-family containers; the file's true type: {})", don::filetype::true_type(&bytes)); }
            }
            return Ok(());
        }
        Some(Cmd::Triage) => { let t = don::triage::triage_named(&bytes, &cli.file).replace("don FILE", &format!("don {}", cli.file)); if cli.markdown { print!("{}", don::triage::triage_md(&if cli.explain { don::triage::explain(&t) } else { t.clone() }, cli.explain)); } else if cli.json { print!("{}", don::triage::triage_json(&t, cli.explain)); } else { print!("{}", if cli.explain { don::triage::explain(&t) } else { t }); } return Ok(()); }
        Some(Cmd::AiSummary { provider, model, base, set_key, forget_key }) => {
            use don::ai;
            let p = ai::Provider::from_slug(provider).ok_or_else(|| anyhow::anyhow!("unknown provider {provider:?} - use openrouter, openai, anthropic or gemini"))?;
            if *set_key {
                let mut k = String::new();
                std::io::stdin().read_line(&mut k)?;
                if k.trim().len() < 16 { bail!("that does not look like an API key (read from stdin)"); }
                ai::save_key(p, &k)?;
                println!("{} API key saved locally ({}) - it never leaves this machine except to {}", p.display(), ai::mask(k.trim()), p.display());
                return Ok(());
            }
            if *forget_key {
                let had = ai::delete_key(p)?;
                println!("{}", if had { format!("{} key deleted", p.display()) } else { format!("no {} key was stored", p.display()) });
                return Ok(());
            }
            let t = don::triage::triage_named(&bytes, &cli.file);
            eprintln!("sending the static analysis report of {} to {} (model {model}) - the file itself is NOT uploaded", cli.file, p.display());
            let out = ai::summarize(p, base.as_deref(), model, &t).map_err(|e| anyhow::anyhow!(e))?;
            println!("{out}");
            return Ok(());
        }
        Some(Cmd::Vt { relations, upload, set_key, forget_key }) => {
            use don::vt;
            if *set_key {
                let mut k = String::new();
                std::io::stdin().read_line(&mut k)?;
                if k.trim().len() < 16 { bail!("that does not look like a VirusTotal API key (read from stdin)"); }
                vt::save_key(&k)?;
                println!("API key saved locally ({}) as {}", vt::mask(k.trim()), vt::key_path().display());
                return Ok(());
            }
            if *forget_key { println!("{}", if vt::delete_key()? { "API key deleted" } else { "no saved key" }); return Ok(()); }
            let Some(key) = vt::load_key() else { bail!("no VirusTotal API key. Save one with: echo YOUR_KEY | don FILE vt --set-key   (or set DON_VT_KEY)") };
            let sha = hashes::hex(&hashes::sha256(&bytes));
            if *upload {
                eprintln!("{}", vt::UPLOAD_WARNING);
                if !cli.yes { bail!("not uploaded: re-run with --yes to confirm you accept this"); }
                let id = vt::upload(&key, &cli.file, bytes.len()).map_err(|e| anyhow::anyhow!(e))?;
                println!("uploaded. VirusTotal analysis id: {id}\nresults take a minute: run `don FILE vt` again, or open https://www.virustotal.com/gui/file/{sha}");
                return Ok(());
            }
            eprintln!("looking up sha256 {sha} (only the hash is sent, the file is not uploaded)");
            let r = vt::lookup(&key, &sha, *relations).map_err(|e| anyhow::anyhow!(e))?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&r)?) } else { vt::print_human(&r) }
            return Ok(());
        }
        Some(Cmd::Ransom) => {
            let pe = pe_info::parse(bytes.clone())?;
            let s = strings::extract(&pe.bytes, 5);
            let strs: Vec<String> = s.iter().map(|f| f.text.clone()).collect();
            let r = don::ransom::analyze(&pe, &strs);
            if cli.json { println!("{}", serde_json::to_string_pretty(&r)?) } else { println!("{}", read_line(pe.bytes.len(), s.len(), 5)); don::ransom::print_human(&r) }
            return Ok(());
        }
        Some(Cmd::Why) => { print!("{}", don::knowngood::why(&bytes, &cli.file)); return Ok(()); }
        Some(Cmd::KnownGood { add, remove, list, note, ignore_rule, unignore_rule, export_list, import_list }) => {
            use don::knowngood as kg;
            let path = kg::path();
            let sha = hashes::hex(&hashes::sha256(&bytes));
            let mut did = false;
            if *add { kg::add_to(&path, "file", &sha, note.as_deref().unwrap_or(""))?; println!("marked known-good: {sha}"); did = true; }
            if *remove { println!("{}", if kg::remove_from(&path, "file", &sha)? { format!("removed from known-good: {sha}") } else { "this file was not on the known-good list".to_string() }); did = true; }
            if let Some(r) = ignore_rule { kg::add_to(&path, "rule", r, note.as_deref().unwrap_or(""))?; println!("rule '{r}' will be ignored in verdict totals (still listed in findings)"); did = true; }
            if let Some(r) = unignore_rule { println!("{}", if kg::remove_from(&path, "rule", r)? { format!("rule '{r}' is counted again") } else { format!("rule '{r}' was not ignored") }); did = true; }
            if let Some(f) = export_list { let n = kg::export_to(&path, std::path::Path::new(f))?; println!("exported {n} entries to {f}"); did = true; }
            if let Some(f) = import_list { let (a, b) = kg::import_from(&path, std::path::Path::new(f)).with_context(|| format!("cannot read {f}"))?; println!("imported {a} new entries, skipped {b} invalid lines"); did = true; }
            if *list || !did {
                let v = kg::load();
                println!("known-good list: {}", path.display());
                println!("this file: {}", match kg::file_entry(&v, &sha) { Some(e) => format!("KNOWN-GOOD since {} ({})", kg::when_text(e.when), e.note), None => "not marked".into() });
                for e in &v { println!("  {:<4} {}  {}  {}", e.kind, e.key, kg::when_text(e.when), e.note); }
            }
            return Ok(());
        }
        Some(Cmd::Diedb { stats }) => {
            let r = if pe_info::parse(bytes.clone()).is_ok() { don::die_js::analyze(&bytes, 0) } else { don::die_js::analyze_binary(&bytes, 0) };
            if cli.json { println!("{}", serde_json::to_string_pretty(&r)?); return Ok(()); }
            println!("Detect It Easy database (MIT, github.com/horsicq/Detect-It-Easy), run by an embedded JavaScript engine");
            if let Some(e) = &r.entry {
                println!("  entry point (stub on packed files): file offset {:#x}, RVA {:#x}, VA {:#x}, section {}", e.ep_offset, e.ep_rva, e.ep_va, e.ep_section);
                if e.overlay_size > 0 { println!("  overlay: file offset {:#x}, {} bytes", e.overlay_offset, e.overlay_size); }
            }
            if r.results.is_empty() { println!("  no detections"); }
            for d in &r.results {
                println!("  {:<10} {} {}{}", d.kind, d.name, d.version, if d.options.is_empty() { String::new() } else { format!(" ({})", d.options) });
                println!("    rule: {}", d.script);
                for e in &d.evidence { println!("    - {e}"); }
            }
            if *stats {
                println!("scripts: {} total, {} ran, {} failed", r.scripts_total, r.scripts_ran, r.scripts_failed);
                for (n, c) in &r.unsupported_natives { println!("  missing host function PE.{n}: {c} scripts"); }
                for (s, e) in &r.errors { println!("  error {s}: {e}"); }
            }
            return Ok(());
        }
        Some(Cmd::Yara) => { print!("{}", don::export::yara(&bytes)); return Ok(()); }
        Some(Cmd::Decode { out }) => {
            let pe = pe_info::parse(bytes.clone()).ok();
            let rep = don::autodecode::decode_file(&bytes, pe.as_ref());
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({
                    "region": rep.region,
                    "layers": rep.layers.iter().map(|l| json!({
                        "method": l.method, "key": l.key, "in": l.in_len, "out": l.out_len, "confidence": l.score,
                    })).collect::<Vec<_>>(),
                    "artifact": rep.artifact.as_ref().map(|a| json!({
                        "kind": a.kind, "size": a.size, "indicators": a.indicators, "strings": a.strings,
                    })),
                    "gave_up": rep.gave_up,
                }))?);
            } else {
                don::autodecode::print_human(&rep);
            }
            if let (Some(path), Some(a)) = (out, rep.artifact.as_ref()) {
                // Only the artifact, re-read statically afterwards; never run.
                if let Some(bytes_out) = don::autodecode::last_bytes(&rep) {
                    std::fs::write(path, &bytes_out)?;
                    println!("recovered {} bytes written to {path} (static only, never executed)", bytes_out.len());
                } else {
                    println!("nothing to write: no decoded artifact ({})", a.kind);
                }
            }
            return Ok(());
        }
        Some(Cmd::Capa { rules, list }) => {
            let dir = match rules {
                Some(d) => std::path::PathBuf::from(d),
                None => don::capa::default_rules_dir(),
            };
            return run_capa(&bytes, &dir, *list, cli.json);
        }
        Some(Cmd::Rules { rules_file, list, dir, yara }) => {
            // Full YARA engine: a folder of rules, a single file, or the bundled set
            // compiled by yara-x instead of the built-in subset matcher.
            if dir.is_some() || *yara {
                let sources: Vec<(String, String)> = match (dir, rules_file) {
                    (Some(d), _) => {
                        let paths = don::yara_engine::rule_files(std::path::Path::new(d));
                        if paths.is_empty() {
                            anyhow::bail!("no .yar or .yara files under {d}");
                        }
                        let mut v = Vec::new();
                        for p in paths {
                            let text = std::fs::read_to_string(&p).with_context(|| format!("cannot read {}", p.display()))?;
                            v.push((p.file_name().unwrap_or_default().to_string_lossy().to_string(), text));
                        }
                        v
                    }
                    (None, Some(f)) => vec![(f.clone(), std::fs::read_to_string(f).with_context(|| format!("cannot read rules file {f}"))?)],
                    (None, None) => vec![("bundled".to_string(), rules::default_ruleset())],
                };
                if *list {
                    let mut total = 0usize;
                    for (name, text) in &sources {
                        for r in don::yara_engine::rule_names(text) {
                            println!("{name}: {r}");
                            total += 1;
                        }
                    }
                    println!("{total} rule(s) in {} file(s)", sources.len());
                    return Ok(());
                }
                let origin = match dir {
                    Some(d) => format!("{d} ({} rule file(s))", sources.len()),
                    None => match rules_file {
                        Some(f) => f.clone(),
                        None => "bundled ruleset".to_string(),
                    },
                };
                let engine = don::yara_engine::load_pairs(sources, origin).map_err(|e| anyhow::anyhow!("{e}"))?;
                let matches = engine.scan(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({
                        "engine": "yara-x",
                        "origin": engine.origin,
                        "rule_files": engine.files,
                        "rules": engine.rule_count,
                        "compile_errors": engine.errors,
                        "matches": matches,
                    }))?);
                } else {
                    don::yara_engine::print_human(&matches, &engine);
                }
                return Ok(());
            }
            // Works on any file: PE-aware conditions apply only when the file parses as PE
            let (text, origin) = match rules_file {
                Some(f) => (std::fs::read_to_string(f).with_context(|| format!("cannot read rules file {f}"))?, f.clone()),
                None => (rules::default_ruleset(), "default ruleset (bundled heuristics + community: signature-base DRL-1.1, Elastic 2.0)".to_string()),
            };
            if *list {
                let parsed = rules::parse_rules_pub(&text).map_err(|e| anyhow::anyhow!("rules file: {e}"))?;
                for (name, desc, sev) in &parsed { println!("{sev:<5} {name:<26} {desc}"); }
                return Ok(());
            }
            let pe = pe_info::parse(bytes.clone()).ok();
            let matches = rules::match_rules(&bytes, &text, pe.as_ref()).map_err(|e| anyhow::anyhow!("rules file: {e}"))?;
            if cli.json {
                let (w, label) = rules::verdict(&matches);
                println!("{}", serde_json::to_string_pretty(&json!({"verdict": label, "weight": w, "matches": matches}))?)
            } else {
                rules::print_human(&matches, &format!("{origin}; YARA-style subset - see README"));
            }
            return Ok(());
        }
        _ => {}
    }
    if pe_info::parse(bytes.clone()).is_err() {
        // Non-PE container (archive, image, disc image, blob...): the
        // byte-based commands still work on raw bytes instead of erroring.
        match cli.cmd {
            Some(Cmd::Carve { ref out }) => {
                let list = don::carve::carve(&bytes);
                if let Some(dir) = out {
                    let o = don::carve::extract(&bytes, &list, dir.as_path())?;
                    eprintln!("{}", don::carve::extract_text(list.len(), &dir.display().to_string(), &o));
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    print!("{}", don::carve::report_text(&bytes, &list));
                }
                return Ok(());
            }
            Some(Cmd::Xstrings) => {
                let data = if bytes.len() > 16 * 1024 * 1024 { &bytes[..16 * 1024 * 1024] } else { &bytes[..] };
                let hits = xstrings::scan(data, xstrings::baseline(data));
                if cli.json { println!("{}", serde_json::to_string_pretty(&hits)?) } else { xstrings::print_human(&hits) }
                return Ok(());
            }
            Some(Cmd::Similar { ref other }) => {
                let obytes = std::fs::read(other).with_context(|| format!("cannot read {other}"))?;
                let h1 = fuzzy::hash(&bytes);
                let h2 = fuzzy::hash(&obytes);
                let score = fuzzy::compare(&h1, &h2).unwrap_or(0);
                if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"file": cli.file, "other": other, "score": score}))?) } else {
                    println!("fuzzy similarity: {score}/100  (0 = unrelated, 100 = same/near-same; fuzzy hash only, not a verdict)");
                }
                return Ok(());
            }
            Some(Cmd::YaraExport) => {
                // Not a PE: fall back to the generic strings/hashes rule generator
                let rule = don::export::yara(&bytes);
                if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"rule": rule}))?) } else { println!("{rule}") }
                return Ok(());
            }
            Some(Cmd::Strings { min_len }) => {
                let s = strings::extract(&bytes, min_len);
                if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"strings": s}))?) } else {
                    for f in &s { println!("{:#08x} {:<7} {}", f.offset, f.encoding, f.text); }
                    println!("{}", strings::summary_line(s.len(), min_len, bytes.len()));
                }
                return Ok(());
            }
            Some(Cmd::Hashes) => {
                let md5 = hashes::hex(&hashes::md5(&bytes));
                let sha = hashes::hex(&hashes::sha256(&bytes));
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({"md5": md5, "sha256": sha}))?);
                } else {
                    println!("MD5    : {md5}");
                    println!("SHA256 : {sha}");
                    println!("imphash: (not a PE file - no imports)");
                }
                return Ok(());
            }
            Some(Cmd::Entropy) => {
                let regions = entropy::scan_raw(&bytes);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&regions)?);
                } else if regions.is_empty() {
                    println!("no 256-byte window above entropy 7.0 - no packed/encrypted blobs found");
                } else {
                    println!("high-entropy regions (256-byte sliding window, threshold 7.0):");
                    for r in &regions {
                        println!("  {:#09x} .. {:#09x}  peak {:.2}", r.offset, r.offset + r.size, r.peak);
                    }
                }
                return Ok(());
            }
            Some(Cmd::Net) => {
                let s = strings::extract(&bytes, 5);
                let io = strings::find_iocs(&s);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({"iocs": io}))?);
                } else {
                    println!("{}", read_line(bytes.len(), s.len(), 5));
                    println!("Network-related imports (0): not a PE file, strings only:");
                    for (title, v) in [("URLs", &io.urls), ("IP addresses", &io.ips), ("Domains", &io.domains), ("Emails", &io.emails)] {
                        println!("\n{title} found in strings ({}):", v.len());
                        for x in v { println!("  {x}"); }
                    }
                    if io.urls.is_empty() && io.ips.is_empty() && io.domains.is_empty() && io.emails.is_empty() {
                        println!("\nNo static network indicators. (Static analysis cannot see strings built or decrypted at runtime.)");
                    }
                }
                return Ok(());
            }
            _ => {}
        }
    }
    if let Some(Cmd::Report { html, md, .. }) = &cli.cmd {
        if pe_info::parse(bytes.clone()).is_err() {
            let r = if don::apk_scan::is_apk(&bytes) || don::apk_scan::is_dex(&bytes) { Some(don::apk_scan::scan(&bytes)) }
                else if don::office_scan::is_office(&bytes) { Some(don::office_scan::scan(&bytes)) }
                else if don::script_scan::looks_like_script(&bytes) { Some(don::script_scan::scan(&bytes)) } else { None };
            if let Some(r) = r {
                let md5 = hashes::hex(&hashes::md5(&bytes));
                let sha = hashes::hex(&hashes::sha256(&bytes));
                if html.is_none() && md.is_none() { anyhow::bail!("report needs --html FILE and/or --md FILE"); }
                if let Some(f) = html { std::fs::write(f, don::report::generic_html(&cli.file, &md5, &sha, bytes.len(), &r))?; println!("wrote {f}"); }
                if let Some(f) = md { std::fs::write(f, don::report::generic_markdown(&cli.file, &md5, &sha, bytes.len(), &r))?; println!("wrote {f}"); }
                return Ok(());
            }
        }
    }
    if don::apk_scan::is_apk(&bytes) || don::apk_scan::is_dex(&bytes) {
        let r = don::apk_scan::scan(&bytes);
        if cli.json { println!("{}", serde_json::to_string_pretty(&r)?); } else { don::script_scan::print_human(&r, &don::apk_scan::coverage(&bytes)); }
        return Ok(());
    }
    if don::office_scan::is_office(&bytes) {
        let r = don::office_scan::scan(&bytes);
        if cli.json { println!("{}", serde_json::to_string_pretty(&r)?); } else {
            don::script_scan::print_human_with(&r, &don::office_scan::mitre(&r), &don::office_scan::coverage(&bytes, &r));
        }
        return Ok(());
    }
    if don::java_scan::is_java(&bytes) {
        let r = don::java_scan::scan(&bytes);
        if cli.json { println!("{}", serde_json::to_string_pretty(&r)?); } else { don::java_scan::print_human(&r); }
        return Ok(());
    }
    if don::script_scan::looks_like_script(&bytes) && pe_info::parse(bytes.clone()).is_err() {
        let r = don::script_scan::scan(&bytes);
        if cli.json { println!("{}", serde_json::to_string_pretty(&r)?); } else { don::script_scan::print_human(&r, &don::script_scan::coverage(bytes.len(), &r)); }
        return Ok(());
    }
    if cli.cmd.is_none() && pe_info::parse(bytes.clone()).is_err() {
        // Unknown non-PE and no explicit command: triage is the useful default.
        let t = don::triage::triage_named(&bytes, &cli.file).replace("don FILE", &format!("don {}", cli.file));
        if cli.markdown { print!("{}", don::triage::triage_md(&if cli.explain { don::triage::explain(&t) } else { t.clone() }, cli.explain)); } else if cli.json { print!("{}", don::triage::triage_json(&t, cli.explain)); } else { print!("{}", if cli.explain { don::triage::explain(&t) } else { t }); }
        return Ok(());
    }
    let p = match pe_info::parse(bytes.clone()) {
        Ok(p) => p,
        Err(e) => {
            // PE-only command on a non-PE file: say what the file IS and what works on it
            let kind = don::triage::triage(&bytes).lines().find(|l| l.starts_with("file type")).map(|l| l["file type :".len()..].trim().to_string()).unwrap_or_else(|| "unknown".into());
            if bytes.starts_with(b"MZ") {
                // It claims to be a Windows program but the headers do not parse:
                // say that plainly instead of "this is not a PE file".
                return Err(e).context(format!(
                    "{} starts like a Windows program (MZ) but its headers are damaged, so this command cannot run on it. `don {} triage` still reads it as far as it can, and `don {} sections` may show what survived",
                    cli.file, cli.file, cli.file));
            }
            return Err(e).context(format!("this command needs a Windows PE file; {} is {kind}. Try `don {} triage`, which works on any file type", cli.file, cli.file));
        }
    };
    let cmd = cli.cmd.unwrap_or(Cmd::Info);
    if matches!(cmd, Cmd::Functions { .. } | Cmd::Disasm { .. } | Cmd::Graph { .. } | Cmd::Pseudo { .. })
        && !(p.headers.machine.starts_with("x86"))
    {
        bail!("disassembly supports x86 / x86-64 only; this file is {}", p.headers.machine);
    }

    match cmd {
        Cmd::Headers => if cli.json { println!("{}", serde_json::to_string_pretty(&p.headers)?) } else { print_headers(&p.headers) },
        Cmd::Sections => if cli.json { println!("{}", serde_json::to_string_pretty(&p.sections)?) } else { print_table_sections(&p) },
        Cmd::Imports => if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"imports": p.imports, "delay_imports": p.delay_imports, "delay_dlls": p.delay_dlls, "import_bindings": p.import_bindings}))?) } else { print_imports(&p) },
        Cmd::Exports => {
            if cli.json { println!("{}", serde_json::to_string_pretty(&p.exports)?) } else {
                for e in &p.exports {
                    let label = match (&e.name, e.ordinal) {
                        (Some(n), _) => n.clone(),
                        (None, Some(o)) => format!("<ordinal {o}>"),
                        (None, None) => "<ordinal only>".to_string(),
                    };
                    println!("{:#010x}  {label}{}", e.rva, e.forwarded_to.as_ref().map(|f| format!("  -> {f}")).unwrap_or_default());
                }
                println!("({} exports)", p.exports.len());
                if p.exports.is_empty() && p.export_dir != 0 {
                    println!("export directory present at RVA {:#x} but no valid entries were recovered; the address table may be malformed", p.export_dir);
                }
            }
        }
        Cmd::Pdb => match &p.pdb {
            Some(x) => if cli.json { println!("{}", serde_json::to_string_pretty(x)?) } else { println!("PDB path: {}\nGUID    : {}\nAge     : {}", x.path, x.guid, x.age) },
            None => println!("{}", if cli.json { "null" } else { "No CodeView PDB70 debug info in this file." }),
        },
        Cmd::Resources => {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({"resources": p.resources, "version_info": p.version_info, "manifest": p.manifest}))?);
            } else {
                print_resources(&p);
            }
        }
        Cmd::Tls => if cli.json { println!("{}", serde_json::to_string_pretty(&p.tls)?) } else { print_tls(&p) },
        Cmd::Relocs => if cli.json { println!("{}", serde_json::to_string_pretty(&p.relocs)?) } else { print_relocs(&p) },
        Cmd::Il { raw } => print!("{}", don::dotnet_il::render(&p, raw)),
        Cmd::Dotnet => match don::dotnet::info(&p) {
            None => match don::dotnet::apphost_hint(&p, &cli.file) {
                Some(h) => println!("{h}"),
                None => println!("{}", don::dotnet::miss_text(&p)),
            },
            Some(d) => {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&d)?);
                } else {
                    println!(".NET metadata, runtime {}. Static listing only: IL bodies are not decompiled.", d.runtime_version);
                    if let Some(a) = &d.assembly { println!("assembly  : {a}"); }
                    println!("{}", don::dotnet::coverage(&d));
                    let counts: Vec<String> = d.tables.iter().filter(|(n, c)| *c > 0 && n != "Reserved").map(|(n, c)| format!("{n} {c}")).collect();
                    if !counts.is_empty() { println!("tables    : {}", counts.join(", ")); }
                    if !d.resources.is_empty() { println!("resources : {}", d.resources.join(", ")); }
                    for t in &d.obfuscation { println!("obfuscation: {t}"); }
                    if !d.types.is_empty() {
                        println!("types and methods:");
                        for t in d.types.iter().take(60) {
                            let full = if t.namespace.is_empty() { t.name.clone() } else { format!("{}.{}", t.namespace, t.name) };
                            let ms = if t.methods.is_empty() { "-".to_string() } else { t.methods.join(", ") };
                            println!("  {full}  ::  {ms}");
                        }
                    }
                    for s in &d.streams { println!("  stream {:<10} offset {:#x} size {}", s.name, s.offset, s.size); }
                    println!("{} string literal(s) (#US):", d.user_strings_total);
                    for s in d.user_strings.iter().take(100) { println!("  {:?}", s); }
                    println!("{} identifier(s) (#Strings), first {}:", d.identifiers_total, d.identifiers.len().min(100));
                    println!("  {}", d.identifiers.iter().take(100).cloned().collect::<Vec<_>>().join(", "));
                }
            }
        },
        Cmd::Dynamic { server, token, machine, max_wait, task, shots, test, discover, port, json_file } => {
            if discover {
                println!("looking for a CAPEv2 on 127.0.0.1 and the local network, port {port} (nothing is uploaded)");
                let hits = don::cape_client::discover(port, 700);
                if hits.is_empty() {
                    println!("no CAPEv2 answered. If the server is on another machine, type its address in Settings or with --server URL.");
                } else {
                    for h in &hits { println!("  found: {h}"); }
                    println!("pick one and paste it in Settings (or use --server URL). Testing it: ");
                    let cfg = don::cape_client::CapeConfig { url: hits[0].clone(), token: None, machine: None, timeout_secs: 5 };
                    match don::cape_client::test_connection(&cfg) {
                        Ok(m) => println!("{m}"),
                        Err(e) => println!("  {e}"),
                    }
                }
                return Ok(());
            }
            if test {
                let mut c = don::config::load().cape();
                if let Some(s) = server.as_deref() { c.url = s.to_string(); }
                if let Some(t) = token.as_deref() { c.token = Some(t.to_string()); }
                if c.url.is_empty() { bail!("no CAPE server configured: use --server URL or set cape_url in {}", don::config::config_path().display()); }
                match don::cape_client::test_connection(&c) {
                    Ok(msg) => { println!("{msg}"); return Ok(()); }
                    Err(e) => bail!("{e}"),
                }
            }
            let d = run_dynamic(&cli.file, &p.bytes, server.as_deref(), token.as_deref(), machine.as_deref(), cli.yes, max_wait, task, shots.as_deref())?;
            if let Some(f) = &json_file { std::fs::write(f, serde_json::to_string_pretty(&d)?)?; }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                match (d.task_id, d.score) {
                    (Some(t), Some(sc)) => println!("CAPE task {t}, score {sc:.1}"),
                    (Some(t), None) => println!("CAPE task {t}, no score reported"),
                    (None, Some(sc)) => println!("CAPE task (id unknown), score {sc:.1}"),
                    (None, None) => println!("CAPE task (id unknown), no score reported"),
                }
                println!("signatures: {}", d.signatures.len());
                for s in &d.signatures { println!("  [sev {}] {} - {}", s.severity, s.name, s.description); }
                println!("processes: {}  hosts: {}  domains: {}  http: {}  dropped: {}  payloads: {}", d.processes.len(), d.hosts.len(), d.domains.len(), d.http_requests.len(), d.dropped.len(), d.payloads.len());
                for x in d.domains.iter().chain(d.hosts.iter()) { println!("  net {x}"); }
                for x in &d.dropped { println!("  dropped {} {} bytes", x.name, x.size); }
            }
        }
        Cmd::Why | Cmd::Diedb { .. } | Cmd::Ransom | Cmd::Vt { .. } | Cmd::AiSummary { .. } | Cmd::KnownGood { .. } | Cmd::Ioc { .. } | Cmd::Case { .. } | Cmd::Triage | Cmd::Archive | Cmd::Asar { .. } | Cmd::Yara | Cmd::Rules { .. } | Cmd::Capa { .. } | Cmd::Decode { .. } | Cmd::Decompile { .. } | Cmd::Py { .. } | Cmd::Elf | Cmd::Deobf => {}
        Cmd::ConfigExtract => {
            let s = strings::extract(&p.bytes, 5);
            let items = don::capecfg::extract(&s);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                println!("{}", read_line(p.bytes.len(), s.len(), 5));
                if items.is_empty() {
                    println!("no config-style indicators found (static, pattern based: values built or decrypted at runtime are not seen)");
                } else {
                    println!("{} config-style indicator(s) (static, pattern based, no per-family decoders):", items.len());
                    for i in &items { println!("  [{}] {:#x} ({}) {}  - {}", i.kind, i.offset, i.encoding, i.value, i.note); }
                }
            }
        }
        Cmd::Carve { out } => {
            let list = don::carve::carve(&p.bytes);
            if let Some(dir) = out {
                let o = don::carve::extract(&p.bytes, &list, dir.as_path())?;
                eprintln!("{}", don::carve::extract_text(list.len(), &dir.display().to_string(), &o));
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                print!("{}", don::carve::report_text(&p.bytes, &list));
            }
        }
        Cmd::Cert => if cli.json { println!("{}", serde_json::to_string_pretty(&p.certs)?) } else { print_certs(&p) },
        Cmd::Overlay => if cli.json { println!("{}", serde_json::to_string_pretty(&p.overlay)?) } else { print_overlay(&p) },
        Cmd::Entropy => {
            let regions = entropy::scan(&p);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&regions)?);
            } else if regions.is_empty() {
                println!("no 256-byte window above entropy 7.0 - no packed/encrypted blobs found");
            } else {
                println!("high-entropy regions (256-byte sliding window, threshold 7.0):");
                for r in &regions {
                    let sec = r.section.clone().unwrap_or_else(|| "(outside sections)".into());
                    println!("  {:#09x} .. {:#09x}  peak {:.2}  {}", r.offset, r.offset + r.size, r.peak, sec);
                }
            }
        }
        Cmd::Timeline => print_timeline(&p, cli.json)?,
        Cmd::YaraExport => {
            let rule = yara_export(&p, &cli.file);
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"rule": rule}))?) } else { println!("{rule}") }
        }
        Cmd::Similar { other } => {
            let other_bytes = std::fs::read(&*other).with_context(|| format!("cannot read {other}"))?;
            let h1 = fuzzy::hash(&p.bytes);
            let h2 = fuzzy::hash(&other_bytes);
            let score = fuzzy::compare(&h1, &h2).unwrap_or(0);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({
                    "file": cli.file, "ssdeep": h1,
                    "other": other, "other_ssdeep": h2,
                    "score": score,
                }))?);
            } else {
                println!("ssdeep  {}  {}", cli.file, h1);
                println!("ssdeep  {}  {}", other, h2);
                println!("similarity: {score}/100{}", if score == 100 { "  (identical or near-identical)" } else if score >= 50 { "  (likely same family)" } else { "" });
            }
        }
        Cmd::Hashes => {
            let h = hashes::compute(&p.bytes, &all_imports(&p), &p.sections);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&h)?);
            } else {
                println!("MD5    : {}", h.md5);
                println!("SHA256 : {}", h.sha256);
                match &h.imphash {
                    Some(ih) => println!("imphash: {ih}"),
                    None => println!("imphash: (no imports)"),
                }
                match &h.authentihash {
                    Some(a) => {
                        println!("auth   : {}", a.sha256);
                        println!("         {} section(s), {} B extra data, {} B certificate table (not hashed)", a.sections_hashed, a.extra_bytes, a.certificate_table_bytes);
                        if let Some(n) = &a.note {
                            println!("         {n}");
                        }
                    }
                    None => println!("auth   : (not computed: {})", h.authentihash_skipped.as_deref().unwrap_or("no reason recorded")),
                }
                println!("section hashes (SHA-256 of raw bytes):");
                for sh in &h.sections {
                    match &sh.sha256 {
                        Some(s) => println!("  {:<10}{}", sh.name, s),
                        None => println!("  {:<10}(no raw bytes)", sh.name),
                    }
                }
            }
        }
        Cmd::Compiler => {
            let s = strings::extract(&p.bytes, 5);
            let dets = compiler::detect(&p, &s);
            let die_hits = die::run(&cli.file);
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"detections": dets, "rich": p.rich, "die": die_hits}))?) } else { println!("{}", read_line(p.bytes.len(), s.len(), 5)); print_compiler(&p, &dets); print_die(&die_hits); }
        }
        Cmd::Apis => {
            let hits = apis::scan(&p.imports, &p.delay_imports);
            let sites = xrefs::api_call_sites(&xrefs::build(&p, 2000), &hits);
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"hits": hits, "call_sites": sites}))?) } else { print_apis(&hits); if !sites.is_empty() {
                println!("\ncall sites (from disassembly, capped at 16 per API):");
                for (api, v) in &sites {
                    let list: Vec<String> = v.iter().map(|a| format!("{a:#x}")).collect();
                    println!("  {api} <- {} site(s): {}", v.len(), list.join(", "));
                }
            } }
        }
        Cmd::Packed => {
            let v = verdict::analyze(&p);
            if cli.json { println!("{}", serde_json::to_string_pretty(&v)?) } else {
                println!("Verdict: {} (score {})", v.level, v.score);
                for r in &v.reasons { println!("  {r}"); }
                if v.reasons.is_empty() { println!("  no packing signals"); }
                // A named high-confidence hit is stronger evidence than the heuristic score, so say it
                // here instead of letting `packed` and `packers` disagree in silence.
                let named: Vec<String> = packers::detect(&p)
                    .into_iter()
                    .filter(|h| h.confidence == "high")
                    .map(|h| {
                        let ev = h.evidence.first().cloned().unwrap_or_default();
                        if ev.is_empty() {
                            format!("{} [{}, {} confidence]", h.name, h.kind, h.confidence)
                        } else {
                            format!("{} [{}, {} confidence] - {ev}", h.name, h.kind, h.confidence)
                        }
                    })
                    .collect();
                if !named.is_empty() {
                    println!("named detection: {}", named.join(", "));
                }
            }
        }
        Cmd::Strings { min_len } => {
            let s = strings::extract(&p.bytes, min_len);
            let stack = stackstr::scan(&p);
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"strings": s, "stack_strings": stack}))?) } else {
                for f in &s { println!("{:#08x} {:<7} {}", f.offset, f.encoding, f.text); }
                println!("{}", strings::summary_line(s.len(), min_len, p.bytes.len()));
                if !stack.is_empty() {
                    println!();
                    println!("stack strings:");
                    stackstr::print_human(&stack);
                }
            }
        }
        Cmd::Net => {
            memtrace::mark("net: after parse");
            let s = strings::extract(&p.bytes, 5);
            memtrace::mark("net: after strings");
            let n_strings = s.len();
            let io = strings::find_iocs(&s);
            memtrace::mark("net: after find_iocs");
            let ni = netscan::net_imports(&all_imports(&p));
            let ep = netscan::endpoints(&p, &s);
            memtrace::mark("net: after endpoints");
            // print_net ends with the packing verdict, which extracts its own
            // strings at floor 4. Releasing this list first keeps the two from
            // being alive together; the endpoint scan above already read it.
            drop(s);
            memtrace::mark("net: after releasing the string list");
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"network_imports": ni, "iocs": io, "endpoints": ep, "packed_verdict": verdict::analyze(&p)}))?) } else { println!("{}", read_line(p.bytes.len(), n_strings, 5)); print_net(&p, &ni, &io, &ep) }
        }
        Cmd::Live => {
            let conns = sys::connections();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&conns)?);
            } else {
                println!("{} live connections (running processes; the analyzed file was NOT executed):", conns.len());
                println!("{:<8} {:<24} {:<6} {:<22} {:<22} {}", "pid", "process", "proto", "local", "remote", "state");
                for c in conns.iter().take(200) {
                    println!("{:<8} {:<24} {:<6} {:<22} {:<22} {}", c.pid, c.process, c.protocol, c.local, c.remote, c.state);
                }
            }
        }
        Cmd::Info => {
            memtrace::mark("info: after parse");
            let (s, strings_cap) = strings::extract_capped(&p.bytes, 5);
            memtrace::mark("info: after strings");
            let n_strings = s.len();
            let io = strings::find_iocs(&s);
            memtrace::mark("info: after find_iocs");
            let ni = netscan::net_imports(&all_imports(&p));
            let h = hashes::compute(&p.bytes, &all_imports(&p), &p.sections);
            let dets = compiler::detect(&p, &s);
            let hits = apis::scan(&p.imports, &p.delay_imports);
            let ep = netscan::endpoints(&p, &s);
            // The packing verdict extracts its own strings at floor 4. Releasing
            // this list first keeps the two from being alive together; every
            // reader of it above has already run.
            drop(s);
            memtrace::mark("info: after releasing the string list");
            let v = verdict::analyze(&p);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({
                    "headers": p.headers, "hashes": h, "sections": p.sections, "imports": p.imports,
                    "delay_imports": p.delay_imports, "exports": p.exports, "pdb": p.pdb,
                    "resources": p.resources, "version_info": p.version_info, "manifest": p.manifest,
                    "tls": p.tls, "relocations": p.relocs, "certificates": p.certs, "overlay": p.overlay,
                    "rich_header": p.rich, "compiler": dets, "interesting_apis": hits,
                    "network_imports": ni, "iocs": io, "packed_verdict": v,
                    "strings_stage": strings_cap }))?);
            } else {
                println!("{}", read_line(p.bytes.len(), n_strings, 5));
                if let Some(note) = &strings_cap { println!("{note}"); }
            println!("=== HEADERS ==="); print_headers(&p.headers);
                println!("\n=== HASHES ===\nMD5    : {}\nSHA256 : {}", h.md5, h.sha256);
                if let Some(ih) = &h.imphash { println!("imphash: {ih}"); }
                println!("\n=== COMPILER / LANGUAGE ==="); print_compiler(&p, &dets);
                println!("=== SECTIONS ==="); print_table_sections(&p);
                println!("\n=== PACKED? ===\nVerdict: {} (score {})", v.level, v.score);
                for r in &v.reasons { println!("  {r}"); }
                println!("\n=== PDB ===");
                match &p.pdb { Some(x) => println!("{} | {} | age {}", x.path, x.guid, x.age), None => println!("none") }
                println!("\n=== TLS ==="); print_tls(&p);
                println!("\n=== RELOCATIONS ==="); print_relocs(&p);
                println!("\n=== CERTIFICATES ==="); print_certs(&p);
                println!("\n=== OVERLAY ==="); print_overlay(&p);
                println!("\n=== RESOURCES ==="); print_resources(&p);
                println!("\n=== EXPORTS ({}) ===", p.exports.len());
                for e in p.exports.iter().take(50) { println!("{:#010x}  {}", e.rva, e.name.clone().unwrap_or("<ordinal>".into())); }
                println!("\n=== IMPORTS ==="); print_imports(&p);
                println!("\n=== INTERESTING APIS ==="); print_apis(&hits);
                println!("\n=== NETWORK ==="); print_net(&p, &ni, &io, &ep);
            }
        }
        Cmd::Functions { max, with_apis } => {
            if !matches!(p.headers.bits, 32 | 64) { bail!("unsupported bitness"); }
            let mut d = disasm::Disassembler::new(&p);
            let funcs = d.discover(max);
            let show: Vec<_> = if with_apis {
                let hits = apis::scan(&p.imports, &p.delay_imports);
                let sites = xrefs::api_call_sites(&xrefs::build(&p, 2000), &hits);
                let addrs: std::collections::HashSet<u64> = sites.iter().flat_map(|(_, v)| v.iter().copied()).collect();
                funcs.iter()
                    .filter(|f| f.blocks.iter().any(|b| b.insns.iter().any(|i| addrs.contains(&i.ip()))))
                    .collect()
            } else { funcs.iter().collect() };
            for f in &show {
                let n: usize = f.blocks.iter().map(|b| b.insns.len()).sum();
                println!("{:#012x}  {:<28} {:>4} blocks {:>6} insns", f.start, f.name, f.blocks.len(), n);
            }
            println!("({} functions via recursive descent; indirect calls are not followed{})", show.len(), if with_apis { ", filtered to functions referencing an interesting API" } else { "" });
        }
        Cmd::Disasm { func, all } => {
            let mut d = disasm::Disassembler::new(&p);
            let funcs = d.discover(2000);
            let one = if all { None } else { Some(pick(&d, &funcs, &func)?) };
            let chosen: Vec<&disasm::Function> = if all { funcs.iter().collect() } else { vec![one.as_ref().unwrap()] };
            if cli.json {
                let v: Vec<_> = chosen.iter().map(|f| d.to_json(f)).collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let strings = disasm::string_map(&p, 4);
                for f in chosen { d.print_listing_refs(f, &strings); println!(); }
            }
        }
        Cmd::Graph { func, dot } => {
            let mut d = disasm::Disassembler::new(&p);
            let funcs = d.discover(2000);
            let f = pick(&d, &funcs, &func)?;
            if dot { d.print_dot(&f) } else if cli.json { println!("{}", serde_json::to_string_pretty(&d.to_json(&f))?) } else { d.print_graph(&f) }
        }
        Cmd::Pseudo { out: Some(dir), .. } => {
            let s = don::export_fn::export_all(&p, &dir, 5000)?;
            println!("exported {} function(s) to {} (one .c per function, all_functions.c, index.txt)", s.functions, s.dir);
        }
        Cmd::Pseudo { func, all, .. } => {
            let mut d = disasm::Disassembler::new(&p);
            let funcs = d.discover(2000);
            let one = if all { None } else { Some(pick(&d, &funcs, &func)?) };
            let chosen: Vec<&disasm::Function> = if all { funcs.iter().collect() } else { vec![one.as_ref().unwrap()] };
            let sigs = pseudo::signatures(&d, &funcs);
            for f in chosen { println!("{}", pseudo::render_with(&d, f, &sigs)); }
        }
        Cmd::Packers => {
            let hits = packers::detect(&p);
            let stubs = stub::identify(&p);
            let keys = keyscan::scan(&p);
            let previews = deobf::preview(&p, &keys);
            let die_hits = die::run(&cli.file);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({"builtin": hits, "stub_analysis": stubs, "key_candidates": keys, "decode_preview": previews, "die": die_hits}))?)
            } else {
                packers::print_human(&hits);
                println!();
                println!("stub section analysis:");
                stub::print_human(&stubs);
                println!();
                println!("decode-key candidates:");
                keyscan::print_human(&keys);
                println!();
                println!("decode preview:");
                deobf::print_human(&previews, keys.len(), p.sections.len());
                print_die(&die_hits);
            }
        }
        Cmd::Unpack { output, emu, steps } => {
            if emu {
                // The verdict layer owns what this mode may claim: a run that did not
                // meet all three rules is never reported as an unpack.
                let o = don::dynunpack::run(&cli.file, output.as_deref(), steps.unwrap_or(20_000_000))?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&don::dynunpack::to_json(&o))?);
                } else {
                    print!("{}", o.text);
                }
                return Ok(());
            }
            match unpack::unpack(&cli.file, output.as_deref()) {
                Ok(p) => {
                    let known = unpack::vmp_static_family(&p);
                    if cli.json {
                        let mut obj = unpack::static_unpack_json(&cli.file, output.as_deref())
                            .unwrap_or_else(|| serde_json::json!({"report": p.clone()}));
                        if let Some((name, reason)) = known {
                            obj["family"] = serde_json::json!({"name": name, "reason": reason});
                        }
                        println!("{}", serde_json::to_string_pretty(&obj)?);
                    } else {
                        println!("{p}");
                        let outcome = unpack::unpack_outcome(&p);
                        if let Some(line) = unpack::families_line_with_known(&cli.file, Some(outcome), known) {
                            println!("{line}");
                        }
                    }
                }
                Err(e) => {
                    let refused = unpack::is_refusal(&e.to_string());
                    let why = format!("not extracted: {e}");
                    if let Some(line) = unpack::families_line_with(&cli.file, Some(&why)) {
                        println!("{line}");
                    }
                    if refused {
                        println!("unpack: {e}");
                    } else {
                        eprintln!("unpack: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        Cmd::Anomalies => {
            let found = anomaly::scan(&p);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&found)?)
            } else {
                if found.is_empty() { println!("no structural anomalies found"); }
                for an in &found {
                    println!("  [{}] {}", an.severity, an.title);
                    println!("      {}", an.detail);
                }
            }
        }
        Cmd::Crypto => {
            let hits = crypto::scan(&p);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&hits)?)
            } else {
                print!("{}", crypto::report_text(p.bytes.len(), p.imports.len() + p.delay_imports.len(), &hits));
            }
        }
        Cmd::Behavior => {
            let s = strings::extract(&p.bytes, 5);
            let strs: Vec<String> = s.iter().map(|f| f.text.clone()).collect();
            let bs = behavior::scan_parsed(&p, &strs);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&bs)?)
            } else {
                println!("{}", read_line(p.bytes.len(), s.len(), 5));
                if bs.is_empty() { println!("no behavior patterns matched (static capability analysis - a miss is not proof of absence)"); }
                for b in &bs {
                    println!("  [{} / {}] {}", b.category, b.confidence, b.name);
                    println!("      {}", b.explanation);
                    for e in &b.evidence { println!("      - {e}"); }
                }
            }
        }
        Cmd::Profile { emulate } => {
            let s = strings::extract(&p.bytes, 5);
            let strs: Vec<String> = s.iter().map(|f| f.text.clone()).collect();
            let er = if emulate {
                match emu::Emu::load(&p, 1_000_000) {
                    Ok(e) => Some(e.run()),
                    Err(e) => { eprintln!("note: emulation skipped ({e}); static evidence only"); None }
                }
            } else { None };
            let mut pr = don::profile::build(&p, &strs, er.as_ref());
            // If a payload can be decoded, say so here: the profile is where a
            // reader looks for "what does this file actually do". The decode pass
            // has a fixed time budget, so it is not spent on a file whose sections
            // already say the code is not in it: that attempt cannot succeed, and
            // the skip is stated rather than left as silence.
            let dec = match pr.packing.clone() {
                Some(fact) => {
                    eprintln!("decode pass: not attempted - {fact}. Nothing was tried, so nothing is reported as undecoded.");
                    None
                }
                None => Some(don::autodecode::decode_file(&p.bytes, Some(&p))),
            };
            if let Some(dec) = &dec {
                if let Some(a) = &dec.artifact {
                    let chain: Vec<String> = dec
                        .layers
                        .iter()
                        .map(|l| if l.key.is_empty() { l.method.clone() } else { format!("{} key {}", l.method, l.key) })
                        .collect();
                    pr.does.push(format!("decodes its payload: {} -> {} ({} bytes)", chain.join(" -> "), a.kind, a.size));
                    for i in a.indicators.iter().take(4) {
                        pr.does.push(format!("recovered indicator: {i}"));
                    }
                }
            }
            if cli.json { println!("{}", serde_json::to_string_pretty(&pr)?) } else { println!("{}", read_line(p.bytes.len(), s.len(), 5)); don::profile::print_human(&pr) }
        }
        Cmd::Xrefs { to, from, max } => {
            let r = xrefs::build(&p, max);
            let to_addr = to.as_deref().map(|s| parse_addr(s).with_context(|| format!("bad address '{s}'"))).transpose()?;
            let to_addr = to_addr.map(|a| if a < p.headers.image_base { a + p.headers.image_base } else { a });
            let from_addr = from.as_deref().map(|s| parse_addr(s).with_context(|| format!("bad address '{s}'"))).transpose()?;
            let from_addr = from_addr.map(|a| if a < p.headers.image_base { a + p.headers.image_base } else { a });
            if cli.json { println!("{}", serde_json::to_string_pretty(&r)?) } else { xrefs::print_human(&r, to_addr, from_addr) }
        }
        Cmd::Callgraph { dot, max } => {
            let r = xrefs::build(&p, max);
            if cli.json { println!("{}", serde_json::to_string_pretty(&r.call_graph)?) } else { xrefs::print_callgraph(&r, dot) }
        }
        Cmd::Mitre => {
            let hits = apis::scan(&p.imports, &p.delay_imports);
            let m = mitre::map(&hits);
            let sc = mitre::score(&hits);
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"techniques": m, "capability_score": sc}))?) } else { mitre::print_human(&m, &sc) }
        }
        Cmd::Classify => {
            let s = strings::extract(&p.bytes, 5);
            let c = classify::classify(&s);
            if cli.json { println!("{}", serde_json::to_string_pretty(&c)?) } else { println!("{}", read_line(p.bytes.len(), s.len(), 5)); classify::print_human(&c) }
        }
        Cmd::Loadconfig => {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({"load_config": p.load_config, "facts": p.load_config_facts()}))?);
            } else {
                print_loadconfig(&p);
            }
        }
        Cmd::Exceptions => {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&p.exceptions)?);
            } else {
                println!("{} RUNTIME_FUNCTION entries (.pdata):", p.exceptions.len());
                for e in p.exceptions.iter().take(100) {
                    println!("  {:#010x} - {:#010x}  unwind {:#010x}", e.begin_rva, e.end_rva, e.unwind_rva);
                }
                if p.exceptions.len() > 100 { println!("  ... +{} more (--json for all)", p.exceptions.len() - 100); }
            }
        }
        Cmd::Report { html, md, json_file, vm_artifacts, vt } => {
            let s = strings::extract(&p.bytes, 5);
            let io = strings::find_iocs(&s);
            let ni = netscan::net_imports(&all_imports(&p));
            let h = hashes::compute(&p.bytes, &all_imports(&p), &p.sections);
            let dets = compiler::detect(&p, &s);
            let hits = apis::scan(&p.imports, &p.delay_imports);
            let pk = packers::detect(&p);
            let m = mitre::map(&hits);
            let sc = mitre::score(&hits);
            let api_sites = xrefs::api_call_sites(&xrefs::build(&p, 2000), &hits);
            let mode = cli.mode.clone().unwrap_or_else(|| don::config::load().mode().to_string());
            let dynamic = if mode == "static" { None } else {
                Some(run_dynamic(&cli.file, &p.bytes, None, None, None, cli.yes, 1800, None, None)?)
            };
            let vm_ev = match &vm_artifacts {
                Some(dir) => Some(vmcorr::gather(std::path::Path::new(dir)).map_err(|e| anyhow::anyhow!("vm-artifacts: {e}"))?),
                None => None,
            };
            let vm_corr = vm_ev.as_ref().map(|ev| vmcorr::correlate(&p, ev));
            let mut v = verdict::analyze(&p);
            verdict::add_dynamic_reasons(&mut v, dynamic.as_ref(), vm_corr.as_ref());
            let prof = don::profile::build(&p, &s.iter().map(|f| f.text.clone()).collect::<Vec<_>>(), None);
            let die_r = don::die_js::analyze(&p.bytes, 0);
            let ransom_r = don::ransom::analyze(&p, &s.iter().map(|f| f.text.clone()).collect::<Vec<_>>());
            let vt_r = if vt {
                let key = don::vt::load_key().ok_or_else(|| anyhow::anyhow!("--vt needs a saved VirusTotal API key (don FILE vt --set-key)"))?;
                eprintln!("VirusTotal: looking up the sha256 only, the file is not uploaded");
                Some(don::vt::lookup(&key, &h.sha256, false).map_err(|e| anyhow::anyhow!(e))?)
            } else { None };
            let ep = netscan::endpoints(&p, &s);
            let (stack, stack_functions) = stackstr::scan_counted(&p);
            // The yara-x pass over the bundled rule files, carried into the
            // report as its own section: a different engine and rule set from
            // the verdict's own score, so the two are never added together.
            let rule_sec = report::scan_bundled(&p.bytes);
            let d = report::ReportData {
                path: &cli.file, p: &p, hashes: &h, verdict: &v, compiler: &dets,
                packers: &pk, net_imports: &ni, iocs: &io, endpoints: &ep, mitre: &m, score: &sc,
                stack_strings: &stack, stack_functions, previews: &deobf::preview(&p, &keyscan::scan(&p)),
                api_hits_checked: hits.len(), strings_examined: s.len(), strings_floor: 5,
                api_sites: &api_sites,
                rules: Some(&rule_sec),
            };
            let mut wrote = false;
            if let Some(path) = html {
                let h = report::html(&d);
                let h = match &dynamic { Some(x) => don::cape_client::append_html(&h, x), None => h };
                let h = match (&vm_ev, &vm_corr) { (Some(ev), Some(c)) => vmcorr::append_html(&h, ev, c), _ => h };
                let h = don::profile::append_html(&h, &prof, &ransom_r, vt_r.as_ref());
                let h = don::die_js::append_html(&h, &die_r);
                std::fs::write(&path, h)?;
                println!("wrote {path}");
                wrote = true;
            }
            if let Some(path) = md {
                let h = report::markdown(&d);
                let h = match &dynamic { Some(x) => don::cape_client::append_markdown(&h, x), None => h };
                let h = match (&vm_ev, &vm_corr) { (Some(ev), Some(c)) => vmcorr::append_markdown(&h, ev, c), _ => h };
                let h = don::profile::append_markdown(&h, &prof, &ransom_r, vt_r.as_ref());
                let h = don::die_js::append_markdown(&h, &die_r);
                std::fs::write(&path, h)?;
                println!("wrote {path}");
                wrote = true;
            }
            if let Some(path) = json_file {
                let h = report::json(&d);
                let mut h = match &dynamic { Some(x) => don::cape_client::merge_json(&h, x), None => h };
                if let (Some(ev), Some(c)) = (&vm_ev, &vm_corr) {
                    let mut j: serde_json::Value = serde_json::from_str(&h)?;
                    j["vm_correlation"] = json!({"events": ev, "correlation": c});
                    h = serde_json::to_string_pretty(&j)?;
                }
                let h = don::profile::merge_json(&h, &prof, &ransom_r, vt_r.as_ref());
                let h = don::die_js::merge_json(&h, &die_r);
                std::fs::write(&path, h)?;
                println!("wrote {path}");
                wrote = true;
            }
            if !wrote { bail!("give --html <file>, --md <file> and/or --json-file <file>") }
        }
        Cmd::Switches => {
            let tables = switch::find(&p, 500);
            if cli.json { println!("{}", serde_json::to_string_pretty(&tables)?) } else { switch::print_human(&tables) }
        }
        Cmd::Deadcode => {
            let r = deadcode::analyze(&p, 500);
            if cli.json { println!("{}", serde_json::to_string_pretty(&r)?) } else { deadcode::print_human(&r) }
        }
        Cmd::VmCorrelate { artifacts } => {
            let ev = vmcorr::gather(std::path::Path::new(&artifacts)).map_err(|e| anyhow::anyhow!("vm-correlate: {e}"))?;
            let c = vmcorr::correlate(&p, &ev);
            if cli.json { println!("{}", serde_json::to_string_pretty(&json!({"events": ev, "correlation": c}))?) } else { vmcorr::print_human(&cli.file, &ev, &c) }
        }
        Cmd::VmHandoff { i_have_an_isolated_offline_vm, out } => {
            println!("{}", vmhandoff::CHECKLIST);
            match vmhandoff::build(std::path::Path::new(&cli.file), out.as_deref().map(std::path::Path::new), i_have_an_isolated_offline_vm) {
                Ok(h) => {
                    println!("hand-off folder ready: {}", h.dir.display());
                    println!("  sample.bin  ({} bytes, sha256 {})", h.size, h.sha256);
                    println!("  MANIFEST.sha256  README.txt");
                    println!("Carry the folder into your isolated VM (network OFF). Don never ran it and never will.");
                }
                Err(e) => { println!("{e}"); std::process::exit(1); }
            }
        }
        Cmd::Emulate { steps, trace, trace_at, trace_copy, asm, dump, watch_addr, watch_reg, watch_stop, prov_depth, anti_analysis } => {
            let at = match trace_at.as_deref() {
                Some(spec) => Some(parse_addr(spec).ok_or_else(|| anyhow::anyhow!("--trace-at needs a hex address, got {spec}"))?),
                None => None,
            };
            let asm = match asm.as_deref() {
                Some(spec) => Some(parse_span(spec, "--asm")?),
                None => None,
            };
            let dump = match dump.as_deref() {
                Some(spec) => Some(parse_span(spec, "--dump")?),
                None => None,
            };
            let watch = match watch_addr.as_deref() {
                Some(spec) => Some(parse_addr(spec).ok_or_else(|| anyhow::anyhow!("--watch-addr needs a hex address, got {spec}"))?),
                None => None,
            };
            let watch_reg = match watch_reg.as_deref() {
                Some(name) => Some(emu::reg_index(name).ok_or_else(|| anyhow::anyhow!("--watch-reg needs a register name, got {name}"))?),
                None => None,
            };
            if watch_stop.is_some() && watch.is_none() {
                return Err(anyhow::anyhow!("--watch-stop needs --watch-addr"));
            }
            let mut e = emu::Emu::load(&p, steps).map_err(|e| anyhow::anyhow!("emulator: {e}"))?;
            e = e.with_anti_analysis(anti_analysis == "on");
            if trace || at.is_some() {
                e = e.with_trace(true, None).with_trace_max(256).with_trace_at(at);
            }
            if trace_copy {
                e = e.with_trace_copy(true);
            }
            if asm.is_some() {
                e = e.with_asm(asm);
            }
            if dump.is_some() {
                e = e.with_debug(0, dump);
            }
            if watch.is_some() {
                e = e.with_watch_addr(watch);
            }
            if watch_reg.is_some() {
                e = e.with_watch_reg(watch_reg);
            }
            if watch_stop.is_some() {
                e = e.with_watch_stop(watch_stop);
            }
            if let Some(n) = prov_depth {
                e = e.with_prov_cap(n);
            }
            let r = e.run();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&r)?)
            } else {
                emu::print_human(&r);
                if let Some(w) = watch {
                    print_watch(&r, w);
                }
                if let Some(i) = watch_reg {
                    print_reg_watch(&r, i);
                }
            }
        }
        Cmd::AntiAnalysis { steps, list } => {
            if list {
                print!("{}", don::antianalysis::table_text());
                return Ok(());
            }
            let off = emu::Emu::load(&p, steps)
                .map_err(|e| anyhow::anyhow!("emulator: {e}"))?
                .with_anti_analysis(false)
                .run();
            let on = emu::Emu::load(&p, steps)
                .map_err(|e| anyhow::anyhow!("emulator: {e}"))?
                .with_anti_analysis(true)
                .run();
            if cli.json {
                let doc = json!({
                    "unpatched": off,
                    "patched": on,
                    "comparison": don::antianalysis::compare_text(&off, &on),
                    "patches": don::antianalysis::PATCHES,
                });
                println!("{}", serde_json::to_string_pretty(&doc)?)
            } else {
                print!("{}", don::antianalysis::compare_text(&off, &on));
            }
        }
        Cmd::Diff { other } => {
            let obytes = std::fs::read(&other).with_context(|| format!("cannot read {other}"))?;
            let op = pe_info::parse(obytes)?;
            let d = diff::diff(&cli.file, &p, &other, &op);
            if cli.json { println!("{}", serde_json::to_string_pretty(&d)?) } else { diff::print_human(&d) }
        }
        Cmd::Xstrings => {
            let data = if p.bytes.len() > 16 * 1024 * 1024 { &p.bytes[..16 * 1024 * 1024] } else { &p.bytes[..] };
            let hits = xstrings::scan(data, xstrings::baseline(data));
            if cli.json { println!("{}", serde_json::to_string_pretty(&hits)?) } else { xstrings::print_human(&hits) }
        }
        Cmd::Batch { .. } => unreachable!(),
    }
    Ok(())
}

fn print_loadconfig(p: &pe_info::Parsed) {
    for line in p.load_config_facts().lines() {
        println!("{line}");
    }
    if let Some(lc) = &p.load_config {
        if let Some(x) = lc.guard_cf_check { println!("  Guard CF check function ptr: {x:#x}"); }
        if let Some(x) = lc.guard_cf_dispatch { println!("  Guard CF dispatch function ptr: {x:#x}"); }
        if let Some(t) = lc.guard_cf_function_table { println!("  Guard CF function table: {t:#x} ({} functions)", lc.guard_cf_function_count); }
        if !lc.guard_flags.is_empty() { println!("  guard flags: {}", lc.guard_flags.join(" | ")); }
    }
}

/// Batch mode: scan a directory, print one JSON line per PE + a summary line. (#79)
fn run_batch(dir: &str, html_file: Option<&std::path::Path>, baseline: Option<&std::path::Path>) -> Result<()> {
    let mut rows: Vec<serde_json::Value> = Vec::new();
    let mut base: std::collections::HashMap<String, String> = std::collections::HashMap::new(); // file -> sha256
    if let Some(b) = baseline {
        for line in std::fs::read_to_string(b).with_context(|| format!("cannot read baseline {}", b.display()))?.lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                if let (Some(f), Some(h)) = (v["file"].as_str(), v["sha256"].as_str()) { base.insert(f.to_string(), h.to_string()); }
            }
        }
    }
    let mut seen: std::collections::HashSet<String> = Default::default();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("cannot read directory {dir}"))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    let mut analyzed = 0usize;
    let mut flagged = 0usize;
    for path in entries {
        let name = path.to_string_lossy().to_string();
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let p = match pe_info::parse(bytes.clone()) {
            Ok(p) => p,
            Err(_) => {
                // non-PE: Java archive, Office document or script text
                let (kind, score, nfind) = if don::office_scan::is_office(&bytes) {
                    let r = don::office_scan::scan(&bytes); ("office", r.score, r.findings.len())
                } else if don::java_scan::is_java(&bytes) {
                    let r = don::java_scan::scan(&bytes); ("java", r.score, r.findings.len())
                } else if don::script_scan::looks_like_script(&bytes) {
                    let r = don::script_scan::scan(&bytes); ("script", r.score, r.findings.len())
                } else { continue };
                analyzed += 1;
                if score >= 30 { flagged += 1; }
                let level = if score >= 60 { "high" } else if score >= 30 { "suspicious" } else { "low" };
                let sha = hashes::hex(&hashes::sha256(&bytes));
                let status = match base.get(&name) { None if baseline.is_some() => "new", Some(old) if *old != sha => "changed", Some(_) => "unchanged", None => "" };
                let row = json!({"file": name, "status": status, "verdict": level, "capability_score": score, "toolchain": kind,
                    "packers": Vec::<String>::new(), "signed": null, "payloads": nfind, "sha256": sha, "md5": hashes::hex(&hashes::md5(&bytes))});
                seen.insert(name.clone());
                println!("{}", serde_json::to_string(&row)?);
                rows.push(row);
                continue;
            }
        };
        analyzed += 1;
        let s = strings::extract(&p.bytes, 5);
        let io = strings::find_iocs(&s);
        let v = verdict::analyze(&p);
        let h = hashes::compute(&p.bytes, &all_imports(&p), &p.sections);
        let dets = compiler::detect(&p, &s);
        let pk = packers::detect(&p);
        let hits = apis::scan(&p.imports, &p.delay_imports);
        let sc = mitre::score(&hits);
        if v.level != "normal" || !pk.is_empty() || sc.score > 30 {
            flagged += 1;
        }
        let sig = authenticode::check(&p);
        let status = match base.get(&name) { None if baseline.is_some() => "new", Some(old) if *old != h.sha256 => "changed", Some(_) => "unchanged", None => "" };
        seen.insert(name.clone());
        let row = json!({
            "file": name,
            "status": status,
            "signed": sig.signed,
            "digest_matches": sig.digest_matches,
            "payloads": carve::carve(&p.bytes).len(),
            "md5": h.md5,
            "sha256": h.sha256,
            "verdict": v.level,
            "verdict_score": v.score,
            "capability_score": sc.score,
            "toolchain": dets.first().map(|d| d.toolchain.clone()),
            "packers": pk.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
            // The name alone loses the detector's confidence, so a low-confidence hit read like a
            // confirmed one. Keep "packers" for compatibility and say how sure each hit is here.
            "packer_hits": pk.iter().map(|p| json!({"name": p.name, "kind": p.kind, "confidence": p.confidence})).collect::<Vec<_>>(),
            "imports": p.imports.len() + p.delay_imports.len(),
            "urls": io.urls.len(),
            "ips": io.ips.len(),
            "domains": io.domains.len(),
        });
        println!("{}", serde_json::to_string(&row)?);
        rows.push(row);
    }
    let mut removed: Vec<&String> = base.keys().filter(|k| !seen.contains(*k)).collect();
    removed.sort();
    for r in &removed { eprintln!("removed since baseline: {r}"); }
    if let Some(path) = html_file {
        let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let mut h = String::from("<!doctype html><meta charset=utf-8><title>don batch report</title><style>body{font:14px sans-serif;background:#0d1117;color:#e6edf3;padding:20px}table{border-collapse:collapse}td,th{border:1px solid #30363d;padding:4px 8px;text-align:left}th{background:#161b22}</style><h1>don batch report</h1><p>Static analysis only; no file was executed.</p><table><tr><th>file</th><th>status</th><th>verdict</th><th>capability</th><th>toolchain</th><th>packers</th><th>signed</th><th>payloads</th><th>sha256</th></tr>");
        for r in &rows {
            let g = |k: &str| match &r[k] { serde_json::Value::String(s) => s.clone(), serde_json::Value::Null => String::new(), v => v.to_string() };
            let pk = r["packers"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>", esc(&g("file")), esc(&g("status")), esc(&g("verdict")), esc(&g("capability_score")), esc(&g("toolchain")), esc(&pk), esc(&g("signed")), esc(&g("payloads")), esc(&g("sha256"))));
        }
        h.push_str("</table>");
        if !removed.is_empty() { h.push_str("<h2>Removed since baseline</h2><ul>"); for r in &removed { h.push_str(&format!("<li>{}</li>", esc(r))); } h.push_str("</ul>"); }
        std::fs::write(path, h)?;
        eprintln!("wrote {}", path.display());
    }
    eprintln!("batch: {analyzed} files analyzed (PE, Java, Office, script), {flagged} flagged");
    Ok(())
}

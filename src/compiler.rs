//! Language / toolchain detection: what built this file?
//! Evidence-based: every claim lists the clues it came from.
//! Sources, strongest first:
//!   tier 1 structure: CLR header (.NET), Rich header (Microsoft link.exe), section names (Delphi CODE/BSS)
//!   tier 2 runtime markers: Go build ID, /rustc/ paths, panic/unwind symbols, PyInstaller/AutoIt/NSIS magic
//!   tier 3 weak: linker version, a single text string, imports. Weak clues never decide alone.
//! A language verdict (Rust, Go, Delphi, .NET...) absorbs the linker/CRT clues as a note ("linked with MSVC link.exe"),
//! it does not produce a second competing verdict. If nothing reliable is found the answer is "unknown".
use crate::pe_info::Parsed;
use crate::strings::Found;
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct Detection {
    pub toolchain: String,
    pub confidence: &'static str, // "high" | "medium" | "low"
    pub evidence: Vec<String>,
    /// "language" (what the program is written in), "toolchain" (C/C++ compiler/linker) or "unknown"
    pub kind: &'static str,
}

fn has_string(strings: &[Found], needle: &str) -> Option<String> {
    let n = needle.to_ascii_lowercase();
    strings.iter().find(|f| f.text.to_ascii_lowercase().contains(&n)).map(|f| {
        // a long blob of run-together text (Go keeps all strings in one blob): show the marker, not the blob
        if f.text.chars().count() > 60 {
            format!("string containing \"{needle}\" (inside a long text blob)")
        } else {
            format!("string: \"{}\"", f.text)
        }
    })
}

/// Map linker version major.minor to a Visual Studio release (approximate).
fn linker_vs(major: &str, minor: &str) -> Option<String> {
    let maj: u32 = major.parse().ok()?;
    let min: u32 = minor.parse().ok()?;
    Some(match (maj, min) {
        (14, 0) => "MSVC / Visual Studio 2015 (linker 14.0)".to_string(),
        (14, 10..=19) => format!("MSVC / Visual Studio 2017 (linker 14.{min})"),
        (14, 20..=29) => format!("MSVC / Visual Studio 2019 (linker 14.{min})"),
        (14, 30..=49) => format!("MSVC / Visual Studio 2022 (linker 14.{min})"),
        (12, _) => "MSVC / Visual Studio 2013 (linker 12.x)".to_string(),
        (11, _) => "MSVC / Visual Studio 2012 (linker 11.x)".to_string(),
        (10, _) => "MSVC / Visual Studio 2010 (linker 10.x)".to_string(),
        (9, _) => "MSVC / Visual Studio 2008 (linker 9.x)".to_string(),
        (8, _) => "MSVC / Visual Studio 2005 (linker 8.x)".to_string(),
        (6, _) => "MSVC / Visual C++ 6.0 era".to_string(),
        (2, 10..=99) => "likely MinGW/GCC ld (linker 2.x)".to_string(),
        _ => return None,
    })
}


/// case-sensitive marker search (short identifiers like "TObject" must not match "GetObjectA")
fn count_markers_cs(strings: &[Found], needles: &[&str]) -> Vec<String> {
    needles.iter().filter_map(|n| strings.iter().find(|f| f.text.contains(n)).map(|_| format!("string: \"{n}\""))).collect()
}

fn count_markers(strings: &[Found], needles: &[&str]) -> Vec<String> {
    needles.iter().filter_map(|n| has_string(strings, n)).collect()
}

pub fn detect(p: &Parsed, strings: &[Found]) -> Vec<Detection> {
    let mut langs: Vec<Detection> = Vec::new();
    let mut tools: Vec<Detection> = Vec::new();
    let names: Vec<&str> = p.sections.iter().map(|s| s.name.as_str()).collect();

    // ---- linker / C runtime clues (collected first, attached to a language verdict if there is one)
    let mut msvc_ev = Vec::new();
    let mut msvc_strong = false;
    if !p.rich.is_empty() {
        let parts: Vec<String> = p.rich.iter().take(6).map(|r| format!("{} build {} x{}", r.tool, r.build, r.count)).collect();
        msvc_ev.push(format!("Rich header present (written by Microsoft link.exe): {}", parts.join("; ")));
        msvc_strong = true;
    }
    let mut lv = p.headers.linker_version.split('.');
    if let (Some(maj), Some(min)) = (lv.next(), lv.next()) {
        if let Some(vs) = linker_vs(maj, min) {
            if vs.starts_with("MSVC") && msvc_strong {
                msvc_ev.push(format!("linker version {} => {vs}", p.headers.linker_version));
            } else if vs.starts_with("MSVC") {
                msvc_ev.push(format!("linker version {} would match {vs} (weak: other linkers use these numbers too)", p.headers.linker_version));
            }
        }
    }
    for i in &p.imports {
        let d = i.dll.to_ascii_lowercase();
        if (d.starts_with("msvcr") && d != "msvcrt.dll") || d.starts_with("msvcp") || d.starts_with("vcruntime") || d.starts_with("ucrtbase") {
            msvc_ev.push(format!("imports {} (Microsoft C runtime)", i.dll));
            msvc_strong = true;
            break;
        }
    }
    if let Some(e) = has_string(strings, "Microsoft Visual C++ Runtime") {
        msvc_ev.push(e);
    }
    let mut gcc_ev = Vec::new();
    for needle in ["Mingw-w64 runtime failure", "GCC: (", "__mingw_", "libgcc_s", "mingw32"] {
        if let Some(e) = has_string(strings, needle) {
            gcc_ev.push(e);
        }
    }
    let mut cygwin = false;
    for i in &p.imports {
        let d = i.dll.to_ascii_lowercase();
        if d.starts_with("libgcc") || d.starts_with("libstdc++") || d.starts_with("libwinpthread") {
            gcc_ev.push(format!("imports {} (GCC/MinGW runtime)", i.dll));
        }
        if d == "cygwin1.dll" {
            cygwin = true;
        }
    }
    if let (Some(maj), Some(min)) = (p.headers.linker_version.split('.').next(), p.headers.linker_version.split('.').nth(1)) {
        if let Some(vs) = linker_vs(maj, min) {
            if vs.starts_with("likely MinGW") && p.rich.is_empty() {
                gcc_ev.push(format!("linker version {} => GNU ld (weak on its own)", p.headers.linker_version));
            }
        }
    }
    let linker_note: Option<String> = if msvc_strong {
        Some("linked with the Microsoft toolchain (link.exe / MSVC C runtime)".into())
    } else if gcc_ev.len() >= 2 {
        Some("linked with the GNU toolchain (MinGW / GCC runtime)".into())
    } else {
        None
    };

    // ---- .NET: only a real CLR header counts
    if p.headers.is_dotnet {
        let mut ev = vec!["CLR header data directory is present".to_string()];
        if p.imports.iter().any(|i| i.dll.eq_ignore_ascii_case("mscoree.dll")) {
            ev.push("imports mscoree.dll (the .NET runtime shim)".into());
        }
        if let Some(e) = has_string(strings, "mscorlib") {
            ev.push(e);
        }
        langs.push(Detection { toolchain: ".NET (C# / VB.NET / F#): IL bytecode, native disassembly only covers the tiny stub".into(), confidence: "high", evidence: ev, kind: "language" });
    }

    // ---- Rust: runtime/panic/path markers (each distinct marker counts once)
    let rust = count_markers(strings, &["rust_begin_unwind", "rust_panic", "rust_eh_personality", "/rustc/", "core::panicking", "RUST_BACKTRACE", ".cargo\\registry", ".cargo/registry", "called `Option::unwrap()`", "called `Result::unwrap()`", "attempt to subtract with overflow", "library\\std\\src", "library/std/src"]);
    if !rust.is_empty() && !p.headers.is_dotnet {
        let conf = if rust.len() >= 2 { "high" } else { "low" };
        let mut ev = rust;
        if conf == "low" { ev.push("only one marker found: weak, could be a quoted string".into()); }
        if let Some(n) = &linker_note { ev.push(format!("toolchain: {n} (normal for Rust)")); }
        langs.push(Detection { toolchain: if conf == "high" { "Rust (rustc)".into() } else { "possibly Rust (rustc), one weak marker".into() }, confidence: conf, evidence: ev, kind: "language" });
    }

    // ---- Go
    let go = count_markers(strings, &["Go build ID:", "go.buildid", "runtime.goexit", "runtime.main", "golang.org/x/", "runtime.morestack"]);
    let mut go = go;
    // Go version string such as "go1.21.5" and the pclntab header magic (works even when the build is stripped)
    if let Some(f) = strings.iter().find(|f| { let t = f.text.trim(); t.len() >= 6 && t.len() <= 16 && t.starts_with("go1.") && t[4..].chars().next().is_some_and(|ch| ch.is_ascii_digit()) && t.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '.') }) {
        go.push(format!("string: \"{}\" (Go toolchain version)", f.text.trim()));
    }
    let pcln = p.bytes.windows(8).any(|w| (w[..4] == [0xFB, 0xFF, 0xFF, 0xFF] || w[..4] == [0xFA, 0xFF, 0xFF, 0xFF] || w[..4] == [0xF0, 0xFF, 0xFF, 0xFF] || w[..4] == [0xF1, 0xFF, 0xFF, 0xFF]) && w[4] == 0 && w[5] == 0 && (w[6] == 1 || w[6] == 2 || w[6] == 4) && (w[7] == 4 || w[7] == 8));
    if pcln { go.push("Go pclntab header found (runtime function table)".into()); }
    let go_id = go.iter().any(|e| e.contains("Go build ID") || e.contains("go.buildid") || e.contains("pclntab"));
    if (go_id || go.len() >= 2) && !p.headers.is_dotnet {
        let mut ev = go;
        ev.push("Go uses its own linker and runtime, no MSVC/GCC involved".into());
        langs.push(Detection { toolchain: "Go (golang)".into(), confidence: "high", evidence: ev, kind: "language" });
    } else if go.len() == 1 {
        langs.push(Detection { toolchain: "possibly Go, one weak marker".into(), confidence: "low", evidence: go, kind: "language" });
    }

    // ---- Delphi / Free Pascal
    let mut d_ev = Vec::new();
    let sec_delphi = names.contains(&"CODE") && names.contains(&"BSS");
    if sec_delphi {
        d_ev.push("sections named CODE + BSS (classic Delphi / Borland layout)".to_string());
    }
    let d_marks = count_markers_cs(strings, &["Software\\Borland\\Delphi", "Embarcadero Delphi", "Borland Delphi", "FastMM", "TObject", "System.SysUtils", "Borland Shared"]);
    d_ev.extend(d_marks.iter().cloned());
    if (sec_delphi && !d_marks.is_empty()) || d_marks.len() >= 2 {
        langs.push(Detection { toolchain: "Delphi / Object Pascal".into(), confidence: "high", evidence: d_ev, kind: "language" });
    } else if sec_delphi || d_marks.len() == 1 {
        langs.push(Detection { toolchain: "possibly Delphi, one weak marker".into(), confidence: "low", evidence: d_ev, kind: "language" });
    }

    // ---- Nim / Zig (weak by nature: they compile through C or LLVM and leave few marks)
    let nim_refs = strings.iter().filter(|f| f.text.trim_end().ends_with(".nim")).count();
    let nim_marks = count_markers(strings, &["NimMainInner", "NimMain", "nimGC_", "@nimbase"]);
    if nim_refs >= 3 || !nim_marks.is_empty() {
        let strong = nim_marks.len() >= 2 || (!nim_marks.is_empty() && nim_refs >= 3) || nim_refs >= 5;
        let mut ev = nim_marks;
        if nim_refs >= 3 { ev.push(format!("{nim_refs} strings reference .nim source files")); }
        if let Some(n) = &linker_note { ev.push(format!("toolchain: {n}")); }
        langs.push(Detection { toolchain: if strong { "Nim".into() } else { "possibly Nim".into() }, confidence: if strong { "high" } else { "low" }, evidence: ev, kind: "language" });
    }
    let zig = count_markers(strings, &["zig-cache", "ziglang", "\\zig\\lib\\std", "/zig/lib/std"]);
    if !zig.is_empty() {
        langs.push(Detection { toolchain: "possibly Zig".into(), confidence: if zig.len() >= 2 { "medium" } else { "low" }, evidence: zig, kind: "language" });
    }

    // ---- packagers / installers (these wrap another program, so they are reported next to the language)
    let py = count_markers(strings, &["PYZ-", "pyi-bootloader", "MEIPASS", "pyi-windows", "Py_Initialize"]);
    if py.iter().any(|e| e.contains("PYZ-") || e.contains("pyi-") || e.contains("MEIPASS")) {
        langs.push(Detection { toolchain: "Python packaged with PyInstaller".into(), confidence: if py.len() >= 2 { "high" } else { "medium" }, evidence: py, kind: "language" });
    }
    if let Some(e) = has_string(strings, "AU3!EA06") {
        langs.push(Detection { toolchain: "AutoIt script (compiled)".into(), confidence: "high", evidence: vec![e], kind: "language" });
    } else if let Some(e) = has_string(strings, "This is a compiled AutoIt script") {
        langs.push(Detection { toolchain: "AutoIt script (compiled)".into(), confidence: "medium", evidence: vec![e], kind: "language" });
    }
    let nsis = count_markers(strings, &["Nullsoft Install System", "NSIS Error", "NullsoftInst"]);
    if !nsis.is_empty() {
        langs.push(Detection { toolchain: "NSIS installer package".into(), confidence: "high", evidence: nsis, kind: "language" });
    }

    // ---- C / C++ toolchains: only reported on their own when no language verdict explains the file
    if cygwin {
        tools.push(Detection { toolchain: "Cygwin (GCC)".into(), confidence: "high", evidence: vec!["imports cygwin1.dll".into()], kind: "toolchain" });
    }
    if !msvc_ev.is_empty() {
        let conf = if msvc_strong { "high" } else { "low" };
        tools.push(Detection { toolchain: if msvc_strong { "MSVC / Visual Studio (C or C++)".into() } else { "possibly MSVC (weak linker-version match only)".into() }, confidence: conf, evidence: msvc_ev, kind: "toolchain" });
    }
    if !gcc_ev.is_empty() {
        let conf = if gcc_ev.len() >= 2 { "high" } else { "low" };
        tools.push(Detection { toolchain: if conf == "high" { "MinGW / GCC (C or C++)".into() } else { "possibly MinGW / GCC (one weak clue)".into() }, confidence: conf, evidence: gcc_ev, kind: "toolchain" });
    }

    let primary_lang = langs.iter().any(|d| matches!(d.confidence, "high" | "medium") && d.kind == "language" && !d.toolchain.starts_with("Python") && !d.toolchain.starts_with("NSIS") && !d.toolchain.starts_with("AutoIt"));
    let mut out = langs;
    if !primary_lang {
        out.extend(tools);
    }
    let rank = |c: &str| match c {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    };
    out.sort_by_key(|d| rank(d.confidence));
    if out.is_empty() {
        out.push(Detection {
            toolchain: "unknown".into(),
            confidence: "low",
            evidence: vec!["no reliable compiler/language evidence: the file may be stripped, packed, or built by a toolchain Don has no rule for".into()],
            kind: "unknown",
        });
    }
    out
}

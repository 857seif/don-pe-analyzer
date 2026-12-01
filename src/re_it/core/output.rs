use std::io::{self, Write};
use std::time::Instant;

/// Small dependency-free terminal printer with ANSI colours.
#[derive(Debug, Clone)]
pub struct Printer {
    pub color: bool,
    pub timestamps: bool,
    pub quiet: bool,
    pub verbose: bool,
}

impl Default for Printer {
    fn default() -> Self {
        Self { color: false, timestamps: false, quiet: false, verbose: false }
    }
}

impl Printer {
    pub fn new(color: bool, timestamps: bool, quiet: bool, verbose: bool) -> Self {
        Self { color, timestamps, quiet, verbose }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{}m{}\x1b[0m", code, text)
        } else {
            text.to_string()
        }
    }

    fn prefix(&self) -> String {
        if self.timestamps {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() % 86_400;
            format!("[{:02}:{:02}:{:02}] ", now / 3600, (now / 60) % 60, now % 60)
        } else {
            String::new()
        }
    }

    pub fn println(&self, text: &str) {
        if self.quiet { return; }
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{}{}", self.prefix(), text);
    }

    pub fn info(&self, text: &str) {
        self.println(&format!("{} {}", self.paint("36", "[*]"), text));
    }

    pub fn success(&self, text: &str) {
        self.println(&format!("{} {}", self.paint("32", "[+]"), self.paint("32", text)));
    }

    pub fn warn(&self, text: &str) {
        self.println(&format!("{} {}", self.paint("33", "[!]"), text));
    }

    pub fn error(&self, text: &str) {
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "{}{} {}", self.prefix(), self.paint("31", "[x]"), text);
    }

    pub fn cmd(&self, text: &str) {
        if self.verbose {
            self.println(&format!("{} {}", self.paint("35", "[$]"), text));
        }
    }

    pub fn banner(&self, title: &str) {
        let line = "=".repeat(56);
        self.println(&self.paint("36", &line));
        self.println(&self.paint("36", &format!("  {}", title)));
        self.println(&self.paint("36", &line));
    }

    pub fn rule(&self) {
        self.println(&self.paint("90", &"-".repeat(56)));
    }
}

/// Tracks progress while streaming raw RetDec log lines.
/// RetDec emits lines like `Running phase: Initialization ( 0.42s )`.
pub struct Progress {
    current: Option<usize>,
    started: Instant,
}

impl Progress {
    const PHASES: &'static [(&'static str, &'static str)] = &[
        ("unpack", "Unpacking"),
        ("init", "Initialization and config"),
        ("decode", "Disassembly and machine code to LLVM IR"),
        ("opt", "LLVM IR optimizations"),
        ("hll", "LLVM IR to C translation"),
        ("emit", "Writing output files"),
        ("cleanup", "Cleaning up temporary files"),
    ];

    pub fn new() -> Self {
        Self { current: None, started: Instant::now() }
    }

    /// Feed a raw line; returns a description when a *new, later* major phase starts.
    pub fn feed(&mut self, line: &str) -> Option<String> {
        let name = line
            .strip_prefix("Running phase: ")
            .map(|s| s.split(" (").next().unwrap_or(s).trim())
            .unwrap_or("");
        let lower = if name.is_empty() {
            line.to_ascii_lowercase()
        } else {
            name.to_ascii_lowercase()
        };

        let idx = if lower.contains("unpack") { 0 }
            else if lower.contains("initializ") { 1 }
            else if lower.contains("input binary to llvm") || lower.contains("disassembly")
                || lower.contains("assembly mapping") { 2 }
            else if lower.contains("llvm ir -> hll") || lower.contains("conversion of llvm ir")
                || lower.contains("converting global") || lower.contains("converting function")
                || lower.contains("removing functions from standard libraries") { 4 }
            else if lower.contains("generate the current") || lower.contains("bitcode") { 3 }
            else if lower.contains("generat") || lower.contains("emitting") || lower.contains("output") { 5 }
            else if lower.contains("cleanup") { 6 }
            else if name.is_empty() { return None }
            else { 3 };

        // Monotonic: RetDec revisits some categories; never go backwards.
        if self.current.map(|c| idx <= c).unwrap_or(false) { return None; }
        self.current = Some(idx);
        let (_, label) = Self::PHASES[idx];
        Some(format!("[{}/{}] {}", idx + 1, Self::PHASES.len(), label))
    }

    pub fn elapsed(&self) -> String {
        let s = self.started.elapsed().as_secs_f64();
        if s < 60.0 {
            format!("{:.1}s", s)
        } else {
            format!("{}m {:.0}s", (s / 60.0) as u64, s % 60.0)
        }
    }

    pub fn step_count(&self) -> usize {
        self.current.map(|c| c + 1).unwrap_or(0)
    }
}

#[cfg(windows)]
pub fn enable_ansi() {
    unsafe extern "system" {
        fn GetStdHandle(n: u32) -> *mut core::ffi::c_void;
        fn GetConsoleMode(h: *mut core::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: *mut core::ffi::c_void, mode: u32) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // -11
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() { return; }
        let mut mode = 0u32;
        if GetConsoleMode(handle, &mut mode) != 0 {
            let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

#[cfg(not(windows))]
pub fn enable_ansi() {}

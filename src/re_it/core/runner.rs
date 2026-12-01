use crate::re_it::core::error::{AppError, Result};
use crate::re_it::core::install::Install;
use crate::re_it::core::options::{DecompileOptions, FileInfoOptions};
use crate::re_it::core::output::{Printer, Progress};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct Artifact {
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub kind: &'static str,
    pub input: PathBuf,
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u128,
    pub phases: usize,
    pub artifacts: Vec<Artifact>,
    pub output_lines: usize,
    pub error_lines: usize,
    pub dry_run: bool,
}

impl RunReport {
    pub fn succeeded(&self) -> bool {
        self.exit_code == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Phase,
    Out,
    Warn,
    Error,
}

#[derive(Default, Clone)]
pub struct RunConfig {
    pub dry_run: bool,
    pub cancel: Option<Arc<AtomicBool>>,
    /// Optional sink used by the GUI to stream progress without touching stdout.
    pub log: Option<Arc<dyn Fn(LogLevel, &str) + Send + Sync>>,
}

/// Public entry point for a single decompilation.
pub fn decompile(
    install: &Install,
    input: &Path,
    opts: &DecompileOptions,
    printer: &Printer,
    config: &RunConfig,
) -> Result<RunReport> {
    let base = caller_dir();
    let abs_input = absolutize(input, &base);
    if !abs_input.is_file() {
        return Err(AppError::Usage(format!("File not found: {}", abs_input.display())));
    }
    let mut abs_opts = opts.clone();
    abs_opts.make_absolute(&base);

    let mut args: Vec<std::ffi::OsString> = Vec::new();
    args.push(abs_input.as_os_str().to_os_string());
    args.extend(abs_opts.to_args());

    run_process(
        install,
        &install.decompiler,
        &args,
        &abs_input,
        printer,
        config,
        "decompile",
        Some(opts),
    )
}

/// Run `retdec-fileinfo` and stream its output.
pub fn fileinfo(
    install: &Install,
    input: &Path,
    opts: &FileInfoOptions,
    printer: &Printer,
    config: &RunConfig,
) -> Result<RunReport> {
    let base = caller_dir();
    let abs_input = absolutize(input, &base);
    if !abs_input.is_file() {
        return Err(AppError::Usage(format!("File not found: {}", abs_input.display())));
    }
    let mut abs_opts = opts.clone();
    abs_opts.make_absolute(&base);

    let mut args: Vec<std::ffi::OsString> = Vec::new();
    args.push(abs_input.as_os_str().to_os_string());
    args.extend(abs_opts.to_args());

    run_process(
        install, &install.fileinfo, &args, &abs_input, printer, config, "fileinfo", None,
    )
}

fn caller_dir() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn absolutize(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() { path.to_path_buf() } else { base.join(path) }
}

enum StreamMsg {
    Out(String),
    Err(String),
}

#[allow(clippy::too_many_arguments)]
fn run_process(
    install: &Install,
    exe: &Path,
    args: &[std::ffi::OsString],
    input: &Path,
    printer: &Printer,
    config: &RunConfig,
    kind: &'static str,
    decompile_opts: Option<&DecompileOptions>,
) -> Result<RunReport> {
    let started = Instant::now();
    let cmd_text = format_command(exe, args);
    printer.cmd(&cmd_text);
    let emit = |level: LogLevel, text: &str| {
        if let Some(sink) = &config.log { sink(level, text); }
    };
    emit(LogLevel::Info, &cmd_text);

    if config.dry_run {
        printer.warn("Dry run (--dry-run): no process was executed.");
        return Ok(RunReport {
            kind, input: input.to_path_buf(), command: cmd_text,
            exit_code: 0, duration_ms: 0, phases: 0, artifacts: Vec::new(),
            output_lines: 0, error_lines: 0, dry_run: true,
        });
    }

    let mut child = Command::new(exe)
        .args(args)
        .current_dir(&install.bin_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Process {
            code: None,
            message: format!("Failed to run {}: {}", exe.display(), e),
        })?;

    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel::<StreamMsg>();

    {
        let tx1 = tx.clone();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if let Ok(l) = line {
                    if tx1.send(StreamMsg::Out(l)).is_err() { break; }
                }
            }
        });
    }
    {
        let tx2 = tx.clone();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if let Ok(l) = line {
                    if tx2.send(StreamMsg::Err(l)).is_err() { break; }
                }
            }
        });
    }
    drop(tx);

    let mut progress = Progress::new();
    let mut out_lines = 0usize;
    let mut err_lines = 0usize;
    let mut cancel_seen = false;

    for msg in rx {
        if let Some(flag) = &config.cancel {
            if flag.load(Ordering::Relaxed) {
                if !cancel_seen {
                    let _ = child.kill();
                    printer.warn("Cancellation requested... stopping the process.");
                    cancel_seen = true;
                }
            }
        }
        match msg {
            StreamMsg::Out(line) => {
                out_lines += 1;
                emit(LogLevel::Out, &line);
                if let Some(step) = progress.feed(&line) {
                    printer.info(&step);
                    emit(LogLevel::Phase, &step);
                }
                if printer.verbose {
                    printer.println(&line);
                } else if kind == "fileinfo" {
                    if !printer.quiet { printer.println(&line); }
                } else if looks_like_error(&line) {
                    printer.error(&line);
                } else if printer.quiet {
                    // keep quiet
                } else if line.contains("[INFO]") || line.contains("[WARNING]") {
                    printer.println(&line);
                }
            }
            StreamMsg::Err(line) => {
                err_lines += 1;
                emit(if looks_like_error(&line) { LogLevel::Error } else { LogLevel::Warn }, &line);
                if looks_like_error(&line) {
                    printer.error(&line);
                } else if printer.verbose {
                    printer.println(&line);
                }
            }
        }
    }

    let status = child.wait().map_err(|e| AppError::Process {
        code: None, message: format!("Error while waiting for process: {}", e),
    })?;
    let exit_code = status.code().unwrap_or(-1);
    let duration = started.elapsed();
    let artifacts = match decompile_opts {
        Some(o) => find_artifacts(&o.artifact_candidates(input), input),
        None => Vec::new(),
    };

    Ok(RunReport {
        kind,
        input: input.to_path_buf(),
        command: cmd_text,
        exit_code,
        duration_ms: duration.as_millis(),
        phases: progress.step_count(),
        artifacts,
        output_lines: out_lines,
        error_lines: err_lines,
        dry_run: false,
    })
}

fn looks_like_error(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("[error]") || l.contains("error:") || l.starts_with("error") || l.contains("failed")
}

fn find_artifacts(candidates: &[PathBuf], input: &Path) -> Vec<Artifact> {
    let mut out = Vec::new();
    for p in candidates {
        if let Ok(md) = fs::metadata(p) {
            if md.is_file() {
                out.push(Artifact { path: p.clone(), bytes: md.len() });
            }
        }
    }
    // CFG/CG graphs are emitted with extra suffixes when requested.
    if let Some(dir) = input.parent() {
        if let Ok(rd) = fs::read_dir(dir) {
            let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with(stem) && name.ends_with(".dot") {
                    if let Ok(md) = e.metadata() {
                        out.push(Artifact { path: e.path(), bytes: md.len() });
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// Human-readable command string with quoting where needed.
pub fn format_command<S: AsRef<OsStr>>(exe: &Path, args: &[S]) -> String {
    let mut parts = vec![quote_path(exe)];
    parts.extend(args.iter().map(|a| {
        let s = a.as_ref().to_string_lossy();
        if s.contains(' ') || s.is_empty() { format!("\"{}\"", s) } else { s.into_owned() }
    }));
    parts.join(" ")
}

fn quote_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    if s.contains(' ') { format!("\"{}\"", s) } else { s.into_owned() }
}

/// Write a machine-readable summary. No external JSON crate needed.
pub fn write_json_report(path: &Path, report: &RunReport) -> Result<()> {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("  \"kind\": \"{}\",\n", json_escape(report.kind)));
    s.push_str(&format!("  \"input\": \"{}\",\n", json_escape(&report.input.to_string_lossy())));
    s.push_str(&format!("  \"command\": \"{}\",\n", json_escape(&report.command)));
    s.push_str(&format!("  \"exit_code\": {},\n", report.exit_code));
    s.push_str(&format!("  \"duration_ms\": {},\n", report.duration_ms));
    s.push_str(&format!("  \"phases\": {},\n", report.phases));
    s.push_str(&format!("  \"dry_run\": {},\n", report.dry_run));
    s.push_str("  \"artifacts\": [\n");
    for (i, a) in report.artifacts.iter().enumerate() {
        s.push_str("    {\"path\": \"");
        s.push_str(&json_escape(&a.path.to_string_lossy()));
        s.push_str("\", \"bytes\": ");
        s.push_str(&a.bytes.to_string());
        s.push_str("}");
        if i + 1 < report.artifacts.len() { s.push(','); }
        s.push('\n');
    }
    s.push_str("  ]\n");
    s.push_str("}\n");

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            fs::create_dir_all(parent).map_err(|e| AppError::Io {
                path: parent.to_path_buf(), message: e.to_string(),
            })?;
        }
    }
    fs::write(path, s).map_err(|e| AppError::Io {
        path: path.to_path_buf(), message: e.to_string(),
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Print a concise summary of a finished run.
pub fn print_summary(printer: &Printer, report: &RunReport) {
    printer.rule();
    if report.succeeded() {
        let phase_note = if report.phases > 0 {
            format!("  •  {} phases", report.phases)
        } else {
            String::new()
        };
        printer.success(&format!(
            "{} completed successfully  •  {}{}",
            report.kind, format_duration(report.duration_ms), phase_note
        ));
    } else {
        printer.error(&format!(
            "{} failed (exit {})  •  {}",
            report.kind, report.exit_code, format_duration(report.duration_ms)
        ));
    }

    if !report.artifacts.is_empty() {
        printer.info("Output files:");
        for a in &report.artifacts {
            printer.println(&format!("   • {}  ({})", a.path.display(), human_size(a.bytes)));
        }
    }
}

fn format_duration(ms: u128) -> String {
    if ms < 1000 { format!("{}ms", ms) }
    else if ms < 60_000 { format!("{:.2}s", ms as f64 / 1000.0) }
    else { format!("{}m {:.1}s", ms / 60_000, (ms % 60_000) as f64 / 1000.0) }
}

fn human_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b < KB { format!("{} B", bytes) }
    else if b < KB * KB { format!("{:.1} KB", b / KB) }
    else { format!("{:.1} MB", b / (KB * KB)) }
}

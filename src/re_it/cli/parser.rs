use crate::re_it::core::error::{AppError, Result};
use crate::re_it::core::options::{
    DecompileOptions, FileInfoOptions, InfoFormat, MatchMode,
};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct GlobalOpts {
    pub root: Option<PathBuf>,
    pub color: bool,
    pub timestamps: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub dry_run: bool,
    pub json_report: Option<PathBuf>,
}

impl Default for GlobalOpts {
    fn default() -> Self {
        Self {
            root: None, color: true, timestamps: false, quiet: false,
            verbose: false, dry_run: false, json_report: None,
        }
    }
}

#[derive(Debug)]
pub struct DecompileCli {
    pub global: GlobalOpts,
    pub options: DecompileOptions,
    pub input: Option<PathBuf>,
}

#[derive(Debug)]
pub struct InfoCli {
    pub global: GlobalOpts,
    pub options: FileInfoOptions,
    pub input: Option<PathBuf>,
}

#[derive(Debug)]
pub struct BatchCli {
    pub global: GlobalOpts,
    pub options: DecompileOptions,
    pub inputs: Vec<PathBuf>,
}

#[derive(Debug)]
pub enum Command {
    Decompile(DecompileCli),
    Info(InfoCli),
    Batch(BatchCli),
    Doctor(GlobalOpts),
    Completions(GlobalOpts, String),
    Help,
    Version,
}

// ---------------------------------------------------------------------------
// Argument streaming helper
// ---------------------------------------------------------------------------

struct ArgStream {
    items: Vec<String>,
    pos: usize,
}

impl ArgStream {
    fn new(items: Vec<String>) -> Self { Self { items, pos: 0 } }
    fn next(&mut self) -> Option<String> {
        let v = self.items.get(self.pos).cloned();
        if v.is_some() { self.pos += 1; }
        v
    }
    fn take_value(&mut self, inline: Option<String>, flag: &str) -> Result<String> {
        if let Some(v) = inline {
            if v.is_empty() {
                return Err(AppError::Usage(format!("{} requires a value.", flag)));
            }
            return Ok(v);
        }
        match self.next() {
            Some(v) => Ok(v),
            None => Err(AppError::Usage(format!("{} requires a value.", flag))),
        }
    }
}

fn split_long(arg: &str) -> (&str, Option<String>) {
    match arg.split_once('=') {
        Some((k, v)) => (k, Some(v.to_string())),
        None => (arg, None),
    }
}

fn path_value(s: String) -> PathBuf { PathBuf::from(s) }

/// Parse the top-level argv (without the program name).
pub fn parse(argv: Vec<String>) -> Result<Command> {
    let first = argv.first().map(|s| s.as_str()).unwrap_or("");
    match first {
        "-h" | "--help" | "help" => return Ok(Command::Help),
        "-V" | "--version" | "version" => return Ok(Command::Version),
        "doctor" | "check" => {
            let rest = argv[1..].to_vec();
            let (g, extra) = parse_globals(rest)?;
            if let Some(x) = extra.first() {
                return Err(AppError::Usage(format!("doctor does not accept arguments: {}", x)));
            }
            return Ok(Command::Doctor(g));
        }
        "completions" => {
            let rest = argv[1..].to_vec();
            let shell = rest.first().cloned().unwrap_or_else(|| "powershell".into());
            let (g, _) = parse_globals(rest[1..].to_vec())?;
            return Ok(Command::Completions(g, shell));
        }
        "info" | "fileinfo" => return parse_info(argv[1..].to_vec()).map(Command::Info),
        "batch" => return parse_batch(argv[1..].to_vec()).map(Command::Batch),
        _ => {}
    }
    parse_decompile(argv).map(Command::Decompile)
}

/// Pull out our own global flags from anywhere in an argument list.
fn parse_globals(items: Vec<String>) -> Result<(GlobalOpts, Vec<String>)> {
    let mut g = GlobalOpts::default();
    let mut rest = Vec::new();
    let mut it = items.into_iter().peekable();
    while let Some(arg) = it.next() {
        let (key, inline) = split_long(&arg);
        match key {
            "--retdec-root" => {
                let v = inline.or_else(|| it.next()).ok_or_else(|| AppError::Usage("--retdec-root requires a value.".into()))?;
                g.root = Some(path_value(v));
            }
            "--json-report" => {
                let v = inline.or_else(|| it.next()).ok_or_else(|| AppError::Usage("--json-report requires a value.".into()))?;
                g.json_report = Some(path_value(v));
            }
            "--no-color" => g.color = false,
            "--color" => g.color = true,
            "--timestamps" => g.timestamps = true,
            "--quiet" | "-q" => { g.quiet = true; g.verbose = false; }
            "--verbose" | "-v" => { g.verbose = true; g.quiet = false; }
            "--dry-run" => g.dry_run = true,
            _ => rest.push(arg),
        }
    }
    Ok((g, rest))
}

fn parse_decompile(items: Vec<String>) -> Result<DecompileCli> {
    let (global, items) = parse_globals(items)?;
    let mut it = ArgStream::new(items);
    let mut o = DecompileOptions::default();
    let mut input: Option<PathBuf> = None;

    while let Some(arg) = it.next() {
        if arg == "--" {
            while let Some(p) = it.next() {
                set_input(&mut input, path_value(p))?;
            }
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            set_input(&mut input, path_value(arg))?;
            continue;
        }

        let (key, inline) = split_long(&arg);
        // Long options
        match key {
            "--output" => o.output = Some(path_value(it.take_value(inline, key)?)),
            "--silent" => o.silent = true,
            "--output-format" => o.output_format = Some(it.take_value(inline, key)?.parse()?),
            "--mode" => o.mode = Some(it.take_value(inline, key)?.parse()?),
            "--pdb" => o.pdb = Some(path_value(it.take_value(inline, key)?)),
            "--keep-unreachable-funcs" => o.keep_unreachable_funcs = true,
            "--cleanup" => o.cleanup = true,
            "--config" => o.config = Some(path_value(it.take_value(inline, key)?)),
            "--disable-static-code-detection" => o.disable_static_code_detection = true,
            "--select-ranges" => o.select_ranges = Some(it.take_value(inline, key)?),
            "--select-functions" => o.select_functions = Some(it.take_value(inline, key)?),
            "--select-decode-only" => o.select_decode_only = true,
            "--arch" => o.arch = Some(it.take_value(inline, key)?.parse()?),
            "--endian" => o.endian = Some(it.take_value(inline, key)?.parse()?),
            "--bit-size" => o.bit_size = Some(it.take_value(inline, key)?.parse()?),
            "--raw-section-vma" => o.raw_section_vma = Some(it.take_value(inline, key)?),
            "--raw-entry-point" => o.raw_entry_point = Some(it.take_value(inline, key)?),
            "--ar-index" => o.ar_index = Some(it.take_value(inline, key)?),
            "--ar-name" => o.ar_name = Some(it.take_value(inline, key)?),
            "--static-code-sigfile" => o.static_code_sigfile = Some(path_value(it.take_value(inline, key)?)),
            "--backend-disabled-opts" => o.backend_disabled_opts = Some(it.take_value(inline, key)?),
            "--backend-enabled-opts" => o.backend_enabled_opts = Some(it.take_value(inline, key)?),
            "--backend-call-info-obtainer" => o.backend_call_info_obtainer = Some(it.take_value(inline, key)?.parse()?),
            "--backend-var-renamer" => o.backend_var_renamer = Some(it.take_value(inline, key)?.parse()?),
            "--backend-no-opts" => o.backend_no_opts = true,
            "--backend-emit-cfg" => o.backend_emit_cfg = true,
            "--backend-emit-cg" => o.backend_emit_cg = true,
            "--backend-keep-all-brackets" => o.backend_keep_all_brackets = true,
            "--backend-keep-library-funcs" => o.backend_keep_library_funcs = true,
            "--backend-no-time-varying-info" => o.backend_no_time_varying_info = true,
            "--backend-no-var-renaming" => o.backend_no_var_renaming = true,
            "--backend-no-compound-operators" => o.backend_no_compound_operators = true,
            "--backend-no-symbolic-names" => o.backend_no_symbolic_names = true,
            "--timeout" => o.timeout = Some(it.take_value(inline, key)?),
            "--max-memory" => o.max_memory = Some(it.take_value(inline, key)?),
            "--no-memory-limit" => o.no_memory_limit = true,
            "--print-after-all" => o.print_after_all = true,
            "--print-before-all" => o.print_before_all = true,
            "--help" => return Err(AppError::Usage("__HELP__".into())),
            "--version" => return Err(AppError::Usage("__VERSION__".into())),
            // Short options
            "-o" => o.output = Some(path_value(it.take_value(inline, key)?)),
            "-s" => o.silent = true,
            "-f" => o.output_format = Some(it.take_value(inline, key)?.parse()?),
            "-m" => o.mode = Some(it.take_value(inline, key)?.parse()?),
            "-p" => o.pdb = Some(path_value(it.take_value(inline, key)?)),
            "-k" => o.keep_unreachable_funcs = true,
            "-a" => o.arch = Some(it.take_value(inline, key)?.parse()?),
            "-e" => o.endian = Some(it.take_value(inline, key)?.parse()?),
            "-b" => o.bit_size = Some(it.take_value(inline, key)?.parse()?),
            "-h" => return Err(AppError::Usage("__HELP__".into())),
            "-V" => return Err(AppError::Usage("__VERSION__".into())),
            _ => {
                // Support short flag clusters like -sk (no value flags only).
                if key.starts_with('-') && !key.starts_with("--") && key.len() > 2 {
                    for c in key[1..].chars() {
                        match c {
                            's' => o.silent = true,
                            'k' => o.keep_unreachable_funcs = true,
                            _ => return Err(AppError::Usage(format!("Unknown option: -{}", c))),
                        }
                    }
                } else {
                    return Err(AppError::Usage(format!("Unknown option: {}", key)));
                }
            }
        }
    }

    if input.is_none() {
        return Err(AppError::Usage("An input file is required.\nTry: retdec-rs --help".into()));
    }
    Ok(DecompileCli { global, options: o, input })
}

fn set_input(slot: &mut Option<PathBuf>, value: PathBuf) -> Result<()> {
    if slot.is_some() {
        return Err(AppError::Usage("Only one input file is allowed per run. Use `batch` for multiple files.".into()));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_info(items: Vec<String>) -> Result<InfoCli> {
    // `parse_globals` consumes -v for our own verbosity; fileinfo needs it too.
    let wants_verbose = items.iter().any(|s| s == "-v" || s == "--verbose");
    let (global, items) = parse_globals(items)?;
    let mut it = ArgStream::new(items);
    let mut o = FileInfoOptions::default();
    o.verbose = wants_verbose;
    let mut input = None;

    while let Some(arg) = it.next() {
        let (key, inline) = split_long(&arg);
        if !arg.starts_with('-') || arg == "-" {
            set_input(&mut input, path_value(arg))?;
            continue;
        }
        match key {
            "--help" | "-h" => return Err(AppError::Usage("__HELP_INFO__".into())),
            "--version" => return Err(AppError::Usage("__VERSION__".into())),
            "--exact" | "-x" => o.match_mode = Some(MatchMode::Exact),
            "--similarity" | "-s" => o.match_mode = Some(MatchMode::Similarity),
            "--sim-list" | "-l" => o.match_mode = Some(MatchMode::SimList),
            "--no-internal" | "-n" => o.no_internal = true,
            "--external" | "-e" => o.external = true,
            "--malware" => o.malware.push(path_value(it.take_value(inline, key)?)),
            "--crypto" => o.crypto.push(path_value(it.take_value(inline, key)?)),
            "--other" => o.other.push(path_value(it.take_value(inline, key)?)),
            "--plain" | "-p" => o.format = Some(InfoFormat::Plain),
            "--json" | "-j" => o.format = Some(InfoFormat::Json),
            "--strings" | "-S" => o.strings = true,
            "--no-hashes" => {
                o.no_hashes = Some(match inline {
                    Some(v) if v.is_empty() => None,
                    other => other,
                });
            }
            "--ep-bytes" => o.ep_bytes = Some(it.take_value(inline, key)?),
            "--verbose" | "-v" => o.verbose = true,
            "--explanatory" | "-X" => o.explanatory = true,
            "--analysis-time" => o.analysis_time = true,
            "--config" => o.config = Some(path_value(it.take_value(inline, key)?)),
            "--fileinfo-config" => o.fileinfo_config = Some(path_value(it.take_value(inline, key)?)),
            "--max-memory" => o.max_memory = Some(it.take_value(inline, key)?),
            "--max-memory-half-ram" => o.max_memory_half_ram = true,
            "--dlls" => o.dlls = Some(path_value(it.take_value(inline, key)?)),
            _ => {
                if key.starts_with("--malware=") { o.malware.push(path_value(key[10..].into())); }
                else if key.starts_with("--crypto=") { o.crypto.push(path_value(key[9..].into())); }
                else if key.starts_with("--other=") { o.other.push(path_value(key[8..].into())); }
                else { return Err(AppError::Usage(format!("Unknown option: {}", key))); }
            }
        }
    }
    if input.is_none() {
        return Err(AppError::Usage("An input file is required for fileinfo.".into()));
    }
    Ok(InfoCli { global, options: o, input })
}

fn parse_batch(items: Vec<String>) -> Result<BatchCli> {
    let (global, items) = parse_globals(items)?;
    const VALUE_FLAGS: &[&str] = &[
        "-o", "--output", "-f", "--output-format", "-m", "--mode", "-p", "--pdb",
        "--config", "--select-ranges", "--select-functions", "-a", "--arch", "-e",
        "--endian", "-b", "--bit-size", "--raw-section-vma", "--raw-entry-point",
        "--ar-index", "--ar-name", "--static-code-sigfile", "--backend-disabled-opts",
        "--backend-enabled-opts", "--backend-call-info-obtainer", "--backend-var-renamer",
        "--timeout", "--max-memory",
    ];

    let mut inputs = Vec::new();
    let mut option_args = Vec::new();
    let mut after_sep = false;
    let mut skip_value = false;
    for item in items {
        if skip_value {
            option_args.push(item);
            skip_value = false;
            continue;
        }
        if item == "--" {
            after_sep = true;
            continue;
        }
        if after_sep {
            option_args.push(item);
            continue;
        }
        if item.starts_with('-') && item != "-" {
            let has_eq = item.contains('=');
            let key = item.split('=').next().unwrap_or(&item).to_string();
            option_args.push(item);
            if !has_eq && VALUE_FLAGS.contains(&key.as_str()) {
                skip_value = true;
            }
        } else {
            inputs.push(path_value(item));
        }
    }
    if inputs.is_empty() {
        return Err(AppError::Usage("batch requires at least one input file.\nExample: retdec-rs batch a.exe b.dll -- -s --timeout 60".into()));
    }

    // Reuse the decompile parser for the shared options, with a dummy input.
    let mut with_dummy = vec!["__dummy__".to_string()];
    with_dummy.extend(option_args);
    let parsed = parse_decompile(with_dummy)?;
    Ok(BatchCli { global, options: parsed.options, inputs })
}

/// Parse a list of raw retdec-decompiler flags (used by the GUI "extra args" field).
pub fn parse_extra_decompile_args(items: Vec<String>) -> Result<DecompileOptions> {
    let mut with_dummy = vec!["__dummy__".to_string()];
    with_dummy.extend(items);
    Ok(parse_decompile(with_dummy)?.options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_does_not_treat_option_values_as_inputs() {
        let b = parse_batch(vec![
            "a.exe".into(), "b.exe".into(), "-o".into(), "out\\{name}.c".into(), "-s".into(),
        ]).unwrap();
        assert_eq!(b.inputs.len(), 2);
        assert_eq!(b.options.output.unwrap(), PathBuf::from("out\\{name}.c"));
        assert!(b.options.silent);
    }

    #[test]
    fn decompile_keeps_every_retdec_flag() {
        let c = parse_decompile(vec![
            "x.exe".into(), "--arch".into(), "arm".into(), "--backend-emit-cfg".into(),
            "--timeout".into(), "90".into(), "-o".into(), "o.c".into(),
        ]).unwrap();
        assert_eq!(c.input.unwrap(), PathBuf::from("x.exe"));
        assert!(c.options.backend_emit_cfg);
        assert_eq!(c.options.timeout.as_deref(), Some("90"));
        assert_eq!(c.options.output.unwrap(), PathBuf::from("o.c"));
    }

    #[test]
    fn globals_are_stripped_from_subcommands() {
        let (g, rest) = parse_globals(vec![
            "--no-color".into(), "--retdec-root".into(), "E:\\cpp".into(),
            "-v".into(), "file.exe".into(),
        ]).unwrap();
        assert!(!g.color);
        assert!(g.verbose);
        assert_eq!(g.root.unwrap(), PathBuf::from("E:\\cpp"));
        assert_eq!(rest, vec!["file.exe"]);
    }
}

pub fn help_text() -> &'static str {
    r#"
retdec-rs  —  a powerful Rust front-end for RetDec v5

Usage:
  retdec-rs [our options] [retdec options] FILE
  retdec-rs info [fileinfo options] FILE
  retdec-rs batch FILE... [-- shared retdec options]
  retdec-rs doctor
  retdec-rs completions [powershell|bash|zsh]

Our options (in addition to retdec):
  -v, --verbose        Print every line from RetDec + the executed command
  -q, --quiet          Print only the final results
      --dry-run        Print the command without executing it
      --timestamps     Add a timestamp to every line
      --no-color       Disable colours
      --color          Force colours
      --retdec-root P  RetDec install path (or RETDEC_ROOT)
      --json-report F  Write a JSON report of the results
  -h, --help           Show this help
  -V, --version        Show tool version + RetDec version

All retdec-decompiler options are supported 1:1, including:
  -o FILE  -s  -f plain|json|json-human  -m bin|raw  -p FILE  -k  --cleanup
  --select-ranges RANGES  --select-functions FUNCS  --select-decode-only
  -a ARCH  -e little|big  -b 16|32|64  --raw-section-vma ADDR  --raw-entry-point ADDR
  --ar-index N  --ar-name NAME  --static-code-sigfile FILE
  --backend-*  --timeout SEC  --max-memory N  --no-memory-limit
  --print-after-all  --print-before-all

Examples:
  retdec-rs sample.exe -o out.c -v
  retdec-rs sample.bin -m raw -a x86 -e little -b 32 -s
  retdec-rs info --json --strings sample.exe
  retdec-rs batch *.exe -- -s --timeout 120
"#
}

pub fn info_help_text() -> &'static str {
    r#"
retdec-rs info  —  wrapper for retdec-fileinfo

Usage: retdec-rs info [OPTIONS] FILE

  -x, --exact          Exact pattern match (default)
  -s, --similarity     Similarity-based search
  -l, --sim-list       List similarity for all compilers/packers
  -n, --no-internal    Do not use the internal signature database
  -e, --external       Use external YARA rule databases
  --malware=P  --crypto=P  --other=P   Additional YARA rule paths
  -p, --plain   -j, --json            Output format
  -S, --strings        Print strings found in the file
  --no-hashes[=all|file|verbose]
  --ep-bytes=N  -v  -X  --analysis-time
  --config=F  --fileinfo-config=F  --max-memory=N  --max-memory-half-ram
  --dlls=F

Global options: -v/--verbose  -q/--quiet  --dry-run  --retdec-root P  --json-report F
"#
}

use crate::re_it::core::error::{AppError, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Enumerations (validated locally so bad values fail fast with a clear message)
// ---------------------------------------------------------------------------

macro_rules! enum_parse {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            pub fn values() -> &'static [&'static str] {
                &[$( $text ),+]
            }
        }

        impl FromStr for $name {
            type Err = AppError;
            fn from_str(s: &str) -> Result<Self> {
                match s {
                    $( $text => Ok(Self::$variant), )+
                    _ => Err(AppError::Usage(format!(
                        "Invalid value '{}'. Allowed values: {}",
                        s,
                        Self::values().join(", ")
                    ))),
                }
            }
        }
    };
}

enum_parse!(OutputFormat {
    Plain => "plain",
    Json => "json",
    JsonHuman => "json-human",
});

enum_parse!(Mode {
    Bin => "bin",
    Raw => "raw",
});

enum_parse!(Arch {
    Mips => "mips",
    Pic32 => "pic32",
    Arm => "arm",
    Thumb => "thumb",
    Arm64 => "arm64",
    Powerpc => "powerpc",
    X86 => "x86",
    X86_64 => "x86-64",
});

enum_parse!(Endian {
    Little => "little",
    Big => "big",
});

enum_parse!(BitSize {
    B16 => "16",
    B32 => "32",
    B64 => "64",
});

enum_parse!(VarRenamer {
    Address => "address",
    Hungarian => "hungarian",
    Readable => "readable",
    Simple => "simple",
    Unified => "unified",
});

enum_parse!(CallInfo {
    Optim => "optim",
    Pessim => "pessim",
});

// ---------------------------------------------------------------------------
// retdec-decompiler options
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct DecompileOptions {
    pub output: Option<PathBuf>,
    pub silent: bool,
    pub output_format: Option<OutputFormat>,
    pub mode: Option<Mode>,
    pub pdb: Option<PathBuf>,
    pub keep_unreachable_funcs: bool,
    pub cleanup: bool,
    pub config: Option<PathBuf>,
    pub disable_static_code_detection: bool,

    pub select_ranges: Option<String>,
    pub select_functions: Option<String>,
    pub select_decode_only: bool,

    pub arch: Option<Arch>,
    pub endian: Option<Endian>,
    pub bit_size: Option<BitSize>,
    pub raw_section_vma: Option<String>,
    pub raw_entry_point: Option<String>,

    pub ar_index: Option<String>,
    pub ar_name: Option<String>,
    pub static_code_sigfile: Option<PathBuf>,

    pub backend_disabled_opts: Option<String>,
    pub backend_enabled_opts: Option<String>,
    pub backend_call_info_obtainer: Option<CallInfo>,
    pub backend_var_renamer: Option<VarRenamer>,
    pub backend_no_opts: bool,
    pub backend_emit_cfg: bool,
    pub backend_emit_cg: bool,
    pub backend_keep_all_brackets: bool,
    pub backend_keep_library_funcs: bool,
    pub backend_no_time_varying_info: bool,
    pub backend_no_var_renaming: bool,
    pub backend_no_compound_operators: bool,
    pub backend_no_symbolic_names: bool,

    pub timeout: Option<String>,
    pub max_memory: Option<String>,
    pub no_memory_limit: bool,

    pub print_after_all: bool,
    pub print_before_all: bool,
}

impl DecompileOptions {
    /// Convert to argv passed verbatim to `retdec-decompiler.exe`.
    pub fn to_args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        let mut push = |flag: &str, value: Option<&str>| {
            a.push(flag.into());
            if let Some(v) = value {
                a.push(v.into());
            }
        };
        let p = |v: &Path| v.to_string_lossy().into_owned();

        if let Some(v) = &self.output { push("-o", Some(&p(v))); }
        if self.silent { push("-s", None); }
        if let Some(v) = &self.output_format { push("-f", Some(v.as_str())); }
        if let Some(v) = &self.mode { push("-m", Some(v.as_str())); }
        if let Some(v) = &self.pdb { push("-p", Some(&p(v))); }
        if self.keep_unreachable_funcs { push("-k", None); }
        if self.cleanup { push("--cleanup", None); }
        if let Some(v) = &self.config { push("--config", Some(&p(v))); }
        if self.disable_static_code_detection { push("--disable-static-code-detection", None); }

        if let Some(v) = &self.select_ranges { push("--select-ranges", Some(v)); }
        if let Some(v) = &self.select_functions { push("--select-functions", Some(v)); }
        if self.select_decode_only { push("--select-decode-only", None); }

        if let Some(v) = &self.arch { push("-a", Some(v.as_str())); }
        if let Some(v) = &self.endian { push("-e", Some(v.as_str())); }
        if let Some(v) = &self.bit_size { push("-b", Some(v.as_str())); }
        if let Some(v) = &self.raw_section_vma { push("--raw-section-vma", Some(v)); }
        if let Some(v) = &self.raw_entry_point { push("--raw-entry-point", Some(v)); }

        if let Some(v) = &self.ar_index { push("--ar-index", Some(v)); }
        if let Some(v) = &self.ar_name { push("--ar-name", Some(v)); }
        if let Some(v) = &self.static_code_sigfile { push("--static-code-sigfile", Some(&p(v))); }

        if let Some(v) = &self.backend_disabled_opts { push("--backend-disabled-opts", Some(v)); }
        if let Some(v) = &self.backend_enabled_opts { push("--backend-enabled-opts", Some(v)); }
        if let Some(v) = &self.backend_call_info_obtainer { push("--backend-call-info-obtainer", Some(v.as_str())); }
        if let Some(v) = &self.backend_var_renamer { push("--backend-var-renamer", Some(v.as_str())); }
        if self.backend_no_opts { push("--backend-no-opts", None); }
        if self.backend_emit_cfg { push("--backend-emit-cfg", None); }
        if self.backend_emit_cg { push("--backend-emit-cg", None); }
        if self.backend_keep_all_brackets { push("--backend-keep-all-brackets", None); }
        if self.backend_keep_library_funcs { push("--backend-keep-library-funcs", None); }
        if self.backend_no_time_varying_info { push("--backend-no-time-varying-info", None); }
        if self.backend_no_var_renaming { push("--backend-no-var-renaming", None); }
        if self.backend_no_compound_operators { push("--backend-no-compound-operators", None); }
        if self.backend_no_symbolic_names { push("--backend-no-symbolic-names", None); }

        if let Some(v) = &self.timeout { push("--timeout", Some(v)); }
        if let Some(v) = &self.max_memory { push("--max-memory", Some(v)); }
        if self.no_memory_limit { push("--no-memory-limit", None); }

        if self.print_after_all { push("--print-after-all", None); }
        if self.print_before_all { push("--print-before-all", None); }

        a
    }

    /// Resolve all file paths against the caller's working directory.
    /// Needed because RetDec is launched with `bin/` as its cwd.
    pub fn make_absolute(&mut self, base: &Path) {
        fn abs(base: &Path, p: &Path) -> PathBuf {
            if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
        }
        if let Some(p) = &mut self.output { *p = abs(base, p); }
        if let Some(p) = &mut self.pdb { *p = abs(base, p); }
        if let Some(p) = &mut self.config { *p = abs(base, p); }
        if let Some(p) = &mut self.static_code_sigfile { *p = abs(base, p); }
    }

    /// Fill the values RetDec mandates for raw-mode inputs so a caller can
    /// never hit `Error: [--mode=raw] option --raw-section-vma must be set`.
    pub fn ensure_raw_defaults(&mut self) {
        if self.arch.is_none() { self.arch = Some(Arch::X86); }
        if self.endian.is_none() { self.endian = Some(Endian::Little); }
        if self.bit_size.is_none() { self.bit_size = Some(BitSize::B32); }
        if self.raw_section_vma.is_none() { self.raw_section_vma = Some("0x0".into()); }
        if self.raw_entry_point.is_none() { self.raw_entry_point = Some("0x0".into()); }
    }

    /// Path stem used by RetDec for generated files (without final extension).
    pub fn output_base(&self, input: &Path) -> PathBuf {
        match &self.output {
            Some(o) => {
                let mut c = o.clone();
                c.set_extension("");
                c
            }
            None => {
                let mut c = input.to_path_buf();
                c.set_extension("");
                c
            }
        }
    }

    /// All files RetDec may emit for this invocation.
    /// Without `-o`, RetDec appends to the *full* input name (`a.exe.c`, `a.exe.ll`, ...).
    /// With `-o out.c`, it replaces the extension (`out.ll`, `out.bc`, ...).
    pub fn artifact_candidates(&self, input: &Path) -> Vec<PathBuf> {
        const SUFFIXES: &[&str] = &["c", "c.json", "ll", "bc", "dsm", "config.json"];
        match &self.output {
            Some(o) => {
                let base = o.with_extension("");
                SUFFIXES.iter().map(|s| base.with_extension(s)).collect()
            }
            None => {
                let full = input.to_string_lossy();
                SUFFIXES.iter().map(|s| PathBuf::from(format!("{}.{}", full, s))).collect()
            }
        }
    }

    /// Expected primary output file (C or JSON depending on format).
    pub fn primary_output(&self, input: &Path) -> PathBuf {
        let candidates = self.artifact_candidates(input);
        let idx = match self.output_format {
            Some(OutputFormat::Json) | Some(OutputFormat::JsonHuman) => 1,
            _ => 0,
        };
        candidates[idx].clone()
    }
}

// ---------------------------------------------------------------------------
// retdec-fileinfo options
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchMode {
    Exact,
    Similarity,
    SimList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoFormat {
    Plain,
    Json,
}

#[derive(Debug, Clone, Default)]
pub struct FileInfoOptions {
    pub match_mode: Option<MatchMode>,
    pub no_internal: bool,
    pub external: bool,
    pub malware: Vec<PathBuf>,
    pub crypto: Vec<PathBuf>,
    pub other: Vec<PathBuf>,
    pub format: Option<InfoFormat>,
    pub strings: bool,
    pub no_hashes: Option<Option<String>>,
    pub ep_bytes: Option<String>,
    pub verbose: bool,
    pub explanatory: bool,
    pub analysis_time: bool,
    pub config: Option<PathBuf>,
    pub fileinfo_config: Option<PathBuf>,
    pub max_memory: Option<String>,
    pub max_memory_half_ram: bool,
    pub dlls: Option<PathBuf>,
}

impl FileInfoOptions {
    /// Resolve all file paths against the caller's working directory.
    pub fn make_absolute(&mut self, base: &Path) {
        fn abs(base: &Path, p: &Path) -> PathBuf {
            if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
        }
        for v in &mut self.malware { *v = abs(base, v); }
        for v in &mut self.crypto { *v = abs(base, v); }
        for v in &mut self.other { *v = abs(base, v); }
        if let Some(p) = &mut self.config { *p = abs(base, p); }
        if let Some(p) = &mut self.fileinfo_config { *p = abs(base, p); }
        if let Some(p) = &mut self.dlls { *p = abs(base, p); }
    }

    pub fn to_args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        let mut push = |flag: &str, value: Option<&str>| {
            a.push(flag.into());
            if let Some(v) = value { a.push(v.into()); }
        };
        let p = |v: &Path| v.to_string_lossy().into_owned();

        match self.match_mode {
            Some(MatchMode::Exact) => push("-x", None),
            Some(MatchMode::Similarity) => push("-s", None),
            Some(MatchMode::SimList) => push("-l", None),
            None => {}
        }
        if self.no_internal { push("-n", None); }
        if self.external { push("-e", None); }
        for v in &self.malware { push(&format!("--malware={}", p(v)), None); }
        for v in &self.crypto { push(&format!("--crypto={}", p(v)), None); }
        for v in &self.other { push(&format!("--other={}", p(v)), None); }
        match self.format {
            Some(InfoFormat::Plain) => push("-p", None),
            Some(InfoFormat::Json) => push("-j", None),
            None => {}
        }
        if self.strings { push("-S", None); }
        if let Some(ref inner) = self.no_hashes {
            match inner {
                Some(v) => push(&format!("--no-hashes={}", v), None),
                None => push("--no-hashes", None),
            }
        }
        if let Some(v) = &self.ep_bytes { push(&format!("--ep-bytes={}", v), None); }
        if self.verbose { push("-v", None); }
        if self.explanatory { push("-X", None); }
        if self.analysis_time { push("--analysis-time", None); }
        if let Some(v) = &self.config { push(&format!("--config={}", p(v)), None); }
        if let Some(v) = &self.fileinfo_config { push(&format!("--fileinfo-config={}", p(v)), None); }
        if let Some(v) = &self.max_memory { push(&format!("--max-memory={}", v), None); }
        if self.max_memory_half_ram { push("--max-memory-half-ram", None); }
        if let Some(v) = &self.dlls { push(&format!("--dlls={}", p(v)), None); }
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_base_strips_extension() {
        let o = DecompileOptions::default();
        assert_eq!(o.output_base(Path::new("C:/tmp/sample.exe")), Path::new("C:/tmp/sample"));
    }

    #[test]
    fn output_base_uses_output_flag() {
        let mut o = DecompileOptions::default();
        o.output = Some(PathBuf::from("out.c"));
        assert_eq!(o.output_base(Path::new("sample.exe")), Path::new("out"));
        assert_eq!(o.primary_output(Path::new("sample.exe")), Path::new("out.c"));
    }

    #[test]
    fn artifact_candidates_follow_retdec_naming() {
        let mut o = DecompileOptions::default();
        let c = o.artifact_candidates(Path::new("sample.exe"));
        assert_eq!(c[0], PathBuf::from("sample.exe.c"));
        assert_eq!(c[1], PathBuf::from("sample.exe.c.json"));

        o.output_format = Some(OutputFormat::Json);
        assert_eq!(o.primary_output(Path::new("sample.exe")), PathBuf::from("sample.exe.c.json"));

        o.output = Some(PathBuf::from("out.c"));
        let c2 = o.artifact_candidates(Path::new("sample.exe"));
        assert_eq!(c2[0], PathBuf::from("out.c"));
        assert_eq!(c2[2], PathBuf::from("out.ll"));
        assert_eq!(o.primary_output(Path::new("sample.exe")), PathBuf::from("out.c.json"));
    }

    #[test]
    fn make_absolute_resolves_relative_paths() {
        let mut o = DecompileOptions::default();
        o.output = Some(PathBuf::from("out.c"));
        o.pdb = Some(PathBuf::from("sym.pdb"));
        o.make_absolute(Path::new("E:\\work"));
        assert_eq!(o.output.unwrap(), Path::new("E:\\work").join("out.c"));
        assert_eq!(o.pdb.unwrap(), Path::new("E:\\work").join("sym.pdb"));
    }

    #[test]
    fn raw_defaults_are_complete() {
        let mut o = DecompileOptions::default();
        o.mode = Some(Mode::Raw);
        o.ensure_raw_defaults();
        let args: Vec<String> = o.to_args().into_iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert!(args.windows(2).any(|w| w == ["-a", "x86"]));
        assert!(args.windows(2).any(|w| w == ["-e", "little"]));
        assert!(args.windows(2).any(|w| w == ["-b", "32"]));
        assert!(args.windows(2).any(|w| w == ["--raw-section-vma", "0x0"]));
        assert!(args.windows(2).any(|w| w == ["--raw-entry-point", "0x0"]));
    }

    #[test]
    fn arch_parsing() {
        assert_eq!("x86-64".parse::<Arch>().unwrap(), Arch::X86_64);
        assert!("sparc".parse::<Arch>().is_err());
    }

    #[test]
    fn all_flags_are_emitted() {
        let mut o = DecompileOptions::default();
        o.silent = true;
        o.backend_no_opts = true;
        o.arch = Some(Arch::Arm);
        o.timeout = Some("120".into());
        let args: Vec<String> = o.to_args().into_iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert_eq!(args, vec!["-s", "-a", "arm", "--backend-no-opts", "--timeout", "120"]);
    }
}

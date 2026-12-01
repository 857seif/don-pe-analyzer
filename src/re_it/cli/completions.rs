use crate::re_it::core::error::{AppError, Result};

const SUBCOMMANDS: &[&str] = &["info", "batch", "doctor", "completions", "help", "version"];
const FLAGS: &[&str] = &[
    "--help", "--version", "--verbose", "--quiet", "--dry-run", "--timestamps",
    "--no-color", "--color", "--retdec-root", "--json-report", "--output", "--silent",
    "--output-format", "--mode", "--pdb", "--keep-unreachable-funcs", "--cleanup",
    "--config", "--disable-static-code-detection", "--select-ranges", "--select-functions",
    "--select-decode-only", "--arch", "--endian", "--bit-size", "--raw-section-vma",
    "--raw-entry-point", "--ar-index", "--ar-name", "--static-code-sigfile",
    "--backend-no-opts", "--backend-emit-cfg", "--backend-emit-cg", "--timeout",
    "--max-memory", "--no-memory-limit", "--print-after-all", "--print-before-all",
];

pub fn generate(shell: &str) -> Result<String> {
    match shell.to_ascii_lowercase().as_str() {
        "powershell" | "ps" | "pwsh" => Ok(powershell()),
        "bash" => Ok(bash()),
        "zsh" => Ok(zsh()),
        other => Err(AppError::Usage(format!(
            "Unsupported shell: {}. Choose powershell, bash or zsh.", other
        ))),
    }
}

fn powershell() -> String {
    let mut subs = String::new();
    for s in SUBCOMMANDS { subs.push_str(&format!("'{}',", s)); }
    let mut flags = String::new();
    for f in FLAGS { flags.push_str(&format!("'{}',", f)); }
    format!(
        r#"[scriptblock]::Create(@'
Register-ArgumentCompleter -Native -CommandName 'retdec-rs' -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $items = @({subs})
    $flags = @({flags})
    ($items + $flags) | Where-Object {{ $_ -like "$wordToComplete*" }} |
        ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}
}}
'@ -replace "`r`n", "`n")
"#,
        subs = subs.trim_end_matches(','), flags = flags.trim_end_matches(',')
    )
}

fn bash() -> String {
    format!(
        r#"# retdec-rs bash completion -> source this file
_retdec_rs() {{
    local cur="${{COMP_WORDS[COMP_CWORD]}}"
    local opts="{subs} {flags}"
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
}}
complete -F _retdec_rs retdec-rs
"#,
        subs = SUBCOMMANDS.join(" "), flags = FLAGS.join(" ")
    )
}

fn zsh() -> String {
    let mut args = String::new();
    for f in FLAGS { args.push_str(&format!("'{}[{}]' ", f, f.trim_start_matches('-'))); }
    format!("#compdef retdec-rs\n_retdec_rs() {{\n  _arguments -s : \\\n    {args}\n    '1: :({subs})'\n}}\n_compdef _retdec_rs retdec-rs\n",
        args = args, subs = SUBCOMMANDS.join(" "))
}

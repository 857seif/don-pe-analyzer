//! Ransomware variant report (HEURISTIC). For a file that looks ransomware-like,
//! describe the variant: the extension it appends, the ransom note, the crypto scheme,
//! recovery sabotage, data targets and payment channels - every line with evidence.
//! Static evidence only: nothing runs, a hit means the capability/string is present.
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Debug, Clone, Default)]
pub struct RansomReport {
    pub heuristic: bool,
    pub present: bool,
    /// short variant description, e.g. "note-dropping AES locker, recovery sabotage"
    pub variant: String,
    pub extension: Vec<(String, String)>,       // (claim, evidence)
    pub note: Vec<(String, String)>,
    pub crypto_scheme: Vec<(String, String)>,
    pub anti_recovery: Vec<(String, String)>,
    pub targets: Vec<(String, String)>,
    pub payment: Vec<(String, String)>,
    pub network: Vec<(String, String)>,
}

fn push(v: &mut Vec<(String, String)>, claim: &str, ev: &str) {
    if !v.iter().any(|(c, _)| c == claim) {
        v.push((claim.to_string(), ev.to_string()));
    }
}

pub fn analyze(p: &Parsed, strings: &[String]) -> RansomReport {
    let low: Vec<String> = strings.iter().map(|s| s.to_lowercase()).collect();
    let find = |pat: &str| low.iter().find(|s| s.contains(pat)).cloned();
    let mut r = RansomReport { heuristic: true, ..Default::default() };

    // appended extensions: known names plus any ".xxx" string mentioned next to a rename/copy import
    const EXTS: &[&str] = &[".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".wncry", ".locky", ".zepto", ".cerber", ".ryuk", ".sodin", ".kraken", ".payransom", ".owned"];
    for e in EXTS {
        if let Some(s) = find(e) {
            push(&mut r.extension, e, &format!("string: {}", s.chars().take(100).collect::<String>()));
        }
    }
    const SECTIONS: &[&str] = &[".text", ".data", ".rdata", ".pdata", ".rsrc", ".reloc", ".idata", ".edata", ".bss", ".tls", ".xdata"];
    for s in strings.iter().filter(|s| s.starts_with('.') && s.len() >= 4 && s.len() <= 9 && s[1..].chars().all(|c| c.is_ascii_alphanumeric())) {
        let sl = s.to_lowercase();
        if !EXTS.contains(&sl.as_str()) && !SECTIONS.contains(&sl.as_str()) {
            push(&mut r.extension, &format!("{s} (generic)"), &format!("extension-shaped string: {s}"));
        }
    }

    // ransom note
    const NOTE_FILES: &[&str] = &["readme.txt", "how_to_decrypt", "decrypt_instructions", "restore_files", "unlock_files", "how to decrypt", "recovery.txt", "ransom_note", "@_readme_@", "help_decrypt"];
    for n in NOTE_FILES {
        if let Some(s) = find(n) {
            push(&mut r.note, "drops a note file", &format!("note filename string: {}", s.chars().take(100).collect::<String>()));
        }
    }
    for k in ["your files have been encrypted", "all your files are encrypted", "files have been encrypted", "your files are encrypted", "pay to restore", "pay the ransom", "to get your files back"] {
        if let Some(s) = find(k) {
            push(&mut r.note, "ransom note text", &format!("string: {}", s.chars().take(100).collect::<String>()));
        }
    }

    // crypto scheme
    let crypto = crate::crypto::scan(p);
    let has = |pat: &str| crypto.iter().any(|h| h.algo.to_lowercase().contains(pat));
    let imps: Vec<String> = p.imports.iter().chain(p.delay_imports.iter()).map(|i| i.name.to_lowercase()).collect();
    let runtime_embeds = low.iter().any(|s| s.contains("runtime.goexit") || s.contains("go build id") || s.contains("rust_begin_unwind") || s.contains("core::panicking"));
    let has_rsa = has("rsa") || find("begin public key").is_some() || imps.iter().any(|n| n.contains("cryptimportkey"));
    let has_aes = has("aes");
    let has_chacha = has("chacha") || has("salsa");
    let has_rc4 = has("rc4");
    if runtime_embeds && !imps.iter().any(|n| n.contains("cryptencrypt") || n.contains("bcryptencrypt")) {
        // Go/Rust runtimes embed crypto tables: no scheme claim from constants alone
    } else if has_aes && has_rsa {
        push(&mut r.crypto_scheme, "hybrid: AES for file content, RSA to protect the file key", "AES constants + RSA material/imports");
    } else if has_aes {
        push(&mut r.crypto_scheme, "AES only (symmetric; key held or derived on the machine)", "AES S-box constants");
    } else if has_chacha {
        push(&mut r.crypto_scheme, "ChaCha20/Salsa20 (stream cipher)", "sigma constants");
    } else if has_rc4 {
        push(&mut r.crypto_scheme, "RC4 (stream cipher)", "identity table");
    }
    for a in ["cryptencrypt", "bcryptencrypt", "cryptderivekey", "cryptgenrandom", "rtlgenrandom"] {
        if let Some(n) = imps.iter().find(|n| n.contains(a)) {
            push(&mut r.crypto_scheme, &format!("Windows crypto API: {n}"), &format!("import: {n}"));
        }
    }

    // recovery sabotage
    for (k, claim) in [
        ("vssadmin delete shadows", "deletes volume shadow copies (backup sabotage)"),
        ("shadowcopy delete", "deletes shadow copies via WMI"),
        ("bcdedit", "disables recovery options via bcdedit"),
        ("recoveryenabled no", "disables automatic recovery"),
        ("wbadmin delete catalog", "deletes the backup catalog"),
        ("cipher /w", "wipes free space after deletion"),
    ] {
        if let Some(s) = find(k) {
            push(&mut r.anti_recovery, claim, &format!("string: {}", s.chars().take(100).collect::<String>()));
        }
    }

    // what it targets
    let exts_hit: Vec<&str> = [".doc", ".docx", ".pdf", ".xls", ".xlsx", ".ppt", ".jpg", ".png", ".zip", ".rar", ".sql", ".db", ".bak", ".txt"]
        .iter().filter(|e| low.iter().any(|s| s.contains(**e))).cloned().collect();
    if !exts_hit.is_empty() {
        push(&mut r.targets, &format!("document/data file types ({})", exts_hit.iter().take(8).copied().collect::<Vec<_>>().join(", ")), "file-type strings present");
    }
    for d in ["\\documents", "\\desktop", "\\pictures", "c:\\users"] {
        if let Some(s) = find(d) {
            push(&mut r.targets, "user folders", &format!("path string: {}", s.chars().take(100).collect::<String>()));
        }
    }
    if imps.iter().any(|n| n.contains("findfirstfile")) {
        push(&mut r.targets, "walks directories looking for files", "import: FindFirstFile");
    }

    // payment / contact
    for s in strings {
        let sl = s.to_lowercase();
        let btc_like = s.len() >= 26 && s.len() <= 35 && (s.starts_with('1') || s.starts_with('3') || s.starts_with("bc1")) && s.chars().all(|c| c.is_ascii_alphanumeric());
        if btc_like && !sl.contains("preparedteaching") {
            push(&mut r.payment, "bitcoin address", &format!("string: {}", s.chars().take(60).collect::<String>()));
        }
        if btc_like && sl.contains("preparedteaching") {
            push(&mut r.payment, "bitcoin address (teaching placeholder)", &format!("string: {}", s.chars().take(60).collect::<String>()));
        }
        if sl.contains(".onion") {
            push(&mut r.payment, "Tor onion contact/payment site", &format!("string: {}", s.chars().take(80).collect::<String>()));
        }
        if sl.contains("monero") || sl.starts_with('4') && s.len() > 90 {
            push(&mut r.payment, "monero payment", &format!("string: {}", s.chars().take(80).collect::<String>()));
        }
    }

    // network
    for (k, claim) in [("http://", "contacts an HTTP server"), ("https://", "contacts an HTTPS server"), ("urldownloadtofile", "downloads files")] {
        if let Some(s) = find(k) {
            push(&mut r.network, claim, &format!("string: {}", s.chars().take(80).collect::<String>()));
        }
    }
    for a in ["internetopen", "winhttpopen", "httpsendrequest"] {
        if let Some(n) = imps.iter().find(|n| n.contains(a)) {
            push(&mut r.network, "talks to a server (exfiltration or key delivery possible)", &format!("import: {n}"));
        }
    }

    r.present = !r.note.is_empty() || !r.anti_recovery.is_empty() || r.extension.iter().any(|(c, _)| !c.ends_with("(generic)"));
    let mut parts: Vec<String> = Vec::new();
    if !r.crypto_scheme.is_empty() { parts.push(r.crypto_scheme[0].0.clone()); }
    if !r.extension.is_empty() { parts.push(format!("appends {}", r.extension[0].0)); }
    if !r.note.is_empty() { parts.push("drops a ransom note".into()); }
    if !r.anti_recovery.is_empty() { parts.push("sabotages recovery".into()); }
    if !r.network.is_empty() { parts.push("network-capable".into()); }
    r.variant = if parts.is_empty() { "no ransomware signals".into() } else { parts.join(", ") };
    r
}

pub fn print_human(r: &RansomReport) {
    println!("Ransomware variant report (HEURISTIC - static evidence, not a verdict)\n");
    if !r.present {
        println!("no ransomware signals found (a miss is not proof of safety)");
        return;
    }
    println!("Variant: {}\n", r.variant);
    for (t, v) in [
        ("Appended extension(s)", &r.extension),
        ("Ransom note", &r.note),
        ("Crypto scheme", &r.crypto_scheme),
        ("Recovery sabotage", &r.anti_recovery),
        ("Targets", &r.targets),
        ("Payment / contact", &r.payment),
        ("Network", &r.network),
    ] {
        if v.is_empty() { continue; }
        println!("{t}:");
        for (c, e) in v { println!("  - {c}\n      evidence: {e}"); }
        println!();
    }
}

pub fn to_markdown(r: &RansomReport) -> String {
    let mut s = String::from("## Ransomware variant report (heuristic)\n\n");
    if !r.present {
        s.push_str("No ransomware signals found (a miss is not proof of safety).\n");
        return s;
    }
    s.push_str(&format!("**Variant:** {}\n\n", r.variant));
    for (t, v) in [
        ("Appended extension(s)", &r.extension),
        ("Ransom note", &r.note),
        ("Crypto scheme", &r.crypto_scheme),
        ("Recovery sabotage", &r.anti_recovery),
        ("Targets", &r.targets),
        ("Payment / contact", &r.payment),
        ("Network", &r.network),
    ] {
        if v.is_empty() { continue; }
        s.push_str(&format!("**{t}:**\n"));
        for (c, e) in v { s.push_str(&format!("- {c} - evidence: {e}\n")); }
        s.push('\n');
    }
    s
}

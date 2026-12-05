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
    /// one of: none / weak / strong - how much of the locker picture is present
    pub severity: String,
    /// what the sample would lock up: Windows user data, servers and virtual disks, or both
    pub platform: String,
    pub extension: Vec<(String, String)>,       // (claim, evidence)
    pub note: Vec<(String, String)>,
    pub crypto_scheme: Vec<(String, String)>,
    pub anti_recovery: Vec<(String, String)>,
    pub targets: Vec<(String, String)>,
    pub payment: Vec<(String, String)>,
    pub deadline: Vec<(String, String)>,
    pub network: Vec<(String, String)>,
}

fn push(v: &mut Vec<(String, String)>, claim: &str, ev: &str) {
    if !v.iter().any(|(c, _)| c == claim) {
        v.push((claim.to_string(), ev.to_string()));
    }
}

fn amount_in(low: &str) -> Option<String> {
    for w in low.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if !w.contains('.') {
            continue;
        }
        if w.split_once('.').map(|(_, f)| f.len()).unwrap_or(0) < 2 {
            continue;
        }
        if let Ok(v) = w.parse::<f64>() {
            if (0.001..=1000.0).contains(&v) {
                return Some(w.to_string());
            }
        }
    }
    None
}

fn deadline_in(low: &str) -> Option<String> {
    let words: Vec<&str> = low.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    for w in words.windows(2) {
        if let Ok(n) = w[0].parse::<u32>() {
            if n == 0 || n > 365 {
                continue;
            }
            if w[1].starts_with("hour") {
                return Some(format!("asks for payment within {n} hour(s)"));
            }
            if w[1].starts_with("day") {
                return Some(format!("asks for payment within {n} day(s)"));
            }
            if w[1].starts_with("min") {
                return Some(format!("asks for payment within {n} minute(s)"));
            }
        }
    }
    None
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
        if let Some((label, value)) = crate::capecfg::wallet_hint(s) {
            let teaching = sl.contains("preparedteaching");
            let claim = match (label, teaching) {
                (_, true) => "bitcoin address (teaching placeholder)".to_string(),
                (l, false) if l.starts_with("Bitcoin") => "bitcoin address (checksum valid)".to_string(),
                (l, false) if l.starts_with("Monero") => "monero address".to_string(),
                (l, false) => l.to_lowercase(),
            };
            push(&mut r.payment, &claim, &format!("string: {}", value.chars().take(60).collect::<String>()));
        }
        if sl.contains(".onion") {
            push(&mut r.payment, "Tor onion contact/payment site", &format!("string: {}", s.chars().take(80).collect::<String>()));
        }
    }
    // payment amount and deadline: both are what a note asks for
    for s in strings {
        let sl = s.to_lowercase();
        if sl.contains("btc") || sl.contains("monero") || sl.contains("xmr") {
            if let Some(amt) = amount_in(&sl) {
                push(&mut r.payment, &format!("asks for {amt}"), &format!("string: {}", s.chars().take(100).collect::<String>()));
            }
        }
        if sl.contains("hour") || sl.contains("day") {
            if let Some(d) = deadline_in(&sl) {
                push(&mut r.deadline, &d, &format!("string: {}", s.chars().take(100).collect::<String>()));
            }
        }
    }
    // server and virtual-disk targets: a locker written for ESXi or Linux
    for (k, claim) in [
        (".vmdk", "targets virtual machine disks (server/esxi variant)"),
        (".vmx", "targets virtual machine configuration"),
        ("/vmfs/", "targets the ESXi datastore path"),
        ("esxcli", "runs ESXi management commands"),
        ("/etc/", "targets Linux system configuration"),
        ("/var/lib/", "targets Linux service data"),
        ("openssl enc", "uses the system openssl to encrypt files"),
        ("chmod 000", "removes permissions from files after encrypting"),
    ] {
        if let Some(s) = find(k) {
            push(&mut r.targets, claim, &format!("string: {}", s.chars().take(100).collect::<String>()));
        }
    }
    // stopping the services that hold files open, and locking the screen with the note
    for (k, claim) in [
        ("net stop", "stops services so their files can be encrypted"),
        ("sc stop", "stops services so their files can be encrypted"),
        ("taskkill /f", "kills running applications first"),
        ("systemparametersinfo", "can replace the desktop wallpaper with the note"),
        ("wbadmin delete systemstatebackup", "deletes system-state backups"),
        ("vssadmin resize shadowstorage", "shrinks shadow storage to free space for encryption"),
        ("wmic shadowcopy delete", "deletes shadow copies through wmi"),
    ] {
        if let Some(s) = find(k) {
            push(&mut r.anti_recovery, claim, &format!("string: {}", s.chars().take(100).collect::<String>()));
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
    let strong_ext = r.extension.iter().any(|(c, _)| !c.ends_with("(generic)"));
    let signals = [strong_ext, !r.note.is_empty(), !r.crypto_scheme.is_empty(), !r.anti_recovery.is_empty(), !r.payment.is_empty(), !r.deadline.is_empty()]
        .iter()
        .filter(|x| **x)
        .count();
    r.severity = match signals {
        0 => "none",
        1..=2 => "weak",
        _ => "strong",
    }
    .to_string();
    let server = r.targets.iter().any(|(c, _)| c.contains("virtual") || c.contains("ESXi") || c.contains("Linux"));
    let windows = r.targets.iter().any(|(c, _)| c.contains("user folders") || c.contains("document"));
    r.platform = match (windows, server) {
        (true, true) => "Windows user data and server or virtual disks",
        (false, true) => "servers and virtual disks",
        (true, false) => "Windows user data",
        (false, false) => "not stated in the strings",
    }
    .to_string();
    let mut parts: Vec<String> = Vec::new();
    if !r.crypto_scheme.is_empty() { parts.push(r.crypto_scheme[0].0.clone()); }
    if !r.extension.is_empty() { parts.push(format!("appends {}", r.extension[0].0)); }
    if !r.note.is_empty() { parts.push("drops a ransom note".into()); }
    if !r.anti_recovery.is_empty() { parts.push("sabotages recovery".into()); }
    if !r.deadline.is_empty() { parts.push("sets a payment deadline".into()); }
    if !r.payment.is_empty() { parts.push("names a payment address".into()); }
    if !r.network.is_empty() { parts.push("network-capable".into()); }
    r.variant = if parts.is_empty() { "no ransomware signals".into() } else { parts.join(", ") };
    r
}

/// Cheap locker check for the one-screen triage: note text, sabotage commands and
/// a known appended extension, without running the crypto or disassembly passes.
pub fn quick_signals(strings: &[String]) -> (usize, Vec<String>) {
    let mut hits: Vec<String> = Vec::new();
    for s in strings {
        let l = s.to_lowercase();
        if hits.len() >= 6 {
            break;
        }
        for k in ["your files have been encrypted", "all your files are encrypted", "files have been encrypted", "pay the ransom", "to get your files back"] {
            if l.contains(k) {
                hits.push(format!("note text: {}", s.chars().take(60).collect::<String>()));
                break;
            }
        }
        for k in ["vssadmin delete shadows", "bcdedit", "wbadmin delete", "wmic shadowcopy delete", "recoveryenabled no"] {
            if l.contains(k) {
                hits.push(format!("recovery sabotage: {}", s.chars().take(60).collect::<String>()));
                break;
            }
        }
        for k in [".locked", ".encrypted", ".wncry", ".locky", ".ryuk", ".crypt"] {
            if l.contains(k) && l.len() <= 24 {
                hits.push(format!("appended extension: {}", s.chars().take(24).collect::<String>()));
                break;
            }
        }
    }
    hits.dedup();
    (hits.len(), hits)
}

pub fn print_human(r: &RansomReport) {
    println!("Ransomware variant report (HEURISTIC - static evidence, not a verdict)\n");
    if !r.present {
        println!("no ransomware signals found (a miss is not proof of safety)");
        return;
    }
    println!("Variant: {}\n", r.variant);
    println!("Severity: {} (heuristic)\n", r.severity);
    println!("Targets: {}\n", r.platform);
    for (t, v) in [
        ("Appended extension(s)", &r.extension),
        ("Ransom note", &r.note),
        ("Crypto scheme", &r.crypto_scheme),
        ("Recovery sabotage", &r.anti_recovery),
        ("Targets", &r.targets),
        ("Payment / contact", &r.payment),
        ("Deadline", &r.deadline),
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
    s.push_str(&format!("**Severity:** {} (heuristic, from the signals present)\n\n", r.severity));
    s.push_str(&format!("**Targets:** {}\n\n", r.platform));
    for (t, v) in [
        ("Appended extension(s)", &r.extension),
        ("Ransom note", &r.note),
        ("Crypto scheme", &r.crypto_scheme),
        ("Recovery sabotage", &r.anti_recovery),
        ("Targets", &r.targets),
        ("Payment / contact", &r.payment),
        ("Deadline", &r.deadline),
        ("Network", &r.network),
    ] {
        if v.is_empty() { continue; }
        s.push_str(&format!("**{t}:**\n"));
        for (c, e) in v { s.push_str(&format!("- {c} - evidence: {e}\n")); }
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Parsed {
        let b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpress-real.exe")).unwrap();
        crate::pe_info::parse(b).unwrap()
    }

    #[test]
    fn locker_picture_is_described_with_evidence() {
        let p = sample();
        let s: Vec<String> = [
            "README.txt",
            "your files have been encrypted",
            "vssadmin delete shadows /all /quiet",
            "net stop \"SQL Server\"",
            ".locked",
            "you have 72 hours to pay 0.05 BTC",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        let r = analyze(&p, &s);
        assert!(r.present, "{r:?}");
        assert_eq!(r.severity, "strong");
        assert!(r.note.iter().any(|(c, _)| c.contains("ransom note")), "{:?}", r.note);
        assert!(r.anti_recovery.iter().any(|(c, _)| c.contains("shadow")), "{:?}", r.anti_recovery);
        assert!(r.anti_recovery.iter().any(|(c, _)| c.contains("stops services")), "{:?}", r.anti_recovery);
        assert!(r.payment.iter().any(|(c, _)| c.contains("checksum valid")), "{:?}", r.payment);
        assert!(r.deadline.iter().any(|(c, _)| c.contains("72 hour")), "{:?}", r.deadline);
        assert!(r.extension.iter().any(|(c, _)| c == ".locked"), "{:?}", r.extension);
        let md = to_markdown(&r);
        assert!(md.contains("Severity") && md.contains("Deadline"), "{md}");
    }

    #[test]
    fn plain_program_is_not_called_a_locker() {
        let p = sample();
        let r = analyze(&p, &["kernel32.dll".to_string(), "GetProcAddress".to_string()]);
        assert!(!r.present);
        assert_eq!(r.severity, "none");
        assert!(to_markdown(&r).contains("No ransomware signals"));
    }

    #[test]
    fn deadline_and_amount_parsing() {
        assert_eq!(deadline_in("pay within 72 hours or the key is gone"), Some("asks for payment within 72 hour(s)".into()));
        assert_eq!(deadline_in("after 3 days the price doubles"), Some("asks for payment within 3 day(s)".into()));
        assert_eq!(deadline_in("no numbers here"), None);
        assert_eq!(amount_in("send 0.05 btc to the address"), Some("0.05".into()));
        assert_eq!(amount_in("version 1.0 of the loader"), None);
    }
}

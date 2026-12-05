//! String classification beyond plain IOCs: registry keys, paths, mutexes,
//! user-agents, emails, crypto addresses, GUIDs, base64/hex blobs. (backlog #46,47,53,54,55,56)
use crate::strings::Found;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Classified {
    pub registry_keys: Vec<String>,
    pub file_paths: Vec<String>,
    pub mutexes: Vec<String>,
    pub user_agents: Vec<String>,
    pub http_headers: Vec<String>,
    pub emails: Vec<String>,
    pub crypto_addresses: Vec<String>,
    pub guids: Vec<String>,
    pub base64_blobs: Vec<String>,
    /// strings whose ROT13 reveals an indicator: (original, decoded).
    pub rot13_decoded: Vec<(String, String)>,
    /// base64 blobs that decode to readable text: (blob, decoded preview).
    /// Static decode of inert text, nothing is executed.
    #[serde(default)]
    pub decoded_b64: Vec<(String, String)>,
    pub hex_blobs: Vec<String>,
    /// command lines the file can run (shell, LOLBin and admin commands)
    pub commands: Vec<String>,
    /// endpoints whose only common use is receiving stolen data
    pub exfil_endpoints: Vec<String>,
}

const COMMAND_STARTS: &[&str] = &[
    "cmd.exe", "cmd /c", "cmd /k", "powershell", "pwsh", "wscript", "cscript", "rundll32", "regsvr32",
    "mshta", "schtasks", "wmic", "certutil", "bitsadmin", "net user", "net localgroup", "net stop",
    "net start", "vssadmin", "bcdedit", "sc create", "sc config", "reg add", "reg delete", "taskkill",
    "wevtutil", "attrib +h", "icacls", "takeown", "netsh advfirewall", "netsh firewall", "psexec",
    "curl ", "wget ", "invoke-expression", "invoke-webrequest", "start-process", "add-mppreference",
    "set-mppreference", "new-scheduledtask", "register-scheduledtask",
];

const EXFIL_MARKERS: &[&str] = &[
    "api.telegram.org", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "hooks.slack.com",
    "pastebin.com/raw", "transfer.sh", "ngrok.io", "ngrok-free.app", "webhook.site", "requestbin",
    "burpcollaborator", "interact.sh", "oast.", ".onion", "sendmessage?chat_id", "bot_token",
];

fn command_line(low: &str) -> Option<&'static str> {
    COMMAND_STARTS.iter().copied().find(|c| low.starts_with(c))
}

fn exfil_endpoint(low: &str) -> Option<&'static str> {
    EXFIL_MARKERS.iter().copied().find(|m| low.contains(m))
}

fn is_base64ish(s: &str) -> bool {
    // reject plain identifiers (GetUserObjectInformationW etc.): real base64 of
    // binary data almost always contains digits or +//=
    s.len() >= 20
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        && s.chars().any(|c| c.is_ascii_lowercase())
        && s.chars().any(|c| c.is_ascii_uppercase())
        && (s.chars().any(|c| c.is_ascii_digit()) || s.contains('+') || s.contains('/') || s.contains('='))
        && !s.contains(' ')
}

fn is_hexish(s: &str) -> bool {
    s.len() >= 32 && s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && [9, 14, 19, 24].iter().all(|&i| b[i] == b'-')
        && s[1..37].chars().filter(|c| *c != '-').all(|c| c.is_ascii_hexdigit())
}

fn looks_bitcoin(s: &str) -> bool {
    // P2PKH/P2SH base58: 26-35 chars starting 1 or 3; bech32: bc1...
    (s.len() >= 26 && s.len() <= 35 && (s.starts_with('1') || s.starts_with('3'))
        && s.chars().all(|c| c.is_ascii_alphanumeric() && c != '0' && c != 'O' && c != 'I' && c != 'l'))
        || (s.len() >= 14 && s.starts_with("bc1"))
}

fn looks_ethereum(s: &str) -> bool {
    // 0x + 40 hex chars
    s.len() == 42 && s.starts_with("0x") && s[2..].chars().all(|c| c.is_ascii_hexdigit())
}

/// Minimal standard-base64 decoder (no padding tolerance games: blobs already
/// passed a strict shape check).
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn v(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let body = s.trim_end_matches('=');
    if body.len() % 4 == 1 { return None; }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0u32;
    let mut nbits = 0u32;
    for &c in body.as_bytes() {
        acc = (acc << 6) | v(c)?;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

/// Decode preview for a base64 blob: only reported when the decode is mostly
/// printable text, so real payloads stand out from random binary.
fn b64_readable(s: &str) -> Option<String> {
    if s.len() > 400 { return None; }
    let raw = b64_decode(s)?;
    if raw.len() < 8 { return None; }
    let printable = raw.iter().filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r').count();
    if printable * 100 / raw.len() < 85 { return None; }
    let text: String = raw.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).take(120).collect();
    Some(text)
}

pub fn classify(strings: &[Found]) -> Classified {
    let mut c = Classified::default();
    let mut seen = std::collections::HashSet::new();
    let rot13 = |s: &str| -> String {
        s.chars().map(|ch| match ch {
            'a'..='z' => (((ch as u8 - b'a' + 13) % 26) + b'a') as char,
            'A'..='Z' => (((ch as u8 - b'A' + 13) % 26) + b'A') as char,
            _ => ch,
        }).collect()
    };
    let push = |v: &mut Vec<String>, s: &str, seen: &mut std::collections::HashSet<String>| {
        if seen.insert(s.to_string()) {
            v.push(s.to_string());
        }
    };
    for f in strings {
        let s = f.text.trim();
        if s.len() < 4 || s.len() > 512 {
            continue;
        }
        let low = s.to_ascii_lowercase();
        if (low.starts_with("hkey_") || low.starts_with("hkcu\\") || low.starts_with("hklm\\")
            || (low.contains("software\\") && low.starts_with("software\\")))
            && low.contains('\\')
        {
            push(&mut c.registry_keys, s, &mut seen);
            continue;
        }
        if (s.len() >= 4 && s.as_bytes()[1..3] == *b":\\")
            || low.starts_with("\\\\")
            || low.starts_with("%temp%")
            || low.starts_with("%appdata%")
            || low.starts_with("%systemroot%")
            || low.starts_with("\\device\\")
            || low.starts_with("\\??\\")
        {
            push(&mut c.file_paths, s, &mut seen);
            continue;
        }
        if low.starts_with("global\\") || low.starts_with("local\\") || low.starts_with("session\\") {
            push(&mut c.mutexes, s, &mut seen);
            continue;
        }
        if low.starts_with("mozilla/") || low.starts_with("curl/") || low.starts_with("winhttp")
            || low.starts_with("python-requests/") || low.starts_with("wget/") || low.starts_with("postmanruntime/")
            || (low.contains(" user-agent") && s.len() < 120)
        {
            push(&mut c.user_agents, s, &mut seen);
            continue;
        }
        if s.contains(": ") && !s.contains('\\') && s.len() < 100 {
            let (k, _) = s.split_once(": ").unwrap();
            if k.len() >= 3 && k.len() <= 30 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && k.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                push(&mut c.http_headers, s, &mut seen);
                continue;
            }
        }
        if s.contains('@') && s.len() < 100 && !s.contains(' ') {
            let mut parts = s.split('@');
            if let (Some(u), Some(d)) = (parts.next(), parts.next()) {
                // same hostname rule as the IOC list: a bare alphabetic suffix is
                // not enough ("a@b.zz", "x@t.us" are junk, not addresses)
                let user_ok = u.len() >= 2 && u.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c));
                if user_ok && crate::strings::is_domain(d) {
                    push(&mut c.emails, s, &mut seen);
                    continue;
                }
            }
        }
        if looks_bitcoin(s) || looks_ethereum(s) {
            push(&mut c.crypto_addresses, s, &mut seen);
            continue;
        }
        // addresses and encoded blobs are often embedded in a longer line:
        // check whitespace-separated tokens as well (crypto + base64 only,
        // their shapes are distinctive enough to stay quiet)
        if s.contains(' ') {
            for t in s.split_whitespace() {
                if looks_bitcoin(t) || looks_ethereum(t) {
                    push(&mut c.crypto_addresses, t, &mut seen);
                } else if is_base64ish(t) {
                    push(&mut c.base64_blobs, t, &mut seen);
                    if c.decoded_b64.len() < 20 {
                        if let Some(d) = b64_readable(t) {
                            c.decoded_b64.push((t.to_string(), d));
                        }
                    }
                }
            }
        }
        if command_line(&low).is_some() {
            let v: String = s.chars().take(300).collect();
            push(&mut c.commands, &v, &mut seen);
            continue;
        }
        if exfil_endpoint(&low).is_some() {
            let v: String = s.chars().take(300).collect();
            push(&mut c.exfil_endpoints, &v, &mut seen);
            continue;
        }
        if is_guid(s) {
            push(&mut c.guids, s, &mut seen);
            continue;
        }
        if is_hexish(s) {
            push(&mut c.hex_blobs, s, &mut seen);
            continue;
        }
        if is_base64ish(s) {
            push(&mut c.base64_blobs, s, &mut seen);
            if c.decoded_b64.len() < 20 {
                if let Some(d) = b64_readable(s) {
                    c.decoded_b64.push((s.to_string(), d));
                }
            }
            continue;
        }
        // ROT13-hidden indicators (ma2 string decoder): only report when the
        // decoded form is clearly meaningful, so plain text never triggers
        if c.rot13_decoded.len() < 20 && s.len() >= 8 {
            let d = rot13(s);
            let dl = d.to_ascii_lowercase();
            if (dl.contains("http://") || dl.contains("https://") || dl.contains(".exe")
                || dl.contains("powershell") || dl.contains("cmd.") || dl.contains("software\\"))
                && !s.to_ascii_lowercase().contains("http")
            {
                c.rot13_decoded.push((s.to_string(), d));
            }
        }
    }
    c
}

pub fn print_human(c: &Classified) {
    let groups = [
        ("registry keys", &c.registry_keys),
        ("file paths", &c.file_paths),
        ("mutexes / events", &c.mutexes),
        ("user-agents", &c.user_agents),
        ("HTTP headers", &c.http_headers),
        ("emails", &c.emails),
        ("crypto addresses", &c.crypto_addresses),
        ("GUIDs", &c.guids),
        ("base64-looking blobs", &c.base64_blobs),
        ("hex blobs (keys? hashes?)", &c.hex_blobs),
        ("command lines", &c.commands),
        ("exfiltration endpoints", &c.exfil_endpoints),
    ];
    let mut any = false;
    for (name, v) in groups {
        if v.is_empty() {
            continue;
        }
        any = true;
        println!("{name} ({})", v.len());
        for s in v.iter().take(50) {
            println!("    {s}");
        }
        if v.len() > 50 {
            println!("    ... +{} more (--json for all)", v.len() - 50);
        }
    }
    if !c.rot13_decoded.is_empty() {
        println!("strings whose ROT13 reveals an indicator ({}):", c.rot13_decoded.len());
        for (orig, dec) in c.rot13_decoded.iter().take(20) {
            println!("    {} -> {}", orig.chars().take(48).collect::<String>(), dec);
        }
    }
    if !c.decoded_b64.is_empty() {
        any = true;
        println!("base64 blobs that decode to readable text ({}):", c.decoded_b64.len());
        for (blob, dec) in c.decoded_b64.iter().take(20) {
            println!("    {} -> {}", blob.chars().take(48).collect::<String>(), dec);
        }
    }
    if !any {
        println!("no classified strings found");
    }
}

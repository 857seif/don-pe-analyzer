//! Static configuration/indicator extraction, the static counterpart of what CAPE's
//! config parsers report: C2-style endpoints, mutex names, persistence keys, user agents,
//! script launch lines, wallet-like strings and base64-wrapped payloads.
//! Pattern based and generic: there are no per-family decoders, nothing is executed, and
//! values built or decrypted at runtime are not seen. Every item keeps its file offset.
use crate::strings::Found;
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct ConfigItem {
    pub kind: String,
    pub value: String,
    pub offset: usize,
    pub encoding: String,
    pub note: String,
}

fn b64val(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        acc = (acc << 6) | b64val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn is_b64(s: &str) -> bool {
    s.len() >= 40 && s.bytes().all(|c| b64val(c).is_some() || c == b'=') && s.bytes().filter(|c| c.is_ascii_digit()).count() > 0
}

fn ip_port(t: &str) -> Option<String> {
    // a.b.c.d:port
    for w in t.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':')) {
        if let Some((ip, port)) = w.split_once(':') {
            let o: Vec<&str> = ip.split('.').collect();
            let ok_ip = o.len() == 4 && o.iter().all(|x| !x.is_empty() && x.len() <= 3 && x.parse::<u16>().map(|v| v <= 255).unwrap_or(false));
            let ok_port = port.parse::<u32>().map(|p| (20..=65535).contains(&p)).unwrap_or(false);
            if ok_ip && ok_port && ip != "0.0.0.0" && !ip.starts_with("127.") {
                return Some(w.to_string());
            }
        }
    }
    None
}

fn wallet(t: &str) -> Option<(&'static str, String)> {
    let t = t.trim();
    let base58 = |s: &str| s.bytes().all(|c| c.is_ascii_alphanumeric() && !matches!(c, b'0' | b'O' | b'I' | b'l'));
    if t.len() >= 26 && t.len() <= 35 && (t.starts_with('1') || t.starts_with('3')) && base58(t) && t.bytes().any(|c| c.is_ascii_digit()) && t.bytes().any(|c| c.is_ascii_uppercase()) && t.bytes().any(|c| c.is_ascii_lowercase()) {
        return Some(("Bitcoin address (candidate)", t.into()));
    }
    if t.starts_with("bc1") && t.len() >= 42 && t.len() <= 62 && t.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return Some(("Bitcoin bech32 address (candidate)", t.into()));
    }
    if t.len() == 42 && t.starts_with("0x") && t[2..].bytes().all(|c| c.is_ascii_hexdigit()) {
        return Some(("Ethereum-style address (candidate)", t.into()));
    }
    None
}

pub fn extract(strings: &[Found]) -> Vec<ConfigItem> {
    let mut out: Vec<ConfigItem> = Vec::new();
    let mut push = |kind: &str, value: &str, f: &Found, note: &str| {
        if out.len() < 400 && !out.iter().any(|x| x.kind == kind && x.value == value) {
            out.push(ConfigItem { kind: kind.into(), value: value.chars().take(300).collect(), offset: f.offset, encoding: f.encoding.to_string(), note: note.into() });
        }
    };
    for f in strings {
        let t = f.text.trim();
        let l = t.to_ascii_lowercase();
        if (l.starts_with("global\\") || l.starts_with("local\\")) && t.len() > 8 {
            push("mutex / named object", t, f, "name prefix used by CreateMutex/CreateEvent");
        }
        if l.contains("currentversion\\run") || l.contains("\\winlogon") && l.contains("software\\microsoft") {
            push("persistence key", t, f, "autorun registry location");
        }
        if l.starts_with("mozilla/") {
            push("user agent", t, f, "hard-coded HTTP user agent");
        }
        for (needle, label) in [
            ("discord.com/api/webhooks", "Discord webhook"),
            ("discordapp.com/api/webhooks", "Discord webhook"),
            ("api.telegram.org/bot", "Telegram bot API"),
            ("pastebin.com/raw", "Pastebin raw paste"),
            ("raw.githubusercontent.com", "GitHub raw file"),
            ("transfer.sh", "file-sharing host"),
            ("ngrok", "tunnel host"),
        ] {
            if l.contains(needle) {
                push("remote endpoint", t, f, label);
            }
        }
        if let Some(h) = ip_port(t) {
            push("ip:port", &h, f, "possible C2 or listener address");
        }
        if l.contains("powershell") && (l.contains("-enc") || l.contains("-nop") || l.contains("iex") || l.contains("downloadstring") || l.contains("-w hidden") || l.contains("bypass")) {
            push("script launch line", t, f, "PowerShell with evasion/download flags");
        }
        if l.contains("cmd.exe /c") || l.contains("cmd /c") || l.contains("schtasks") && l.contains("/create") || l.contains("reg add ") || l.contains("wscript") || l.contains("mshta") || l.contains("rundll32") && l.contains(",") {
            push("command line", t, f, "hard-coded command");
        }
        if l.contains("vssadmin") && l.contains("delete") || l.contains("wbadmin delete") || l.contains("bcdedit") && l.contains("recoveryenabled") {
            push("recovery-inhibit command", t, f, "deletes backups or recovery settings");
        }
        if l.contains("%appdata%") || l.contains("\\appdata\\") || l.contains("%temp%") || l.contains("\\windows\\temp\\") || l.contains("\\programdata\\") {
            push("drop path", t, f, "user-writable path commonly used for drops");
        }
        // plain URLs that are not the usual certificate / schema / vendor noise
        // URL anywhere in the string (Go keeps all strings glued in one blob, so it rarely starts a string)
        let url_at = l.find("http://").or_else(|| l.find("https://"));
        let url_owned: String = match url_at { Some(a) => crate::strings::trim_glued_url(&t[a..].chars().take_while(|c| c.is_ascii_graphic() && !"\"'<>".contains(*c)).take(200).collect::<String>()), None => String::new() };
        let ul = url_owned.to_ascii_lowercase();
        if url_at.is_some() && url_owned.len() > 12 {
            let benign = ["microsoft.com", "windows.com", "w3.org", "schemas.", "verisign", "digicert", "symantec", "globalsign", "sectigo", "comodo", "openssl.org", "mozilla.org", "apache.org", "xmlsoap.org", "purl.org", "gnu.org", "adobe.com", "oracle.com", "sun.com"];
            if !benign.iter().any(|b| ul.contains(b)) && !ul.contains("localhost") {
                push("url", &url_owned, f, "hard-coded URL (possible download or C2 address)");
            }
        }
        {
            // a bare domain suffix such as ".local" next to socket code: the host name is probably assembled at runtime
            let bare = t.trim_start_matches('@');
            if bare == ".local" || bare == ".internal" || bare == ".lan" || bare == ".onion" {
                push("host suffix", t, f, "domain suffix only: the full C2 host name is probably built at runtime (look for it with the sandbox)");
            }
        }
        if l.contains("ping") && l.contains(" -n ") && (l.contains(" del ") || l.contains("del /")) {
            push("self-delete command", t, f, "ping delay then delete: removes the file after running");
        }
        if (l.contains("\\users\\public\\") || l.contains("\\programdata\\")) && (l.ends_with(".exe") || l.ends_with(".dll") || l.ends_with(".dat.exe") || l.ends_with(".bat") || l.ends_with(".ps1")) {
            push("drop path", t, f, "executable path in a shared writable folder");
        }
        if let Some((k, v)) = wallet(t) {
            push("wallet-like string", &v, f, k);
        }
        if is_b64(t) {
            if let Some(d) = b64decode(t) {
                if d.starts_with(b"MZ") {
                    push("base64 payload", &format!("{}... ({} bytes decoded)", &t[..40], d.len()), f, "decodes to a PE (MZ header)");
                } else if d.len() >= 12 {
                    let txt = String::from_utf8_lossy(&d).to_string();
                    let printable = txt.bytes().filter(|c| (0x20..0x7f).contains(c)).count();
                    if printable * 100 / d.len().max(1) >= 90 && (txt.contains("http") || txt.contains("powershell") || txt.contains("cmd")) {
                        push("base64 text", &txt, f, "decoded base64 contains a URL or command");
                    }
                }
            }
        }
    }
    out.sort_by_key(|c| (c.kind.clone(), c.offset));
    out
}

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
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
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

fn base58decode(s: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = ALPHA.iter().position(|&a| a == c)? as u32;
        for b in out.iter_mut().rev() {
            let v = (*b as u32) * 58 + carry;
            *b = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            out.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut v = vec![0u8; zeros];
    v.extend_from_slice(&out);
    Some(v)
}

fn base58check(s: &str) -> bool {
    match base58decode(s) {
        Some(b) if b.len() == 25 => {
            let (payload, sum) = b.split_at(21);
            let h = crate::hashes::sha256(&crate::hashes::sha256(payload));
            &h[..4] == sum
        }
        _ => false,
    }
}

fn bech32_ok(s: &str) -> bool {
    const CS: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let s = s.to_ascii_lowercase();
    let Some((hrp, data)) = s.rsplit_once('1') else { return false };
    if hrp.is_empty() || data.len() < 6 {
        return false;
    }
    let mut values = Vec::new();
    for c in data.chars() {
        match CS.find(c) {
            Some(i) => values.push(i as u32),
            None => return false,
        }
    }
    let gens = [0x3b6a57b2u32, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let step = |chk: &mut u32, v: u32| {
        let top = *chk >> 25;
        *chk = ((*chk & 0x1ffffff) << 5) ^ v;
        for (i, g) in gens.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                *chk ^= g;
            }
        }
    };
    let mut chk = 1u32;
    for c in hrp.bytes() {
        step(&mut chk, (c >> 5) as u32);
    }
    step(&mut chk, 0);
    for c in hrp.bytes() {
        step(&mut chk, (c & 31) as u32);
    }
    for v in values {
        step(&mut chk, v);
    }
    chk == 1
}

fn wallet(t: &str) -> Option<(&'static str, String)> {
    let t = t.trim();
    if (26..=35).contains(&t.len()) && (t.starts_with('1') || t.starts_with('3')) && base58check(t) {
        return Some(("Bitcoin address (checksum valid)", t.into()));
    }
    if (41..=62).contains(&t.len()) && t.to_ascii_lowercase().starts_with("bc1") && bech32_ok(t) {
        return Some(("Bitcoin bech32 address (checksum valid)", t.into()));
    }
    if t.len() == 42 && t.starts_with("0x") && t[2..].bytes().all(|c| c.is_ascii_hexdigit()) {
        return Some(("Ethereum-style address", t.into()));
    }
    if (t.len() == 95 || t.len() == 106) && (t.starts_with('4') || t.starts_with('8')) && t.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Some(("Monero-style address", t.into()));
    }
    if t.len() == 34 && t.starts_with('T') && t.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Some(("Tron-style address", t.into()));
    }
    None
}

/// Public wrapper so other modules report a wallet with the same checksum test.
pub fn wallet_hint(t: &str) -> Option<(&'static str, String)> {
    wallet(t)
}

/// Credentials with a checkable shape: a match is the real thing, not a guess.
fn api_key(t: &str) -> Option<(&'static str, String)> {
    let t = t.trim();
    if let Some((head, tail)) = t.split_once(':') {
        let digits = (8..=10).contains(&head.len()) && head.bytes().all(|c| c.is_ascii_digit());
        let token = tail.len() == 35 && tail.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
        if digits && token {
            return Some(("chat-bot API token", t.into()));
        }
    }
    if t.starts_with("AKIA") && t.len() == 20 && t.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return Some(("cloud access key id", t.into()));
    }
    for p in ["ghp_", "gho_", "ghu_", "ghs_", "github_pat_"] {
        if t.starts_with(p) && t.len() >= 36 && t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return Some(("source-host access token", t.into()));
        }
    }
    if (t.starts_with("xoxb-") || t.starts_with("xoxp-") || t.starts_with("xoxa-")) && t.len() > 20 {
        return Some(("workspace chat token", t.into()));
    }
    if t.len() > 40 && t.starts_with("eyJ") && t.matches('.').count() == 2 {
        return Some(("JSON web token", t.into()));
    }
    None
}

/// A long hex string that decodes to something meaningful: a PE, a URL, a command.
fn hex_payload(t: &str) -> Option<(&'static str, String)> {
    let t = t.trim();
    if t.len() < 64 || t.len() % 2 != 0 || !t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut b = Vec::with_capacity(t.len() / 2);
    for i in (0..t.len()).step_by(2) {
        b.push(u8::from_str_radix(&t[i..i + 2], 16).ok()?);
    }
    if b.starts_with(b"MZ") {
        return Some(("hex-encoded PE", format!("{}... ({} bytes)", &t[..40], b.len())));
    }
    let txt = String::from_utf8_lossy(&b).to_string();
    let printable = txt.bytes().filter(|c| (0x20..0x7f).contains(c)).count();
    if printable * 100 / b.len().max(1) >= 90 && (txt.contains("http") || txt.contains("cmd") || txt.contains("powershell")) {
        return Some(("hex-encoded text", txt));
    }
    None
}

fn is_guid(t: &str) -> bool {
    let s = t.trim_matches(|c| c == '{' || c == '}');
    if s.len() != 36 {
        return false;
    }
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5 && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.bytes().all(|c| c.is_ascii_hexdigit()))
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
        if let Some((label, v)) = api_key(t) {
            push("credential", &v, f, label);
        }
        if let Some((label, v)) = hex_payload(t) {
            push("encoded payload", &v, f, label);
        }
        if is_guid(t) {
            push("mutex / named object", t, f, "GUID-shaped name, often a mutex or a campaign id");
        }
        if l.len() == 62 && l.is_ascii() && l.ends_with(".onion") && l[..56].bytes().all(|c| c.is_ascii_alphanumeric()) {
            push("remote endpoint", t, f, "Tor v3 hidden service");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Found {
        Found { offset: 16, encoding: "ascii", text: text.to_string() }
    }

    fn kinds(items: &[ConfigItem]) -> Vec<&str> {
        items.iter().map(|i| i.kind.as_str()).collect()
    }

    #[test]
    fn bitcoin_address_needs_a_valid_checksum() {
        let good = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        assert!(base58check(good), "the genesis address must pass");
        let mut bad = good.to_string();
        bad.replace_range(33..34, "b");
        assert!(!base58check(&bad), "a changed character must fail");
        let items = extract(&[found(good), found(&bad)]);
        let w: Vec<&ConfigItem> = items.iter().filter(|i| i.kind == "wallet-like string").collect();
        assert_eq!(w.len(), 1, "only the checked address is reported: {:?}", kinds(&items));
        assert!(w[0].note.contains("checksum valid"), "{}", w[0].note);
    }

    #[test]
    fn bech32_checksum_is_checked() {
        assert!(bech32_ok("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert!(!bech32_ok("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"));
    }

    #[test]
    fn credentials_and_encoded_payloads_are_named() {
        let bot = format!("{}:{}", 123456789u64, "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1");
        let aws = "AKIAIOSFODNN7EXAMPLE";
        let hexed: String = b"http://c2.example.invalid/gate?session=abcdefgh".iter().map(|b| format!("{b:02x}")).collect();
        let pe_hex = format!("4d5a90{}", "00".repeat(40));
        let items = extract(&[found(&bot), found(aws), found(&hexed), found(&pe_hex), found("{9f3c1a2b-4d5e-6f70-8192-a3b4c5d6e7f8}")]);
        let k = kinds(&items);
        assert!(items.iter().any(|i| i.kind == "credential" && i.note == "chat-bot API token"), "{k:?}");
        assert!(items.iter().any(|i| i.kind == "credential" && i.note == "cloud access key id"), "{k:?}");
        assert!(items.iter().any(|i| i.kind == "encoded payload" && i.note == "hex-encoded text"), "{k:?}");
        assert!(items.iter().any(|i| i.kind == "encoded payload" && i.note == "hex-encoded PE"), "{k:?}");
        assert!(items.iter().any(|i| i.kind == "mutex / named object"), "{k:?}");
    }

    #[test]
    fn base64_url_alphabet_decodes() {
        assert_eq!(b64decode("aHR0cDovL3g").unwrap(), b"http://x");
        assert_eq!(b64decode("aHR0cDovL3gu").unwrap(), b"http://x.");
        assert!(b64decode("_-8").is_some());
    }

    #[test]
    fn c2_addresses_keep_their_port() {
        let items = extract(&[found("connect to 203.0.113.9:8443 now")]);
        assert!(items.iter().any(|i| i.kind == "ip:port" && i.value == "203.0.113.9:8443"), "{:?}", kinds(&items));
        let items = extract(&[found("127.0.0.1:8000")]);
        assert!(!items.iter().any(|i| i.kind == "ip:port"), "loopback is not a C2");
    }
}

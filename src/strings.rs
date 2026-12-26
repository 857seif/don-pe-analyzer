//! Phase 4a: string extraction (ASCII + UTF-16LE) and URL / IP / domain finding.
use serde::Serialize;
use std::collections::BTreeSet;

/// Go (and some packers) store strings back to back with no separator, so a URL can run into the next
/// string ("/favicon.icoinvalid"). If the path ends in a well-known file extension that is followed by
/// more letters, cut after the extension. Returns the URL unchanged when nothing looks glued.
pub fn trim_glued_url(u: &str) -> String {
    const EXTS: &[&str] = &[".ico", ".php", ".exe", ".dll", ".png", ".jpg", ".jpeg", ".gif", ".txt", ".html", ".htm", ".json", ".xml", ".aspx", ".asp", ".bin", ".dat", ".zip", ".ps1", ".vbs", ".css", ".js"];
    let host_end = u.find("://").map(|i| i + 3).unwrap_or(0);
    // "host:8000Re-detectupx" - a port followed by glued text ends the URL
    {
        let auth_end = u[host_end..].find('/').map(|i| i + host_end).unwrap_or(u.len());
        let auth = &u[host_end..auth_end];
        if let Some(c) = auth.find(':') {
            let digits: String = auth[c + 1..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
            let cut = host_end + c + 1 + digits.len();
            if !digits.is_empty() && cut < u.len() && u.as_bytes()[cut].is_ascii_alphabetic() {
                return u[..cut].to_string();
            }
        }
    }
    let path_start = u[host_end..].find('/').map(|i| i + host_end);
    let Some(ps) = path_start else { return u.to_string() };
    let low = u.to_ascii_lowercase();
    let mut best: Option<usize> = None;
    for e in EXTS {
        let mut from = ps;
        while let Some(p) = low[from..].find(e) {
            let end = from + p + e.len();
            if end < u.len() && u.as_bytes()[end].is_ascii_alphabetic() && best.map_or(true, |b| end < b) {
                best = Some(end);
            }
            from = from + p + 1;
        }
    }
    match best { Some(e) => u[..e].to_string(), None => u.to_string() }
}

/// Special-use names that never appear in the public DNS but are real in
/// malware configuration: mDNS names, reserved documentation names, internal
/// suffixes. A URL on one of these is worth reporting.
const SPECIAL_TLDS: &[&str] = &["invalid", "local", "localhost", "internal", "lan", "test", "home", "corp", "onion"];

/// Is this a host worth reporting in a URL?
///
/// Same failure mode the domain list had: taking any text after "http://" made
/// junk URLs out of adjacent strings ("https://H", "http://empty",
/// "ftp://ws://wss://...", "http://.serialNumber..."). A host must be a real
/// IPv4 address or a hostname; a single-label host is kept only when the URL
/// still looks complete (a port or a path follows it), because "localhost:8080"
/// and "your-server/api" are real indicators while "http://empty" is not.
fn url_host_ok(host: &str, rest_after_host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if parse_ipv4(host).is_some() {
        return true;
    }
    if host.contains("://") || host.contains('@') {
        return false;
    }
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return false;
    }
    let host = host.trim_matches('.');
    if host.is_empty() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-')) {
        return false;
    }
    if labels.len() == 1 {
        // one label: keep only a complete-looking URL (port or path follows)
        let complete = rest_after_host.starts_with(':') || rest_after_host.starts_with('/');
        return complete && host.len() >= 3 && host.chars().any(|c| c.is_ascii_alphabetic());
    }
    let raw_tld = labels[labels.len() - 1];
    let tld = raw_tld.to_ascii_lowercase();
    if TLDS.contains(&tld.as_str()) || SPECIAL_TLDS.contains(&tld.as_str()) {
        return true;
    }
    // any other alphabetic TLD of 2..=24 chars (new gTLDs are constantly added).
    // Mixed case means glued text ("orgOptical"), not a real TLD.
    let mixed_case = raw_tld.chars().any(|c| c.is_ascii_lowercase()) && raw_tld.chars().any(|c| c.is_ascii_uppercase());
    tld.len() >= 2 && tld.len() <= 24 && tld.chars().all(|c| c.is_ascii_alphabetic()) && !mixed_case
}

/// Split "host[:port][/path...]" into (host, rest). Returns None when the URL
/// has no host at all.
fn split_url_host(u: &str) -> Option<(&str, &str)> {
    let p = u.find("://")? + 3;
    let rest = &u[p..];
    let end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let authority = &rest[..end];
    let host_end = authority.find(':').unwrap_or(authority.len());
    Some((&authority[..host_end], &rest[host_end..]))
}

pub fn url_ok(u: &str) -> bool {
    match split_url_host(u) {
        Some((h, rest)) => url_host_ok(h, rest),
        None => false,
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Found {
    pub offset: usize,
    pub encoding: &'static str,
    pub text: String,
}

/// The floor each caller chose, and why it is not the CLI's default of six:
/// capa 4 - capability features are short names
/// evasion 4 - four-character file extensions are the markers
/// export and casereport 5 - IOC recall covers short hosts and domains
/// yara_export 6 - a rule quotes the strings `strings` shows
/// net 5 - a one-off short address is still an endpoint
/// Above this size the full-info path scans a bounded window instead of the
/// whole file. The strings stage is what makes a large file's peak run to
/// several times its size on disk, and a window keeps that flat.
pub const BIG_FILE_BYTES: usize = 64 * 1024 * 1024;
/// How much of a large file each end contributes to the strings stage.
pub const STRINGS_WINDOW: usize = 32 * 1024 * 1024;

/// Strings for a report over a file that may be large: the whole file when it
/// fits the window, otherwise its first and last `STRINGS_WINDOW` bytes with the
/// tail's offsets corrected to their real file positions. The second value is
/// the line to print when the stage was capped, so no output can imply the whole
/// file was read when it was not.
pub fn extract_capped(data: &[u8], min: usize) -> (Vec<Found>, Option<String>) {
    if data.len() <= BIG_FILE_BYTES {
        return (extract(data, min), None);
    }
    let mut found = extract(&data[..STRINGS_WINDOW], min);
    let tail_start = data.len() - STRINGS_WINDOW;
    for mut f in extract(&data[tail_start..], min) {
        f.offset += tail_start;
        found.push(f);
    }
    let note = format!(
        "strings stage capped: scanned the first {} MiB and the last {} MiB of a {} MiB file; the middle was not scanned",
        STRINGS_WINDOW >> 20,
        STRINGS_WINDOW >> 20,
        data.len() >> 20
    );
    (found, Some(note))
}

pub fn extract(data: &[u8], min: usize) -> Vec<Found> {
    let mut out = Vec::new();
    let printable = |b: u8| (0x20..=0x7e).contains(&b) || b == b'\t';
    // ASCII
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if printable(b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min {
                out.push(Found { offset: s, encoding: "ascii", text: String::from_utf8_lossy(&data[s..i]).into() });
            }
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min {
            out.push(Found { offset: s, encoding: "ascii", text: String::from_utf8_lossy(&data[s..]).into() });
        }
    }
    // UTF-16LE (ASCII range chars only)
    let mut i = 0;
    while i + 1 < data.len() {
        if printable(data[i]) && data[i + 1] == 0 {
            let s = i;
            let mut text = String::new();
            while i + 1 < data.len() && printable(data[i]) && data[i + 1] == 0 {
                text.push(data[i] as char);
                i += 2;
            }
            if text.len() >= min {
                out.push(Found { offset: s, encoding: "utf16le", text });
            }
        } else {
            i += 1;
        }
    }
    out.sort_by_key(|f| f.offset);
    out
}

#[derive(Serialize, Default, Debug)]
pub struct Iocs {
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub emails: Vec<String>,
    /// which encodings each value was found in: "ascii", "utf16le" or
    /// "ascii+utf16le". The values above stay clean so a consumer can use them
    /// as a URL, a comparison key or a click target; the label is for display.
    pub encodings: Vec<(String, String)>,
}

const TLDS: &[&str] = &[
    // classic gTLDs and the ones malware actually uses
    "com", "net", "org", "info", "biz", "pro", "mobi", "asia", "tel", "travel", "jobs", "cat",
    "aero", "coop", "museum", "int", "edu", "gov", "mil", "arpa",
    // new gTLDs, heavy on the abused ones
    "xyz", "top", "club", "site", "online", "shop", "store", "tech", "space", "website", "live", "life",
    "world", "today", "digital", "agency", "solutions", "services", "systems", "network", "software",
    "app", "dev", "cloud", "page", "blog", "wiki", "link", "click", "download", "stream", "video",
    "host", "press", "news", "media", "email", "chat", "social", "group", "team", "company", "business",
    "center", "support", "help", "win", "bid", "loan", "men", "date", "faith", "review", "party",
    "science", "racing", "trade", "webcam", "accountant", "cricket", "work", "works", "zone", "city",
    "plus", "one", "monster", "quest", "rest", "bar", "pub", "fun", "icu", "buzz", "sbs", "cyou",
    "cfd", "gdn", "vip", "wang", "xin", "ltd", "inc", "llc", "art", "design", "studio", "photo",
    "shop", "exchange",
    "law", "legal", "tax", "doctor", "clinic", "care", "health",
    "backup",
    "tv", "fm", "photo",
    // country codes, common and abused
    "ru", "cn", "tk", "ml", "ga", "cf", "gq", "cc", "su", "pw", "io", "co", "me", "ly", "to", "ws",
    "in", "de", "uk", "us", "eu", "fr", "nl", "br", "ir", "kr", "jp", "pl", "it", "es", "se", "no",
    "dk", "fi", "cz", "at", "ch", "be", "pt", "gr", "ro", "hu", "sk", "si", "hr", "rs", "bg", "lt",
    "lv", "ee", "ua", "by", "kz", "az", "ge", "am", "il", "tr", "ae", "sa", "qa", "kw", "eg", "ma",
    "dz", "tn", "ng", "za", "ke", "gh", "pk", "bd", "lk", "np", "th", "vn", "my", "sg", "id", "ph",
    "hk", "tw", "au", "nz", "ca", "mx", "ar", "cl", "pe", "ve", "uy", "py", "bo", "ec", "cr", "pa",
    "do", "gt", "hn", "sv", "ni", "cu", "ht", "jm", "tt", "bb", "is", "ie", "lu", "mt", "cy", "al",
    "mk", "ba", "md", "mc", "sm", "va", "ad", "li", "gl", "fo", "im", "je", "gg", "ax", "onion",
];
const SCHEMES: &[&str] = &["http://", "https://", "ftp://", "ws://", "wss://", "tcp://", "udp://", "smtp://"];

fn url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c)
}

pub fn coverage(found: usize, min: usize, bytes: usize) -> String {
    if found == 0 {
        format!("no string of at least {min} character(s) found in {bytes} byte(s) read; shorter runs were not counted")
    } else {
        format!("{found} string(s) of at least {min} character(s) from {bytes} byte(s)")
    }
}

pub fn summary_line(found: usize, min: usize, bytes: usize) -> String {
    if found == 0 { coverage(found, min, bytes) } else { format!("read: {}", coverage(found, min, bytes)) }
}

pub fn parse_ipv4(tok: &str) -> Option<String> {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for p in &parts {
        if p.is_empty() || p.len() > 3 || p.parse::<u16>().ok()? > 255 {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
    }
    Some(tok.to_string())
}

/// A plausible IPv6 address: groups of 1-4 hex digits, at most one "::"
/// compression, and either exactly 8 groups or a compression that leaves room
/// for at least one zero group. An embedded IPv4 tail is allowed
/// ("::ffff:1.2.3.4") but only as the last group. Clock times ("12:34:56"),
/// MAC addresses (6 groups of two digits, no "::") and C++ scope operators
/// never match.
pub fn parse_ipv6(tok: &str) -> Option<String> {
    let t = tok;
    if t.is_empty() || t.len() > 45 || !t.contains(':') {
        return None;
    }
    // a single leading or trailing colon is not an address ("::1" is)
    if (t.starts_with(':') && !t.starts_with("::")) || (t.ends_with(':') && !t.ends_with("::")) {
        return None;
    }
    if t.matches("::").count() > 1 {
        return None;
    }
    let compressed = t.contains("::");
    let (head, tail) = if compressed { t.split_once("::")? } else { (t, "") };
    let mut groups = 0usize;
    let push = |g: &str, groups: &mut usize| -> Option<()> {
        if g.is_empty() {
            return None;
        }
        if g.contains('.') {
            parse_ipv4(g)?;
            *groups += 2;
            Some(())
        } else if g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()) {
            // "dec", "a", "ba" are hex digits too, but a letters-only group that
            // short is a C++ scope fragment ("std::dec"), not an address part
            if g.len() < 4 && g.chars().all(|c| c.is_ascii_alphabetic()) {
                return None;
            }
            *groups += 1;
            Some(())
        } else {
            None
        }
    };
    for (part, is_tail) in [(head, false), (tail, true)] {
        if part.is_empty() {
            continue;
        }
        for (i, g) in part.split(':').enumerate() {
            push(g, &mut groups)?;
            // a dotted quad may only appear as the very last group
            if g.contains('.') {
                let more_in_this = part.split(':').count() > i + 1;
                if !(is_tail && !more_in_this) {
                    return None;
                }
            }
        }
    }
    if compressed {
        // at least one zero group must be implied, and no more than 7 real ones
        if groups > 7 || groups < 1 {
            return None;
        }
    } else if groups != 8 {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

/// Collects every URL, IP, domain and e-mail in the string list. One pass over the
/// strings: a big binary has hundreds of thousands of them, so the buffers are reused
/// and a string that cannot hold any indicator (no '.', ':' or '@' at all) is skipped
/// before any work is done on it.
pub fn find_iocs(strings: &[Found]) -> Iocs {
    crate::memtrace::mark("find_iocs: entry");
    let (mut urls, mut ips, mut doms, mut mails) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut lower = String::new();
    let mut run = String::new();
    let mut ends: Vec<(usize, usize)> = Vec::new();
    for f in strings {
        let t = &f.text;
        let raw = t.as_bytes();
        if !raw.contains(&b'.') && !raw.contains(&b':') && !raw.contains(&b'@') {
            continue;
        }
        // every scheme in SCHEMES contains "://", so a string without it holds no URL
        if t.contains("://") {
            lower.clear();
            lower.push_str(&t.to_ascii_lowercase());
            for sch in SCHEMES {
                let mut from = 0;
                while let Some(p) = lower[from..].find(sch) {
                    let s = from + p;
                    let rest: String = t[s..].chars().take_while(|&c| url_char(c)).collect();
                    if rest.len() > sch.len() {
                        let u = trim_glued_url(&rest);
                        if url_ok(&u) {
                            urls.insert(u);
                        }
                    }
                    from = s + sch.len();
                }
            }
        }
        // IPv4: maximal runs of digits and dots, with version-number suppression
        run.clear();
        let mut run_start = 0usize;
        for (bi, c) in t.char_indices() {
            if c.is_ascii_digit() || c == '.' {
                if run.is_empty() {
                    run_start = bi;
                }
                run.push(c);
            } else if !run.is_empty() {
                flush_ipv4(t, &mut run, run_start, bi, &mut ips);
            }
        }
        if !run.is_empty() {
            flush_ipv4(t, &mut run, run_start, t.len(), &mut ips);
        }
        // IPv6: hex groups joined by colons. A MAC address (6 groups of two hex
        // digits, no "::") and a clock time (3 or 4 groups, no "::") never pass:
        // without "::" the token must have all 8 groups.
        for tok in t.split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.')) {
            if tok.matches(':').count() < 2 { continue; }
            if let Some(ip) = parse_ipv6(tok) { ips.insert(ip); }
        }
        // domains / emails
        let keep = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '@' || c == '_';
        let mut start = 0usize;
        ends.clear();
        for (i, c) in t.char_indices() {
            if !keep(c) {
                if i > start {
                    ends.push((start, i));
                }
                start = i + c.len_utf8();
            }
        }
        if start < t.len() {
            ends.push((start, t.len()));
        }
        for &(a, b) in &ends {
            let raw = &t[a..b];
            let lead = raw.len() - raw.trim_start_matches(['.', '-']).len();
            let tok = raw.trim_matches(|c| c == '.' || c == '-');
            if tok.len() < 4 || !tok.contains('.') {
                continue;
            }
            // A candidate that is a slice of a longer word is a fragment, not an
            // indicator: a domain preceded by a Cyrillic letter used to be
            // reported as "xample.com". A non-ASCII letter next to the token means
            // the token was cut out of a bigger word.
            let before = t[..a + lead].chars().next_back();
            let after = t[a + lead + tok.len()..].chars().next();
            let glued = |c: Option<char>| c.map(|c| c.is_alphanumeric() && !c.is_ascii()).unwrap_or(false);
            if glued(before) || glued(after) {
                continue;
            }
            let pre = &t[..a + lead];
            let bad_prefix = match pre.chars().next_back() {
                Some('.') => true,
                Some('/') | Some('\\') => {
                    // "://" is at most three bytes back; no need to lowercase the prefix
                    let b = pre.as_bytes();
                    let from = b.len().saturating_sub(8);
                    !b[from..].windows(3).any(|w| w == b"://")
                }
                Some(c) if c.is_ascii_alphanumeric() => true,
                _ => false,
            };
            if bad_prefix {
                continue;
            }
            if let Some((user, host)) = tok.split_once('@') {
                if !user.is_empty() && is_domain(host) {
                    // "http://user:pass@example.com/x" - the userinfo of a URL is
                    // not an e-mail address. "mailto:user@example.com" still is.
                    let pre = t[..a + lead].trim_end();
                    let pb = pre.as_bytes();
                    let is_mailto = pb.len() >= 7 && pb[pb.len() - 7..].eq_ignore_ascii_case(b"mailto:");
                    let userinfo = pre.ends_with(':') && !is_mailto;
                    if !userinfo {
                        mails.insert(tok.to_string());
                    }
                }
                continue;
            }
            if is_domain(tok) && parse_ipv4(tok).is_none() && !looks_like_symbol_or_file(tok) && !is_lang_symbol(tok) {
                doms.insert(tok.to_ascii_lowercase());
            }
        }
    }
    let label = |v: &str| -> String {
        match encodings_of(strings, v) {
            (true, true) => "ascii+utf16le".to_string(),
            (false, true) => "utf16le".to_string(),
            _ => "ascii".to_string(),
        }
    };
    let mut encodings: Vec<(String, String)> = Vec::new();
    for v in urls.iter().chain(ips.iter()).chain(doms.iter()).chain(mails.iter()) {
        encodings.push((v.clone(), label(v)));
    }
    Iocs {
        urls: urls.into_iter().collect(),
        ips: {
            // many version-shaped addresses at once (lookup tables, Go/ICU data) are noise: keep 3 and summarize
            let all: Vec<String> = ips.into_iter().collect();
            let (ver, real): (Vec<String>, Vec<String>) = all.into_iter().partition(|x| x.contains("version-number pattern"));
            let mut out = real;
            if ver.len() > 6 {
                out.extend(ver.iter().take(3).cloned());
                out.push(format!("({} more version-shaped addresses hidden: probably data tables, not network indicators)", ver.len() - 3));
            } else { out.extend(ver); }
            out
        },
        domains: doms.into_iter().collect(),
        emails: mails.into_iter().collect(),
        encodings,
    }
}

/// One IPv4 run that just ended: keep it only if it parses and is not a version number.
fn flush_ipv4(t: &str, run: &mut String, run_start: usize, run_end: usize, ips: &mut BTreeSet<String>) {
    let r = run.trim_matches('.').to_string();
    run.clear();
    if let Some(ip) = parse_ipv4(&r) {
        if looks_like_version(t, run_start, run_end) {
            // strong context ("FileVersion 1.2.3.4"): drop entirely
        } else if version_shaped(&ip) {
            ips.insert(format!("{ip}  (also matches a version-number pattern - verify)"));
        } else {
            ips.insert(ip);
        }
    }
}

/// How a value should be shown: plain for ASCII, labelled when the bytes were
/// UTF-16LE or when the same value exists in both encodings. Presentation only:
/// the value itself is never decorated.
pub fn encoding_label(io: &Iocs, value: &str) -> String {
    match io.encodings.iter().find(|(v, _)| v == value).map(|(_, l)| l.as_str()) {
        Some("utf16le") => " (utf16le)".to_string(),
        Some("ascii+utf16le") => " (ascii+utf16le)".to_string(),
        _ => String::new(),
    }
}

/// Which encodings an indicator appears in. A value seen twice is still one row,
/// and the label says where it was found: ASCII only stays plain, UTF-16LE only
/// says so, both say both.
fn encodings_of(strings: &[Found], value: &str) -> (bool, bool) {
    let needle = value.to_ascii_lowercase();
    let (mut a, mut u) = (false, false);
    for f in strings {
        if (a && u) || !f.text.to_ascii_lowercase().contains(&needle) { continue; }
        match f.encoding {
            "ascii" => a = true,
            "utf16le" => u = true,
            _ => {}
        }
    }
    (a, u)
}

/// A dotted quad is probably a version number, not an IP, when the text right
/// before it looks like a version marker: "v1.2.3.4", "version 10.0.1.2",
/// "build 1.2.3.4", "FileVersion 1.2.3.4", or the quad continues with more
/// dotted digits ("1.2.3.4.5" was already rejected as a 5-part run).
fn looks_like_version(t: &str, start: usize, _end: usize) -> bool {
    // only the tail can matter: the longest marker looked for is "revision", and
    // lowercasing the whole prefix allocated a copy for every dotted number found
    let from = t[..start].char_indices().rev().nth(24).map(|(i, _)| i).unwrap_or(0);
    let pre = t[from..start].to_ascii_lowercase();
    let pre = pre.trim_end();
    // immediately preceded by 'v' (v1.2.3.4) or a version-ish word
    if pre.ends_with('v') || pre.ends_with("ver") || pre.ends_with("version") || pre.ends_with("ver.")
        || pre.ends_with("build") || pre.ends_with("revision") || pre.ends_with("rev")
    {
        return true;
    }
    false
}

/// Heuristic: quads like 1.1.0.14 or 4.7.0.3 are usually file versions, not
/// IPs. Real IPs rarely have both leading octets <= 12 and a third <= 12.
fn version_shaped(ip: &str) -> bool {
    let parts: Vec<u8> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    parts[0] <= 12 && parts[1] <= 12 && parts[2] <= 12 && parts[3] <= 12
}

fn is_lang_symbol(tok: &str) -> bool {
    const PKG: &[&str] = &[
        "runtime", "reflect", "errors", "sync", "internal", "vendor", "syscall", "unsafe", "strings",
        "bytes", "sort", "fmt", "math", "crypto", "encoding", "unicode", "hash", "context", "strconv",
        "testing", "atomic", "bufio", "regexp", "exec", "signal", "debug", "goroutine", "filepath",
        "time", "map", "type", "struct", "chan", "func", "interface", "range", "nil", "main", "init", "go",
        "shape", "godebug", "godebugs",
    ];
    const COMMERCIAL: &[&str] = &["com", "net", "org", "io", "co", "tech", "dev", "app", "ru", "cn", "info", "biz"];
    if !tok.chars().all(|c| c.is_ascii_lowercase() || c == '.') {
        return false;
    }
    let first = tok.split('.').next().unwrap_or("");
    let tld = tok.rsplit('.').next().unwrap_or("");
    if tld.is_empty() || COMMERCIAL.contains(&tld) {
        return false;
    }
    PKG.contains(&first)
}

/// Is this token a hostname worth reporting as a domain indicator?
///
/// The old check only asked "does the last label sit in the TLD list?", which
/// let junk through: "_.in", "t.us", "v.gq" are all a one-character label plus
/// a real TLD. A hostname now needs a real label structure:
///   * at least two labels, each 2..=63 chars (so "t.us" and "v.gq" are out);
///   * ASCII letters, digits and '-' only - underscores are not hostname
///     characters ("_.in" is out);
///   * no label starts or ends with '-', no label is all digits;
///   * the label left of the TLD contains a letter.
/// Anything that fails stays in the plain strings list, where it belongs.
/// "errors.Is" is a symbol and "runtime-gdb.py" is a file name: neither is a
/// host. A mixed-case token is identifier-shaped (host names are lower or all
/// upper), and a common file extension on the end is a file, not a domain.
fn looks_like_symbol_or_file(tok: &str) -> bool {
    let has_lower = tok.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = tok.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return true;
    }
    let tld = tok.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    const EXT: &[&str] = &["py", "exe", "dll", "js", "txt", "json", "xml", "html", "htm", "so", "md", "rs", "go", "jar", "log", "ini", "cfg", "dat", "bin", "bat", "sh", "ps1", "cpp", "hpp", "class", "docx", "xlsx", "pptx", "zip", "png", "jpg", "gif", "pdf", "db", "sqlite", "tmp", "bak", "yml", "yaml", "toml", "lock"];
    EXT.contains(&tld.as_str())
}

pub fn is_domain(s: &str) -> bool {
    if s.len() < 5 || s.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    if tld.len() < 2 || !TLDS.contains(&tld.as_str()) {
        return false;
    }
    for l in &labels {
        if l.len() < 2 || l.len() > 63 {
            return false;
        }
        if !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
        if l.starts_with('-') || l.ends_with('-') {
            return false;
        }
        if l.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    let reg = labels[labels.len() - 2];
    reg.chars().any(|c| c.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_ascii_and_utf16() {
        let mut d = b"\0\0hello world\0".to_vec();
        for c in "http://evil.example.com/a.php".bytes() {
            d.push(c);
            d.push(0);
        }
        d.extend_from_slice(&[0, 0, 0]);
        let s = extract(&d, 5);
        assert!(s.iter().any(|f| f.encoding == "ascii" && f.text == "hello world"));
        assert!(s.iter().any(|f| f.encoding == "utf16le"));
        let i = find_iocs(&s);
        assert_eq!(i.urls, vec!["http://evil.example.com/a.php"], "the value itself stays clean");
        assert!(i.domains.contains(&"evil.example.com".to_string()));
        assert_eq!(encoding_label(&i, "http://evil.example.com/a.php"), " (utf16le)");
        assert_eq!(encoding_label(&i, "evil.example.com"), " (utf16le)");
    }
    #[test]
    fn short_junk_is_not_a_domain() {
        // reported by a user on a real build: a TLD-suffix match with no label
        // structure let these through
        let junk = [
            "_.in", "t.us", "v.gq", "a.b", "x.co", "t.co", "-a.com", "a-.com", "1.2.com", "foo..com",
            "_dmarc.example.com",
        ];
        for j in junk {
            assert!(!is_domain(j), "{j} must not be a domain");
        }
        let real = ["evil.example.com", "cdn-node1.bad-host.net", "update.microsoft.com", "a1.ru", "img.cloud"];
        for r in real {
            assert!(is_domain(r), "{r} must stay a domain");
        }
    }
    #[test]
    fn junk_tokens_stay_plain_strings() {
        let s = vec![Found { offset: 0, encoding: "ascii", text: "_.in t.us v.gq evil.example.com".into() }];
        let i = find_iocs(&s);
        assert_eq!(i.domains, vec!["evil.example.com"]);
    }
    #[test]
    fn junk_urls_are_dropped() {
        let junk = [
            "https://H",
            "https://L)",
            "http://empty",
            "http://contacts",
            "http://.serialNumberEstreetSTLCOUOCN",
            "http://]hostname[:port]/path",
            "ftp://ws://wss://tcp://udp://smtp://comnetorgiorucn",
            "https://openfontlicense.orgOptical",
            "https://E1",
        ];
        for j in junk {
            assert!(!url_ok(j), "{j} must not be a URL indicator");
        }
        let real = [
            "http://evil.example.com/a.php",
            "http://localhost:8080/gate.php",
            "http://your-server/v1key",
            "https://goo.gl/NpJpVZ",
            "http://c2.example.invalid/gate.php",
            "http://serv1.ec2-102-95-13-2-ubuntu.local/favicon.ico",
            "http://192.168.1.10:4444/beacon",
            "https://131002.net/siphash/siphash.pdf#page=6",
        ];
        for r in real {
            assert!(url_ok(r), "{r} must stay a URL indicator");
        }
    }
    #[test]
    fn ipv6_is_found_and_times_are_not() {
        let real = ["::1", "2001:db8::1", "fe80::1", "2001:0db8:0000:0000:0000:ff00:0042:8329", "::ffff:192.168.1.10"];
        for r in real {
            assert_eq!(parse_ipv6(r).as_deref(), Some(&*r.to_ascii_lowercase()), "{r} must parse as IPv6");
        }
        let junk = ["12:34:56", "00:1A:2B:3C:4D:5E", "1:2:3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "::::", ":::", "abcd", "1::2::3", "::1.2.3", "C:\\x", "std::dec", "::dec", "::a", "c::", "::ba", "::f"];
        for j in junk {
            assert!(parse_ipv6(j).is_none(), "{j} must not parse as IPv6");
        }
        let s = vec![Found { offset: 0, encoding: "ascii", text: "c2 at 2001:db8::42 and at 10:20:30".into() }];
        let i = find_iocs(&s);
        assert!(i.ips.contains(&"2001:db8::42".to_string()));
        assert!(!i.ips.iter().any(|x| x.starts_with("10:20")), "a clock time is not an IP");
    }

    #[test]
    fn common_tlds_are_not_missed() {
        let real = ["c2.evil.tech", "bad.store", "evil.icu", "panel.cyou", "cdn.sbs", "node.top", "host.space"];
        for r in real {
            assert!(is_domain(r), "{r} must be a domain");
        }
        let junk = ["kernel32.dll", "image.png", "notes.txt", "config.ini", "data.bin", "x.rs", "main.obj", "abi.name", "nested.zip"];
        for j in junk {
            assert!(!is_domain(j), "{j} is a file name, not a domain");
        }
    }

    #[test]
    fn fragments_and_url_userinfo_are_not_indicators() {
        let s = vec![
            Found { offset: 0, encoding: "utf16le", text: "\u{435}xample.com".into() },
            Found { offset: 1, encoding: "ascii", text: "http://user:pass@example.com/x".into() },
            Found { offset: 2, encoding: "ascii", text: "mailto:analyst@example.org".into() },
        ];
        let i = find_iocs(&s);
        assert!(!i.domains.iter().any(|d| d == "xample.com"), "a fragment of a longer word is not a domain: {:?}", i.domains);
        // Go symbols and file names are not hosts
        let j = find_iocs(&extract(b"errors.Is\x00reflect.Value.Int\x00runtime-gdb.py\x00map.group\x00evil.example.com\x00", 4));
        assert!(!j.domains.iter().any(|d| d == "errors.is" || d == "reflect.value.int"), "mixed-case symbols are not domains: {:?}", j.domains);
        assert!(!j.domains.iter().any(|d| d == "runtime-gdb.py"), "a file name is not a domain: {:?}", j.domains);
        assert!(j.domains.iter().any(|d| d == "evil.example.com"), "a real host still counts: {:?}", j.domains);
        assert_eq!(i.emails, vec!["analyst@example.org"], "URL userinfo is not an e-mail, a mailto: address is");
    }

    #[test]
    fn ips() {
        let s = vec![Found { offset: 0, encoding: "ascii", text: "connect 192.168.1.10:4444 and 999.1.1.1 v1.2.3".into() }];
        let i = find_iocs(&s);
        assert_eq!(i.ips, vec!["192.168.1.10"]);
    }
    #[test]
    fn version_numbers_are_not_ips() {
        let s = vec![
            Found { offset: 0, encoding: "ascii", text: "FileVersion 1.1.0.4".into() },
            Found { offset: 0, encoding: "ascii", text: "version 10.0.22621.1".into() },
            Found { offset: 0, encoding: "ascii", text: "v2.3.4.5 release".into() },
            Found { offset: 0, encoding: "ascii", text: "c2 at 45.155.20.113 over tcp".into() },
        ];
        let i = find_iocs(&s);
        assert_eq!(i.ips, vec!["45.155.20.113"]);
    }
}

#[cfg(test)]
mod glued_tests {
    use super::trim_glued_url;
    #[test]
    fn glued_extension_is_cut_and_normal_urls_are_kept() {
        assert_eq!(trim_glued_url("http://a.local/favicon.icoinvalid"), "http://a.local/favicon.ico");
        assert_eq!(trim_glued_url("http://a.local/feed?post="), "http://a.local/feed?post=");
        assert_eq!(trim_glued_url("http://a.local/x.php?id=1"), "http://a.local/x.php?id=1");
        assert_eq!(trim_glued_url("http://example.com"), "http://example.com");
    }
}

#[cfg(test)]
mod summary_line_tests {
    use super::*;

    #[test]
    fn an_empty_listing_says_what_was_read_and_what_was_not_counted() {
        assert_eq!(summary_line(0, 6, 4096), "no string of at least 6 character(s) found in 4096 byte(s) read; shorter runs were not counted");
    }

    #[test]
    fn a_listing_ends_with_its_own_count() {
        assert_eq!(summary_line(12, 5, 1024), "read: 12 string(s) of at least 5 character(s) from 1024 byte(s)");
    }
}

//! Phase 4a: string extraction (ASCII + UTF-16LE) and URL / IP / domain finding.
use serde::Serialize;
use std::collections::BTreeSet;

/// Go (and some packers) store strings back to back with no separator, so a URL can run into the next
/// string ("/favicon.icoinvalid"). If the path ends in a well-known file extension that is followed by
/// more letters, cut after the extension. Returns the URL unchanged when nothing looks glued.
pub fn trim_glued_url(u: &str) -> String {
    const EXTS: &[&str] = &[".ico", ".php", ".exe", ".dll", ".png", ".jpg", ".jpeg", ".gif", ".txt", ".html", ".htm", ".json", ".xml", ".aspx", ".asp", ".bin", ".dat", ".zip", ".ps1", ".vbs", ".css", ".js"];
    let host_end = u.find("://").map(|i| i + 3).unwrap_or(0);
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

#[derive(Serialize, Clone, Debug)]
pub struct Found {
    pub offset: usize,
    pub encoding: &'static str,
    pub text: String,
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
}

const TLDS: &[&str] = &[
    "com", "net", "org", "io", "ru", "cn", "info", "biz", "xyz", "top", "tk", "cc", "me", "co", "in", "de",
    "uk", "us", "onion", "ly", "to", "su", "pw", "club", "site", "online", "eu", "fr", "nl", "br", "ir",
    "kr", "jp", "ml", "ga", "cf", "gq", "app", "dev", "cloud", "live", "shop", "work", "ws", "gov", "edu",
];
const SCHEMES: &[&str] = &["http://", "https://", "ftp://", "ws://", "wss://", "tcp://", "udp://", "smtp://"];

fn url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c)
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

pub fn find_iocs(strings: &[Found]) -> Iocs {
    let (mut urls, mut ips, mut doms, mut mails) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for f in strings {
        let t = &f.text;
        let lower = t.to_ascii_lowercase();
        for sch in SCHEMES {
            let mut from = 0;
            while let Some(p) = lower[from..].find(sch) {
                let s = from + p;
                let rest: String = t[s..].chars().take_while(|&c| url_char(c)).collect();
                if rest.len() > sch.len() {
                    urls.insert(trim_glued_url(&rest));
                }
                from = s + sch.len();
            }
        }
        // IPv4: maximal runs of digits and dots, with version-number suppression
        let chars: Vec<(usize, char)> = t.char_indices().collect();
        let mut run = String::new();
        let mut run_start = 0usize;
        let flush = |run: &mut String, run_start: usize, run_end: usize, ips: &mut BTreeSet<String>| {
            let r = run.trim_matches('.').to_string();
            if let Some(ip) = parse_ipv4(&r) {
                if looks_like_version(t, run_start, run_end) {
                    // strong context ("FileVersion 1.2.3.4"): drop entirely
                } else if version_shaped(&ip) {
                    ips.insert(format!("{ip}  (also matches a version-number pattern - verify)"));
                } else {
                    ips.insert(ip);
                }
            }
            run.clear();
        };
        for (idx, (bi, c)) in chars.iter().enumerate() {
            if c.is_ascii_digit() || *c == '.' {
                if run.is_empty() {
                    run_start = *bi;
                }
                run.push(*c);
            } else {
                if !run.is_empty() {
                    flush(&mut run, run_start, *bi, &mut ips);
                }
            }
            let _ = idx;
        }
        if !run.is_empty() {
            flush(&mut run, run_start, t.len(), &mut ips);
        }
        // domains / emails
        for tok in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '@' || c == '_')) {
            let tok = tok.trim_matches(|c| c == '.' || c == '-');
            if tok.len() < 4 || !tok.contains('.') {
                continue;
            }
            if let Some((user, host)) = tok.split_once('@') {
                if !user.is_empty() && is_domain(host) {
                    mails.insert(tok.to_string());
                }
                continue;
            }
            if is_domain(tok) && parse_ipv4(tok).is_none() {
                doms.insert(tok.to_ascii_lowercase());
            }
        }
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
    }
}

/// A dotted quad is probably a version number, not an IP, when the text right
/// before it looks like a version marker: "v1.2.3.4", "version 10.0.1.2",
/// "build 1.2.3.4", "FileVersion 1.2.3.4", or the quad continues with more
/// dotted digits ("1.2.3.4.5" was already rejected as a 5-part run).
fn looks_like_version(t: &str, start: usize, _end: usize) -> bool {
    let pre = t[..start].to_ascii_lowercase();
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
    parts[0] <= 12 && parts[1] <= 12 && parts[2] <= 12
}

fn is_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels.last().unwrap().to_ascii_lowercase();
    if !TLDS.contains(&tld.as_str()) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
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
        assert_eq!(i.urls, vec!["http://evil.example.com/a.php"]);
        assert!(i.domains.contains(&"evil.example.com".to_string()));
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

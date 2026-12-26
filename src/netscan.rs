//! Phase 4b: static network analysis from imports + strings. The file is never executed.
use crate::pe_info::{Import, Parsed};
use crate::strings::Found;
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct NetImport {
    pub dll: String,
    pub function: String,
    pub category: &'static str,
}

const NET_DLLS: &[(&str, &str)] = &[
    ("ws2_32.dll", "sockets"),
    ("wsock32.dll", "sockets"),
    ("wininet.dll", "http/ftp (WinINet)"),
    ("winhttp.dll", "http (WinHTTP)"),
    ("winhttpcom.dll", "http (WinHTTP)"),
    ("urlmon.dll", "download (URL moniker)"),
    ("dnsapi.dll", "dns"),
    ("iphlpapi.dll", "network info"),
    ("netapi32.dll", "network/lan"),
    ("mswsock.dll", "sockets"),
    ("wldap32.dll", "ldap"),
    ("httpapi.dll", "http server"),
    ("rasapi32.dll", "dial-up/vpn"),
    ("sensapi.dll", "network state"),
    ("netutils.dll", "network/lan"),
    ("srvcli.dll", "smb client"),
    ("crypt32.dll", "certs/crypto (often with TLS)"),
    ("secur32.dll", "auth/tls (SSPI)"),
    ("sspicli.dll", "auth/tls (SSPI)"),
    ("schannel.dll", "tls"),
    ("ncrypt.dll", "crypto (CNG keys)"),
    ("fwpuclnt.dll", "firewall filtering"),
    ("dhcpcsvc.dll", "dhcp"),
    ("websocket.dll", "websockets"),
];
const NET_FUNCS: &[(&str, &str)] = &[
    ("URLDownloadToFile", "download to disk"),
    ("InternetOpen", "http/ftp"),
    ("InternetConnect", "http/ftp"),
    ("InternetReadFile", "http/ftp"),
    ("HttpSendRequest", "http"),
    ("HttpOpenRequest", "http"),
    ("WinHttpOpen", "http"),
    ("WinHttpConnect", "http"),
    ("WinHttpSendRequest", "http"),
    ("WSAStartup", "sockets"),
    ("WSASocket", "sockets"),
    ("socket", "sockets"),
    ("connect", "sockets"),
    ("send", "sockets"),
    ("recv", "sockets"),
    ("bind", "sockets"),
    ("listen", "sockets"),
    ("accept", "sockets"),
    ("gethostbyname", "dns"),
    ("getaddrinfo", "dns"),
    ("DnsQuery", "dns"),
    ("sendto", "sockets"),
    ("recvfrom", "sockets"),
    ("getpeername", "sockets"),
    ("inet_addr", "address parsing"),
    ("inet_pton", "address parsing"),
    ("WinHttpReadData", "http"),
    ("WinHttpWriteData", "http"),
    ("WinHttpReceiveResponse", "http"),
    ("HttpQueryInfo", "http"),
    ("InternetSetOption", "http/ftp"),
    ("FtpPutFile", "ftp upload"),
    ("FtpGetFile", "ftp download"),
    ("InternetCrackUrl", "url parsing"),
    ("InternetOpenUrl", "http/ftp"),
    ("NetShareEnum", "lan shares"),
    ("NetUserEnum", "lan users"),
    ("WNetAddConnection", "lan shares"),
    ("GetAdaptersInfo", "network info"),
    ("GetAdaptersAddresses", "network info"),
    ("IcmpSendEcho", "ping"),
    ("ShellExecute", "can launch URLs/files"),
    ("WinExec", "process launch"),
];

pub fn net_imports(imports: &[Import]) -> Vec<NetImport> {
    let mut out = Vec::new();
    for i in imports {
        let dll = i.dll.to_ascii_lowercase();
        if let Some((_, cat)) = NET_DLLS.iter().find(|(d, _)| *d == dll) {
            out.push(NetImport { dll: i.dll.clone(), function: i.name.clone(), category: cat });
            continue;
        }
        if let Some((_, cat)) = NET_FUNCS.iter().find(|(f, _)| i.name.starts_with(f)) {
            // only count generic socket-ish names when the name is exact, to avoid noise
            if cat == &"sockets" && i.name.len() > 8 && !i.name.starts_with("WSA") {
                continue;
            }
            out.push(NetImport { dll: i.dll.clone(), function: i.name.clone(), category: cat });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn imp(d: &str, n: &str) -> Import {
        Import { dll: d.into(), name: n.into(), ordinal: 0, iat_rva: 0 }
    }
    #[test]
    fn flags_network_imports() {
        let v = net_imports(&[imp("KERNEL32.dll", "CreateFileW"), imp("WININET.dll", "InternetOpenA"), imp("urlmon.dll", "URLDownloadToFileW"), imp("KERNEL32.dll", "sendfile_x_long_name")]);
        assert_eq!(v.len(), 2);
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct Endpoint {
    pub value: String,
    pub family: &'static str,
    /// every place the value was found, with the kind of bytes it sat in
    pub regions: String,
    pub note: String,
    /// "ascii", "utf16le" or "ascii+utf16le" from the string pass
    pub encoding: String,
}

impl Endpoint {
    /// The label a reader sees. Produced where the line is rendered, so the
    /// value itself stays clean for matching and for machine output.
    pub fn encoding_label(&self) -> &'static str {
        match self.encoding.as_str() {
            "utf16le" => " (utf16le)",
            "ascii+utf16le" => " (ascii+utf16le)",
            _ => "",
        }
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct EndpointScan {
    pub endpoints: Vec<Endpoint>,
    /// what was actually read: (name, bytes, executable)
    pub regions: Vec<(String, usize, bool)>,
    pub families: Vec<String>,
    /// values the string scan handed over (URLs, IPs, domains, emails) before any
    /// endpoint was built from them
    pub candidates: usize,
}

/// What kind of endpoint a value is. The family is what a reader acts on: a
/// Telegram bot API endpoint and a bare domain are different problems.
pub fn family_of(v: &str) -> &'static str {
    let l = v.to_ascii_lowercase();
    if l.contains("api.telegram.org/bot") { return "telegram bot API"; }
    if l.contains("discord.com/api/webhooks/") || l.contains("discordapp.com/api/webhooks/") { return "discord webhook"; }
    if l.contains(".onion") { return "tor hidden service"; }
    if l.starts_with("\\\\") { return "UNC path (SMB)"; }
    if l.starts_with("http://") || l.starts_with("https://") { return "URL"; }
    if l.starts_with("ftp://") { return "FTP URL"; }
    if l.starts_with("ws://") || l.starts_with("wss://") { return "websocket URL"; }
    if l.starts_with("mailto:") || (l.contains('@') && !l.contains('/')) { return "email address"; }
    let host_port = l.rsplit_once(':').map(|(h, p)| !h.is_empty() && p.chars().all(|c| c.is_ascii_digit())).unwrap_or(false);
    if host_port && crate::strings::parse_ipv4(&l[..l.rfind(':').unwrap_or(0)]).is_some() { return "ip:port"; }
    if crate::strings::parse_ipv4(&l).is_some() { return "ip address"; }
    "domain"
}

fn region_name(name: &str, exec: bool) -> String {
    if name.is_empty() {
        return if exec { "an executable section".into() } else { "an unnamed section".into() };
    }
    if exec { format!("an executable section ({name})") } else { name.to_string() }
}

/// Endpoints from strings, each attributed to the regions that carry it. The
/// region matters: a host:port in .rdata and the same pair inside .text sit in
/// different kinds of bytes, and the scan reports which kind each one is in.
/// Nothing is executed.
pub fn endpoint_scan(sections: &[(String, usize, usize, bool)], overlay: (usize, usize), found: &[Found]) -> EndpointScan {
    let io = crate::strings::find_iocs(found);
    endpoint_scan_with(sections, overlay, found, &io)
}

/// Same scan with the indicator list the caller already extracted, so a caller that
/// runs find_iocs for itself does not pay for it twice.
pub fn endpoint_scan_with(sections: &[(String, usize, usize, bool)], overlay: (usize, usize), found: &[Found], io: &crate::strings::Iocs) -> EndpointScan {
    crate::memtrace::mark("endpoint scan: entry");
    let mut values: Vec<String> = vec![];
    for v in io.urls.iter().chain(io.ips.iter()).chain(io.domains.iter()).chain(io.emails.iter()) {
        values.push(v.clone());
    }
    let mut out: Vec<Endpoint> = vec![];
    let mut families: Vec<String> = vec![];
    let url_values: Vec<String> = values.iter().filter(|v| v.starts_with("http")).cloned().collect();
    // lowercase each string once: the per-value loop used to rebuild this copy for
    // every (value, string) pair, which is what made this stage slow on big files
    crate::memtrace::mark("endpoint scan: values collected");
    let lowered: Vec<String> = found.iter().map(|f| f.text.to_ascii_lowercase()).collect();
    crate::memtrace::mark("endpoint scan: lowered copy of every string built");
    for raw in &values {
        let value = raw.clone();
        if !value.starts_with("http") && url_values.iter().any(|u| u.contains(&value)) { continue; }
        let needle = value.to_ascii_lowercase();
        let mut where_: Vec<String> = vec![];
        let mut in_code = false;
        for (f, low) in found.iter().zip(lowered.iter()) {
            if low.len() < needle.len() || !low.contains(&needle) { continue; }
            let off = f.offset;
            let mut placed = false;
            for (name, start, size, exec) in sections {
                if off >= *start && off < start.saturating_add(*size) {
                    let r = region_name(name, *exec);
                    if *exec { in_code = true; }
                    if !where_.contains(&r) { where_.push(r); }
                    placed = true;
                    break;
                }
            }
            if !placed && overlay.1 > 0 && off >= overlay.0 && off < overlay.0.saturating_add(overlay.1) {
                let r = "overlay (appended data)".to_string();
                if !where_.contains(&r) { where_.push(r); }
            }
        }
        if where_.is_empty() { where_.push("outside every section".into()); }
        let family = family_of(&value);
        if !families.iter().any(|x| x == family) { families.push(family.to_string()); }
        let note = format!(
            "{family} appears in {}; {}",
            where_.join(", "),
            if in_code { "at least one of those regions is executable" } else { "none of those regions is executable" }
        );
        let encoding = io.encodings.iter().find(|(v, _)| v == &value).map(|(_, l)| l.clone()).unwrap_or_else(|| "ascii".into());
        out.push(Endpoint { value: value.clone(), family, regions: where_.join(", "), note, encoding });
        if out.len() >= 120 { break; }
    }
    crate::memtrace::mark("endpoint scan: value loop finished");
    let mut regions: Vec<(String, usize, bool)> = sections.iter().filter(|s| s.2 > 0).map(|s| (s.0.clone(), s.2, s.3)).collect();
    if overlay.1 > 0 { regions.push(("overlay".into(), overlay.1, false)); }
    EndpointScan { endpoints: out, regions, families, candidates: values.len() }
}

pub fn endpoints(p: &Parsed, found: &[Found]) -> EndpointScan {
    let sections: Vec<(String, usize, usize, bool)> = p.sections.iter()
        .map(|s| (s.name.clone(), s.raw_offset as usize, s.raw_size as usize, s.executable))
        .collect();
    let overlay = p.overlay.as_ref().map(|o| (o.offset as usize, o.size as usize)).unwrap_or((0, 0));
    endpoint_scan(&sections, overlay, found)
}

/// Endpoints when the caller already has the indicator list, so find_iocs runs once
/// for the whole analysis instead of once here and once outside.
pub fn endpoints_with_io(p: &Parsed, found: &[Found], io: &crate::strings::Iocs) -> EndpointScan {
    let sections: Vec<(String, usize, usize, bool)> = p.sections.iter()
        .map(|s| (s.name.clone(), s.raw_offset as usize, s.raw_size as usize, s.executable))
        .collect();
    let overlay = p.overlay.as_ref().map(|o| (o.offset as usize, o.size as usize)).unwrap_or((0, 0));
    endpoint_scan_with(&sections, overlay, found, io)
}

fn find_sub(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() { return None; }
    (0..=h.len() - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

/// Same scan, located from the file bytes when only the indicator lists are at
/// hand: each value is found where it actually sits, so the region attribution
/// still works from an Iocs. One call site needs no new plumbing.
pub fn endpoints_from_file(p: &Parsed, io: &crate::strings::Iocs) -> EndpointScan {
    let mut found: Vec<Found> = vec![];
    let all: Vec<&String> = io.urls.iter().chain(io.ips.iter()).chain(io.domains.iter()).chain(io.emails.iter()).take(200).collect();
    for raw in all {
        let value = raw.as_str();
        if let Some(off) = find_sub(&p.bytes, value.as_bytes()) {
            found.push(Found { offset: off, encoding: "ascii", text: value.to_string() });
        }
        let u16b: Vec<u8> = value.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        if let Some(off) = find_sub(&p.bytes, &u16b) {
            found.push(Found { offset: off, encoding: "utf16le", text: value.to_string() });
        }
    }
    endpoints(p, &found)
}

/// The lines a reader needs, including the "nothing there" case: it names the
/// regions that were read, so an empty result is not mistaken for a clean file.
pub fn coverage(s: &EndpointScan) -> String {
    if s.endpoints.is_empty() {
        format!("Endpoints: none found in the bytes that were read: {} URL, IP, domain or email value(s) came out of the strings.", s.candidates)
    } else {
        let f = s.families.len();
        format!("Endpoints: {} found across {} {}:", s.endpoints.len(), f, if f == 1 { "family" } else { "families" })
    }
}

pub fn header_line(s: &EndpointScan) -> String { format!("{}\n", coverage(s)) }

pub fn report_text(s: &EndpointScan, max: usize) -> String {
    let mut o = String::new();
    o.push_str(&header_line(s));
    if !s.endpoints.is_empty() {
        for e in s.endpoints.iter().take(max) {
            o.push_str(&format!("  {:<20} {:<48} [{}]{}\n", e.family, e.value.chars().take(48).collect::<String>(), e.regions, e.encoding_label()));
        }
        if s.endpoints.len() > max { o.push_str(&format!("  ... {} more\n", s.endpoints.len() - max)); }
    }
    o.push_str("regions read: ");
    if s.regions.is_empty() {
        o.push_str("none (no section table)\n");
    } else {
        let parts: Vec<String> = s.regions.iter().map(|(n, sz, ex)| format!("{n} {sz} bytes{}", if *ex { " (executable)" } else { "" })).collect();
        o.push_str(&parts.join(", "));
        o.push('\n');
    }
    o.push_str("static only: strings built or decrypted at runtime are invisible here.\n");
    o
}

#[cfg(test)]
mod empty_endpoints_tests {
    use super::*;

    #[test]
    fn a_scan_with_endpoints_says_how_many_across_how_many_families() {
        let e = |v: &str, f: &'static str| Endpoint { value: v.into(), family: f, regions: "overlay".into(), note: String::new(), encoding: "ascii".into() };
        let s = EndpointScan {
            endpoints: vec![e("http://a.example.com/p", "URL"), e("1.1.0.14", "ip address"), e("203.0.113.9", "ip address"), e("bare-domain.org", "domain"), e("user@mail.example.com", "email address")],
            regions: vec![], families: vec!["URL".into(), "ip address".into(), "domain".into(), "email address".into()], candidates: 5,
        };
        assert_eq!(header_line(&s), "Endpoints: 5 found across 4 families:\n");
        let one = EndpointScan { endpoints: vec![e("1.1.0.14", "ip address")], regions: vec![], families: vec!["ip address".into()], candidates: 1 };
        assert_eq!(header_line(&one), "Endpoints: 1 found across 1 family:\n");
        assert!(report_text(&s, 60).starts_with("Endpoints: 5 found across 4 families:"), "{}", report_text(&s, 60));
    }

    #[test]
    fn an_empty_endpoint_scan_names_the_candidate_values_it_got() {
        let s = EndpointScan { endpoints: vec![], regions: vec![], families: vec![], candidates: 0 };
        let t = report_text(&s, 60);
        assert!(t.starts_with("Endpoints: none found in the bytes that were read: 0 URL, IP, domain or email value(s) came out of the strings."), "{t}");
        assert_eq!(header_line(&s), "Endpoints: none found in the bytes that were read: 0 URL, IP, domain or email value(s) came out of the strings.\n");
        assert!(t.contains("regions read: none (no section table)"), "{t}");
    }
}

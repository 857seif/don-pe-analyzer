//! Phase 4b: static network analysis from imports + strings. The file is never executed.
use crate::pe_info::Import;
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

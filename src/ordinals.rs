//! Known import ordinals. Only tables whose ordinals are stable across Windows
//! versions belong here; a hit is still a table lookup, not proof - the label
//! in the UI says so. ws2_32's first 23 ordinals and the classic WSAStartup /
//! WSACleanup / gethostbyname ordinals have been stable since Windows XP.

/// (dll lowercase, ordinal) -> function name, or None.
pub fn resolve(dll: &str, ordinal: u16) -> Option<&'static str> {
    if dll.eq_ignore_ascii_case("ws2_32.dll") {
        Some(match ordinal {
            1 => "accept",
            2 => "bind",
            3 => "closesocket",
            4 => "connect",
            5 => "getpeername",
            6 => "getsockname",
            7 => "getsockopt",
            8 => "htonl",
            9 => "htons",
            10 => "inet_addr",
            11 => "inet_ntoa",
            12 => "ioctlsocket",
            13 => "listen",
            14 => "ntohl",
            15 => "ntohs",
            16 => "recv",
            17 => "recvfrom",
            18 => "select",
            19 => "send",
            20 => "sendto",
            21 => "setsockopt",
            22 => "shutdown",
            23 => "socket",
            52 => "gethostbyname",
            53 => "gethostname",
            111 => "WSAGetLastError",
            115 => "WSAStartup",
            116 => "WSACleanup",
            _ => return None,
        })
    } else {
        None
    }
}

/// Human display for an import: resolve ordinal#N names via the table.
/// Returns e.g. "ordinal#23 (socket, ws2_32 ordinal table)".
pub fn display_name(dll: &str, name: &str, ordinal: u16) -> String {
    if name.starts_with("ordinal#") {
        if let Some(f) = resolve(dll, ordinal) {
            return format!("{name} ({f}, ordinal table)");
        }
    }
    name.to_string()
}

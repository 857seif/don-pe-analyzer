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
    } else if dll.eq_ignore_ascii_case("oleaut32.dll") {
        Some(match ordinal {
            2 => "SysAllocString",
            3 => "SysReAllocString",
            4 => "SysAllocStringLen",
            5 => "SysReAllocStringLen",
            6 => "SysFreeString",
            7 => "SysStringLen",
            8 => "VariantInit",
            9 => "VariantClear",
            10 => "VariantCopy",
            11 => "VariantCopyInd",
            12 => "VariantChangeType",
            15 => "SafeArrayCreate",
            16 => "SafeArrayDestroy",
            17 => "SafeArrayGetDim",
            18 => "SafeArrayGetElemsize",
            19 => "SafeArrayGetUBound",
            20 => "SafeArrayGetLBound",
            21 => "SafeArrayLock",
            22 => "SafeArrayUnlock",
            23 => "SafeArrayAccessData",
            24 => "SafeArrayUnaccessData",
            25 => "SafeArrayGetElement",
            26 => "SafeArrayPutElement",
            27 => "SafeArrayCopy",
            _ => return None,
        })
    } else if dll.eq_ignore_ascii_case("wsock32.dll") {
        Some(match ordinal {
            1 => "accept",
            2 => "bind",
            3 => "closesocket",
            4 => "connect",
            9 => "htonl",
            10 => "htons",
            14 => "ioctlsocket",
            16 => "listen",
            20 => "ntohl",
            21 => "ntohs",
            22 => "recv",
            23 => "recvfrom",
            24 => "select",
            25 => "send",
            26 => "sendto",
            27 => "setsockopt",
            28 => "shutdown",
            29 => "socket",
            51 => "gethostbyname",
            52 => "gethostname",
            111 => "WSAGetLastError",
            115 => "WSAStartup",
            116 => "WSACleanup",
            _ => return None,
        })
    } else {
        None
    }
}

/// Whether a stable ordinal table exists for this DLL at all. Lets the report
/// say "no table for this DLL" instead of implying the ordinal is unknown.
pub const TABLED_MODULES: &[&str] = &["ws2_32.dll", "wsock32.dll", "oleaut32.dll"];

pub fn has_table(dll: &str) -> bool {
    TABLED_MODULES.iter().any(|d| dll.eq_ignore_ascii_case(d))
}

/// Human display for an import: resolve ordinal#N names via the table.
/// Returns e.g. "ordinal#23 (socket, ws2_32 ordinal table)", and says so
/// plainly when no table covers the DLL rather than guessing.
pub fn display_name(dll: &str, name: &str, ordinal: u16) -> String {
    if name.starts_with("ordinal#") {
        if let Some(f) = resolve(dll, ordinal) {
            return format!("{name} ({f}, ordinal table)");
        }
        if !has_table(dll) {
            return format!("{name} (no stable ordinal table for this DLL)");
        }
    }
    name.to_string()
}

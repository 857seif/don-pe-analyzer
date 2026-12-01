//! .NET metadata overview (static). Reads the CLR metadata root, lists its streams,
//! the identifier names from `#Strings` and the hard-coded string literals from `#US`.
//! This is NOT an IL decompiler: method bodies are not decoded and the metadata tables
//! (type/method rows) are not parsed, so names are listed without their owning types.
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct Stream {
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Serialize, Debug, Clone)]
pub struct DotnetInfo {
    pub runtime_version: String,
    pub streams: Vec<Stream>,
    /// identifier names from #Strings (type, method, field, namespace names), capped
    pub identifiers: Vec<String>,
    /// string literals from #US (the program's hard-coded text), capped
    pub user_strings: Vec<String>,
    pub identifiers_total: usize,
    pub user_strings_total: usize,
}

fn u16le(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn u32le(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}

pub fn parse_metadata(md: &[u8]) -> Option<DotnetInfo> {
    if md.get(..4)? != b"BSJB" {
        return None;
    }
    let vlen = u32le(md, 12)?;
    if vlen > 255 {
        return None;
    }
    let ver_bytes = md.get(16..16 + vlen)?;
    let runtime_version = String::from_utf8_lossy(ver_bytes).trim_end_matches('\0').to_string();
    let mut pos = 16 + vlen + 2;
    let n = u16le(md, pos)?;
    pos += 2;
    if n > 32 {
        return None;
    }
    let mut streams = Vec::new();
    for _ in 0..n {
        let off = u32le(md, pos)? as u32;
        let size = u32le(md, pos + 4)? as u32;
        let rest = md.get(pos + 8..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        let name = String::from_utf8_lossy(&rest[..end]).to_string();
        pos += 8 + ((end + 1 + 3) & !3);
        streams.push(Stream { name, offset: off, size });
    }
    let slice = |name: &str| -> Option<&[u8]> {
        let s = streams.iter().find(|s| s.name == name)?;
        md.get(s.offset as usize..(s.offset as usize).checked_add(s.size as usize)?)
    };
    let mut identifiers: Vec<String> = Vec::new();
    let mut ident_total = 0;
    if let Some(h) = slice("#Strings") {
        for part in h.split(|&c| c == 0) {
            if part.len() >= 2 {
                if let Ok(s) = std::str::from_utf8(part) {
                    ident_total += 1;
                    if identifiers.len() < 400 {
                        identifiers.push(s.to_string());
                    }
                }
            }
        }
    }
    let mut user_strings: Vec<String> = Vec::new();
    let mut us_total = 0;
    if let Some(h) = slice("#US") {
        let mut i = 1; // heap starts with a zero byte
        while i < h.len() {
            let b0 = h[i] as usize;
            let (len, hdr) = if b0 & 0x80 == 0 {
                (b0, 1)
            } else if b0 & 0xc0 == 0x80 {
                (((b0 & 0x3f) << 8) | *h.get(i + 1)? as usize, 2)
            } else if b0 & 0xe0 == 0xc0 {
                (((b0 & 0x1f) << 24) | ((*h.get(i + 1)? as usize) << 16) | ((*h.get(i + 2)? as usize) << 8) | *h.get(i + 3)? as usize, 4)
            } else {
                break;
            };
            i += hdr;
            if len == 0 {
                continue;
            }
            let Some(blob) = h.get(i..i + len) else { break };
            i += len;
            // last byte is a flag byte; the rest is UTF-16LE
            let u: Vec<u16> = blob[..blob.len().saturating_sub(1)].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let s = String::from_utf16_lossy(&u);
            if !s.trim().is_empty() {
                us_total += 1;
                if user_strings.len() < 400 {
                    user_strings.push(s);
                }
            }
        }
    }
    Some(DotnetInfo { runtime_version, streams, identifiers, user_strings, identifiers_total: ident_total, user_strings_total: us_total })
}

pub fn info(p: &Parsed) -> Option<DotnetInfo> {
    let clr = p.clr.as_ref()?;
    let off = p.rva_to_offset(clr.metadata_rva)?;
    let end = off.checked_add(clr.metadata_size as usize)?.min(p.bytes.len());
    parse_metadata(p.bytes.get(off..end)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(s: &str) -> Vec<u8> {
        let mut v: Vec<u8> = s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        v.push(0);
        let mut o = vec![v.len() as u8];
        o.extend(v);
        o
    }

    #[test]
    fn parses_streams_strings_and_user_strings() {
        let mut strings = vec![0u8];
        strings.extend_from_slice(b"Program\0Main\0DownloadFile\0");
        let mut us = vec![0u8];
        us.extend(blob("http://evil.example/a.exe"));
        us.extend(blob("hi"));
        let mut md = Vec::new();
        md.extend_from_slice(b"BSJB");
        md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
        md.extend_from_slice(&12u32.to_le_bytes());
        md.extend_from_slice(b"v4.0.30319\0\0");
        md.extend_from_slice(&[0, 0, 2, 0]);
        let hdr_len = md.len() + 8 + 12 + 8 + 4; // two stream headers: "#Strings\0"->12, "#US\0"->4
        let s_off = hdr_len;
        let u_off = s_off + strings.len();
        md.extend_from_slice(&(s_off as u32).to_le_bytes());
        md.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#Strings\0\0\0\0");
        md.extend_from_slice(&(u_off as u32).to_le_bytes());
        md.extend_from_slice(&(us.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#US\0");
        assert_eq!(md.len(), hdr_len);
        md.extend(strings);
        md.extend(us);
        let i = parse_metadata(&md).unwrap();
        assert_eq!(i.runtime_version, "v4.0.30319");
        assert_eq!(i.streams.len(), 2);
        assert!(i.identifiers.contains(&"DownloadFile".to_string()));
        assert_eq!(i.user_strings[0], "http://evil.example/a.exe");
        assert_eq!(i.user_strings_total, 2);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_metadata(b"not metadata at all").is_none());
        assert!(parse_metadata(b"BSJB").is_none());
    }
}

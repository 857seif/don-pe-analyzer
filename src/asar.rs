//! Electron asar archive support (static, no execution).
//! Format: u32 pickle-size, u32 header-JSON-size, header JSON, then concatenated
//! file bytes. The header lists files with offset/size (offsets relative to the
//! end of the header). Extracted files are analyzed, never run.
use serde::Serialize;

#[derive(Debug, Serialize, Clone)]
pub struct AsarEntry {
    pub path: String,
    pub size: u64,
    pub offset: u64,
    pub executable: bool,
    pub unpacked: bool,
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse an asar archive. Returns (entries, data_start).
pub fn parse(b: &[u8]) -> Option<(Vec<AsarEntry>, usize)> {
    if b.len() < 16 { return None; }
    let hdr_len = u32le(b, 4)? as usize;
    if hdr_len < 10 || hdr_len > 64 * 1024 * 1024 || 8 + hdr_len > b.len() { return None; }
    let hdr: serde_json::Value = serde_json::from_slice(b.get(8..8 + hdr_len)?).ok()?;
    let data_start = 8 + hdr_len;
    let mut out = Vec::new();
    walk(&hdr, "", data_start as u64, &mut out);
    if out.is_empty() { return None; }
    Some((out, data_start))
}

fn walk(v: &serde_json::Value, path: &str, base: u64, out: &mut Vec<AsarEntry>) {
    let Some(files) = v.get("files").and_then(|f| f.as_object()) else { return; };
    for (name, node) in files {
        let p = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
        if node.get("files").is_some() {
            walk(node, &p, base, out);
        } else {
            let size = node.get("size").and_then(|x| x.as_u64()).unwrap_or(0);
            let offset = node.get("offset").and_then(|x| x.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| x.as_u64())).unwrap_or(0);
            let executable = node.get("executable").and_then(|x| x.as_bool()).unwrap_or(false);
            let unpacked = node.get("unpacked").and_then(|x| x.as_bool()).unwrap_or(false);
            out.push(AsarEntry { path: p, size, offset: base + offset, executable, unpacked });
        }
    }
}

pub fn read_entry<'a>(b: &'a [u8], e: &AsarEntry) -> Option<&'a [u8]> {
    b.get(e.offset as usize..e.offset as usize + e.size as usize)
}

/// Does this buffer look like an asar archive? (validate the JSON header shape)
pub fn is_asar(b: &[u8]) -> bool {
    match parse(b) {
        Some(_) => b.len() >= 8 && b[8] == b'{' && b.get(8..16).map(|w| w.starts_with(b"{\"files\"")).unwrap_or(false),
        None => false,
    }
}

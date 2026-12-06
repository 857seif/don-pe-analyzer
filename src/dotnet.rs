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
    pub assembly: Option<String>,
    pub tables: Vec<(String, usize)>,
    pub types: Vec<TypeEntry>,
    pub types_total: usize,
    pub methods_total: usize,
    pub resources: Vec<String>,
    pub obfuscation: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct TypeEntry {
    pub namespace: String,
    pub name: String,
    pub methods: Vec<String>,
}

#[derive(Clone, Copy)]
enum Col {
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Tab(u8),
    Coded(usize),
}

const CODED: [(&[u8], u8); 13] = [
    (&[0x02, 0x01, 0x1B], 2),
    (&[0x04, 0x08, 0x17], 2),
    (&[0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B], 5),
    (&[0x04, 0x08], 1),
    (&[0x02, 0x06, 0x20], 2),
    (&[0x02, 0x01, 0x1A, 0x06, 0x1B], 3),
    (&[0x14, 0x17], 1),
    (&[0x06, 0x0A], 1),
    (&[0x04, 0x06], 1),
    (&[0x26, 0x23, 0x27], 2),
    (&[0x06, 0x0A], 3),
    (&[0x00, 0x1A, 0x23, 0x01], 2),
    (&[0x02, 0x06], 1),
];

const NAMES: [&str; 46] = [
    "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef", "ParamPtr", "Param", "InterfaceImpl",
    "MemberRef", "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity", "ClassLayout", "FieldLayout", "StandAloneSig",
    "EventMap", "EventPtr", "Event", "PropertyMap", "PropertyPtr", "Property", "MethodSemantics", "MethodImpl", "ModuleRef",
    "TypeSpec", "ImplMap", "FieldRVA", "ENCLog", "ENCMap", "Assembly", "AssemblyProcessor", "AssemblyOS", "AssemblyRef",
    "AssemblyRefProcessor", "AssemblyRefOS", "File", "ExportedType", "ManifestResource", "NestedClass", "GenericParam",
    "MethodSpec", "GenericParamConstraint", "Reserved",
];

fn schema(t: u8) -> &'static [Col] {
    use Col::*;
    match t {
        0x00 => &[U16, Str, Guid, Guid, Guid],
        0x01 => &[Coded(11), Str, Str],
        0x02 => &[U32, Str, Str, Coded(0), Tab(0x04), Tab(0x06)],
        0x03 => &[Tab(0x04)],
        0x04 => &[U16, Str, Blob],
        0x05 => &[Tab(0x06)],
        0x06 => &[U32, U16, U16, Str, Blob, Tab(0x08)],
        0x07 => &[Tab(0x08)],
        0x08 => &[U16, U16, Str],
        0x09 => &[Tab(0x02), Coded(0)],
        0x0A => &[Coded(5), Str, Blob],
        0x0B => &[U16, Coded(1), Blob],
        0x0C => &[Coded(2), Coded(10), Blob],
        0x0D => &[Coded(3), Blob],
        0x0E => &[U16, Coded(4), Blob],
        0x0F => &[U16, U32, Tab(0x02)],
        0x10 => &[U32, Tab(0x04)],
        0x11 => &[Blob],
        0x12 => &[Tab(0x02), Tab(0x14)],
        0x13 => &[Tab(0x14)],
        0x14 => &[U16, Str, Coded(0)],
        0x15 => &[Tab(0x02), Tab(0x17)],
        0x16 => &[Tab(0x17)],
        0x17 => &[U16, Str, Blob],
        0x18 => &[U16, Tab(0x06), Coded(6)],
        0x19 => &[Tab(0x02), Coded(7), Coded(7)],
        0x1A => &[Str],
        0x1B => &[Blob],
        0x1C => &[U16, Coded(8), Str, Tab(0x1A)],
        0x1D => &[U32, Tab(0x04)],
        0x1E => &[U32, U32],
        0x1F => &[U32],
        0x20 => &[U32, U16, U16, U16, U16, U32, Blob, Str, Str],
        0x21 => &[U32],
        0x22 => &[U32, U32, U32],
        0x23 => &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
        0x24 => &[U32, Tab(0x23)],
        0x25 => &[U32, U32, U32, Tab(0x23)],
        0x26 => &[U32, Str, Blob],
        0x27 => &[U32, U32, Str, Str, Coded(9)],
        0x28 => &[U32, U32, Str, Coded(9)],
        0x29 => &[Tab(0x02), Tab(0x02)],
        0x2A => &[U16, U16, Coded(12), Str],
        0x2B => &[Coded(7), Blob],
        0x2C => &[Tab(0x2A), Coded(0)],
        _ => &[],
    }
}

struct Tables<'a> {
    rows: [usize; 64],
    offsets: [usize; 64],
    data: &'a [u8],
    str4: bool,
    guid4: bool,
    blob4: bool,
}

impl<'a> Tables<'a> {
    fn col_size(&self, c: Col) -> usize {
        match c {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Str => if self.str4 { 4 } else { 2 },
            Col::Guid => if self.guid4 { 4 } else { 2 },
            Col::Blob => if self.blob4 { 4 } else { 2 },
            Col::Tab(t) => if self.rows[t as usize] > 0xFFFF { 4 } else { 2 },
            Col::Coded(i) => {
                let (list, bits) = CODED[i];
                let max = list.iter().map(|&t| self.rows[t as usize]).max().unwrap_or(0);
                if max >= (1 << (16 - bits)) { 4 } else { 2 }
            }
        }
    }

    fn row_size(&self, t: u8) -> usize {
        schema(t).iter().map(|&c| self.col_size(c)).sum()
    }

    fn read_col(&self, t: u8, row: usize, col: usize) -> Option<usize> {
        let mut off = self.offsets[t as usize] + row * self.row_size(t);
        for (i, &c) in schema(t).iter().enumerate() {
            let size = self.col_size(c);
            if i == col {
                let b = self.data.get(off..off + size)?;
                return Some(if size == 2 {
                    u16::from_le_bytes([b[0], b[1]]) as usize
                } else {
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize
                });
            }
            off += size;
        }
        None
    }
}

fn str_at(heap: &[u8], idx: usize) -> String {
    let Some(rest) = heap.get(idx..) else { return String::new() };
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).to_string()
}

fn u16le(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn u32le(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}


struct TableFacts {
    counts: Vec<(String, usize)>,
    assembly: Option<String>,
    types: Vec<TypeEntry>,
    types_total: usize,
    methods_total: usize,
    resources: Vec<String>,
    obfuscation: Vec<String>,
}

fn table_facts(md: &[u8], streams: &[Stream]) -> Option<TableFacts> {
    let stream = streams.iter().find(|s| s.name == "#~" || s.name == "#-")?;
    let data = md.get(stream.offset as usize..(stream.offset as usize).checked_add(stream.size as usize)?)?;
    if data.len() < 24 {
        return None;
    }
    let heap = data[6];
    let valid = u64::from_le_bytes(data.get(8..16)?.try_into().ok()?);
    let mut rows = [0usize; 64];
    let mut pos = 24usize;
    let mut counts: Vec<(String, usize)> = Vec::new();
    for t in 0..64u8 {
        if valid >> t & 1 == 1 {
            let n = u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?) as usize;
            pos += 4;
            if t < 45 {
                rows[t as usize] = n;
                counts.push((NAMES[t as usize].to_string(), n));
            }
        }
    }
    let mut tb = Tables { rows, offsets: [0; 64], data, str4: heap & 1 != 0, guid4: heap & 2 != 0, blob4: heap & 4 != 0 };
    let mut off = pos;
    for t in 0..45u8 {
        tb.offsets[t as usize] = off;
        off += rows[t as usize] * tb.row_size(t);
        if off > data.len() {
            return None;
        }
    }
    let strings = streams.iter().find(|s| s.name == "#Strings").and_then(|s| md.get(s.offset as usize..(s.offset as usize).checked_add(s.size as usize)?));
    let name_of = |idx: usize| strings.map(|h| str_at(h, idx)).unwrap_or_default();
    let assembly = if rows[0x20] > 0 { tb.read_col(0x20, 0, 7).map(|i| name_of(i)).filter(|s| !s.is_empty()) } else { None };
    let methods_total = rows[0x06];
    let mut types: Vec<TypeEntry> = Vec::new();
    for r in 0..rows[0x02] {
        let name = tb.read_col(0x02, r, 1).map(&name_of).unwrap_or_default();
        let ns = tb.read_col(0x02, r, 2).map(&name_of).unwrap_or_default();
        let start = tb.read_col(0x02, r, 5).unwrap_or(1).saturating_sub(1);
        let next = if r + 1 < rows[0x02] {
            tb.read_col(0x02, r + 1, 5).unwrap_or(methods_total + 1).saturating_sub(1)
        } else {
            methods_total
        };
        let mut methods: Vec<String> = Vec::new();
        for m in start..next.min(methods_total) {
            if methods.len() >= 40 {
                break;
            }
            if let Some(ni) = tb.read_col(0x06, m, 3) {
                let n = name_of(ni);
                if !n.is_empty() {
                    methods.push(n);
                }
            }
        }
        if types.len() < 300 {
            types.push(TypeEntry { namespace: ns, name, methods });
        }
    }
    let mut resources: Vec<String> = Vec::new();
    for r in 0..rows[0x28].min(60) {
        if let Some(ni) = tb.read_col(0x28, r, 2) {
            let n = name_of(ni);
            if !n.is_empty() {
                resources.push(n);
            }
        }
    }
    let mut obfuscation: Vec<String> = Vec::new();
    let mut odd = 0usize;
    let mut named = 0usize;
    for r in 0..rows[0x02] {
        let n = tb.read_col(0x02, r, 1).map(&name_of).unwrap_or_default();
        if n.is_empty() {
            continue;
        }
        named += 1;
        if n.chars().any(|c| !c.is_ascii() || (c as u32) < 0x20) || n.chars().count() <= 2 {
            odd += 1;
        }
    }
    if named > 0 && odd * 100 / named >= 40 {
        obfuscation.push(format!("{odd} of {named} type names are non-ASCII, control characters or 1-2 characters: typical of a name-mangling obfuscator"));
    }
    for marker in ["ConfuserEx", "Confuser", "Obfuscar", "SmartAssembly", "Dotfuscator", "Eazfuscator", ".NET Reactor", "Babel", "Agile.NET", "KoiVM"] {
        let seen = strings.map(|h| h.windows(marker.len()).any(|w| w == marker.as_bytes())).unwrap_or(false);
        if seen {
            obfuscation.push(format!("the string heap names {marker}"));
        }
    }
    if rows[0x02] > 0 && rows[0x06] > 0 && rows[0x06] < rows[0x02] / 4 {
        obfuscation.push(format!("{} types carry only {} methods: a very thin assembly, or metadata stripped for a loader", rows[0x02], rows[0x06]));
    }
    Some(TableFacts { counts, assembly, types, types_total: rows[0x02], methods_total, resources, obfuscation })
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
    let facts = table_facts(md, &streams).unwrap_or(TableFacts { counts: Vec::new(), assembly: None, types: Vec::new(), types_total: 0, methods_total: 0, resources: Vec::new(), obfuscation: Vec::new() });
    Some(DotnetInfo {
        runtime_version,
        streams,
        identifiers,
        user_strings,
        identifiers_total: ident_total,
        user_strings_total: us_total,
        assembly: facts.assembly,
        tables: facts.counts,
        types: facts.types,
        types_total: facts.types_total,
        methods_total: facts.methods_total,
        resources: facts.resources,
        obfuscation: facts.obfuscation,
    })
}

pub fn coverage(d: &DotnetInfo) -> String {
    format!("types     : {} ({} methods)", d.types_total, d.methods_total)
}

pub fn info(p: &Parsed) -> Option<DotnetInfo> {
    let clr = p.clr.as_ref()?;
    let off = p.rva_to_offset(clr.metadata_rva)?;
    let end = off.checked_add(clr.metadata_size as usize)?.min(p.bytes.len());
    parse_metadata(p.bytes.get(off..end)?)
}

pub fn miss_text(p: &Parsed) -> String {
    let sig = p.bytes.windows(4).position(|w| w == b"BSJB");
    let off = p.clr.as_ref().and_then(|c| p.rva_to_offset(c.metadata_rva));
    miss_text_parts(p.sections.len(), p.bytes.len(), p.clr.as_ref().map(|c| (c.metadata_rva, c.metadata_size)), off, sig)
}

fn miss_text_parts(sections: usize, bytes: usize, clr: Option<(u32, u32)>, offset: Option<usize>, sig: Option<usize>) -> String {
    let sig_note = match sig {
        Some(o) => format!("a BSJB metadata root does exist at file offset {o:#x}"),
        None => "no BSJB metadata root anywhere in the file".to_string(),
    };
    match clr {
        None => format!("not a .NET file: no CLR header (data directory 14 is absent or zero) in {sections} section(s), {bytes} byte(s) read; {sig_note}"),
        Some((rva, size)) => match offset {
            None => format!("CLR header present but its metadata RVA {rva:#x} maps into no section of {sections} section(s); {sig_note}"),
            Some(off) => format!("CLR header present, metadata RVA {rva:#x} at file offset {off:#x} ({size} byte(s) declared) could not be parsed as metadata; {sig_note}"),
        },
    }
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


    fn table_blob() -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut add = |heap: &mut Vec<u8>, name: &str| -> u16 {
            let at = heap.len() as u16;
            heap.extend_from_slice(name.as_bytes());
            heap.push(0);
            at
        };
        let program = add(&mut strings, "Program");
        let helper = add(&mut strings, "Helper");
        let evil = add(&mut strings, "Evil");
        let main = add(&mut strings, "Main");
        let dl = add(&mut strings, "DownloadFile");
        let asm = add(&mut strings, "MsilAssembly");
        let res = add(&mut strings, "payload.bin");

        let mut md = Vec::new();
        md.extend_from_slice(b"BSJB");
        md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
        md.extend_from_slice(&12u32.to_le_bytes());
        md.extend_from_slice(b"v4.0.30319\0\0");
        md.extend_from_slice(&[0, 0, 2, 0]);
        let hdr_len = md.len() + 8 + 12 + 8 + 4;
        let mut tables: Vec<u8> = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&[2, 0, 0, 1]);
        let valid: u64 = (1u64 << 0) | (1u64 << 2) | (1u64 << 6) | (1u64 << 32) | (1u64 << 40);
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        for n in [1u32, 2, 2, 1, 1] {
            tables.extend_from_slice(&n.to_le_bytes());
        }
        tables.extend_from_slice(&[0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for (name, ns, mlist) in [(program, 0u16, 1u16), (helper, evil, 3)] {
            tables.extend_from_slice(&0u32.to_le_bytes());
            tables.extend_from_slice(&name.to_le_bytes());
            tables.extend_from_slice(&ns.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&1u16.to_le_bytes());
            tables.extend_from_slice(&mlist.to_le_bytes());
        }
        for (name, rva) in [(main, 0x2050u32), (dl, 0x2100)] {
            tables.extend_from_slice(&rva.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&name.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&1u16.to_le_bytes());
        }
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&asm.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&res.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());

        let s_off = hdr_len;
        let t_off = s_off + strings.len();
        md.extend_from_slice(&(t_off as u32).to_le_bytes());
        md.extend_from_slice(&(tables.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#~\0\0");
        md.extend_from_slice(&(s_off as u32).to_le_bytes());
        md.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#Strings\0\0\0\0");
        assert_eq!(md.len(), hdr_len, "stream headers must line up with the offsets");
        md.extend(strings);
        md.extend(tables);
        md
    }

    #[test]
    fn reads_the_type_method_and_assembly_tables() {
        let i = parse_metadata(&table_blob()).expect("metadata parses");
        assert_eq!(i.assembly.as_deref(), Some("MsilAssembly"), "{:?}", i.assembly);
        assert_eq!(i.types_total, 2);
        assert_eq!(i.methods_total, 2);
        assert_eq!(i.types[0].name, "Program");
        assert_eq!(i.types[0].methods, vec!["Main".to_string(), "DownloadFile".to_string()]);
        assert_eq!(i.types[1].namespace, "Evil");
        assert!(i.types[1].methods.is_empty(), "{:?}", i.types[1].methods);
        assert_eq!(i.resources, vec!["payload.bin".to_string()]);
        assert!(i.tables.iter().any(|(n, c)| n == "TypeDef" && *c == 2), "{:?}", i.tables);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_metadata(b"not metadata at all").is_none());
        assert!(parse_metadata(b"BSJB").is_none());
    }
}

pub fn apphost_hint(p: &crate::pe_info::Parsed, path: &str) -> Option<String> {
    if p.clr.is_some() {
        return None;
    }
    let has = |needle: &[u8]| p.bytes.windows(needle.len()).any(|w| w == needle);
    let wide = |text: &str| -> Vec<u8> { text.chars().flat_map(|c| [c as u8, 0]).collect() };
    let marks = ["hostfxr.dll", "hostpolicy.dll", "coreclr.dll"];
    if !has(b"hostfxr_main") && !marks.iter().any(|m| has(&wide(m)) || has(m.as_bytes())) {
        return None;
    }
    let mut o = String::from(
        "this is a native .NET apphost, not a .NET assembly: it is the small launcher the SDK emits, and it loads hostfxr.dll to start the runtime",
    );
    let raw = std::path::Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let mut stem = raw.to_string();
    for suffix in ["-apphost", "-win-x64", "-win-x86", "-win-arm64", "-win-arm"] {
        if let Some(t) = stem.strip_suffix(suffix) {
            stem = t.to_string();
        }
    }
    let stem = stem.as_str();
    if !stem.is_empty() {
        let cand = std::path::Path::new(path).with_file_name(format!("{stem}.dll"));
        if cand.exists() {
            o.push_str(&format!("; the managed half is {} next to it", cand.display()));
        } else {
            o.push_str(&format!("; the managed half is normally {stem}.dll next to it"));
        }
    }
    Some(o)
}

#[cfg(test)]
mod miss_text_tests {
    use super::*;

    #[test]
    fn no_clr_header_names_the_sections_and_bytes_it_read() {
        let t = miss_text_parts(4, 1024, None, None, None);
        assert_eq!(t, "not a .NET file: no CLR header (data directory 14 is absent or zero) in 4 section(s), 1024 byte(s) read; no BSJB metadata root anywhere in the file");
    }

    #[test]
    fn a_clr_header_that_maps_nowhere_says_so() {
        let t = miss_text_parts(3, 512, Some((0x2000, 96)), None, Some(0x40));
        assert_eq!(t, "CLR header present but its metadata RVA 0x2000 maps into no section of 3 section(s); a BSJB metadata root does exist at file offset 0x40");
    }

    #[test]
    fn metadata_that_will_not_parse_names_the_offset_and_the_declared_size() {
        let t = miss_text_parts(2, 256, Some((0x1000, 4096)), Some(0x200), None);
        assert_eq!(t, "CLR header present, metadata RVA 0x1000 at file offset 0x200 (4096 byte(s) declared) could not be parsed as metadata; no BSJB metadata root anywhere in the file");
    }
}

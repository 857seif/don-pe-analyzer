//! Phase 1a: PE reader. Headers, sections, entropy, imports, delay-load imports,
//! exports, PDB info, resources, TLS, relocations, certificates, overlay, Rich header.
use anyhow::{bail, Context, Result};
use goblin::pe::PE;
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub flags: String,
    pub entropy: f64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Headers {
    pub machine: String,
    pub bits: u32,
    pub is_dll: bool,
    pub timestamp: u32,
    pub timestamp_utc: String,
    pub num_sections: u16,
    pub entry_rva: u32,
    pub image_base: u64,
    pub subsystem: String,
    pub size_of_image: u32,
    pub checksum: u32,
    pub linker_version: String,
    pub magic: u16,
    pub size_of_code: u64,
    pub size_of_initialized_data: u64,
    pub size_of_uninitialized_data: u64,
    pub base_of_code: u64,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub dos_magic: u16,
    pub pe_signature: u32,
    pub size_of_optional_header: u16,
    pub characteristics: Vec<String>,
    pub dll_characteristics: Vec<String>,
    pub file_size: usize,
    pub file_entropy: f64,
    pub is_dotnet: bool,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_headers: u32,
    pub dos_stub_len: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct Import {
    pub dll: String,
    pub name: String,
    pub ordinal: u16,
    pub iat_rva: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Export {
    pub ordinal: Option<u32>,
    pub name: Option<String>,
    pub rva: u32,
    pub forwarded_to: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Pdb {
    pub path: String,
    pub guid: String,
    pub age: u32,
}

#[derive(Serialize, Clone, Debug)]
pub struct Resource {
    pub type_id: u32,
    pub type_name: String,
    pub id: u32,
    pub lang: u32,
    pub rva: u32,
    pub size: u32,
    pub type_label: Option<String>,
    pub name_label: Option<String>,
    pub lang_name: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct VersionInfo {
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub strings: Vec<(String, String)>,
    /// versions from VS_FIXEDFILEINFO (the binary source of truth; the
    /// FileVersion/ProductVersion strings are display copies that can lie)
    pub fixed_file_version: Option<String>,
    pub fixed_product_version: Option<String>,
    pub file_flags: Vec<String>,
    pub file_os: String,
    pub file_type: String,
}

/// Interpreted fields of the application manifest (RT_MANIFEST, type 24).
#[derive(Serialize, Clone, Debug, Default)]
pub struct ManifestInfo {
    pub requested_level: Option<String>,
    pub ui_access: Option<String>,
    pub auto_elevate: Option<String>,
    pub dpi_aware: Option<String>,
    pub supported_os: Vec<String>,
    pub common_controls: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct TlsInfo {
    pub callbacks: Vec<u64>,
    pub callbacks_rva: Vec<u32>,
    pub callbacks_va: u64,
    pub callbacks_capped: bool,
    pub start_raw: u64,
    pub end_raw: u64,
    pub index_addr: u64,
    pub index: Option<u32>,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
}

#[derive(Serialize, Clone, Debug)]
pub struct RelocInfo {
    pub blocks: u32,
    pub entries: u32,
    pub by_type: Vec<(String, u32)>,
    pub relocs_stripped: bool,
    /// per-block detail: page RVA + individual fixup RVAs (capped, #14)
    pub block_detail: Vec<RelocBlock>,
    /// rva just past the last block the walk read
    pub end_rva: u32,
    /// why the walk stopped before reaching a terminator block
    pub stop: Option<String>,
    /// fixups whose target rva is at or past SizeOfImage
    pub targets_outside_image: u32,
}

#[derive(Serialize, Clone, Debug)]
pub struct RelocBlock {
    pub page_rva: u32,
    pub entries: u32,
    /// first fixup target RVAs of the block (page_rva + offset)
    pub sample_rvas: Vec<u32>,
}

#[derive(Serialize, Clone, Debug)]
pub struct CertInfo {
    pub file_offset: u32,
    pub length: u32,
    pub revision: String,
    pub cert_type: String,
    /// Common-Name strings pulled out of the certificate blob with a minimal
    /// DER walk. Parsed, NOT verified - the signature is never checked.
    pub cns: Vec<String>,
}

/// Extract X.509 Common-Name (OID 2.5.4.3) strings from a DER blob with a
/// byte scan: find `06 03 55 04 03`, then read the string TLV that follows.
/// Deliberately tolerant: this is for triage display, not certificate parsing.
pub fn der_cn_strings(blob: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 7 < blob.len() && out.len() < 16 {
        if blob[i] == 0x06 && blob[i + 1] == 0x03 && blob[i + 2] == 0x55 && blob[i + 3] == 0x04 && blob[i + 4] == 0x03 {
            let j = i + 5;
            // next TLV should be a string type
            if j + 2 <= blob.len() {
                let tag = blob[j];
                let mut len = blob[j + 1] as usize;
                let mut hdr = 2;
                if len & 0x80 != 0 {
                    let n = len & 0x7f;
                    if n == 0 || n > 2 || j + 2 + n > blob.len() {
                        i += 5;
                        continue;
                    }
                    let mut l = 0usize;
                    for k in 0..n {
                        l = (l << 8) | blob[j + 2 + k] as usize;
                    }
                    len = l;
                    hdr = 2 + n;
                }
                if matches!(tag, 0x13 | 0x0c | 0x16 | 0x14 | 0x1e) && len > 0 && len <= 128 && j + hdr + len <= blob.len() {
                    let raw = &blob[j + hdr..j + hdr + len];
                    let s = if tag == 0x1e {
                        // BMPString: UTF-16BE
                        raw.chunks_exact(2).map(|c| (c[0] as u16) << 8 | c[1] as u16).map(|c| char::from_u32(c as u32).unwrap_or('\u{fffd}')).collect()
                    } else {
                        String::from_utf8_lossy(raw).to_string()
                    };
                    if !s.trim().is_empty() && !out.contains(&s) {
                        out.push(s);
                    }
                    i = j + hdr + len;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

#[derive(Serialize, Clone, Debug)]
pub struct Overlay {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
    /// embedded file signatures found inside the overlay (absolute file offset, kind)
    pub embedded: Vec<(usize, String)>,
}

/// Known embedded-file magics for the overlay scan.
pub fn scan_embedded_magic(data: &[u8], base: usize) -> Vec<(usize, String)> {
    let sigs: &[(&[u8], &str)] = &[
        (b"MZ", "PE executable (MZ)"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"\x37\x7a\xbc\xaf\x27\x1c", "7-Zip archive"),
        (b"\x1f\x8b", "gzip stream"),
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"%PDF-", "PDF document"),
        (b"MSCF", "CAB archive"),
    ];
    let mut out = Vec::new();
    for i in 0..data.len() {
        for (magic, kind) in sigs {
            // "MZ" is only 2 bytes: only meaningful at the very start of the overlay
            if magic.len() == 2 && i != 0 {
                continue;
            }
            if data.len() - i >= magic.len() && &data[i..i + magic.len()] == *magic {
                out.push((base + i, kind.to_string()));
            }
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

#[derive(Default)]
struct RichParsed {
    entries: Vec<RichEntry>,
    key: Option<u32>,
    dans: Option<usize>,
}

#[derive(Serialize, Clone, Debug)]
pub struct RichEntry {
    pub product_id: u16,
    pub build: u16,
    pub count: u32,
    pub tool: String,
}

#[derive(Serialize)]
pub struct LoadConfig {
    pub size: u32,
    pub security_cookie: Option<u64>,
    pub se_handler_table: Option<u64>,
    pub se_handler_count: u64,
    pub guard_cf_check: Option<u64>,
    pub guard_cf_dispatch: Option<u64>,
    pub guard_cf_function_table: Option<u64>,
    pub guard_cf_function_count: u64,
    pub guard_flags: Vec<String>,
}

#[derive(Serialize)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_rva: u32,
    pub unwind: Option<UnwindInfo>,
}

#[derive(Serialize, Clone, Debug)]
pub struct UnwindInfo {
    pub version: u8,
    pub flags: Vec<String>,
    pub prolog_size: u8,
    pub code_slots: u8,
    pub frame_register: Option<String>,
    pub frame_offset: u8,
    pub handler_rva: Option<u32>,
}

#[derive(Serialize)]
pub struct DebugEntry {
    pub type_name: String,
    pub timestamp: String,
    pub size: u32,
    pub rva: u32,
    pub raw_offset: u32,
    pub pdb: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct IconEntry {
    pub width: u8,
    pub height: u8,
    pub colors: u8,
    pub planes: u16,
    pub bit_count: u16,
    pub bytes: u32,
    pub id: u16,
    pub image_sha256: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct IconGroup {
    pub name: String,
    pub kind: String,
    pub count: u16,
    pub icons: Vec<IconEntry>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct SectionFact {
    pub name: String,
    pub blank_name: bool,
    /// how the name field is blank: "spaces", "zero bytes", or empty when it is not blank
    pub blank_name_kind: String,
    pub no_bytes_on_disk: bool,
    pub raw_size: u32,
    pub virtual_size: u32,
    pub entropy: f64,
    pub high_entropy: bool,
    pub disk_beyond_virtual: u32,
    pub virtual_not_on_disk: u32,
    pub writable: bool,
    pub executable: bool,
    pub code: bool,
    pub flag_words: Vec<String>,
}

/// Whether an optional structure is missing from the file, present but not
/// readable, or read. Absent and unreadable are different claims.
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    #[default]
    Absent,
    Unreadable,
    Present,
}

/// The Rich header as a whole: the entries, the stored key and whether the key
/// recomputes from the DOS header and the entries (the linker's own check).
#[derive(Serialize, Clone, Debug, Default)]
pub struct RichFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub dans_offset: usize,
    pub key: u32,
    pub computed_key: u32,
    pub checksum_match: bool,
    pub entries: Vec<RichEntry>,
}

impl RichFacts {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!("no Rich header: {}", self.reason.clone().unwrap_or_default())],
            Presence::Unreadable => vec![format!(
                "the Rich header could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                let mut out = vec![format!(
                    "Rich header starts at file offset 0x{:x} and holds {} build tool entr{}",
                    self.dans_offset,
                    self.entries.len(),
                    if self.entries.len() == 1 { "y" } else { "ies" }
                )];
                for e in &self.entries {
                    out.push(format!(
                        "rich entry: {} build {} (product 0x{:04x}), used {} time(s)",
                        e.tool, e.build, e.product_id, e.count
                    ));
                }
                if self.checksum_match {
                    out.push(format!("Rich header checksum matches the stored key (0x{:08x})", self.key));
                } else {
                    out.push(format!(
                        "Rich header checksum does not match: stored key 0x{:08x}, computed 0x{:08x}",
                        self.key, self.computed_key
                    ));
                }
                out
            }
        }
    }
}

/// The debug directory itself, before any PDB path inside it is looked at.
#[derive(Serialize, Clone, Debug, Default)]
pub struct DebugFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub entries: usize,
}

impl DebugFacts {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!("no debug directory: {}", self.reason.clone().unwrap_or_default())],
            Presence::Unreadable => vec![format!(
                "the debug directory could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => vec![format!(
                "the debug directory has {} entr{}",
                self.entries,
                if self.entries == 1 { "y" } else { "ies" }
            )],
        }
    }
}

/// The PDB path the debug directory carries, with the parts of that path that
/// name a build folder. Facts about the string, not a verdict on the file.
#[derive(Serialize, Clone, Debug, Default)]
pub struct PdbFact {
    pub state: Presence,
    pub reason: Option<String>,
    pub path: Option<String>,
    pub guid: Option<String>,
    pub age: Option<u32>,
    pub path_names_a_local_folder: bool,
    pub local_build_signals: Vec<String>,
}

impl PdbFact {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!("no PDB path: {}", self.reason.clone().unwrap_or_default())],
            Presence::Unreadable => vec![format!(
                "the PDB path could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                let mut out = vec![format!("PDB path: {}", self.path.clone().unwrap_or_default())];
                if self.local_build_signals.is_empty() {
                    out.push("the PDB path matched none of the build-folder signals we look for".to_string());
                } else {
                    out.push(format!("the PDB path names {}", self.local_build_signals.join(", ")));
                }
                out
            }
        }
    }
}

/// One TLS callback: an address, where it lands, and whether the file holds
/// bytes there.
#[derive(Serialize, Clone, Debug, Default)]
pub struct TlsCallback {
    pub va: u64,
    pub rva: Option<u32>,
    pub section: Option<String>,
    pub maps_to_file_bytes: bool,
    pub section_virtual_only: u32,
    pub writable: bool,
    pub executable: bool,
    pub outside_image: bool,
}

impl TlsCallback {
    pub fn line(&self) -> String {
        let Some(rva) = self.rva else {
            return format!("va 0x{:x} is below the image base", self.va);
        };
        let mut s = format!("rva 0x{rva:x}");
        match &self.section {
            Some(name) => s.push_str(&format!(" in section {name}")),
            None => s.push_str(" outside every section"),
        }
        if self.maps_to_file_bytes {
            s.push_str(", bytes on disk");
        } else {
            s.push_str(", no bytes on disk");
        }
        let mut flags = Vec::new();
        if self.executable {
            flags.push("executable");
        }
        if self.writable {
            flags.push("writable");
        }
        if !flags.is_empty() {
            s.push_str(&format!(" ({})", flags.join(", ")));
        }
        if self.section_virtual_only > 0 {
            s.push_str(&format!(
                ", and {} byte(s) of that section have nothing on disk",
                self.section_virtual_only
            ));
        }
        if self.outside_image {
            s.push_str(", past SizeOfImage");
        }
        s
    }
}

/// The TLS directory: absent, unreadable, or present with its callbacks.
#[derive(Serialize, Clone, Debug, Default)]
pub struct TlsFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub callbacks: Vec<TlsCallback>,
    pub index: Option<u32>,
    pub size_of_zero_fill: u32,
    pub callbacks_va: u64,
    pub callbacks_rva: Option<u32>,
    pub array_maps_to_file_bytes: bool,
    pub capped: bool,
}

impl TlsFacts {
    fn empty_array_line(&self) -> String {
        if self.callbacks_va == 0 {
            return "the TLS directory is present and its callback array pointer is zero".to_string();
        }
        let Some(rva) = self.callbacks_rva else {
            return format!(
                "the TLS directory is present and its callback array va 0x{:x} is below the image base",
                self.callbacks_va
            );
        };
        if !self.array_maps_to_file_bytes {
            return format!(
                "the TLS directory is present and its callback array at rva 0x{rva:x} does not map to file bytes"
            );
        }
        format!("the TLS directory is present and the callback array at rva 0x{rva:x} starts with a zero")
    }

    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!("no TLS directory: {}", self.reason.clone().unwrap_or_default())],
            Presence::Unreadable => vec![format!(
                "the TLS directory could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                if self.callbacks.is_empty() {
                    return vec![self.empty_array_line()];
                }
                let mut out = vec![format!(
                    "{} TLS callback(s) run before the entry point",
                    self.callbacks.len()
                )];
                for (i, c) in self.callbacks.iter().enumerate() {
                    out.push(format!("TLS callback {}: {}", i + 1, c.line()));
                }
                if self.capped {
                    out.push(format!(
                        "the callback array was read to the 64-entry cap without reaching a zero, so there may be more than {} callbacks",
                        self.callbacks.len()
                    ));
                }
                let outside = self.callbacks.iter().filter(|c| c.outside_image).count();
                let no_bytes = self.callbacks.iter().filter(|c| !c.maps_to_file_bytes).count();
                if outside > 0 || no_bytes > 0 {
                    out.push(format!(
                        "{outside} of {} TLS callback(s) point past SizeOfImage, {no_bytes} of them have no bytes on disk",
                        self.callbacks.len()
                    ));
                }
                out
            }
        }
    }
}

/// The exception directory: absent, unreadable, or present with its entries.
#[derive(Serialize, Clone, Debug, Default)]
pub struct ExceptionFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub entries: usize,
    pub unwind_unreadable: usize,
    pub unfinished: bool,
    pub stopped_at: Option<u32>,
    pub capped: bool,
    pub unwind_unmapped: usize,
}

impl ExceptionFacts {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!(
                "no exception directory: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Unreadable => vec![format!(
                "the exception table could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                let noun = if self.entries == 1 { "entry" } else { "entries" };
                let mut head = format!(
                    "{} exception table {noun} (12 bytes each: begin rva, end rva, unwind rva)",
                    self.entries
                );
                if self.unwind_unreadable > 0 {
                    head.push_str(&format!(
                        ", {} with unwind information that could not be decoded",
                        self.unwind_unreadable
                    ));
                }
                let mut out = vec![head];
                if self.unfinished {
                    out.push(format!(
                        "the exception table stops after {} {noun} at rva 0x{:x} because the bytes ran out mid-entry",
                        self.entries,
                        self.stopped_at.unwrap_or(0)
                    ));
                }
                if self.capped {
                    out.push(format!(
                        "the exception table was read to the 4096-entry cap without reaching its end, so there may be more than {} entries",
                        self.entries
                    ));
                }
                if self.entries > 0 && self.unwind_unreadable == self.entries {
                    if self.unwind_unmapped == self.entries {
                        out.push(
                            "none of them resolves: every unwind rva is outside the file's sections, so the table is stale and names unwind records this file does not hold"
                                .to_string(),
                        );
                    } else {
                        out.push(
                            "none of them resolves: the entries are in the file, but no unwind record in them decodes"
                                .to_string(),
                        );
                    }
                }
                out
            }
        }
    }
}

/// A pointer a load configuration declares: the security cookie, or the safe
/// exception handler table.
#[derive(Serialize, Clone, Debug, Default)]
pub struct LoadConfigPointer {
    pub va: u64,
    pub rva: Option<u32>,
    pub section: Option<String>,
    pub maps_to_file_bytes: bool,
    pub writable: bool,
}

impl LoadConfigPointer {
    fn where_it_lives(&self) -> String {
        let Some(rva) = self.rva else {
            return format!("va 0x{:x}, below the image base", self.va);
        };
        let mut s = format!("at rva 0x{rva:x}");
        match &self.section {
            Some(n) => s.push_str(&format!(" in section {n}")),
            None => s.push_str(" outside every section"),
        }
        s.push_str(if self.maps_to_file_bytes { ", bytes on disk" } else { ", no bytes on disk" });
        if self.writable {
            s.push_str(", in a writable section");
        }
        s
    }
}

/// The base relocation table: absent, unreadable, or present with its blocks.
#[derive(Serialize, Clone, Debug, Default)]
pub struct RelocFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub blocks: u32,
    pub entries: u32,
    pub by_type: Vec<(String, u32)>,
    pub targets_outside_image: u32,
    pub declared_size: u32,
    pub past_declared_size: u32,
    pub stop: Option<String>,
    pub stripped: bool,
}

impl RelocFacts {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![
                format!("no base relocation directory: {}", self.reason.clone().unwrap_or_default()),
                "with no relocation table the loader cannot move the image, so it only runs at the base it declares"
                    .to_string(),
            ],
            Presence::Unreadable => vec![format!(
                "the base relocation table could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                let noun = if self.blocks == 1 { "block" } else { "blocks" };
                let types: Vec<String> = self.by_type.iter().map(|(t, c)| format!("{t} {c}")).collect();
                let mut head = format!("{} relocation {noun}, {} fixups", self.blocks, self.entries);
                if !types.is_empty() {
                    head.push_str(&format!(" (by type: {})", types.join(", ")));
                }
                let mut out = vec![head];
                if self.targets_outside_image > 0 {
                    out.push(format!(
                        "{} of {} relocation targets are past SizeOfImage, so applying them would write outside the image",
                        self.targets_outside_image, self.entries
                    ));
                }
                if self.past_declared_size > 0 {
                    out.push(format!(
                        "the blocks run {} bytes past the directory's declared size of {}",
                        self.past_declared_size, self.declared_size
                    ));
                }
                if let Some(stop) = &self.stop {
                    out.push(format!("the relocation walk stopped: {stop}"));
                }
                out
            }
        }
    }
}

/// The load configuration directory: absent, unreadable, or present with the
/// two fields that decide whether a handler can run.
#[derive(Serialize, Clone, Debug, Default)]
pub struct LoadConfigFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub declared_size: u32,
    pub cookie: Option<LoadConfigPointer>,
    pub cookie_beyond_size: bool,
    pub seh_table: Option<LoadConfigPointer>,
    pub seh_count: u64,
    pub seh_beyond_size: bool,
    pub seh_entries_readable: usize,
}

impl LoadConfigFacts {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!(
                "no load configuration: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Unreadable => vec![format!(
                "the load configuration could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                let mut out = vec![format!("load configuration: {} bytes declared", self.declared_size)];
                match &self.cookie {
                    Some(c) => out.push(format!("security cookie {}", c.where_it_lives())),
                    None if self.cookie_beyond_size => out.push(format!(
                        "the declared {} bytes end before the security cookie field, so a cookie there is not part of this structure",
                        self.declared_size
                    )),
                    None => out.push("no security cookie is declared".to_string()),
                }
                if self.seh_beyond_size {
                    out.push(format!(
                        "the declared {} bytes end before the safe exception handler table fields, so a table there is not part of this structure",
                        self.declared_size
                    ));
                } else {
                    match (&self.seh_table, self.seh_count) {
                        (Some(t), n) if n > 0 => out.push(format!(
                            "safe exception handler table: {n} entries, {} of them map to file bytes; the table is {}",
                            self.seh_entries_readable,
                            t.where_it_lives()
                        )),
                        (Some(t), _) => out.push(format!(
                            "a safe exception handler table pointer is declared with a count of 0, so it registers no handler; it is {}",
                            t.where_it_lives()
                        )),
                        (None, n) if n > 0 => out.push(format!(
                            "a safe exception handler table count of {n} is declared with no table pointer"
                        )),
                        (None, _) => out.push("no safe exception handler table is declared".to_string()),
                    }
                }
                out
            }
        }
    }
}

/// Delay-loaded imports, counted apart from the real ones.
#[derive(Serialize, Clone, Debug, Default)]
pub struct DelayImportFacts {
    pub state: Presence,
    pub reason: Option<String>,
    pub dlls: Vec<DllImportStats>,
}

impl DelayImportFacts {
    pub fn lines(&self) -> Vec<String> {
        match self.state {
            Presence::Absent => vec![format!(
                "no delay-loaded imports: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Unreadable => vec![format!(
                "delay-load imports could not be read: {}",
                self.reason.clone().unwrap_or_default()
            )],
            Presence::Present => {
                let named: usize = self.dlls.iter().map(|d| d.by_name).sum();
                let ord: usize = self.dlls.iter().map(|d| d.by_ordinal).sum();
                let names: Vec<String> = self
                    .dlls
                    .iter()
                    .map(|d| format!("{} ({} by name, {} by ordinal)", d.dll, d.by_name, d.by_ordinal))
                    .collect();
                vec![
                    format!(
                        "delay-loaded imports: {named} by name, {ord} by ordinal across {} DLL(s)",
                        self.dlls.len()
                    ),
                    format!("delay-loaded DLLs: {}", names.join(", ")),
                ]
            }
        }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct DllImportStats {
    pub dll: String,
    pub by_name: usize,
    pub by_ordinal: usize,
    pub ordinal_only: bool,
}

pub fn import_stats(imports: &[Import], delay: &[Import]) -> Vec<DllImportStats> {
    let mut out: Vec<DllImportStats> = Vec::new();
    for i in imports.iter().chain(delay.iter()) {
        let idx = match out.iter().position(|x| x.dll.eq_ignore_ascii_case(&i.dll)) {
            Some(k) => k,
            None => {
                out.push(DllImportStats { dll: i.dll.clone(), by_name: 0, by_ordinal: 0, ordinal_only: false });
                out.len() - 1
            }
        };
        if i.name.starts_with("ordinal#") {
            out[idx].by_ordinal += 1;
        } else {
            out[idx].by_name += 1;
        }
    }
    for e in &mut out {
        e.ordinal_only = e.by_name == 0 && e.by_ordinal > 0;
    }
    out
}

#[derive(Serialize, Clone, Debug)]
pub struct ResourceFact {
    pub kind: String,
    pub name: String,
    pub language: String,
    pub size: u32,
    pub size_limit: u64,
    pub flags: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct DataDir {
    pub name: String,
    pub rva: u32,
    pub size: u32,
    pub in_file: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct BoundImport {
    pub dll: String,
    pub timestamp: u32,
    pub timestamp_utc: String,
    pub forwarders: u16,
    pub kind: String,
}

#[derive(Serialize)]
pub struct ClrHeader {
    pub runtime_version: String,
    pub metadata_rva: u32,
    pub metadata_size: u32,
    pub flags: u32,
    pub entry_point: u32,
}

pub struct Parsed {
    pub bytes: Vec<u8>,
    pub headers: Headers,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub delay_imports: Vec<Import>,
    pub exports: Vec<Export>,
    /// the DLL name stored in the export directory (the module's own name)
    pub export_dll_name: Option<String>,
    /// export directory RVA, 0 when the file has none. Lets the output say "present but
    /// unparsable" instead of "no exports" when the address table is malformed.
    pub export_dir: u32,
    pub pdb: Option<Pdb>,
    pub resources: Vec<Resource>,
    pub version_info: Option<VersionInfo>,
    pub manifest: Option<String>,
    pub manifest_info: Option<ManifestInfo>,
    pub tls: Option<TlsInfo>,
    pub relocs: Option<RelocInfo>,
    pub certs: Vec<CertInfo>,
    pub overlay: Option<Overlay>,
    pub rich: Vec<RichEntry>,
    pub rich_key: Option<u32>,
    pub rich_broken: Option<String>,
    pub parse_notes: Vec<String>,
    pub rich_dans: Option<usize>,
    pub import_dir: u32,
    pub load_config: Option<LoadConfig>,
    pub exceptions: Vec<RuntimeFunction>,
    pub debug_entries: Vec<DebugEntry>,
    pub clr: Option<ClrHeader>,
    pub import_bindings: Vec<ImportBinding>,
    pub delay_dlls: Vec<DelayDll>,
    pub directories: Vec<DataDir>,
    pub bound_imports: Vec<BoundImport>,
    pub string_tables: Vec<String>,
    pub string_ids: Vec<(u32, String)>,
    pub icon_groups: Vec<IconGroup>,
    pub version_infos: Vec<(String, VersionInfo)>,
    pub checksum_computed: Option<u32>,
    pub entry_section: Option<String>,
    pub rich_marker: bool,
    pub warnings: Vec<String>,
}

pub const DIR_NAMES: [&str; 16] = [
    "export",
    "import",
    "resource",
    "exception",
    "security",
    "base reloc",
    "debug",
    "architecture",
    "global ptr",
    "tls",
    "load config",
    "bound import",
    "iat",
    "delay import",
    "clr runtime",
    "reserved",
];

pub fn pe_checksum(bytes: &[u8], checksum_off: usize) -> Option<u32> {
    if bytes.len() < 2 || checksum_off + 4 > bytes.len() {
        return None;
    }
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if i == checksum_off {
            i += 4;
            continue;
        }
        sum += u16::from_le_bytes([bytes[i], bytes[i + 1]]) as u64;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    if i < bytes.len() {
        sum += bytes[i] as u64;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    Some((sum as u32).wrapping_add(bytes.len() as u32))
}

fn rva_maps(sections: &[Section], len: usize, rva: u32) -> bool {
    for s in sections {
        let size = s.raw_size.max(s.virtual_size.min(s.raw_size));
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(size) {
            let off = (rva - s.virtual_address) as usize + s.raw_offset as usize;
            return off < len;
        }
    }
    let first = sections.iter().map(|s| s.virtual_address).min().unwrap_or(0);
    rva < first && (rva as usize) < len
}

/// Per-DLL IAT vs ILT comparison (#10). `differing > 0` means the loader-
/// visible address table no longer matches the lookup table: the file was
/// bound, or something patched the IAT on disk (unusual; worth a look).
#[derive(Serialize, Clone, Debug)]
pub struct ImportBinding {
    pub dll: String,
    pub ilt_rva: u32,
    pub iat_rva: u32,
    pub time_date_stamp: u32,
    pub entries: u32,
    pub differing: u32,
}

/// One delay-load descriptor (#5): the fields beyond the function list.
#[derive(Serialize, Clone, Debug)]
pub struct DelayDll {
    pub dll: String,
    pub attributes: u32,
    pub int_rva: u32,
    pub iat_rva: u32,
    pub bound_iat_rva: u32,
    pub unload_iat_rva: u32,
    pub time_date_stamp: u32,
    pub functions: u32,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let e: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    // floating point can land a hair below zero; never show "-0.000"
    if e.is_finite() && e > 0.0 { e } else { 0.0 }
}

fn machine_name(m: u16) -> String {
    match m {
        0x14c => "x86 (i386)".into(),
        0x8664 => "x86-64 (AMD64)".into(),
        0x1c0 | 0x1c4 => "ARM".into(),
        0xaa64 => "ARM64".into(),
        0x200 => "IA-64".into(),
        o => format!("unknown (0x{o:x})"),
    }
}

fn subsystem_name(s: u16) -> String {
    match s {
        1 => "Native".into(),
        2 => "Windows GUI".into(),
        3 => "Windows Console".into(),
        5 => "OS/2 Console".into(),
        7 => "POSIX Console".into(),
        9 => "Windows CE GUI".into(),
        10 => "EFI Application".into(),
        14 => "Xbox".into(),
        o => format!("unknown ({o})"),
    }
}

fn file_chars(c: u16) -> Vec<String> {
    let t = [
        (0x0001, "RELOCS_STRIPPED"),
        (0x0002, "EXECUTABLE_IMAGE"),
        (0x0020, "LARGE_ADDRESS_AWARE"),
        (0x0100, "32BIT_MACHINE"),
        (0x0200, "DEBUG_STRIPPED"),
        (0x1000, "SYSTEM"),
        (0x2000, "DLL"),
    ];
    t.iter().filter(|(b, _)| c & b != 0).map(|(_, n)| n.to_string()).collect()
}

fn dll_chars(c: u16) -> Vec<String> {
    let t = [
        (0x0020, "HIGH_ENTROPY_VA"),
        (0x0040, "DYNAMIC_BASE (ASLR)"),
        (0x0080, "FORCE_INTEGRITY"),
        (0x0100, "NX_COMPAT (DEP)"),
        (0x0200, "NO_ISOLATION"),
        (0x0400, "NO_SEH"),
        (0x0800, "NO_BIND"),
        (0x4000, "GUARD_CF"),
        (0x8000, "TERMINAL_SERVER_AWARE"),
    ];
    t.iter().filter(|(b, _)| c & b != 0).map(|(_, n)| n.to_string()).collect()
}

/// Unix seconds -> "YYYY-MM-DD HH:MM:SS UTC" (civil-from-days algorithm).
pub fn utc_string(ts: u32) -> String {
    let secs = ts as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn guid_string(s: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
    let d2 = u16::from_le_bytes([s[4], s[5]]);
    let d3 = u16::from_le_bytes([s[6], s[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]
    )
}

fn lang_name(l: u32) -> String {
    match l {
        0 => "neutral".to_string(),
        0x409 => "en-US".to_string(),
        0x809 => "en-GB".to_string(),
        0x40c => "fr-FR".to_string(),
        0x407 => "de-DE".to_string(),
        0x410 => "it-IT".to_string(),
        0x40a => "es-ES".to_string(),
        0x416 => "pt-BR".to_string(),
        0x816 => "pt-PT".to_string(),
        0x413 => "nl-NL".to_string(),
        0x419 => "ru-RU".to_string(),
        0x415 => "pl-PL".to_string(),
        0x405 => "cs-CZ".to_string(),
        0x40e => "hu-HU".to_string(),
        0x418 => "ro-RO".to_string(),
        0x41f => "tr-TR".to_string(),
        0x401 => "ar-SA".to_string(),
        0x40d => "he-IL".to_string(),
        0x411 => "ja-JP".to_string(),
        0x412 => "ko-KR".to_string(),
        0x804 => "zh-CN".to_string(),
        0x404 => "zh-TW".to_string(),
        0xc04 => "zh-HK".to_string(),
        0x406 => "da-DK".to_string(),
        0x40b => "fi-FI".to_string(),
        0x414 => "nb-NO".to_string(),
        0x41d => "sv-SE".to_string(),
        0x408 => "el-GR".to_string(),
        0x42d => "eu-ES".to_string(),
        0x42a => "vi-VN".to_string(),
        0x41e => "th-TH".to_string(),
        0x421 => "id-ID".to_string(),
        0x43e => "ms-MY".to_string(),
        o => format!("lang 0x{o:x}"),
    }
}

fn resource_type_name(t: u32) -> String {
    match t {
        1 => "CURSOR".into(),
        2 => "BITMAP".into(),
        3 => "ICON".into(),
        4 => "MENU".into(),
        5 => "DIALOG".into(),
        6 => "STRINGTABLE".into(),
        7 => "FONTDIR".into(),
        8 => "FONT".into(),
        9 => "ACCELERATOR".into(),
        10 => "RCDATA".into(),
        11 => "MESSAGETABLE".into(),
        12 => "GROUP_CURSOR".into(),
        14 => "GROUP_ICON".into(),
        16 => "VERSION".into(),
        19 => "PLUGPLAY".into(),
        20 => "VXD".into(),
        21 => "ANICURSOR".into(),
        22 => "ANIICON".into(),
        23 => "HTML".into(),
        24 => "MANIFEST".into(),
        o => format!("type_{o}"),
    }
}

/// Rich header product ids (partial, well-known subset).
fn rich_tool_name(prod: u16) -> String {
    match prod {
        0x0000 => "unknown/unused".into(),
        0x0001 => "import0 (imports)".into(),
        0x0002 => "linker (link.exe)".into(),
        0x0004 => "C compiler (c1)".into(),
        0x0006 => "C++ compiler (c2)".into(),
        0x000a => "assembler (masm)".into(),
        0x000f => "C compiler".into(),
        0x0010 => "C++ compiler".into(),
        0x0013 => "cvtres (resource converter)".into(),
        0x0015 => "C compiler".into(),
        0x0016 => "C++ compiler".into(),
        0x001d => "C compiler".into(),
        0x001e => "C++ compiler".into(),
        0x0045 => "C compiler (VS2015+)".into(),
        0x0046 => "C++ compiler (VS2015+)".into(),
        0x0047 => "linker (VS2015+)".into(),
        0x005b => "C compiler (VS2017)".into(),
        0x005c => "C++ compiler (VS2017)".into(),
        0x005d => "linker (VS2017)".into(),
        0x0067 => "C compiler (VS2017 15.8+)".into(),
        0x0068 => "C++ compiler (VS2017 15.8+)".into(),
        0x0069 => "linker (VS2017 15.8+)".into(),
        0x0078 => "C compiler (VS2019)".into(),
        0x0079 => "C++ compiler (VS2019)".into(),
        0x007a => "linker (VS2019)".into(),
        0x00ff | 0x0100..=0x0104 => "Visual Studio tool".into(),
        o => format!("tool id 0x{o:x}"),
    }
}

fn coff_long_name(bytes: &[u8], sym_ptr: u32, nsym: u32, raw: &str) -> Option<String> {
    let off: usize = raw.strip_prefix('/')?.parse().ok()?;
    let table = (sym_ptr as usize).checked_add((nsym as usize).checked_mul(18)?)?;
    if table.checked_add(4)? > bytes.len() {
        return None;
    }
    let size = u32::from_le_bytes([bytes[table], bytes[table + 1], bytes[table + 2], bytes[table + 3]]) as usize;
    if size < 4 || off == 0 {
        return None;
    }
    let end = table.checked_add(size)?.min(bytes.len());
    let from = table.checked_add(off)?;
    if from >= end {
        return None;
    }
    let stop = bytes[from..end].iter().position(|b| *b == 0).map(|p| from + p).unwrap_or(end);
    let name = String::from_utf8_lossy(&bytes[from..stop]).to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Where the Rich header sits, its key, and where the DanS marker was found
/// (if it was). Works on raw bytes, before any parse.
fn rich_marker(bytes: &[u8]) -> Option<(usize, u32, Option<usize>)> {
    let pe_off = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let limit = pe_off.min(bytes.len());
    let mut at = None;
    let mut i = 0x80.min(limit);
    while i + 8 <= limit {
        if &bytes[i..i + 4] == b"Rich" {
            at = Some(i);
            break;
        }
        i += 4;
    }
    let r = at?;
    let key = u32::from_le_bytes(bytes.get(r + 4..r + 8)?.try_into().ok()?);
    let mut j = r;
    let mut dans = None;
    while j >= 8 {
        j -= 8;
        let a = u32::from_le_bytes(bytes.get(j..j + 4)?.try_into().ok()?) ^ key;
        if a == 0x536e_6144 {
            dans = Some(j);
            break;
        }
    }
    Some((r, key, dans))
}

/// A Rich header the parser would refuse, named so the file can still be read.
fn rich_problem(bytes: &[u8]) -> Option<String> {
    let (r, _key, dans) = rich_marker(bytes)?;
    if dans.is_none() {
        return Some(format!(
            "a Rich signature sits at file offset 0x{r:x} but the DanS marker was not found before it"
        ));
    }
    None
}

/// Take the Rich signature out of a copy of the file so the parser skips a
/// header it cannot read, without weakening the parser for anyone else.
fn without_rich_signature(bytes: &mut [u8]) -> bool {
    match rich_marker(bytes) {
        Some((r, _, _)) => {
            bytes[r + 3] = 0;
            true
        }
        None => false,
    }
}

fn parse_pe(src: &[u8]) -> std::result::Result<PE<'_>, String> {
    match PE::parse(src) {
        Ok(pe) => Ok(pe),
        Err(strict) => {
            let mut opts = goblin::pe::options::ParseOptions::default();
            opts.parse_attribute_certificates = false;
            opts.parse_mode = goblin::pe::options::ParseMode::Permissive;
            PE::parse_with_opts(src, &opts).map_err(|perm| {
                format!("not a valid PE file (strict parse: {strict}; permissive parse: {perm})")
            })
        }
    }
}

/// The section count the file declares and how many 40-byte headers it actually
/// holds, when the declared count does not fit.
fn section_count_problem(bytes: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let pe_off = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let nsec = u16::from_le_bytes(bytes.get(pe_off + 6..pe_off + 8)?.try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(bytes.get(pe_off + 20..pe_off + 22)?.try_into().ok()?) as usize;
    let table = pe_off + 24 + opt_size;
    let fits = bytes.len().saturating_sub(table) / 40;
    if nsec <= fits {
        return None;
    }
    // A count the file cannot hold is not the only bad case: the bytes past the
    // real table are section data, and reading them as headers yields garbage
    // names. Stop at the first header whose name is not a name.
    let mut plausible = 0usize;
    while plausible < fits {
        let o = table + plausible * 40;
        let name = &bytes[o..o + 8];
        let named = name.iter().all(|&c| c == 0 || (0x20..=0x7e).contains(&c)) && name.iter().any(|&c| c != 0);
        if !named {
            break;
        }
        plausible += 1;
    }
    Some((pe_off, table, nsec, plausible))
}

pub fn parse(bytes: Vec<u8>) -> Result<Parsed> {
    let rich_broken = rich_problem(&bytes);
    let mut notes: Vec<String> = Vec::new();
    let section_fix = section_count_problem(&bytes);
    let mut patched: Option<Vec<u8>> = None;
    if rich_broken.is_some() || section_fix.is_some() {
        let mut copy = bytes.clone();
        let mut changed = false;
        if rich_broken.is_some() && without_rich_signature(&mut copy) {
            changed = true;
        }
        if let Some((pe_off, table, declared, fits)) = section_fix {
            if table > bytes.len() {
                notes.push(format!(
                    "the file is truncated: it ends at offset {} before the end of its section table at {}",
                    bytes.len(),
                    table
                ));
            }
            notes.push(format!(
                "the file declares {declared} sections; the section table holds {fits}"
            ));
            let v = (fits.min(u16::MAX as usize)) as u16;
            copy[pe_off + 6..pe_off + 8].copy_from_slice(&v.to_le_bytes());
            changed = true;
        }
        if changed {
            patched = Some(copy);
        }
    }
    let (headers, sections, imports, exports, export_dll_name, export_dir, pdb, import_dir, delay_dir, res_dir, tls_dir, reloc_dir, cert_dir, clr_dir, loadcfg_dir, exc_dir, debug_dir, bound_dir, dir_entries) = {
        let pe = match parse_pe(patched.as_deref().unwrap_or(&bytes)) {
            Ok(pe) => pe,
            Err(msg) => {
                if patched.is_none() && msg.contains("Rich") {
                    let mut copy = bytes.clone();
                    if without_rich_signature(&mut copy) {
                        patched = Some(copy);
                        parse_pe(patched.as_deref().unwrap_or(&bytes)).map_err(anyhow::Error::msg)?
                    } else {
                        return Err(anyhow::anyhow!(msg));
                    }
                } else {
                    return Err(anyhow::anyhow!(msg));
                }
            }
        };
        let oh = pe
            .header
            .optional_header
            .context("PE has no optional header")?;
        let coff = &pe.header.coff_header;
        let dd = &oh.data_directories;
        let dir_rva = |g: Option<&goblin::pe::data_directories::DataDirectory>| g.map(|d| (d.virtual_address, d.size)).unwrap_or((0, 0));
        let mut sections = Vec::new();
        for s in &pe.sections {
            let raw_name = s.name().unwrap_or("?").to_string();
            let name = coff_long_name(&bytes, coff.pointer_to_symbol_table, coff.number_of_symbol_table, &raw_name)
                .unwrap_or(raw_name);
            let off = s.pointer_to_raw_data as usize;
            let sz = s.size_of_raw_data as usize;
            let data = if off < bytes.len() {
                &bytes[off..bytes.len().min(off + sz)]
            } else {
                &[][..]
            };
            let c = s.characteristics;
            let (r, w, x) = (c & 0x4000_0000 != 0, c & 0x8000_0000 != 0, c & 0x2000_0000 != 0);
            let flags = format!(
                "{}{}{}",
                if r { "R" } else { "-" },
                if w { "W" } else { "-" },
                if x { "X" } else { "-" }
            );
            sections.push(Section {
                name,
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_offset: s.pointer_to_raw_data,
                raw_size: s.size_of_raw_data,
                characteristics: c,
                flags,
                entropy: shannon_entropy(data),
                readable: r,
                writable: w,
                executable: x || c & 0x20 != 0,
            });
        }
        let (clr_rva, clr_size) = dir_rva(dd.get_clr_runtime_header());
        let headers = Headers {
            machine: machine_name(coff.machine),
            bits: if pe.is_64 { 64 } else { 32 },
            is_dll: pe.is_lib,
            timestamp: coff.time_date_stamp,
            timestamp_utc: utc_string(coff.time_date_stamp),
            num_sections: coff.number_of_sections,
            entry_rva: pe.entry as u32,
            image_base: pe.image_base as u64,
            subsystem: subsystem_name(oh.windows_fields.subsystem as u16),
            size_of_image: oh.windows_fields.size_of_image,
            checksum: oh.windows_fields.check_sum,
            linker_version: format!(
                "{}.{}",
                oh.standard_fields.major_linker_version, oh.standard_fields.minor_linker_version
            ),
            magic: oh.standard_fields.magic,
            size_of_code: oh.standard_fields.size_of_code,
            size_of_initialized_data: oh.standard_fields.size_of_initialized_data,
            size_of_uninitialized_data: oh.standard_fields.size_of_uninitialized_data,
            base_of_code: oh.standard_fields.base_of_code,
            pointer_to_symbol_table: coff.pointer_to_symbol_table,
            number_of_symbols: coff.number_of_symbol_table,
            dos_magic: pe.header.dos_header.signature,
            pe_signature: pe.header.signature,
            size_of_optional_header: coff.size_of_optional_header,
            characteristics: file_chars(coff.characteristics),
            dll_characteristics: dll_chars(oh.windows_fields.dll_characteristics as u16),
            file_size: bytes.len(),
            file_entropy: shannon_entropy(&bytes),
            is_dotnet: clr_rva != 0 && clr_size >= 72,
            section_alignment: oh.windows_fields.section_alignment,
            file_alignment: oh.windows_fields.file_alignment,
            size_of_headers: oh.windows_fields.size_of_headers,
            dos_stub_len: u32::from_le_bytes([
                bytes.get(0x3c).copied().unwrap_or(0),
                bytes.get(0x3d).copied().unwrap_or(0),
                bytes.get(0x3e).copied().unwrap_or(0),
                bytes.get(0x3f).copied().unwrap_or(0),
            ]) as usize,
        };
        let imports = pe
            .imports
            .iter()
            .map(|i| Import {
                dll: i.dll.to_string(),
                name: i.name.to_string(),
                ordinal: i.ordinal,
                iat_rva: i.rva as u64,
            })
            .collect::<Vec<_>>();
        let mut exports = pe
            .exports
            .iter()
            .map(|e| Export {
                ordinal: None,
                name: e.name.map(|s| s.to_string()),
                rva: e.rva as u32,
                forwarded_to: e.reexport.as_ref().map(|r| match r {
                    goblin::pe::export::Reexport::DLLName { export, lib } => format!("{lib}.{export}"),
                    goblin::pe::export::Reexport::DLLOrdinal { ordinal, lib } => format!("{lib}.#{ordinal}"),
                }),
            })
            .collect::<Vec<_>>();
        if let Some((er, es)) = dd.data_directories[0].as_ref().map(|(_, d)| (d.virtual_address, d.size)) {
            if er != 0 {
                let table = export_table_entries(&bytes, &sections, er, es);
                if table.len() >= exports.len() {
                    exports = table;
                }
            }
        }
        let pdb = pe
            .debug_data
            .as_ref()
            .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
            .map(|cv| {
                let end = cv.filename.iter().position(|&b| b == 0).unwrap_or(cv.filename.len());
                Pdb {
                    path: String::from_utf8_lossy(&cv.filename[..end]).to_string(),
                    guid: guid_string(&cv.signature),
                    age: cv.age,
                }
            });
        (
            headers,
            sections,
            imports,
            exports,
            pe.name.map(|s| s.to_string()),
            dd.data_directories[0].as_ref().map(|(_, d)| d.virtual_address).unwrap_or(0),
            pdb,
            dir_rva(dd.get_import_table()).0,
            dir_rva(dd.get_delay_import_descriptor()).0,
            dir_rva(dd.get_resource_table()).0,
            dir_rva(dd.get_tls_table()).0,
            dir_rva(dd.get_base_relocation_table()),
            dir_rva(dd.get_certificate_table()),
            dir_rva(dd.get_clr_runtime_header()),
            dir_rva(dd.get_load_config_table()),
            dir_rva(dd.get_exception_table()),
            dir_rva(dd.get_debug_table()),
            dir_rva(dd.data_directories[11].as_ref().map(|(_, d)| d)),
            dd.data_directories
                .iter()
                .map(|o| o.as_ref().map(|(_, d)| (d.virtual_address, d.size)).unwrap_or((0, 0)))
                .collect::<Vec<(u32, u32)>>(),
        )
    };
    if sections.is_empty() {
        notes.push("the file declares no sections".to_string());
    }
    let mut p = Parsed {
        bytes,
        headers,
        sections,
        imports,
        delay_imports: Vec::new(),
        exports,
        export_dll_name,
        export_dir,
        pdb,
        resources: Vec::new(),
        version_info: None,
        manifest: None,
        manifest_info: None,
        tls: None,
        relocs: None,
        certs: Vec::new(),
        overlay: None,
        rich: Vec::new(),
        import_dir,
        load_config: None,
        exceptions: Vec::new(),
        debug_entries: Vec::new(),
        clr: None,
        import_bindings: Vec::new(),
        delay_dlls: Vec::new(),
        directories: Vec::new(),
        bound_imports: Vec::new(),
        string_tables: Vec::new(),
        string_ids: Vec::new(),
        icon_groups: Vec::new(),
        version_infos: Vec::new(),
        checksum_computed: None,
        entry_section: None,
        rich_marker: false,
        rich_key: None,
        rich_broken: None,
        parse_notes: Vec::new(),
        rich_dans: None,
        warnings: Vec::new(),
    };
    let file_len = p.bytes.len();
    let mut dirs = Vec::with_capacity(16);
    for (i, name) in DIR_NAMES.iter().enumerate() {
        let (rva, size) = dir_entries.get(i).copied().unwrap_or((0, 0));
        dirs.push(DataDir {
            name: name.to_string(),
            rva,
            size,
            in_file: rva != 0 && (if *name == "security" { (rva as usize) < file_len } else { rva_maps(&p.sections, file_len, rva) }),
        });
    }
    p.directories = dirs;
    p.entry_section = p.section_of_rva(p.headers.entry_rva).map(|s| s.name.clone());
    let pe_off = p.headers.dos_stub_len.min(p.bytes.len());
    p.checksum_computed = pe_checksum(&p.bytes, pe_off.saturating_add(88));
    p.rich_marker = {
        let mut i = 0x80.min(pe_off);
        let mut found = false;
        while i + 4 <= pe_off {
            if &p.bytes[i..i + 4] == b"Rich" {
                found = true;
                break;
            }
            i += 4;
        }
        found
    };
    if bound_dir.0 != 0 {
        p.bound_imports = p.parse_bound_imports(bound_dir.0);
    }
    if import_dir != 0 {
        let own = p.parse_imports(import_dir);
        if !own.is_empty() {
            p.imports = own;
        }
        p.import_bindings = p.parse_import_bindings(import_dir);
    }
    if delay_dir != 0 {
        let (di, dd) = p.parse_delay_imports(delay_dir);
        p.delay_imports = di;
        p.delay_dlls = dd;
    }
    if res_dir != 0 {
        p.parse_resources(res_dir);
    }
    if tls_dir != 0 {
        p.tls = p.parse_tls(tls_dir);
    }
    let (reloc_rva, _reloc_size) = reloc_dir;
    p.relocs = Some(p.parse_relocs(reloc_rva));
    let (cert_off, cert_size) = cert_dir; // NOTE: file offset, not RVA
    if cert_off != 0 && cert_size != 0 {
        p.certs = p.parse_certs(cert_off, cert_size);
    }
    p.overlay = p.find_overlay();
    p.rich_broken = rich_broken;
    p.parse_notes = notes;
    let rh = p.parse_rich();
    p.rich = rh.entries;
    p.rich_key = rh.key;
    p.rich_dans = rh.dans;
    if p.rich_broken.is_some() {
        p.rich.clear();
        p.rich_key = None;
        p.rich_dans = None;
    }
    if loadcfg_dir.0 != 0 {
        p.load_config = p.parse_load_config(loadcfg_dir.0);
    }
    if exc_dir.0 != 0 {
        p.exceptions = p.parse_exceptions(exc_dir.0, exc_dir.1);
    }
    if debug_dir.0 != 0 {
        p.debug_entries = p.parse_debug_entries(debug_dir.0, debug_dir.1);
    }
    if clr_dir.0 != 0 {
        p.clr = p.parse_clr(clr_dir.0);
    }
    for (label, len, cap) in [
        ("import directory", p.imports.len(), 8192usize),
        ("delay-load directory", p.delay_imports.len(), 4096),
        ("resource tree", p.resources.len(), 4096),
        ("debug directory", p.debug_entries.len(), 256),
    ] {
        if len > cap {
            p.parse_notes.push(format!(
                "the {label} claims {len} entries; stopped at {cap} because the data ran out"
            ));
        }
    }
    p.imports.truncate(8192);
    p.delay_imports.truncate(4096);
    p.resources.truncate(4096);
    p.debug_entries.truncate(256);
    if p.exceptions.len() == 4096 && (exc_dir.1 / 12) as usize > 4096 {
        p.parse_notes.push(
            "the exception table was read to the 4096-entry cap without reaching its end, so there may be more than 4096 entries"
                .to_string(),
        );
    }
    p.exceptions.truncate(4096);
    p.warnings = p.integrity();
    Ok(p)
}

/// Names from the export directory's own tables.
///
/// goblin drops entries it cannot resolve to a function address, which includes
/// forwarded exports whose target is a string inside the directory itself. This
/// walks AddressOfNames / AddressOfNameOrdinals / AddressOfFunctions directly so
/// those entries are reported with their forwarder target instead of vanishing.
fn export_table_entries(bytes: &[u8], sections: &[Section], dir_rva: u32, dir_size: u32) -> Vec<Export> {
    let u32_at = |off: usize| -> Option<u32> { bytes.get(off..off + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) };
    let u16_at = |off: usize| -> Option<u16> { bytes.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) };
    let cstr = |off: usize| -> String {
        let tail = &bytes[off.min(bytes.len())..];
        let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
        String::from_utf8_lossy(&tail[..end]).to_string()
    };
    // tables must live in a section; a small RVA like 0x2 only resolves through the
    // header fallback and would read junk, so it is refused here.
    let in_section = |rva: u32| -> Option<usize> {
        for s in sections {
            let size = s.raw_size.max(s.virtual_size.min(s.raw_size));
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(size) {
                let off = (rva - s.virtual_address) as usize + s.raw_offset as usize;
                return if off < bytes.len() { Some(off) } else { None };
            }
        }
        None
    };
    let Some(d) = in_section(dir_rva) else { return Vec::new() };
    let (Some(base), Some(nfuncs), Some(nnames), Some(fa), Some(na), Some(oa)) =
        (u32_at(d + 0x10), u32_at(d + 0x14), u32_at(d + 0x18), u32_at(d + 0x1c), u32_at(d + 0x20), u32_at(d + 0x24))
    else {
        return Vec::new();
    };
    if nfuncs == 0 || nnames > 65536 || nfuncs > 65536 {
        return Vec::new();
    }
    let (Some(names_off), Some(ord_off), Some(funcs_off)) = (in_section(na), in_section(oa), in_section(fa)) else {
        return Vec::new();
    };
    let mut named: std::collections::BTreeMap<u32, String> = std::collections::BTreeMap::new();
    for i in 0..nnames as usize {
        let (Some(nr), Some(ord)) = (u32_at(names_off + 4 * i), u16_at(ord_off + 2 * i)) else { break };
        if ord as u32 >= nfuncs {
            continue;
        }
        let Some(name) = in_section(nr).map(cstr).filter(|n| !n.is_empty() && n.len() <= 256 && n.chars().all(|c| c.is_ascii_graphic())) else {
            continue;
        };
        named.entry(ord as u32).or_insert(name);
    }
    let mut out = Vec::with_capacity(nfuncs as usize);
    for i in 0..nfuncs as usize {
        let Some(fr) = u32_at(funcs_off + 4 * i) else { break };
        if fr == 0 {
            continue;
        }
        let is_forwarder = fr >= dir_rva && fr < dir_rva.saturating_add(dir_size.max(1));
        out.push(Export {
            ordinal: Some(base.saturating_add(i as u32)),
            name: named.remove(&(i as u32)),
            rva: if is_forwarder { 0 } else { fr },
            forwarded_to: if is_forwarder { in_section(fr).map(cstr) } else { None },
        });
    }
    out
}

/// One check in the parse surface: what it looked at, whether it found a problem, and the sentence
/// to print when it did.
pub struct ParseCheck {
    pub name: &'static str,
    pub clean: bool,
    pub token: String,
    pub detail: String,
}

/// The checks the parse surface runs, so a profile can state how many ran and how many came back
/// clean instead of spending a line on each clean one.
pub struct ParseChecks {
    pub checks: Vec<ParseCheck>,
}

impl ParseChecks {
    pub fn run(&self) -> usize {
        self.checks.len()
    }
    pub fn clean(&self) -> usize {
        self.checks.iter().filter(|c| c.clean).count()
    }
    pub fn failures(&self) -> Vec<String> {
        self.checks.iter().filter(|c| !c.clean).map(|c| c.detail.clone()).collect()
    }
    pub fn summary_line(&self) -> String {
        let tokens: Vec<String> = self
            .checks
            .iter()
            .map(|c| if c.clean { format!("{} {}", c.name, c.token) } else { c.name.to_string() })
            .collect();
        format!(
            "header and linking checks: {} run, {} clean ({})",
            self.run(),
            self.clean(),
            tokens.join(", ")
        )
    }
}

/// How many sections carry bytes that can be measured at all, and how many of those sit at or above
/// 7.0 bits per byte. One counter for every place that wants these numbers, so two sentences about
/// the same quantity cannot drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyTally {
    pub measurable: usize,
    pub hot: usize,
}

impl EntropyTally {
    pub fn sentence(&self) -> String {
        format!(
            "{} of {} section(s) with bytes on disk sit at or above 7.0 bits per byte",
            self.hot, self.measurable
        )
    }
}

pub fn entropy_tally(sections: &[SectionFact]) -> EntropyTally {
    let measurable: Vec<&SectionFact> = sections.iter().filter(|s| !s.no_bytes_on_disk).collect();
    EntropyTally {
        measurable: measurable.len(),
        hot: measurable.iter().filter(|s| s.high_entropy).count(),
    }
}

impl Parsed {
    fn collect_version_infos(&self) -> Vec<(String, VersionInfo)> {
        let mut out = Vec::new();
        for r in self.resources.iter().filter(|r| r.type_id == 16).take(8) {
            if let Some(data) = self.bytes_at_rva(r.rva).map(|b| &b[..(r.size as usize).min(b.len())]) {
                if let Some(vi) = parse_version_info(data) {
                    out.push((r.lang_name.clone(), vi));
                }
            }
        }
        out
    }

    fn parse_string_tables(&self) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        for r in self.resources.iter().filter(|r| r.type_id == 6) {
            let block = r.name_label.as_deref().and_then(|n| n.parse::<u32>().ok()).unwrap_or(r.id);
            let Some(off) = self.rva_to_offset(r.rva) else { continue };
            let end = (off + r.size as usize).min(self.bytes.len());
            let d = &self.bytes[off..end];
            let mut p = 0usize;
            for slot in 0..16u32 {
                if p + 2 > d.len() {
                    break;
                }
                let n = u16::from_le_bytes([d[p], d[p + 1]]) as usize;
                p += 2;
                if n > 0 {
                    let take = n.min(d.len().saturating_sub(p) / 2).min(128);
                    let mut text = String::new();
                    for i in 0..take {
                        let c = u16::from_le_bytes([d[p + i * 2], d[p + i * 2 + 1]]);
                        if c == 0 {
                            break;
                        }
                        text.push(char::from_u32(c as u32).unwrap_or('?'));
                    }
                    p = p.saturating_add(n * 2);
                    if !text.trim().is_empty() && out.len() < 512 {
                        let id = block.saturating_sub(1).saturating_mul(16).saturating_add(slot);
                        out.push((id, text));
                    }
                }
                if p >= d.len() {
                    break;
                }
            }
        }
        out
    }

    fn icon_image_hash(&self, id: u16) -> Option<String> {
        let r = self.resources.iter().find(|r| r.type_id == 3 && r.id == id as u32)?;
        let b = self.bytes_at_rva(r.rva)?;
        let n = (r.size as usize).min(b.len());
        Some(crate::hashes::hex(&crate::hashes::md5(&b[..n])))
    }

    fn parse_icon_groups(&self) -> Vec<IconGroup> {
        let mut out = Vec::new();
        for r in self.resources.iter().filter(|r| r.type_id == 14) {
            let Some(off) = self.rva_to_offset(r.rva) else { continue };
            let end = (off + r.size as usize).min(self.bytes.len());
            let d = &self.bytes[off..end];
            if d.len() < 6 {
                continue;
            }
            let ty = u16::from_le_bytes([d[2], d[3]]);
            let count = u16::from_le_bytes([d[4], d[5]]);
            let mut icons = Vec::new();
            for i in 0..(count as usize).min(64) {
                let e = 6 + i * 14;
                if e + 14 > d.len() {
                    break;
                }
                icons.push(IconEntry {
                    width: d[e],
                    height: d[e + 1],
                    colors: d[e + 2],
                    planes: u16::from_le_bytes([d[e + 4], d[e + 5]]),
                    bit_count: u16::from_le_bytes([d[e + 6], d[e + 7]]),
                    bytes: u32::from_le_bytes([d[e + 8], d[e + 9], d[e + 10], d[e + 11]]),
                    id: u16::from_le_bytes([d[e + 12], d[e + 13]]),
                    image_sha256: None,
                });
            }
            for icon in &mut icons {
                icon.image_sha256 = self.icon_image_hash(icon.id);
            }
            out.push(IconGroup {
                name: r.name_label.clone().unwrap_or_else(|| format!("#{}", r.id)),
                kind: if ty == 2 { "cursor".to_string() } else { "icon".to_string() },
                count,
                icons,
            });
        }
        out
    }

    fn parse_bound_imports(&self, dir: u32) -> Vec<BoundImport> {
        let mut out = Vec::new();
        let Some(base) = self.rva_to_offset(dir) else { return out };
        let name_of = |at: usize| -> String {
            if at >= self.bytes.len() {
                return String::new();
            }
            let tail = &self.bytes[at..];
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len()).min(256);
            String::from_utf8_lossy(&tail[..end]).to_string()
        };
        let mut off = 0usize;
        for _ in 0..256usize {
            let e = base + off;
            let (Some(tds), Some(name_off), Some(fwd)) = (self.u32_off(e), self.u16_off(e + 4), self.u16_off(e + 6)) else { break };
            if tds == 0 && name_off == 0 {
                break;
            }
            out.push(BoundImport {
                dll: name_of(base + name_off as usize),
                timestamp: tds,
                timestamp_utc: utc_string(tds),
                forwarders: fwd,
                kind: "module".to_string(),
            });
            for k in 0..fwd as usize {
                let fe = e + 8 + k * 8;
                let (Some(fts), Some(fname)) = (self.u32_off(fe), self.u16_off(fe + 4)) else { break };
                out.push(BoundImport {
                    dll: name_of(base + fname as usize),
                    timestamp: fts,
                    timestamp_utc: utc_string(fts),
                    forwarders: 0,
                    kind: "forwarder".to_string(),
                });
            }
            off += 8 + 8 * fwd as usize;
        }
        out
    }

    fn integrity(&self) -> Vec<String> {
        let mut w: Vec<String> = Vec::new();
        let file_len = self.bytes.len() as u64;
        for s in &self.sections {
            if s.raw_size == 0 {
                continue;
            }
            let end = s.raw_offset as u64 + s.raw_size as u64;
            if end > file_len {
                w.push(format!(
                    "section {} raw data ends at 0x{:x}, {} bytes past the end of the file",
                    s.name,
                    end,
                    end - file_len
                ));
            }
        }
        for i in 0..self.sections.len() {
            for j in i + 1..self.sections.len() {
                let a = &self.sections[i];
                let b = &self.sections[j];
                if a.raw_size == 0 || b.raw_size == 0 {
                    continue;
                }
                let a0 = a.raw_offset as u64;
                let a1 = a0 + a.raw_size as u64;
                let b0 = b.raw_offset as u64;
                let b1 = b0 + b.raw_size as u64;
                if a0 < b1 && b0 < a1 {
                    w.push(format!(
                        "sections {} and {} share raw bytes 0x{:x}-0x{:x}",
                        a.name,
                        b.name,
                        a0.max(b0),
                        a1.min(b1)
                    ));
                }
            }
        }
        let entry = self.headers.entry_rva as u64;
        if entry == 0 {
            if !self.headers.is_dll {
                w.push("entry point is 0".to_string());
            }
        } else if entry >= self.headers.size_of_image as u64 {
            w.push(format!(
                "entry point 0x{:x} lies outside SizeOfImage 0x{:x}",
                entry, self.headers.size_of_image
            ));
        } else if self.section_of_rva(self.headers.entry_rva).is_none() {
            w.push(format!("entry point 0x{:x} is not inside any section", entry));
        }
        for d in &self.directories {
            if d.rva == 0 || d.name == "security" {
                continue;
            }
            if !d.in_file {
                w.push(format!("{} directory RVA 0x{:x} does not map to file bytes", d.name, d.rva));
            }
        }
        for d in &self.directories {
            if d.name == "security" && d.rva != 0 && d.rva as u64 + d.size as u64 > file_len {
                w.push(format!(
                    "security directory 0x{:x}+0x{:x} runs past the end of the file",
                    d.rva, d.size
                ));
            }
        }
        if self.relocs.as_ref().map(|r| r.relocs_stripped).unwrap_or(false)
            && self.directories.iter().any(|d| d.name == "base reloc" && d.rva != 0)
        {
            w.push("RELOCS_STRIPPED is set but a base relocation directory is present".to_string());
        }
        if self.import_dir != 0 && self.imports.is_empty() {
            w.push("import directory present but no imports parsed".to_string());
        }
        if self.export_dir != 0 && self.exports.is_empty() {
            w.push("export directory present but no names parsed".to_string());
        }
        if self.rich_marker && self.rich.is_empty() {
            w.push("Rich marker present but no Rich entries decoded".to_string());
        }
        if !self.rich.is_empty() && !self.rich_marker {
            w.push("Rich entries decoded without a Rich marker".to_string());
        }
        for e in &self.exports {
            if let Some(target) = &e.forwarded_to {
                if !target.contains('.') || target.starts_with('.') || target.ends_with('.') {
                    w.push(format!(
                        "export {} forwards to \"{}\" which is not a dll.function target",
                        e.name.clone().unwrap_or_else(|| "?".to_string()),
                        target
                    ));
                }
            }
        }
        for b in &self.bound_imports {
            if b.kind == "forwarder" && b.dll.is_empty() {
                w.push("a bound import forwarder reference carries no DLL name".to_string());
            }
        }
        for d in &self.delay_dlls {
            if d.iat_rva != 0 && !rva_maps(&self.sections, self.bytes.len(), d.iat_rva) {
                w.push(format!("delay-load IAT for {} (rva 0x{:x}) does not map to file bytes", d.dll, d.iat_rva));
            }
            if d.int_rva != 0 && !rva_maps(&self.sections, self.bytes.len(), d.int_rva) {
                w.push(format!("delay-load INT for {} (rva 0x{:x}) does not map to file bytes", d.dll, d.int_rva));
            }
        }
        if !self.bound_imports.is_empty() {
            let imported: Vec<String> = self.imports.iter().map(|i| i.dll.to_ascii_lowercase()).collect();
            for b in &self.bound_imports {
                let name = b.dll.to_ascii_lowercase();
                if !name.is_empty() && !imported.contains(&name) {
                    w.push(format!("bound import entry {} has no matching import descriptor", b.dll));
                }
            }
        }
        for b in &self.import_bindings {
            if b.differing > 0 && b.time_date_stamp == 0 {
                w.push(format!(
                    "{} IAT differs from its lookup table in {} entries with no bound-import timestamp",
                    b.dll, b.differing
                ));
            }
        }
        if let (Some(o), Some(c)) = (&self.overlay, self.certs.first()) {
            if (c.file_offset as usize) < o.offset + o.size && (c.file_offset as usize) >= o.offset {
                w.push("overlay overlaps the certificate table".to_string());
            }
        }
        w.truncate(40);
        w
    }

    pub fn section_facts(&self) -> Vec<SectionFact> {
        self.sections
            .iter()
            .map(|s| {
                let code = s.characteristics & 0x20 != 0;
                let mut flag_words = Vec::new();
                if s.writable && s.executable {
                    flag_words.push("writable and executable".to_string());
                }
                if s.executable && !code {
                    flag_words.push("executable with no code flag".to_string());
                }
                SectionFact {
                    name: s.name.clone(),
                    blank_name: s.name.trim().is_empty(),
                    blank_name_kind: if s.name.is_empty() {
                        "zero bytes".to_string()
                    } else if s.name.trim().is_empty() {
                        "spaces".to_string()
                    } else {
                        String::new()
                    },
                    no_bytes_on_disk: s.raw_size == 0,
                    raw_size: s.raw_size,
                    virtual_size: s.virtual_size,
                    entropy: s.entropy,
                    high_entropy: s.entropy >= 7.0,
                    disk_beyond_virtual: s.raw_size.saturating_sub(s.virtual_size),
                    virtual_not_on_disk: s.virtual_size.saturating_sub(s.raw_size),
                    writable: s.writable,
                    executable: s.executable,
                    code,
                    flag_words,
                }
            })
            .collect()
    }

    /// Delay-loaded imports counted on their own, so a reader can see which
    /// DLLs the file does not touch until it needs them.
    pub fn delay_import_stats(&self) -> Vec<DllImportStats> {
        import_stats(&self.delay_imports, &[])
    }

    /// The Rich header, with the linker key recomputed from the DOS header
    /// (e_lfanew zeroed) and the entries themselves.
    pub fn rich_facts(&self) -> RichFacts {
        if let Some(reason) = &self.rich_broken {
            return RichFacts {
                state: Presence::Unreadable,
                reason: Some(reason.clone()),
                ..Default::default()
            };
        }
        let Some(key) = self.rich_key else {
            return RichFacts {
                state: Presence::Absent,
                reason: Some("no Rich signature was found in the DOS stub".to_string()),
                ..Default::default()
            };
        };
        let dans = self.rich_dans.unwrap_or(0);
        let mut computed = dans as u32;
        for i in 0..dans.min(self.bytes.len()) {
            if (0x3c..=0x3f).contains(&i) {
                continue;
            }
            computed = computed.wrapping_add((self.bytes[i] as u32).rotate_left((i % 32) as u32));
        }
        for e in &self.rich {
            let compid = ((e.product_id as u32) << 16) | e.build as u32;
            computed = computed.wrapping_add(compid.rotate_left(e.count % 32));
        }
        RichFacts {
            state: Presence::Present,
            reason: None,
            dans_offset: dans,
            key,
            computed_key: computed,
            checksum_match: computed == key,
            entries: self.rich.clone(),
        }
    }

    /// The PDB path and the parts of it that name a build machine.
    fn dir(&self, index: usize) -> (u32, u32) {
        self.directories.get(index).map(|d| (d.rva, d.size)).unwrap_or((0, 0))
    }

    /// The debug directory on its own: absent, unreadable, or present with its
    /// entry count.
    pub fn debug_facts(&self) -> DebugFacts {
        let (rva, size) = self.dir(6);
        if rva == 0 {
            return DebugFacts {
                state: Presence::Absent,
                reason: Some("the debug data directory entry is zero".to_string()),
                entries: 0,
            };
        }
        if self.debug_entries.is_empty() {
            let reason = if size < 28 {
                format!("the debug directory at rva 0x{rva:x} is {size} bytes, less than one 28-byte entry")
            } else if self.rva_to_offset(rva).is_none() {
                format!("the debug directory at rva 0x{rva:x} does not map to file bytes")
            } else {
                format!("no debug directory entry could be read at rva 0x{rva:x}")
            };
            return DebugFacts { state: Presence::Unreadable, reason: Some(reason), entries: 0 };
        }
        DebugFacts { state: Presence::Present, reason: None, entries: self.debug_entries.len() }
    }

    pub fn tls_facts(&self) -> TlsFacts {
        let (rva, size) = self.dir(9);
        if rva == 0 {
            return TlsFacts {
                state: Presence::Absent,
                reason: Some("the TLS data directory entry is zero".to_string()),
                ..Default::default()
            };
        }
        let Some(t) = &self.tls else {
            let need = if self.headers.bits == 64 { 40 } else { 24 };
            let reason = if self.rva_to_offset(rva).is_none() {
                format!("the TLS directory at rva 0x{rva:x} does not map to file bytes")
            } else if (size as usize) < need {
                format!("the TLS directory entry at rva 0x{rva:x} is {size} bytes, too short for a {need}-byte TLS directory")
            } else {
                format!("no TLS directory could be read at rva 0x{rva:x}")
            };
            return TlsFacts { state: Presence::Unreadable, reason: Some(reason), ..Default::default() };
        };
        let base = self.headers.image_base;
        let mut callbacks = Vec::new();
        for va in &t.callbacks {
            let cb_rva = if *va >= base { Some((*va - base) as u32) } else { None };
            let sec = cb_rva.and_then(|r| self.section_of_rva(r));
            callbacks.push(TlsCallback {
                va: *va,
                rva: cb_rva,
                section: sec.map(|s| s.name.clone()),
                maps_to_file_bytes: cb_rva.map(|r| self.rva_to_offset(r).is_some()).unwrap_or(false),
                section_virtual_only: sec.map(|s| s.virtual_size.saturating_sub(s.raw_size)).unwrap_or(0),
                writable: sec.map(|s| s.writable).unwrap_or(false),
                executable: sec.map(|s| s.executable).unwrap_or(false),
                outside_image: match cb_rva {
                    Some(r) => r >= self.headers.size_of_image,
                    None => true,
                },
            });
        }
        let cb_rva = if t.callbacks_va >= base { Some((t.callbacks_va - base) as u32) } else { None };
        TlsFacts {
            state: Presence::Present,
            reason: None,
            callbacks,
            index: t.index,
            size_of_zero_fill: t.size_of_zero_fill,
            callbacks_va: t.callbacks_va,
            callbacks_rva: cb_rva,
            array_maps_to_file_bytes: cb_rva.map(|r| self.rva_to_offset(r).is_some()).unwrap_or(false),
            capped: t.callbacks_capped,
        }
    }

    /// The facts that carry a value, printed in every state, plus the two states that are findings
    /// in their own right: a file with no import table at all, and a DLL that exports nothing.
    pub fn parse_value_facts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();

        let ts = self.headers.timestamp;
        out.push(if ts == 0 {
            "link timestamp is 0, so the linker recorded no build time".to_string()
        } else if ts > 4_102_444_800 {
            format!("link timestamp {ts} ({}) is past 2100, so it is not a real build time", utc_string(ts))
        } else if ts < 315_532_800 {
            format!("link timestamp {ts} ({}) is before 1980, so it is not a real build time", utc_string(ts))
        } else {
            format!("link timestamp {ts} ({}) is inside the range a real linker writes", utc_string(ts))
        });

        let declared = section_count_problem(&self.bytes)
            .map(|(_, _, d, _)| d)
            .unwrap_or(self.headers.num_sections as usize);
        out.push(format!(
            "the header declares {declared} section(s) and the table parsed {}",
            self.sections.len()
        ));

        let al = self.headers.file_alignment;
        out.push(if al == 0 {
            "FileAlignment is 0, which no loader accepts".to_string()
        } else if al.is_power_of_two() {
            format!("FileAlignment 0x{al:x} is a power of two")
        } else {
            format!("FileAlignment 0x{al:x} is not a power of two")
        });

        let last = self
            .sections
            .iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .max()
            .unwrap_or(0);
        let image = self.headers.size_of_image as u64;
        out.push(if image == last {
            format!("SizeOfImage 0x{image:x} ends exactly at the last section end")
        } else if image > last {
            format!(
                "SizeOfImage 0x{image:x} covers the last section end 0x{last:x} with 0x{:x} to spare",
                image - last
            )
        } else if last - image <= 0x1000 {
            format!(
                "SizeOfImage 0x{image:x} ends 0x{:x} before the last section end 0x{last:x}, inside the 0x1000 slack a loader tolerates",
                last - image
            )
        } else {
            format!(
                "SizeOfImage 0x{image:x} is 0x{:x} short of the last section end 0x{last:x}",
                last - image
            )
        });

        if self.import_dir == 0 {
            out.push("no import directory: the file imports nothing at all".to_string());
        } else if self.imports.is_empty() {
            out.push(format!(
                "the import directory at rva 0x{:x} yields no imported function",
                self.import_dir
            ));
        }

        if self.headers.is_dll && self.export_dir == 0 {
            out.push(
                "no export directory: this DLL exports nothing, so nothing can link against it by name".to_string(),
            );
        }

        out
    }

    /// The entropy tally over this file's sections.
    pub fn entropy_tally(&self) -> EntropyTally {
        entropy_tally(&self.section_facts())
    }

    /// The checks this surface runs. A check that cannot run is left out rather than counted clean,
    /// and the caller prints why it did not run.
    pub fn parse_checks(&self) -> ParseChecks {
        let mut checks: Vec<ParseCheck> = Vec::new();

        let file_len = self.bytes.len() as u64;
        let on_disk: Vec<&Section> = self.sections.iter().filter(|s| s.raw_size != 0).collect();
        let past: Vec<u64> = on_disk
            .iter()
            .map(|s| s.raw_offset as u64 + s.raw_size as u64)
            .filter(|end| *end > file_len)
            .collect();
        let worst = past.iter().map(|end| *end - file_len).max().unwrap_or(0);
        checks.push(ParseCheck {
            name: "section extents",
            clean: past.is_empty(),
            token: format!("{} of {} inside", on_disk.len() - past.len(), on_disk.len()),
            detail: if past.is_empty() {
                String::new()
            } else if on_disk.len() == 1 {
                format!(
                    "1 of 1 section(s) with bytes on disk runs past the end of the file, ending {worst} bytes past it"
                )
            } else {
                format!(
                    "{} of {} section(s) with bytes on disk run past the end of the file, the furthest ending {worst} bytes past it",
                    past.len(),
                    on_disk.len()
                )
            },
        });

        let mut pairs = 0usize;
        for i in 0..on_disk.len() {
            for j in i + 1..on_disk.len() {
                let a = on_disk[i];
                let b = on_disk[j];
                let a0 = a.raw_offset as u64;
                let a1 = a0 + a.raw_size as u64;
                let b0 = b.raw_offset as u64;
                let b1 = b0 + b.raw_size as u64;
                if a0 < b1 && b0 < a1 {
                    pairs += 1;
                }
            }
        }
        checks.push(ParseCheck {
            name: "section overlap",
            clean: pairs == 0,
            token: format!("{pairs} pair(s)"),
            detail: if pairs == 0 {
                String::new()
            } else {
                format!("{pairs} overlapping pair(s) among the {} section(s) with bytes on disk", on_disk.len())
            },
        });

        let declared_dirs: Vec<&DataDir> = self
            .directories
            .iter()
            .filter(|d| d.rva != 0 && d.name != "security")
            .collect();
        let unmapped = declared_dirs.iter().filter(|d| !d.in_file).count();
        checks.push(ParseCheck {
            name: "directory mapping",
            clean: unmapped == 0,
            token: if declared_dirs.is_empty() {
                "none declared".to_string()
            } else {
                format!("{} of {} mapped", declared_dirs.len() - unmapped, declared_dirs.len())
            },
            detail: if unmapped == 0 {
                String::new()
            } else {
                format!(
                    "{unmapped} of {} data director(ies) that declare an rva do not map to file bytes",
                    declared_dirs.len()
                )
            },
        });

        if !self.delay_dlls.is_empty() {
            let delay_bad = self
                .delay_dlls
                .iter()
                .filter(|d| {
                    (d.iat_rva != 0 && !rva_maps(&self.sections, self.bytes.len(), d.iat_rva))
                        || (d.int_rva != 0 && !rva_maps(&self.sections, self.bytes.len(), d.int_rva))
                })
                .count();
            checks.push(ParseCheck {
                name: "delay-load mapping",
                clean: delay_bad == 0,
                token: format!("{} descriptor(s)", self.delay_dlls.len()),
                detail: if delay_bad == 0 {
                    String::new()
                } else {
                    format!(
                        "{delay_bad} of {} delay-load descriptor(s) have an IAT or INT that does not map to file bytes",
                        self.delay_dlls.len()
                    )
                },
            });
        }

        let unnamed = self.exports.iter().filter(|e| e.name.is_none()).count();
        checks.push(ParseCheck {
            name: "exports",
            clean: self.export_dir == 0 || !self.exports.is_empty(),
            token: if self.export_dir == 0 {
                "none".to_string()
            } else {
                format!("{} named", self.exports.len() - unnamed)
            },
            detail: if self.export_dir == 0 || !self.exports.is_empty() {
                String::new()
            } else {
                format!("the export directory at rva 0x{:x} yields no exported name", self.export_dir)
            },
        });

        let imported_dlls: Vec<String> = self.imports.iter().map(|i| i.dll.to_ascii_lowercase()).collect();
        let bound_bad = self
            .bound_imports
            .iter()
            .filter(|b| !b.dll.is_empty() && !imported_dlls.contains(&b.dll.to_ascii_lowercase()))
            .count();
        checks.push(ParseCheck {
            name: "bound imports",
            clean: bound_bad == 0,
            token: if self.bound_imports.is_empty() {
                "none".to_string()
            } else {
                format!("{} matched", self.bound_imports.len() - bound_bad)
            },
            detail: if bound_bad == 0 {
                String::new()
            } else {
                format!(
                    "{bound_bad} of {} bound import entry(ies) have no matching import descriptor",
                    self.bound_imports.len()
                )
            },
        });

        let entries: u32 = self.import_bindings.iter().map(|b| b.entries).sum();
        let differing: u32 = self.import_bindings.iter().map(|b| b.differing).sum();
        if entries > 0 {
            checks.push(ParseCheck {
                name: "IAT comparison",
                clean: differing == 0,
                token: format!("{} of {entries} entries match", entries - differing),
                detail: if differing == 0 {
                    String::new()
                } else {
                    format!(
                        "the IAT differs from its lookup table in {differing} of {entries} entries across {} DLL(s)",
                        self.import_bindings.len()
                    )
                },
            });
        }

        ParseChecks { checks }
    }

    /// Everything this surface says about a file: the value facts, one coverage line that states how
    /// many checks ran and how many came back clean, the full sentence for each check that found a
    /// problem, and a line for any check that could not run at all.
    pub fn parse_facts(&self) -> Vec<String> {
        let mut out = self.parse_value_facts();
        let checks = self.parse_checks();
        out.push(checks.summary_line());
        out.extend(checks.failures());
        let entries: u32 = self.import_bindings.iter().map(|b| b.entries).sum();
        if entries == 0 {
            out.push(if self.import_bindings.is_empty() {
                "the IAT was not compared with a lookup table: there is no import binding table".to_string()
            } else {
                format!(
                    "the IAT was not compared with a lookup table: the import binding table covers {} DLL(s) with no entries",
                    self.import_bindings.len()
                )
            });
        }
        out
    }

    /// What the checksum field says, including when it says nothing.
    pub fn checksum_line(&self) -> Option<String> {
        let computed = self.checksum_computed?;
        let stored = self.headers.checksum;
        Some(if stored == 0 {
            format!("PE checksum is not set (the field is 0); the computed value is 0x{computed:08x}")
        } else if stored == computed {
            format!("PE checksum matches the stored 0x{stored:08x}")
        } else {
            format!("PE checksum stored 0x{stored:08x}, computed 0x{computed:08x}, so the field is stale or edited")
        })
    }

    pub fn reloc_facts(&self) -> RelocFacts {
        let (rva, size) = self.dir(5);
        let stripped = self.headers.characteristics.iter().any(|c| c == "RELOCS_STRIPPED");
        if rva == 0 {
            let reason = if stripped {
                "the base relocation data directory entry is zero, and the file sets RELOCS_STRIPPED".to_string()
            } else {
                "the base relocation data directory entry is zero".to_string()
            };
            return RelocFacts {
                state: Presence::Absent,
                reason: Some(reason),
                stripped,
                ..Default::default()
            };
        }
        let reason = if self.rva_to_offset(rva).is_none() {
            Some(format!("the base relocation directory at rva 0x{rva:x} does not map to file bytes"))
        } else if size < 8 {
            Some(format!(
                "the base relocation directory entry at rva 0x{rva:x} is {size} bytes, too short for one block header"
            ))
        } else if self.relocs.as_ref().map(|r| r.blocks == 0).unwrap_or(true) {
            Some(format!("no base relocation block could be read at rva 0x{rva:x}"))
        } else {
            None
        };
        let Some(reason) = reason else {
            let r = self.relocs.as_ref().expect("relocation blocks were read");
            let declared_end = rva.saturating_add(size);
            return RelocFacts {
                state: Presence::Present,
                reason: None,
                blocks: r.blocks,
                entries: r.entries,
                by_type: r.by_type.clone(),
                targets_outside_image: r.targets_outside_image,
                declared_size: size,
                past_declared_size: r.end_rva.saturating_sub(declared_end),
                stop: r.stop.clone(),
                stripped: r.relocs_stripped,
            };
        };
        RelocFacts { state: Presence::Unreadable, reason: Some(reason), stripped, ..Default::default() }
    }

    pub fn load_config_facts(&self) -> LoadConfigFacts {
        let (rva, size) = self.dir(10);
        if rva == 0 {
            return LoadConfigFacts {
                state: Presence::Absent,
                reason: Some("the load config data directory entry is zero".to_string()),
                ..Default::default()
            };
        }
        let Some(lc) = &self.load_config else {
            let reason = if self.rva_to_offset(rva).is_none() {
                format!("the load configuration at rva 0x{rva:x} does not map to file bytes")
            } else if size < 4 {
                format!("the load configuration entry at rva 0x{rva:x} is {size} bytes, too short for its own size field")
            } else {
                format!("no load configuration could be read at rva 0x{rva:x}")
            };
            return LoadConfigFacts { state: Presence::Unreadable, reason: Some(reason), ..Default::default() };
        };
        let is64 = self.headers.bits == 64;
        let (cookie_off, seh_off, cnt_off) = if is64 { (88u32, 96u32, 104u32) } else { (60u32, 64u32, 68u32) };
        let ptr = if is64 { 8u32 } else { 4 };
        let declared = lc.size;
        let cookie_beyond_size = declared < cookie_off + ptr;
        let seh_beyond_size = declared < cnt_off + ptr;
        let pointer = |va: u64| -> LoadConfigPointer {
            let rva = if va >= self.headers.image_base { Some((va - self.headers.image_base) as u32) } else { None };
            let sec = rva.and_then(|r| self.section_of_rva(r));
            LoadConfigPointer {
                va,
                rva,
                section: sec.map(|s| s.name.clone()),
                maps_to_file_bytes: rva.map(|r| self.rva_to_offset(r).is_some()).unwrap_or(false),
                writable: sec.map(|s| s.writable).unwrap_or(false),
            }
        };
        let cookie = if cookie_beyond_size { None } else { lc.security_cookie.map(pointer) };
        let (seh_table, seh_count) = if seh_beyond_size {
            (None, 0)
        } else {
            (lc.se_handler_table.map(pointer), lc.se_handler_count)
        };
        let mut seh_entries_readable = 0usize;
        if let (Some(t), true) = (&seh_table, seh_count > 0) {
            if let Some(base_rva) = t.rva {
                let n = (seh_count as usize).min(4096);
                for i in 0..n {
                    if self.u32_at(base_rva.saturating_add((i as u32).saturating_mul(4))).is_some() {
                        seh_entries_readable += 1;
                    }
                }
            }
        }
        LoadConfigFacts {
            state: Presence::Present,
            reason: None,
            declared_size: declared,
            cookie,
            cookie_beyond_size,
            seh_table,
            seh_count,
            seh_beyond_size,
            seh_entries_readable,
        }
    }

    pub fn exception_facts(&self) -> ExceptionFacts {
        let (rva, size) = self.dir(3);
        if rva == 0 {
            return ExceptionFacts {
                state: Presence::Absent,
                reason: Some("the exception data directory entry is zero".to_string()),
                ..Default::default()
            };
        }
        if self.exceptions.is_empty() {
            let reason = if self.rva_to_offset(rva).is_none() {
                format!("the exception directory at rva 0x{rva:x} does not map to file bytes")
            } else if size < 12 {
                format!(
                    "the exception directory entry at rva 0x{rva:x} is {size} bytes, too short for one 12-byte entry"
                )
            } else {
                format!("no exception table entry could be read at rva 0x{rva:x}")
            };
            return ExceptionFacts { state: Presence::Unreadable, reason: Some(reason), ..Default::default() };
        }
        let claimed = ((size / 12) as usize).min(65_536);
        let wanted = claimed.min(4096);
        let unwind_unreadable = if self.headers.bits == 64 {
            self.exceptions.iter().filter(|e| e.unwind.is_none()).count()
        } else {
            0
        };
        let entries = self.exceptions.len();
        let unwind_unmapped = self
            .exceptions
            .iter()
            .filter(|e| e.unwind.is_none() && self.rva_to_offset(e.unwind_rva).is_none())
            .count();
        let unfinished = entries < wanted;
        ExceptionFacts {
            state: Presence::Present,
            reason: None,
            entries,
            unwind_unreadable,
            unfinished,
            stopped_at: if unfinished { Some(rva.saturating_add((entries as u32).saturating_mul(12))) } else { None },
            capped: claimed > 4096 && entries == 4096,
            unwind_unmapped,
        }
    }

    pub fn delay_import_facts(&self) -> DelayImportFacts {
        let (rva, size) = self.dir(13);
        if rva == 0 {
            return DelayImportFacts {
                state: Presence::Absent,
                reason: Some("the delay-load import data directory entry is zero".to_string()),
                dlls: Vec::new(),
            };
        }
        if self.delay_dlls.is_empty() {
            let reason = if size == 0 {
                format!("the delay-load directory entry at rva 0x{rva:x} has a size of zero")
            } else if self.rva_to_offset(rva).is_none() {
                format!("the delay-load directory at rva 0x{rva:x} does not map to file bytes")
            } else {
                format!("no delay-load descriptor could be read at rva 0x{rva:x}")
            };
            return DelayImportFacts { state: Presence::Unreadable, reason: Some(reason), dlls: Vec::new() };
        }
        DelayImportFacts { state: Presence::Present, reason: None, dlls: self.delay_import_stats() }
    }

    pub fn pdb_facts(&self) -> PdbFact {
        let debug = self.debug_facts();
        if debug.state != Presence::Present {
            return PdbFact { state: debug.state, reason: debug.reason, ..Default::default() };
        }
        let mut f = PdbFact::default();
        let Some(p) = &self.pdb else {
            let codeview = self.debug_entries.iter().find(|e| e.type_name == "CodeView");
            return match codeview {
                Some(e) => PdbFact {
                    state: Presence::Unreadable,
                    reason: Some(format!(
                        "a CodeView entry points at rva 0x{:x}, where no RSDS record could be read",
                        e.rva
                    )),
                    ..Default::default()
                },
                None => PdbFact {
                    state: Presence::Absent,
                    reason: Some("the debug directory carries no CodeView entry".to_string()),
                    ..Default::default()
                },
            };
        };
        f.state = Presence::Present;
        f.path = Some(p.path.clone());
        f.guid = Some(p.guid.clone());
        f.age = Some(p.age);
        let low = p.path.to_ascii_lowercase();
        let mut sig: Vec<String> = Vec::new();
        if low.contains("\\users\\") || low.contains("\\documents and settings\\") {
            sig.push("a user profile folder".to_string());
        }
        if low.contains("\\projects\\") || low.contains("\\repos\\") || low.contains("\\src\\") {
            sig.push("a project folder".to_string());
        }
        if low.contains("\\obj\\") || low.contains("\\debug\\") || low.contains("\\release\\") {
            sig.push("a build output folder".to_string());
        }
        if low.starts_with("/home/") || low.starts_with("/users/") {
            sig.push("a home folder".to_string());
        }
        if low.len() >= 3 && low.as_bytes()[1] == b':' && (low.as_bytes()[2] == b'\\' || low.as_bytes()[2] == b'/') {
            sig.push("a drive-letter path".to_string());
        }
        f.path_names_a_local_folder = sig.iter().any(|s| {
            s == "a user profile folder" || s == "a project folder" || s == "a home folder"
        });
        f.local_build_signals = sig;
        f
    }

    pub fn overlay_line(&self) -> String {
        match &self.overlay {
            None if self.certs.is_empty() => "no bytes after the last section".to_string(),
            None => "no bytes after the last section beyond the certificate table".to_string(),
            Some(o) => format!(
                "{} bytes after the last section, starting at file offset 0x{:x} (entropy {:.2} bits/byte)",
                o.size, o.offset, o.entropy
            ),
        }
    }

    pub fn import_stats(&self) -> Vec<DllImportStats> {
        import_stats(&self.imports, &[])
    }

    pub fn resource_facts(&self) -> Vec<ResourceFact> {
        let mut out = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for r in &self.resources {
            let kind = r.type_label.clone().unwrap_or_else(|| r.type_name.clone());
            let name = r.name_label.clone().unwrap_or_else(|| r.id.to_string());
            let mut flags: Vec<String> = Vec::new();
            let limit: u64 = match r.type_id {
                1 | 3 | 12 | 14 => 4 << 20,
                16 => 128 << 10,
                24 => 1 << 20,
                6 => 1 << 20,
                _ => 64 << 20,
            };
            if r.size as u64 > limit {
                flags.push("above the size mark for that resource type".to_string());
            }
            if r.size == 0 {
                flags.push("empty resource entry".to_string());
            }
            if r.lang_name.starts_with("lang 0x") {
                flags.push("language id with no name in the language table".to_string());
            }
            let key = format!("{kind}/{name}/{}", r.lang_name);
            if keys.contains(&key) {
                flags.push("appears more than once with the same identity".to_string());
            } else {
                keys.push(key);
            }
            out.push(ResourceFact { kind, name, language: r.lang_name.clone(), size: r.size, size_limit: limit, flags });
        }
        out
    }

    pub fn resource_summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.resources.is_empty() {
            return out;
        }
        let facts = self.resource_facts();
        let mut langs: Vec<String> = Vec::new();
        let mut types: std::collections::BTreeMap<String, (usize, u32)> = std::collections::BTreeMap::new();
        let mut odd_langs: Vec<String> = Vec::new();
        for f in &facts {
            if !langs.contains(&f.language) {
                langs.push(f.language.clone());
            }
            let e = types.entry(f.kind.clone()).or_insert((0, 0));
            e.0 += 1;
            if f.size > e.1 {
                e.1 = f.size;
            }
            for flag in &f.flags {
                match flag.as_str() {
                    "above the size mark for that resource type" => out.push(format!(
                        "{}/{} is {} bytes, above the {}-byte mark we treat as large for that resource type",
                        f.kind, f.name, f.size, f.size_limit
                    )),
                    "empty resource entry" => out.push(format!("{}/{}/{} is an empty resource entry", f.kind, f.name, f.language)),
                    "language id with no name in the language table" => {
                        if !odd_langs.contains(&f.language) {
                            odd_langs.push(f.language.clone());
                        }
                    }
                    "appears more than once with the same identity" => {
                        out.push(format!("{}/{}/{} appears more than once with the same identity", f.kind, f.name, f.language));
                    }
                    _ => {}
                }
            }
        }
        out.insert(
            0,
            format!(
                "{} resource entr{} in {} language{}: {}",
                facts.len(),
                if facts.len() == 1 { "y" } else { "ies" },
                langs.len(),
                if langs.len() == 1 { "" } else { "s" },
                langs.join(", ")
            ),
        );
        for (ty, (count, max)) in &types {
            out.push(format!("{ty}: {count} entr{}, largest {max} bytes", if *count == 1 { "y" } else { "ies" }));
        }
        if !odd_langs.is_empty() {
            out.push(format!(
                "language ids with no name in the language table: {} (either a custom locale or an edited file)",
                odd_langs.join(", ")
            ));
        }
        if !self.icon_groups.is_empty() {
            let images: usize = self.icon_groups.iter().map(|g| g.icons.len()).sum();
            let hashed = self.icon_groups.iter().flat_map(|g| g.icons.iter()).filter(|i| i.image_sha256.is_some()).count();
            out.push(format!(
                "{} icon group(s) covering {} image(s), {} of them matched to their image bytes",
                self.icon_groups.len(),
                images,
                hashed
            ));
        }
        out
    }

    pub fn rva_valid(&self, rva: u32) -> bool {
        rva_maps(&self.sections, self.bytes.len(), rva)
    }

    fn cstr(&self, rva: u32) -> Option<String> {
        let off = self.rva_to_offset(rva)?;
        let end = self.bytes[off..].iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&self.bytes[off..off + end]).to_string())
    }
    fn u16_at(&self, rva: u32) -> Option<u16> {
        let o = self.rva_to_offset(rva)?;
        Some(u16::from_le_bytes(self.bytes.get(o..o + 2)?.try_into().ok()?))
    }
    fn u32_at(&self, rva: u32) -> Option<u32> {
        let o = self.rva_to_offset(rva)?;
        Some(u32::from_le_bytes(self.bytes.get(o..o + 4)?.try_into().ok()?))
    }
    fn u64_at(&self, rva: u32) -> Option<u64> {
        let o = self.rva_to_offset(rva)?;
        Some(u64::from_le_bytes(self.bytes.get(o..o + 8)?.try_into().ok()?))
    }
    fn u32_off(&self, off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes.get(off..off + 4)?.try_into().ok()?))
    }
    fn u16_off(&self, off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes.get(off..off + 2)?.try_into().ok()?))
    }

    /// Own import-directory walk so we know the real IAT slot address of every import
    /// (needed to resolve `call [iat_slot]` in the disassembly).
    fn parse_imports(&self, dir: u32) -> Vec<Import> {
        let mut out = Vec::new();
        let is64 = self.headers.bits == 64;
        let step: u32 = if is64 { 8 } else { 4 };
        let mut d = dir;
        for _ in 0..1024 {
            let (Some(oft), Some(name), Some(ft)) = (self.u32_at(d), self.u32_at(d + 12), self.u32_at(d + 16)) else { break };
            if name == 0 && ft == 0 {
                break;
            }
            let dll = self.cstr(name).unwrap_or_default();
            self.parse_thunk_list(&dll, lookup_or(oft, ft), ft, step, is64, &mut out);
            d += 20;
        }
        out
    }

    fn parse_thunk_list(&self, dll: &str, lookup: u32, ft: u32, step: u32, is64: bool, out: &mut Vec<Import>) {
        for idx in 0..65536u32 {
            let ent = if is64 { self.u64_at(lookup + idx * step) } else { self.u32_at(lookup + idx * step).map(|v| v as u64) };
            let Some(ent) = ent else { break };
            if ent == 0 {
                break;
            }
            let iat = (ft + idx * step) as u64;
            let by_ord = ent >> (if is64 { 63 } else { 31 }) & 1 == 1;
            if by_ord {
                let o = (ent & 0xffff) as u16;
                out.push(Import { dll: dll.to_string(), name: format!("ordinal#{o}"), ordinal: o, iat_rva: iat });
            } else {
                let hn = (ent & 0x7fff_ffff) as u32;
                if self.rva_to_offset(hn).is_none() {
                    break;
                }
                let ord = self.rva_to_offset(hn).and_then(|o| self.bytes.get(o..o + 2)).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
                let n = self.cstr(hn + 2).unwrap_or_default();
                out.push(Import { dll: dll.to_string(), name: n, ordinal: ord, iat_rva: iat });
            }
        }
    }

    /// Delay-load import directory (ImgDelayDescr entries, 32 bytes each).
    /// Returns the flattened function list plus one record per descriptor (#5).
    fn parse_delay_imports(&self, dir: u32) -> (Vec<Import>, Vec<DelayDll>) {
        let mut out = Vec::new();
        let mut dlls = Vec::new();
        let is64 = self.headers.bits == 64;
        let step: u32 = if is64 { 8 } else { 4 };
        let mut d = dir;
        for _ in 0..256 {
            let (Some(attrs), Some(name), Some(iat), Some(int)) = (
                self.u32_at(d),
                self.u32_at(d + 4),
                self.u32_at(d + 12),
                self.u32_at(d + 16),
            ) else { break };
            if name == 0 && iat == 0 && int == 0 {
                break;
            }
            let bound = self.u32_at(d + 20).unwrap_or(0);
            let unload = self.u32_at(d + 24).unwrap_or(0);
            let tds = self.u32_at(d + 28).unwrap_or(0);
            // grAttrs bit 0 set => addresses are RVAs (modern); unset => VAs (old)
            let to_rva = |v: u32| -> u32 {
                if attrs & 1 != 0 { v } else { v.wrapping_sub(self.headers.image_base as u32) }
            };
            let name_rva = to_rva(name);
            let dll = self.cstr(name_rva).unwrap_or_default();
            let int_rva = to_rva(int);
            let iat_rva = to_rva(iat);
            let lookup = if int_rva != 0 { int_rva } else { iat_rva };
            let before = out.len();
            self.parse_thunk_list(&dll, lookup, iat_rva, step, is64, &mut out);
            dlls.push(DelayDll {
                dll,
                attributes: attrs,
                int_rva,
                iat_rva,
                bound_iat_rva: to_rva(bound),
                unload_iat_rva: to_rva(unload),
                time_date_stamp: tds,
                functions: (out.len() - before) as u32,
            });
            d += 32;
        }
        (out, dlls)
    }

    /// IAT vs ILT per import descriptor (#10). Walks both tables in parallel;
    /// any thunk whose values disagree means the on-disk IAT was rewritten
    /// (bound import, or manual patching). A non-zero time_date_stamp is the
    /// classic bound-import marker.
    fn parse_import_bindings(&self, dir: u32) -> Vec<ImportBinding> {
        let mut out = Vec::new();
        let is64 = self.headers.bits == 64;
        let step: u32 = if is64 { 8 } else { 4 };
        let mut d = dir;
        for _ in 0..256 {
            let (Some(oft), Some(tds), Some(name), Some(ft)) = (
                self.u32_at(d),
                self.u32_at(d + 4),
                self.u32_at(d + 12),
                self.u32_at(d + 16),
            ) else { break };
            if oft == 0 && name == 0 && ft == 0 {
                break;
            }
            let dll = self.cstr(name).unwrap_or_default();
            let lookup = if oft != 0 { oft } else { ft };
            let mut entries = 0u32;
            let mut differing = 0u32;
            if oft != 0 && oft != ft {
                for i in 0..4096u32 {
                    let a = if is64 { self.u64_at(lookup + i * step) } else { self.u32_at(lookup + i * step).map(|v| v as u64) };
                    let b = if is64 { self.u64_at(ft + i * step) } else { self.u32_at(ft + i * step).map(|v| v as u64) };
                    let (Some(a), Some(b)) = (a, b) else { break };
                    if a == 0 && b == 0 {
                        break;
                    }
                    entries += 1;
                    if a != b {
                        differing += 1;
                    }
                }
            }
            out.push(ImportBinding {
                dll,
                ilt_rva: oft,
                iat_rva: ft,
                time_date_stamp: tds,
                entries,
                differing,
            });
            d += 20;
        }
        out
    }

    /// Resource directory tree walk (depth: type -> name/id -> language).
    fn parse_resources(&mut self, dir: u32) {
        let mut out = Vec::new();
        self.walk_resource(dir, dir, 0, None, 0, None, &mut out, 0);
        self.resources = out;
        // version info + manifest from leaf resources
        let ver = self.resources.iter().find(|r| r.type_id == 16).cloned();
        if let Some(v) = ver {
            if let Some(data) = self.bytes_at_rva(v.rva).map(|b| &b[..(v.size as usize).min(b.len())]) {
                self.version_info = parse_version_info(data);
            }
        }
        self.version_infos = self.collect_version_infos();
        self.string_ids = self.parse_string_tables();
        self.string_tables = self.string_ids.iter().map(|(_, s)| s.clone()).collect();
        self.icon_groups = self.parse_icon_groups();
        let man = self.resources.iter().find(|r| r.type_id == 24).cloned();
        if let Some(m) = man {
            if let Some(off) = self.rva_to_offset(m.rva) {
                let end = (off + m.size as usize).min(self.bytes.len());
                let text = String::from_utf8_lossy(&self.bytes[off..end]).trim_matches(char::from(0)).to_string();
                if !text.trim().is_empty() {
                    self.manifest_info = Some(parse_manifest(&text));
                    self.manifest = Some(text);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn res_name(&self, base: u32, field: u32) -> Option<String> {
        if field & 0x8000_0000 == 0 {
            return None;
        }
        let off = base.checked_add(field & 0x7fff_ffff)?;
        let len = self.u16_at(off)? as usize;
        let bytes = self.bytes_at_rva(off.checked_add(2)?)?;
        let n = (len / 2).min(bytes.len() / 2).min(128);
        let mut s = String::new();
        for i in 0..n {
            let c = u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
            if c == 0 {
                break;
            }
            s.push(char::from_u32(c as u32).unwrap_or('?'));
        }
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn walk_resource(
        &self,
        base: u32,
        dir: u32,
        type_id: u32,
        type_label: Option<&str>,
        id: u32,
        name_label: Option<&str>,
        out: &mut Vec<Resource>,
        depth: u32,
    ) {
        if depth > 4 || out.len() > 4096 {
            return;
        }
        let (Some(named), Some(ided)) = (self.u16_at(dir + 12), self.u16_at(dir + 14)) else { return };
        let total = (named as u32 + ided as u32).min(1024);
        for i in 0..total {
            let e = dir + 16 + i * 8;
            let (Some(name), Some(off)) = (self.u32_at(e), self.u32_at(e + 4)) else { break };
            let label = self.res_name(base, name);
            let this_id = name & 0x7fff;
            let (t, tl, nid, nl, l) = match depth {
                0 => (this_id, label.as_deref(), 0, None, 0),
                1 => (type_id, type_label, this_id, label.as_deref(), 0),
                _ => (type_id, type_label, id, name_label, this_id),
            };
            if off & 0x8000_0000 != 0 {
                self.walk_resource(base, base + (off & 0x7fff_ffff), t, tl, nid, nl, out, depth + 1);
            } else {
                let de = base + off;
                if let (Some(rva), Some(size)) = (self.u32_at(de), self.u32_at(de + 4)) {
                    out.push(Resource {
                        type_id: t,
                        type_name: resource_type_name(t),
                        id: nid,
                        lang: l,
                        rva,
                        size,
                        type_label: tl.map(|s| s.to_string()),
                        name_label: nl.map(|s| s.to_string()),
                        lang_name: lang_name(l),
                    });
                }
            }
        }
    }

    /// TLS directory: array of callback VAs, runs before the entry point.
    fn parse_tls(&self, dir: u32) -> Option<TlsInfo> {
        let is64 = self.headers.bits == 64;
        let base = self.headers.image_base;
        let (start_raw, end_raw, index_addr, cb_va, zero_fill, characteristics) = if is64 {
            (
                self.u64_at(dir)?,
                self.u64_at(dir + 8)?,
                self.u64_at(dir + 16)?,
                self.u64_at(dir + 24)?,
                self.u32_at(dir + 32).unwrap_or(0),
                self.u32_at(dir + 36).unwrap_or(0),
            )
        } else {
            (
                self.u32_at(dir)? as u64,
                self.u32_at(dir + 4)? as u64,
                self.u32_at(dir + 8)? as u64,
                self.u32_at(dir + 12)? as u64,
                self.u32_at(dir + 16).unwrap_or(0),
                self.u32_at(dir + 20).unwrap_or(0),
            )
        };
        let index = if index_addr >= base {
            self.u32_at((index_addr - base) as u32)
        } else {
            None
        };
        let mut info = TlsInfo {
            callbacks: Vec::new(),
            callbacks_rva: Vec::new(),
            callbacks_va: cb_va,
            callbacks_capped: false,
            start_raw,
            end_raw,
            index_addr,
            index,
            size_of_zero_fill: zero_fill,
            characteristics,
        };
        if cb_va == 0 || cb_va < base {
            return Some(info);
        }
        let cb_rva = (cb_va - base) as u32;
        for i in 0..64u32 {
            let va = if is64 { self.u64_at(cb_rva + i * 8) } else { self.u32_at(cb_rva + i * 4).map(|v| v as u64) };
            match va {
                Some(0) | None => break,
                Some(v) => {
                    info.callbacks.push(v);
                    if v >= base {
                        info.callbacks_rva.push((v - base) as u32);
                    }
                }
            }
        }
        info.callbacks_capped = info.callbacks.len() == 64;
        Some(info)
    }

    /// Base relocation table summary.
    fn parse_relocs(&self, dir: u32) -> RelocInfo {
        let stripped = self.headers.characteristics.iter().any(|c| c == "RELOCS_STRIPPED");
        let mut blocks = 0u32;
        let mut entries = 0u32;
        let mut counts: std::collections::BTreeMap<u16, u32> = std::collections::BTreeMap::new();
        let mut detail: Vec<RelocBlock> = Vec::new();
        let mut end_rva = dir;
        let mut stop: Option<String> = None;
        let mut outside = 0u32;
        let image_end = self.headers.size_of_image;
        let mut rva = dir;
        while rva != 0 && blocks < 100_000 {
            let (Some(page_va), Some(size)) =
                (self.u32_at(rva), self.u32_at(rva.saturating_add(4)))
            else {
                stop = Some(format!("the block header at rva 0x{rva:x} could not be read"));
                break;
            };
            if size == 0 {
                break;
            }
            if size < 8 || size > 0x100000 {
                stop = Some(format!(
                    "the block at rva 0x{rva:x} declares {size} bytes, which is not a block size this walk accepts"
                ));
                break;
            }
            let n = (size - 8) / 2;
            let mut blk_entries = 0u32;
            let mut sample: Vec<u32> = Vec::new();
            for i in 0..n {
                if let Some(e) = self.u16_at(rva.saturating_add(8).saturating_add(i * 2)) {
                    let ty = (e >> 12) & 0xf;
                    if ty != 0 {
                        let target = page_va.saturating_add((e & 0x0fff) as u32);
                        *counts.entry(ty).or_default() += 1;
                        entries += 1;
                        blk_entries += 1;
                        if target >= image_end {
                            outside += 1;
                        }
                        if sample.len() < 6 {
                            sample.push(target);
                        }
                    }
                }
            }
            if detail.len() < 512 {
                detail.push(RelocBlock { page_rva: page_va, entries: blk_entries, sample_rvas: sample });
            }
            blocks += 1;
            end_rva = rva.saturating_add(size);
            rva = end_rva;
        }
        if blocks >= 100_000 && stop.is_none() {
            stop = Some("the 100000-block cap was reached".to_string());
        }
        let name = |t: u16| match t {
            1 => "HIGH".to_string(),
            2 => "LOW".to_string(),
            3 => "HIGHLOW (32-bit)".to_string(),
            4 => "HIGHADJ".to_string(),
            9 => "ARM_MOV32".to_string(),
            10 => "DIR64 (64-bit)".to_string(),
            o => format!("type_{o}"),
        };
        RelocInfo {
            blocks,
            entries,
            by_type: counts.into_iter().map(|(t, c)| (name(t), c)).collect(),
            relocs_stripped: stripped,
            block_detail: detail,
            end_rva,
            stop,
            targets_outside_image: outside,
        }
    }

    /// Certificate table (Authenticode). Offsets here are FILE offsets, not RVAs.
    /// This only lists certificates; it does NOT verify the signature.
    fn parse_certs(&self, off: u32, size: u32) -> Vec<CertInfo> {
        let mut out = Vec::new();
        let mut o = off as usize;
        let end = ((off + size) as usize).min(self.bytes.len());
        while o + 8 <= end && out.len() < 64 {
            let Some(len) = self.u32_off(o) else { break };
            if len < 8 || o + len as usize > self.bytes.len() {
                break;
            }
            let rev = self.u16_off(o + 4).unwrap_or(0);
            let ty = self.u16_off(o + 6).unwrap_or(0);
            let blob_end = (o + len as usize).min(self.bytes.len());
            let blob = if o + 8 <= blob_end { &self.bytes[o + 8..blob_end] } else { &[][..] };
            out.push(CertInfo {
                file_offset: o as u32,
                length: len,
                revision: match rev {
                    0x100 => "1.0".into(),
                    0x200 => "2.0".into(),
                    o => format!("0x{o:x}"),
                },
                cert_type: match ty {
                    0x0001 => "X.509".into(),
                    0x0002 => "PKCS#7 signed data (Authenticode)".into(),
                    0x0003 => "reserved".into(),
                    0x0004 => "terminal server stack".into(),
                    0x0005 => "attribute certificate v2".into(),
                    o => format!("0x{o:x}"),
                },
                cns: der_cn_strings(blob),
            });
            o += (len as usize + 7) & !7; // entries are 8-byte aligned
        }
        out
    }

    /// Bytes after the last section's raw data (cert table excluded): the overlay.
    fn find_overlay(&self) -> Option<Overlay> {
        let mut end = 0usize;
        for s in &self.sections {
            if s.raw_size > 0 {
                end = end.max(s.raw_offset as usize + s.raw_size as usize);
            }
        }
        // the certificate table (if any) sits at the very end, outside sections
        let file_end = if let Some(c) = self.certs.last() {
            (c.file_offset as usize).min(self.bytes.len())
        } else {
            self.bytes.len()
        };
        if file_end > end {
            let data = &self.bytes[end..file_end];
            // ignore pure zero padding
            if data.iter().any(|&b| b != 0) {
                return Some(Overlay {
                    offset: end,
                    size: data.len(),
                    entropy: shannon_entropy(data),
                    embedded: scan_embedded_magic(data, end),
                });
            }
        }
        None
    }

    /// Rich header: "DanS" .. entries .. "Rich" checksum, entries XORed with checksum.
    fn parse_load_config(&self, rva: u32) -> Option<LoadConfig> {
        if rva == 0 {
            return None;
        }
        let size = self.u32_at(rva)?;
        let ptr = |off: u32| -> Option<u64> {
            if self.headers.bits == 64 {
                self.u64_at(rva.checked_add(off)?)
            } else {
                self.u32_at(rva.checked_add(off)?).map(|v| v as u64)
            }
        };
        // field offsets differ between x86 (4-byte ptrs) and x64 (8-byte ptrs)
        let (sec_ck, seh_tbl, seh_cnt, cf_check, cf_dispatch, cf_tbl, cf_cnt, guard_fl) = if self.headers.bits == 64 {
            (88u32, 96u32, 104u32, 112u32, 120u32, 128u32, 136u32, 144u32)
        } else {
            (60u32, 64u32, 68u32, 72u32, 76u32, 80u32, 84u32, 88u32)
        };
        let nz = |v: Option<u64>| v.filter(|&x| x != 0);
        let gf = self.u32_at(rva.checked_add(guard_fl)?).unwrap_or(0);
        let mut flags = Vec::new();
        for (bit, name) in [
            (0x100u32, "CF_INSTRUMENTED"),
            (0x200, "CF_EXPORT_SUPPRESSION"),
            (0x400, "CF_FUNCTION_TABLE_PRESENT"),
            (0x2000, "CF_LONGJUMP_TABLE_PRESENT"),
            (0x20000, "RF_INSTRUMENTED"),
            (0x40000, "RF_ENABLE"),
            (0x80000, "RF_STRICT"),
            (0x100000, "RETPOLINE_PRESENT"),
            (0x400000, "EH_CONTINUATION_TABLE_PRESENT"),
            (0x800000, "XFG_ENABLED"),
        ] {
            if gf & bit != 0 {
                flags.push(name.to_string());
            }
        }
        Some(LoadConfig {
            size,
            security_cookie: nz(ptr(sec_ck)),
            se_handler_table: nz(ptr(seh_tbl)),
            se_handler_count: nz(ptr(seh_cnt)).unwrap_or(0),
            guard_cf_check: nz(ptr(cf_check)),
            guard_cf_dispatch: nz(ptr(cf_dispatch)),
            guard_cf_function_table: nz(ptr(cf_tbl)),
            guard_cf_function_count: nz(ptr(cf_cnt)).unwrap_or(0),
            guard_flags: flags,
        })
    }

    fn parse_exceptions(&self, rva: u32, size: u32) -> Vec<RuntimeFunction> {
        let mut out = Vec::new();
        if rva == 0 {
            return out;
        }
        let n = (size / 12).min(65_536);
        for i in 0..n {
            let e = rva + i * 12;
            let (Some(b), Some(en), Some(u)) = (self.u32_at(e), self.u32_at(e + 4), self.u32_at(e + 8)) else { break };
            let unwind = if self.headers.bits == 64 { self.unwind_info(u) } else { None };
            out.push(RuntimeFunction { begin_rva: b, end_rva: en, unwind_rva: u, unwind });
        }
        out
    }

    fn unwind_info(&self, rva: u32) -> Option<UnwindInfo> {
        let off = self.rva_to_offset(rva)?;
        let b = self.bytes.get(off..off + 4)?;
        let version = b[0] & 7;
        let fl = b[0] >> 3;
        let mut flags = Vec::new();
        if fl & 1 != 0 {
            flags.push("EXCEPTION_HANDLER".to_string());
        }
        if fl & 2 != 0 {
            flags.push("TERMINATOR".to_string());
        }
        if fl & 4 != 0 {
            flags.push("CHAININFO".to_string());
        }
        let reg = b[3] & 0xf;
        let frame_register = match reg {
            0 => None,
            1 => Some("rcx".to_string()),
            2 => Some("rdx".to_string()),
            3 => Some("rbx".to_string()),
            4 => Some("rsp".to_string()),
            5 => Some("rbp".to_string()),
            6 => Some("rsi".to_string()),
            7 => Some("rdi".to_string()),
            8 => Some("r8".to_string()),
            9 => Some("r9".to_string()),
            10 => Some("r10".to_string()),
            11 => Some("r11".to_string()),
            12 => Some("r12".to_string()),
            13 => Some("r13".to_string()),
            14 => Some("r14".to_string()),
            _ => Some("r15".to_string()),
        };
        let code_slots = b[2];
        let handler_rva = if fl & 1 != 0 {
            let at = off + 4 + (code_slots as usize) * 2;
            let at = if code_slots % 2 == 1 { at + 2 } else { at };
            self.u32_off(at)
        } else {
            None
        };
        Some(UnwindInfo {
            version,
            flags,
            prolog_size: b[1],
            code_slots,
            frame_register,
            frame_offset: b[3] >> 4,
            handler_rva,
        })
    }

    fn parse_debug_entries(&self, rva: u32, size: u32) -> Vec<DebugEntry> {
        let mut out = Vec::new();
        if rva == 0 {
            return out;
        }
        let n = size / 28;
        for i in 0..n {
            let e = rva + i * 28;
            let (Some(ts), Some(ty), Some(sz), Some(ad)) = (
                self.u32_at(e + 4),
                self.u32_at(e + 12),
                self.u32_at(e + 16),
                self.u32_at(e + 20),
            ) else { break };
            let type_name = match ty {
                0 => "unknown",
                1 => "COFF",
                2 => "CodeView",
                3 => "FPO",
                4 => "misc",
                5 => "exception",
                6 => "fixup",
                9 => "Borland",
                10 => "repro",
                11 => "embedded portable PDB",
                12 => "PGO",
                13 => "ILTCG",
                14 => "MPX",
                16 => "PDB hash (reproducible)",
                17 => "extended DLL characteristics",
                _ => "?",
            }
            .to_string();
            let pdb = if ty == 2 && ad as usize + 24 <= self.bytes.len() && &self.bytes[ad as usize..ad as usize + 4] == b"RSDS" {
                let mut sig = [0u8; 16];
                sig.copy_from_slice(&self.bytes[ad as usize + 4..ad as usize + 20]);
                let age = u32::from_le_bytes([
                    self.bytes[ad as usize + 20],
                    self.bytes[ad as usize + 21],
                    self.bytes[ad as usize + 22],
                    self.bytes[ad as usize + 23],
                ]);
                let tail = &self.bytes[ad as usize + 24..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len()).min(260);
                Some(format!(
                    "{} age {} guid {}",
                    String::from_utf8_lossy(&tail[..end]),
                    age,
                    guid_string(&sig)
                ))
            } else {
                None
            };
            out.push(DebugEntry { type_name, timestamp: utc_string(ts), size: sz, rva: ad, raw_offset: ad, pdb });
        }
        out
    }

    fn parse_clr(&self, rva: u32) -> Option<ClrHeader> {
        if rva == 0 {
            return None;
        }
        let major = self.u16_at(rva + 4)?;
        let minor = self.u16_at(rva + 6)?;
        let metadata_rva = self.u32_at(rva + 8)?;
        let metadata_size = self.u32_at(rva + 12)?;
        let flags = self.u32_at(rva + 16)?;
        let entry_point = self.u32_at(rva + 20)?;
        Some(ClrHeader { runtime_version: format!("{major}.{minor}"), metadata_rva, metadata_size, flags, entry_point })
    }

    fn parse_rich(&self) -> RichParsed {
        let pe_off = self.u32_off(0x3c).unwrap_or(0) as usize;
        let limit = pe_off.min(self.bytes.len());
        let mut rich_at = None;
        let mut i = 0x80.min(limit);
        while i + 8 <= limit {
            if &self.bytes[i..i + 4] == b"Rich" {
                rich_at = Some(i);
                break;
            }
            i += 4;
        }
        let Some(r) = rich_at else { return RichParsed::default() };
        let Some(key) = self.u32_off(r + 4) else { return RichParsed::default() };
        let mut j = r;
        let mut placed: Vec<(usize, RichEntry)> = Vec::new();
        let mut dans = None;
        while j >= 8 {
            j -= 8;
            let a = self.u32_off(j).unwrap_or(0) ^ key;
            let b = self.u32_off(j + 4).unwrap_or(0) ^ key;
            if a == 0x536e_6144 {
                dans = Some(j);
                break; // "DanS"
            }
            let prod = (a >> 16) as u16;
            let build = (a & 0xffff) as u16;
            placed.push((j, RichEntry { product_id: prod, build, count: b, tool: rich_tool_name(prod) }));
            if placed.len() > 64 {
                break;
            }
        }
        // the three dwords after "DanS" are padding, not an entry: one of them
        // pairs with the last padding dword and would read as a zero entry
        if let Some(d) = dans {
            placed.retain(|(pos, _)| *pos >= d + 16);
        }
        let mut out: Vec<RichEntry> = placed.into_iter().map(|(_, e)| e).collect();
        out.reverse();
        RichParsed { entries: out, key: Some(key), dans }
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let size = s.raw_size.max(s.virtual_size.min(s.raw_size));
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(size) {
                let off = (rva - s.virtual_address) as usize + s.raw_offset as usize;
                return if off < self.bytes.len() { Some(off) } else { None };
            }
        }
        // headers are mapped 1:1 below the first section
        let first = self.sections.iter().map(|s| s.virtual_address).min()?;
        if rva < first && (rva as usize) < self.bytes.len() {
            return Some(rva as usize);
        }
        None
    }
    pub fn section_of_rva(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|s| {
            rva >= s.virtual_address
                && rva < s.virtual_address.saturating_add(s.virtual_size.max(s.raw_size))
        })
    }
    /// Bytes from `rva` to the end of its section's raw data.
    pub fn bytes_at_rva(&self, rva: u32) -> Option<&[u8]> {
        let s = self.section_of_rva(rva)?;
        let off = self.rva_to_offset(rva)?;
        let end = (s.raw_offset as usize + s.raw_size as usize).min(self.bytes.len());
        if off < end { Some(&self.bytes[off..end]) } else { None }
    }
}

fn lookup_or(oft: u32, ft: u32) -> u32 {
    if oft != 0 { oft } else { ft }
}

/// Parse VS_VERSION_INFO: fixed file info + StringFileInfo key/value pairs.
fn parse_version_info(data: &[u8]) -> Option<VersionInfo> {
    let mut vi = VersionInfo::default();
    let mut pairs = Vec::new();
    walk_version_block(data, 0, data.len(), &mut pairs, 0);
    for (k, v) in pairs {
        if k == "FileVersion" && vi.file_version.is_none() {
            vi.file_version = Some(v.clone());
        }
        if k == "ProductVersion" && vi.product_version.is_none() {
            vi.product_version = Some(v.clone());
        }
        vi.strings.push((k, v));
    }
    // VS_FIXEDFILEINFO signature 0xFEEF04BD near the start
    for off in (0..data.len().saturating_sub(51)).step_by(4) {
        if u32::from_le_bytes(data[off..off + 4].try_into().ok()?) == 0xFEEF_04BD {
            let rd = |o: usize| u32::from_le_bytes(data[off + o..off + o + 4].try_into().unwrap());
            let fms = rd(8);
            let fls = rd(12);
            let pms = rd(16);
            let pls = rd(20);
            let flags = rd(28);
            let os = rd(32);
            let ftype = rd(36);
            let ffv = format!("{}.{}.{}.{}", fms >> 16, fms & 0xffff, fls >> 16, fls & 0xffff);
            let fpv = format!("{}.{}.{}.{}", pms >> 16, pms & 0xffff, pls >> 16, pls & 0xffff);
            vi.fixed_file_version = Some(ffv.clone());
            vi.fixed_product_version = Some(fpv);
            if vi.file_version.is_none() {
                vi.file_version = Some(ffv);
            }
            for (bit, name) in [
                (0x01, "DEBUG"),
                (0x02, "INFOINFERRED"),
                (0x04, "PATCHED"),
                (0x08, "PRIVATEBUILD"),
                (0x10, "PRERELEASE"),
                (0x20, "SPECIALBUILD"),
            ] {
                if flags & bit != 0 {
                    vi.file_flags.push(name.to_string());
                }
            }
            vi.file_os = match os {
                0x0001_0000 => "DOS",
                0x0001_0001 => "OS/2 16-bit",
                0x0001_0002 => "OS/2 32-bit",
                0x0001_0003 => "NT",
                0x0002_0000 => "Windows 16-bit",
                0x0002_0001 => "Presentation Manager 16-bit",
                0x0002_0002 => "Presentation Manager 32-bit",
                0x0002_0003 => "Windows 32-bit",
                0x0004_0004 => "Windows NT 32-bit",
                0x0004_0000 => "VOS",
                0x0000_0000 => "VOS (base)",
                _ => "unknown",
            }
            .to_string();
            vi.file_type = match ftype {
                0 => "unknown",
                1 => "application",
                2 => "DLL",
                3 => "device driver",
                4 => "font",
                5 => "VxD",
                7 => "static library",
                _ => "other",
            }
            .to_string();
            break;
        }
    }
    if vi.strings.is_empty() && vi.file_version.is_none() && vi.fixed_file_version.is_none() {
        None
    } else {
        Some(vi)
    }
}

/// Find `attr="value"` after the first occurrence of `needle`.
fn manifest_attr(xml: &str, needle: &str, attr: &str) -> Option<String> {
    let start = xml.find(needle)?;
    let rest = &xml[start..start.saturating_add(2048).min(xml.len())];
    let pat = format!("{attr}=\"");
    let a = rest.find(&pat)? + pat.len();
    let end = rest[a..].find('"')?;
    Some(rest[a..a + end].to_string())
}

/// Element text of the first `<name ...>value</name>` (attributes tolerated).
fn manifest_elem(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let s0 = xml.find(&open)? + open.len();
    let gt = xml[s0..].find('>')? + s0 + 1;
    let e = xml[gt..].find(&close)? + gt;
    let v = xml[gt..e].trim().to_string();
    if v.is_empty() { None } else { Some(v) }
}

/// Interpret the well-known fields of an application manifest by string scan
/// (no XML parser; manifests are small and these fields are stable).
pub fn parse_manifest(xml: &str) -> ManifestInfo {
    let mut mi = ManifestInfo {
        requested_level: manifest_attr(xml, "requestedExecutionLevel", "level"),
        ui_access: manifest_attr(xml, "requestedExecutionLevel", "uiAccess"),
        auto_elevate: manifest_attr(xml, "autoElevate", "value")
            .or_else(|| manifest_elem(xml, "autoElevate")),
        dpi_aware: manifest_elem(xml, "dpiAware")
            .or_else(|| manifest_elem(xml, "dpiAwareness")),
        supported_os: Vec::new(),
        common_controls: xml.contains("Microsoft.Windows.Common-Controls"),
    };
    // every supportedOS Id="{guid}"
    let mut rest = xml;
    while let Some(i) = rest.find("supportedOS") {
        rest = &rest[i + "supportedOS".len()..];
        if let Some(id) = manifest_attr(rest, "", "Id") {
            let name = match id.to_lowercase().as_str() {
                "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" => "Windows 10 / 11".to_string(),
                "{1f676c76-80e1-4239-95bb-83d0f6d0da78}" => "Windows 8.1".to_string(),
                "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}" => "Windows 8".to_string(),
                "{e2011457-1546-43c5-a5fe-008deee3d3f0}" => "Windows 7".to_string(),
                "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}" => "Windows Vista".to_string(),
                other => format!("guid {other}"),
            };
            if !mi.supported_os.contains(&name) {
                mi.supported_os.push(name);
            }
        } else {
            break;
        }
    }
    mi
}

fn read_utf16z(d: &[u8], mut o: usize) -> (String, usize) {
    let mut s = String::new();
    while o + 2 <= d.len() {
        let c = u16::from_le_bytes([d[o], d[o + 1]]);
        o += 2;
        if c == 0 {
            break;
        }
        s.push(char::from_u32(c as u32).unwrap_or('?'));
        if s.len() > 512 {
            break;
        }
    }
    (s, o)
}

fn walk_version_block(d: &[u8], off: usize, end: usize, out: &mut Vec<(String, String)>, depth: u32) {
    if depth > 6 || off + 6 > d.len() || out.len() > 256 {
        return;
    }
    let len = u16::from_le_bytes([d[off], d[off + 1]]) as usize;
    let vlen = u16::from_le_bytes([d[off + 2], d[off + 3]]) as usize;
    let ty = u16::from_le_bytes([d[off + 4], d[off + 5]]);
    if len < 6 || off + len > d.len() + 3 {
        return;
    }
    let block_end = (off + len).min(end).min(d.len());
    let (key, mut o) = read_utf16z(d, off + 6);
    o = (o + 3) & !3; // align to 4 within the resource
    if vlen > 0 && ty == 1 && !key.is_empty() {
        // String value
        let mut v = String::new();
        let mut p = o;
        for _ in 0..vlen {
            if p + 2 > d.len() {
                break;
            }
            let c = u16::from_le_bytes([d[p], d[p + 1]]);
            p += 2;
            if c == 0 {
                break;
            }
            v.push(char::from_u32(c as u32).unwrap_or('?'));
        }
        if !v.is_empty() {
            out.push((key, v));
        }
    }
    // children live after the value, 4-aligned
    let mut c = (o + if ty == 1 { vlen * 2 } else { vlen }).min(d.len());
    c = (c + 3) & !3;
    while c + 6 <= block_end {
        let sub_len = u16::from_le_bytes([d[c], d[c + 1]]) as usize;
        if sub_len < 6 || c + sub_len > d.len() + 3 {
            break;
        }
        walk_version_block(d, c, block_end, out, depth + 1);
        c += (sub_len + 3) & !3;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[0u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }
    #[test]
    fn utc() {
        assert_eq!(utc_string(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc_string(1_000_000_000), "2001-09-09 01:46:40 UTC");
    }
    #[test]
    fn manifest_fields() {
        let xml = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"></requestedExecutionLevel>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
    </application>
  </compatibility>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"/>
    </dependentAssembly>
  </dependency>
</assembly>"#;
        let mi = parse_manifest(xml);
        assert_eq!(mi.requested_level.as_deref(), Some("requireAdministrator"));
        assert_eq!(mi.ui_access.as_deref(), Some("false"));
        assert_eq!(mi.dpi_aware.as_deref(), Some("true/pm"));
        assert_eq!(mi.supported_os, vec!["Windows 10 / 11".to_string(), "Windows 7".to_string()]);
        assert!(mi.common_controls);
    }
    #[test]
    fn version_fixed_fields() {
        // bare VS_FIXEDFILEINFO (no string table): signature + versions + flags
        let mut d = vec![0u8; 56];
        d[0..4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
        d[8..12].copy_from_slice(&0x0002_0000u32.to_le_bytes()); // file version MS -> 2.0
        d[12..16].copy_from_slice(&0x0004_0003u32.to_le_bytes()); // file version LS -> 4.3
        d[16..20].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // product version MS -> 1.0
        d[20..24].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // product version LS -> 0.1
        d[28..32].copy_from_slice(&0x11u32.to_le_bytes()); // DEBUG | PRERELEASE
        d[32..36].copy_from_slice(&0x0004_0004u32.to_le_bytes()); // VOS_NT_WINDOWS32
        d[36..40].copy_from_slice(&2u32.to_le_bytes()); // VFT_DLL
        let vi = parse_version_info(&d).expect("fixed-only version info must parse");
        assert_eq!(vi.fixed_file_version.as_deref(), Some("2.0.4.3"));
        assert_eq!(vi.fixed_product_version.as_deref(), Some("1.0.0.1"));
        assert_eq!(vi.file_version.as_deref(), Some("2.0.4.3"), "string version falls back to fixed");
        assert_eq!(vi.file_flags, vec!["DEBUG".to_string(), "PRERELEASE".to_string()]);
        assert_eq!(vi.file_os, "Windows NT 32-bit");
        assert_eq!(vi.file_type, "DLL");
    }
}

#[cfg(test)]
mod export_table_tests {
    use super::*;

    fn sec() -> Vec<Section> {
        vec![Section {
            name: ".edata".into(),
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            raw_offset: 0x200,
            raw_size: 0x800,
            characteristics: 0,
            flags: String::new(),
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: false,
        }]
    }

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    /// A directory with one real function and one forwarder: the forwarder must
    /// come back with its target string, not be dropped.
    fn build() -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        let d = 0x200usize;
        put32(&mut b, d + 0x14, 2);
        put32(&mut b, d + 0x18, 2);
        put32(&mut b, d + 0x1c, 0x1100);
        put32(&mut b, d + 0x20, 0x1120);
        put32(&mut b, d + 0x24, 0x1140);
        put32(&mut b, d + 0x100, 0x1500);
        put32(&mut b, d + 0x104, 0x1180);
        put32(&mut b, d + 0x120, 0x1160);
        put32(&mut b, d + 0x124, 0x1170);
        put16(&mut b, d + 0x140, 0);
        put16(&mut b, d + 0x142, 1);
        b[d + 0x160..d + 0x165].copy_from_slice(b"Real\0");
        b[d + 0x170..d + 0x174].copy_from_slice(b"Fwd\0");
        b[d + 0x180..d + 0x18f].copy_from_slice(b"KERNEL32.Sleep\0");
        b
    }

    #[test]
    fn keeps_forwarded_exports_with_their_target() {
        let b = build();
        let out = export_table_entries(&b, &sec(), 0x1000, 0x200);
        assert_eq!(out.len(), 2, "both names should survive: {out:?}");
        assert_eq!(out[0].name.as_deref(), Some("Real"));
        assert_eq!(out[0].rva, 0x1500);
        assert_eq!(out[0].forwarded_to, None);
        assert_eq!(out[1].name.as_deref(), Some("Fwd"));
        assert_eq!(out[1].forwarded_to.as_deref(), Some("KERNEL32.Sleep"));
    }

    #[test]
    fn refuses_tables_that_do_not_live_in_a_section() {
        let mut b = build();
        // point AddressOfFunctions at RVA 0x2, the malformed shape real files ship
        put32(&mut b, 0x200 + 0x1c, 0x2);
        let out = export_table_entries(&b, &sec(), 0x1000, 0x200);
        assert!(out.is_empty(), "junk tables must not produce entries: {out:?}");
    }
}

#[cfg(test)]
mod coff_name_tests {
    use super::coff_long_name;

    #[test]
    fn a_slash_number_resolves_through_the_string_table() {
        let mut bytes = vec![0u8; 0x40];
        let table = 0x20usize;
        let names: &[u8] = b".longname\x00other\x00";
        let size = (4 + names.len()) as u32;
        bytes[table..table + 4].copy_from_slice(&size.to_le_bytes());
        bytes[table + 4..table + 4 + names.len()].copy_from_slice(names);
        assert_eq!(coff_long_name(&bytes, table as u32, 0, "/4").as_deref(), Some(".longname"));
    }

    #[test]
    fn a_table_past_the_end_of_the_file_resolves_to_nothing() {
        let bytes = vec![0u8; 0x40];
        assert_eq!(coff_long_name(&bytes, 0x24400, 2355, "/4"), None);
    }

    #[test]
    fn ordinary_names_are_left_alone() {
        let bytes = vec![0u8; 0x40];
        assert_eq!(coff_long_name(&bytes, 0x20, 0, ".text"), None);
        assert_eq!(coff_long_name(&bytes, 0x20, 0, "/abc"), None);
    }
}

#[cfg(test)]
mod image_tests {
    use super::*;

    pub(super) fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    pub(super) fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub(super) const OH: usize = 0x98;
    const SH: usize = 0x178;
    const CKSUM: usize = 0xd8;

    pub(super) fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0] = b'M';
        b[1] = b'Z';
        put32(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut b, 0x84, 0x14c);
        put16(&mut b, 0x86, 1);
        put32(&mut b, 0x88, 1_600_000_000);
        put16(&mut b, 0x94, 0xe0);
        put16(&mut b, 0x96, 0x0102);
        put16(&mut b, OH, 0x10b);
        b[OH + 2] = 14;
        put32(&mut b, OH + 4, 0x200);
        put32(&mut b, OH + 8, 0x200);
        put32(&mut b, OH + 16, 0x1000);
        put32(&mut b, OH + 20, 0x1000);
        put32(&mut b, OH + 28, 0x40_0000);
        put32(&mut b, OH + 32, 0x1000);
        put32(&mut b, OH + 36, 0x200);
        put16(&mut b, OH + 40, 6);
        put16(&mut b, OH + 48, 6);
        put32(&mut b, OH + 56, 0x2000);
        put32(&mut b, OH + 60, 0x200);
        put16(&mut b, OH + 68, 3);
        put32(&mut b, OH + 92, 16);
        b[SH..SH + 5].copy_from_slice(b".text");
        put32(&mut b, SH + 8, 0x100);
        put32(&mut b, SH + 12, 0x1000);
        put32(&mut b, SH + 16, 0x200);
        put32(&mut b, SH + 20, 0x200);
        put32(&mut b, SH + 36, 0x6000_0020);
        b
    }

    #[test]
    fn a_minimal_image_parses_without_complaint() {
        let p = parse(sample()).expect("minimal image must parse");
        assert_eq!(p.sections.len(), 1);
        assert_eq!(p.headers.entry_rva, 0x1000);
        assert_eq!(p.entry_section.as_deref(), Some(".text"));
        assert_eq!(p.headers.section_alignment, 0x1000);
        assert_eq!(p.headers.file_alignment, 0x200);
        assert_eq!(p.headers.dos_stub_len, 0x80);
        assert_eq!(p.directories.len(), 16);
        assert_eq!(p.directories[1].name, "import");
        assert!(p.warnings.is_empty(), "clean image should not warn: {:?}", p.warnings);
    }

    #[test]
    fn the_checksum_round_trips_and_a_stale_one_is_caught() {
        let mut b = sample();
        let c = pe_checksum(&b, CKSUM).expect("checksum");
        put32(&mut b, CKSUM, c);
        let p = parse(b).expect("parse");
        assert_eq!(p.checksum_computed, Some(c));
        assert_eq!(p.headers.checksum, c);
        assert!(!p.warnings.iter().any(|w| w.contains("checksum")), "{:?}", p.warnings);
        let mut stale = p.bytes.clone();
        stale[CKSUM] ^= 0xff;
        let q = parse(stale).expect("parse");
        assert!(q.checksum_line().unwrap_or_default().contains("stale or edited"), "{:?}", q.warnings);
    }

    #[test]
    fn a_section_running_past_the_file_is_reported() {
        let mut b = sample();
        put32(&mut b, SH + 16, 0x100000);
        let p = parse(b).expect("parse");
        assert!(
            p.warnings.iter().any(|w| w.contains("past the end of the file")),
            "{:?}",
            p.warnings
        );
    }

    #[test]
    fn an_entry_point_outside_the_image_is_reported() {
        let mut b = sample();
        put32(&mut b, OH + 16, 0x9000);
        let p = parse(b).expect("parse");
        assert!(p.warnings.iter().any(|w| w.contains("entry point")), "{:?}", p.warnings);
    }

    fn fact<'a>(f: &'a [String], prefix: &str) -> &'a str {
        f.iter()
            .find(|l| l.starts_with(prefix))
            .map(|s| s.as_str())
            .unwrap_or_else(|| panic!("no fact starting {prefix:?} in {f:?}"))
    }

    #[test]
    fn the_value_facts_speak_in_the_good_case_and_in_the_bad_one() {
        let f = parse(sample()).expect("parse").parse_facts();
        assert_eq!(f.len(), 7, "{f:?}");
        assert_eq!(
            fact(&f, "link timestamp"),
            "link timestamp 1600000000 (2020-09-13 12:26:40 UTC) is inside the range a real linker writes"
        );
        assert_eq!(fact(&f, "the header declares"), "the header declares 1 section(s) and the table parsed 1");
        assert_eq!(fact(&f, "FileAlignment"), "FileAlignment 0x200 is a power of two");
        assert_eq!(
            fact(&f, "SizeOfImage"),
            "SizeOfImage 0x2000 covers the last section end 0x1200 with 0xe00 to spare"
        );
        assert_eq!(fact(&f, "no import directory"), "no import directory: the file imports nothing at all");
        assert_eq!(
            fact(&f, "header and linking checks"),
            "header and linking checks: 5 run, 5 clean (section extents 1 of 1 inside, section overlap 0 pair(s), directory mapping none declared, exports none, bound imports none)"
        );
        assert_eq!(
            fact(&f, "the IAT was not compared"),
            "the IAT was not compared with a lookup table: there is no import binding table"
        );

        let mut b = sample();
        put32(&mut b, 0x88, 0);
        assert_eq!(
            fact(&parse(b).expect("parse").parse_facts(), "link timestamp"),
            "link timestamp is 0, so the linker recorded no build time"
        );

        let mut b = sample();
        put32(&mut b, 0x88, 4_200_000_000);
        assert!(
            fact(&parse(b).expect("parse").parse_facts(), "link timestamp")
                .ends_with("is past 2100, so it is not a real build time")
        );

        let mut b = sample();
        put32(&mut b, 0x88, 315_532_799);
        assert!(
            fact(&parse(b).expect("parse").parse_facts(), "link timestamp")
                .ends_with("is before 1980, so it is not a real build time")
        );

        let mut b = sample();
        put32(&mut b, OH + 36, 3);
        assert_eq!(fact(&parse(b).expect("parse").parse_facts(), "FileAlignment"), "FileAlignment 0x3 is not a power of two");

        let mut b = sample();
        put32(&mut b, OH + 36, 0);
        assert_eq!(
            fact(&parse(b).expect("parse").parse_facts(), "FileAlignment"),
            "FileAlignment is 0, which no loader accepts"
        );

        let mut b = sample();
        put32(&mut b, OH + 56, 0x100);
        assert_eq!(
            fact(&parse(b).expect("parse").parse_facts(), "SizeOfImage"),
            "SizeOfImage 0x100 is 0x1100 short of the last section end 0x1200"
        );

        let mut b = sample();
        put32(&mut b, OH + 56, 0x1100);
        assert_eq!(
            fact(&parse(b).expect("parse").parse_facts(), "SizeOfImage"),
            "SizeOfImage 0x1100 ends 0x100 before the last section end 0x1200, inside the 0x1000 slack a loader tolerates"
        );
    }

    #[test]
    fn a_failing_check_prints_its_sentence_and_leaves_the_summary_clean_count_short() {
        let mut b = sample();
        put32(&mut b, SH + 16, 0x100000);
        let f = parse(b).expect("parse").parse_facts();
        assert_eq!(
            fact(&f, "header and linking checks"),
            "header and linking checks: 5 run, 4 clean (section extents, section overlap 0 pair(s), directory mapping none declared, exports none, bound imports none)"
        );
        assert_eq!(
            fact(&f, "1 of 1 section(s)"),
            "1 of 1 section(s) with bytes on disk runs past the end of the file, ending 1048064 bytes past it"
        );

        let mut b = sample();
        put16(&mut b, 0x86, 2);
        let sh2 = SH + 40;
        b[sh2..sh2 + 5].copy_from_slice(b".data");
        put32(&mut b, sh2 + 8, 0x100);
        put32(&mut b, sh2 + 12, 0x2000);
        put32(&mut b, sh2 + 16, 0x200);
        put32(&mut b, sh2 + 20, 0x200);
        put32(&mut b, sh2 + 36, 0xc000_0040);
        let p = parse(b).expect("parse");
        let f = p.parse_facts();
        assert_eq!(
            fact(&f, "1 overlapping pair"),
            "1 overlapping pair(s) among the 2 section(s) with bytes on disk"
        );
        assert!(p.warnings.iter().any(|w| w.contains("share raw bytes")), "{:?}", p.warnings);

        let mut b = sample();
        put32(&mut b, OH + 96 + 8, 0x900000);
        put32(&mut b, OH + 96 + 12, 0x40);
        assert_eq!(
            fact(&parse(b).expect("parse").parse_facts(), "1 of 1 data director"),
            "1 of 1 data director(ies) that declare an rva do not map to file bytes"
        );

        let mut b = sample();
        let dir = OH + 96 + 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x40);
        let f = parse(b).expect("parse").parse_facts();
        assert_eq!(
            fact(&f, "the import directory"),
            "the import directory at rva 0x1100 yields no imported function"
        );

        let mut b = sample();
        put32(&mut b, OH + 96, 0x1100);
        put32(&mut b, OH + 96 + 4, 0x40);
        let f = parse(b).expect("parse").parse_facts();
        assert_eq!(
            fact(&f, "the export directory"),
            "the export directory at rva 0x1100 yields no exported name"
        );
        assert_eq!(
            fact(&f, "header and linking checks"),
            "header and linking checks: 5 run, 4 clean (section extents 1 of 1 inside, section overlap 0 pair(s), directory mapping 1 of 1 mapped, exports, bound imports none)"
        );
    }

    #[test]
    fn the_checks_speak_on_real_files_and_name_what_did_not_run() {
        let read = |n: &str| std::fs::read(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");

        let f = parse(read("t64.exe")).expect("parse").parse_facts();
        assert_eq!(f.len(), 5, "{f:?}");
        assert_eq!(
            fact(&f, "header and linking checks"),
            "header and linking checks: 6 run, 6 clean (section extents 6 of 6 inside, section overlap 0 pair(s), directory mapping 6 of 6 mapped, exports none, bound imports none, IAT comparison 86 of 86 entries match)"
        );
        assert!(f.iter().all(|l| !l.starts_with("imports ")), "the profile already states the import split: {f:?}");

        let f = parse(read("t64dll-upx-exports.exe")).expect("parse").parse_facts();
        assert!(f.iter().all(|l| !l.starts_with("no export directory")), "a DLL with exports says nothing here: {f:?}");
        assert_eq!(fact(&f, "header and linking checks").contains("exports 1 named"), true);

        let mut b = sample();
        put16(&mut b, 0x96, 0x2102);
        assert_eq!(
            fact(&parse(b).expect("parse").parse_facts(), "no export directory"),
            "no export directory: this DLL exports nothing, so nothing can link against it by name"
        );

        let src = read("t64.exe");
        let p = parse(src.clone()).expect("parse");
        let at = p.rva_to_offset(p.import_bindings.first().expect("binding").iat_rva).expect("iat offset");
        let mut b = src.clone();
        put32(&mut b, at, 0xdead_beef);
        let p = parse(b).expect("parse");
        let f = p.parse_facts();
        assert_eq!(
            fact(&f, "the IAT differs"),
            "the IAT differs from its lookup table in 1 of 86 entries across 2 DLL(s)"
        );
        assert!(fact(&f, "header and linking checks").contains("6 run, 5 clean"));
    }

    fn published(name: &str) -> Option<Vec<u8>> {
        std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).ok()
    }

    #[test]
    fn a_published_sample_names_the_check_that_did_not_run() {
        let Some(bytes) = published("themida-7z-real.exe") else { return };
        let f = parse(bytes).expect("parse").parse_facts();
        assert_eq!(
            fact(&f, "header and linking checks"),
            "header and linking checks: 5 run, 5 clean (section extents 7 of 7 inside, section overlap 0 pair(s), directory mapping 2 of 2 mapped, exports none, bound imports none)"
        );
        assert_eq!(
            fact(&f, "the IAT was not compared"),
            "the IAT was not compared with a lookup table: the import binding table covers 6 DLL(s) with no entries"
        );
    }

    #[test]
    fn one_entropy_tally_feeds_every_sentence_about_it() {
        let read = |n: &str| std::fs::read(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");

        let p = parse(read("t64.exe")).expect("parse");
        let t = p.entropy_tally();
        assert_eq!(t.measurable, 6);
        assert_eq!(t.sentence(), format!("{} of 6 section(s) with bytes on disk sit at or above 7.0 bits per byte", t.hot));
        assert_eq!(t, entropy_tally(&p.section_facts()), "the two entry points must agree");

        if let Some(bytes) = published("themida-7z-real.exe") {
            let t = parse(bytes).expect("parse").entropy_tally();
            assert_eq!(t.measurable, 7, "the section with no bytes on disk is not measurable");
            assert_eq!(t.hot, 2);
            assert_eq!(t.sentence(), "2 of 7 section(s) with bytes on disk sit at or above 7.0 bits per byte");
        }

        let src = read("t64-signed-real.exe");
        let pe = u32::from_le_bytes(src[0x3c..0x40].try_into().unwrap()) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([src[pe + 20], src[pe + 21]]) as usize;
        let whole = parse(src.clone()).expect("parse").entropy_tally().measurable;
        let mut b = src.clone();
        put32(&mut b, sh + 16, 0);
        let p = parse(b).expect("parse");
        assert_eq!(p.entropy_tally().measurable + 1, whole, "a section with no bytes leaves the tally");
    }

    #[test]
    fn the_section_count_fact_reports_what_the_file_declared_not_what_we_patched() {
        let mut b = sample();
        put16(&mut b, 0x86, 65535);
        let p = parse(b).expect("parse");
        assert_eq!(p.sections.len(), 1);
        let f = p.parse_facts();
        assert_eq!(fact(&f, "the header declares"), "the header declares 65535 section(s) and the table parsed 1");
    }

    #[test]
    fn two_sections_sharing_raw_bytes_are_reported() {
        let mut b = sample();
        put16(&mut b, 0x86, 2);
        let sh2 = SH + 40;
        b[sh2..sh2 + 5].copy_from_slice(b".data");
        put32(&mut b, sh2 + 8, 0x100);
        put32(&mut b, sh2 + 12, 0x2000);
        put32(&mut b, sh2 + 16, 0x200);
        put32(&mut b, sh2 + 20, 0x200);
        put32(&mut b, sh2 + 36, 0xc000_0040);
        let p = parse(b).expect("parse");
        assert!(p.warnings.iter().any(|w| w.contains("share raw bytes")), "{:?}", p.warnings);
    }

    #[test]
    fn bound_imports_resolve_their_names() {
        let mut b = sample();
        let dir = OH + 96 + 11 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x40);
        let t = 0x300usize;
        put32(&mut b, t, 1_600_000_000);
        put16(&mut b, t + 4, 0x20);
        put16(&mut b, t + 6, 1);
        b[t + 0x20..t + 0x20 + 13].copy_from_slice(b"KERNEL32.dll\0");
        let p = parse(b).expect("parse");
        assert_eq!(p.bound_imports.len(), 2, "{:?}", p.bound_imports);
        assert_eq!(p.bound_imports[0].dll, "KERNEL32.dll");
        assert_eq!(p.bound_imports[0].kind, "module");
        assert_eq!(p.bound_imports[0].forwarders, 1);
        assert_eq!(p.bound_imports[0].timestamp, 1_600_000_000);
        assert_eq!(p.bound_imports[1].kind, "forwarder");
    }

    #[test]
    fn a_debug_directory_carries_the_pdb_it_points_at() {
        let mut b = sample();
        let dir = OH + 96 + 6 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 28);
        let t = 0x300usize;
        put32(&mut b, t + 12, 2);
        put32(&mut b, t + 16, 0x30);
        put32(&mut b, t + 20, 0x320);
        let d = 0x320usize;
        b[d..d + 4].copy_from_slice(b"RSDS");
        b[d + 24..d + 24 + 8].copy_from_slice(b"a.pdb\0\0\0");
        let p = parse(b).expect("parse");
        assert_eq!(p.debug_entries.len(), 1, "{:?}", p.debug_entries.len());
        let pdb = p.debug_entries[0].pdb.clone().unwrap_or_default();
        assert!(pdb.starts_with("a.pdb age 0"), "{pdb}");
    }

    #[test]
    fn short_and_corrupted_inputs_never_panic() {
        assert!(parse(Vec::new()).is_err());
        assert!(parse(b"MZ".to_vec()).is_err());
        let base = sample();
        for cut in (0..base.len()).step_by(7) {
            let v = base[..cut].to_vec();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse(v)));
            assert!(r.is_ok(), "parse panicked on a {cut}-byte prefix");
        }
        for off in (0..base.len()).step_by(11) {
            for mask in [0xffu8, 0x80, 0x01] {
                let mut v = base.clone();
                v[off] ^= mask;
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse(v)));
                assert!(r.is_ok(), "parse panicked with byte 0x{off:x} flipped by 0x{mask:02x}");
            }
        }
    }
}

#[cfg(test)]
mod depth_tests {
    use super::image_tests::{put16, put32, sample, OH};
    use super::parse;
    use super::{DebugFacts, Presence, RichEntry, RichFacts};

    #[test]
    fn the_tls_directory_yields_its_index_and_callback_targets() {
        let mut b = sample();
        let dir = OH + 96 + 9 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 24);
        put32(&mut b, 0x300, 0x40_1000);
        put32(&mut b, 0x304, 0x40_1010);
        put32(&mut b, 0x308, 0x40_1190);
        put32(&mut b, 0x30c, 0x40_1180);
        put32(&mut b, 0x310, 8);
        put32(&mut b, 0x314, 0x0030_0000);
        put32(&mut b, 0x380, 0x40_1000);
        put32(&mut b, 0x384, 0);
        put32(&mut b, 0x390, 1);
        let p = parse(b).expect("parse");
        let t = p.tls.as_ref().expect("tls present");
        assert_eq!(t.index, Some(1));
        assert_eq!(t.callbacks, vec![0x40_1000]);
        assert_eq!(t.callbacks_rva, vec![0x1000]);
        assert_eq!(t.size_of_zero_fill, 8);
        assert_eq!(t.characteristics, 0x0030_0000);
        assert_eq!(t.start_raw, 0x40_1000);
        assert!(!p.warnings.iter().any(|w| w.contains("TLS")), "{:?}", p.warnings);
    }

    #[test]
    fn a_callback_outside_the_image_is_not_a_parse_warning() {
        let mut b = sample();
        let dir = OH + 96 + 9 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 24);
        put32(&mut b, 0x30c, 0x40_1180);
        put32(&mut b, 0x380, 0x70_0000);
        put32(&mut b, 0x384, 0);
        let p = parse(b).expect("parse");
        assert!(!p.warnings.iter().any(|w| w.contains("TLS callback")), "{:?}", p.warnings);
        let f = p.tls_facts();
        assert!(f.callbacks[0].outside_image);
        assert_eq!(
            f.lines()[1],
            "TLS callback 1: rva 0x300000 outside every section, no bytes on disk, past SizeOfImage"
        );
        let pr = crate::profile::build(&p, &[], None);
        let tls_lines: Vec<&String> = pr.structure.iter().filter(|l| l.starts_with("TLS callback ")).collect();
        assert_eq!(tls_lines.len(), 1, "one line per callback, no duplicate warning: {:?}", pr.structure);
    }

    #[test]
    fn unwind_info_decodes_version_flags_and_the_handler() {
        let mut b = sample();
        b[0x300] = 0x09;
        b[0x301] = 0x10;
        b[0x302] = 2;
        b[0x303] = 0x50;
        put32(&mut b, 0x308, 0x1_2345);
        let p = parse(b).expect("parse");
        let u = p.unwind_info(0x1100).expect("unwind");
        assert_eq!(u.version, 1);
        assert_eq!(u.flags, vec!["EXCEPTION_HANDLER".to_string()]);
        assert_eq!(u.prolog_size, 0x10);
        assert_eq!(u.code_slots, 2);
        assert_eq!(u.frame_register, None);
        assert_eq!(u.frame_offset, 5);
        assert_eq!(u.handler_rva, Some(0x1_2345));
    }

    #[test]
    fn section_facts_carry_entropy_and_slack() {
        let mut b = sample();
        for i in 0..0x200usize {
            b[0x200 + i] = (i % 256) as u8;
        }
        let p = parse(b).expect("parse");
        let f = p.section_facts();
        assert_eq!(f.len(), 1);
        assert!((f[0].entropy - 8.0).abs() < 1e-9, "{}", f[0].entropy);
        assert!(f[0].high_entropy);
        assert_eq!(f[0].disk_beyond_virtual, 0x100);
        assert_eq!(f[0].virtual_not_on_disk, 0);
    }

    #[test]
    fn an_overlay_is_a_size_and_an_offset_and_none_says_so() {
        let p = parse(sample()).expect("parse");
        assert_eq!(p.overlay_line(), "no bytes after the last section");
        let mut b = sample();
        b.extend(std::iter::repeat(0x41u8).take(0x100));
        let p = parse(b).expect("parse");
        let line = p.overlay_line();
        assert!(
            line.starts_with("256 bytes after the last section, starting at file offset 0x400"),
            "{line}"
        );
    }

    #[test]
    fn a_real_linker_rich_header_recomputes_to_its_key() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe"))
            .expect("fixture");
        let p = parse(bytes).expect("parse");
        let f = p.rich_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.entries.len(), 9);
        assert!(f.key != 0);
        assert_eq!(f.computed_key, f.key);
        assert!(f.checksum_match);
        assert_eq!(f.dans_offset, 0x80);
    }

    #[test]
    fn a_changed_rich_entry_breaks_the_checksum() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe"))
            .expect("fixture");
        let mut b = bytes.clone();
        b[0x90] ^= 0x01;
        let f = parse(b).expect("parse").rich_facts();
        assert_eq!(f.state, Presence::Present);
        assert!(!f.checksum_match);
        assert_ne!(f.computed_key, f.key);
    }

    #[test]
    fn delay_imports_are_counted_apart_from_the_real_imports() {
        let mut b = sample();
        put32(&mut b, OH + 96 + 13 * 8, 0x1080);
        put32(&mut b, OH + 96 + 13 * 8 + 4, 0x40);
        put32(&mut b, 0x280, 1);
        put32(&mut b, 0x284, 0x10c0);
        put32(&mut b, 0x28c, 0x10e0);
        put32(&mut b, 0x290, 0x1100);
        b[0x2c0..0x2c0 + 13].copy_from_slice(b"KERNEL32.dll\0");
        for (at, first) in [(0x2e0usize, 0x1120u32), (0x300, 0x1120)] {
            put32(&mut b, at, first);
            put32(&mut b, at + 4, 0x8000_000a);
            put32(&mut b, at + 8, 0);
        }
        b[0x322..0x328].copy_from_slice(b"Sleep\0");
        let p = parse(b).expect("parse");
        assert_eq!(p.delay_imports.len(), 2);
        assert!(p.import_stats().is_empty(), "real imports must stay empty");
        assert_eq!(p.delay_import_facts().state, Presence::Present);
        let d = p.delay_import_stats();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].dll, "KERNEL32.dll");
        assert_eq!(d[0].by_name, 1);
        assert_eq!(d[0].by_ordinal, 1);
        assert!(!d[0].ordinal_only);
        let pr = crate::profile::build(&p, &[], None);
        let text = pr.structure.join("\n");
        assert!(
            text.contains("delay-loaded imports: 1 by name, 1 by ordinal across 1 DLL(s)"),
            "{text}"
        );
        assert!(text.contains("delay-loaded DLLs: KERNEL32.dll (1 by name, 1 by ordinal)"), "{text}");
    }

    fn with_dir(b: &mut [u8], index: usize, rva: u32, size: u32) {
        put32(b, OH + 96 + index * 8, rva);
        put32(b, OH + 96 + index * 8 + 4, size);
    }

    #[test]
    fn delay_imports_absent_says_the_directory_entry_is_zero() {
        let p = parse(sample()).expect("parse");
        let f = p.delay_import_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(
            f.lines(),
            vec!["no delay-loaded imports: the delay-load import data directory entry is zero".to_string()]
        );
    }

    #[test]
    fn delay_imports_unreadable_says_why() {
        let mut b = sample();
        with_dir(&mut b, 13, 0x5000, 0x40);
        let f = parse(b).expect("parse").delay_import_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "delay-load imports could not be read: the delay-load directory at rva 0x5000 does not map to file bytes"
                    .to_string()
            ]
        );
    }

    #[test]
    fn debug_directory_absent_says_the_directory_entry_is_zero() {
        let f = parse(sample()).expect("parse").debug_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(f.lines(), vec!["no debug directory: the debug data directory entry is zero".to_string()]);
    }

    #[test]
    fn debug_directory_unreadable_says_why() {
        let mut b = sample();
        with_dir(&mut b, 6, 0x1080, 0x10);
        let f = parse(b).expect("parse").debug_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the debug directory could not be read: the debug directory at rva 0x1080 is 16 bytes, less than one 28-byte entry"
                    .to_string()
            ]
        );
    }

    #[test]
    fn debug_directory_present_counts_its_entries() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).expect("fixture");
        let f = parse(bytes).expect("parse").debug_facts();
        assert_eq!(f.state, Presence::Present);
        assert!(f.entries >= 1);
        assert!(f.lines()[0].starts_with("the debug directory has "), "{:?}", f.lines());
    }

    #[test]
    fn pdb_absent_says_the_debug_directory_has_no_codeview_entry() {
        let mut b = sample();
        with_dir(&mut b, 6, 0x1080, 28);
        put32(&mut b, 0x28c, 1);
        let f = parse(b).expect("parse").pdb_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(f.lines(), vec!["no PDB path: the debug directory carries no CodeView entry".to_string()]);
    }

    #[test]
    fn pdb_unreadable_says_the_codeview_entry_points_at_nothing() {
        let mut b = sample();
        with_dir(&mut b, 6, 0x1080, 28);
        put32(&mut b, 0x28c, 2);
        put32(&mut b, 0x294, 0x3ff0);
        let f = parse(b).expect("parse").pdb_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the PDB path could not be read: a CodeView entry points at rva 0x3ff0, where no RSDS record could be read"
                    .to_string()
            ]
        );
    }

    #[test]
    fn rich_absent_says_no_signature_was_found() {
        let f = parse(sample()).expect("parse").rich_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(f.lines(), vec!["no Rich header: no Rich signature was found in the DOS stub".to_string()]);
    }

    #[test]
    fn a_corrupted_rich_header_does_not_stop_the_parse() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).expect("fixture");
        let clean = parse(bytes.clone()).expect("clean parse");
        let mut b = bytes.clone();
        b[0x80] ^= 0x01;
        let p = parse(b.clone()).expect("a corrupted Rich header must not refuse the file");
        assert_eq!(p.sections.len(), clean.sections.len());
        assert_eq!(p.imports.len(), clean.imports.len());
        assert_eq!(p.resources.len(), clean.resources.len());
        assert!(p.bytes == b, "the parsed bytes are the file as it is");
        let f = p.rich_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the Rich header could not be read: a Rich signature sits at file offset 0xd8 but the DanS marker was not found before it"
                    .to_string()
            ]
        );
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.join("\n").contains("the Rich header could not be read"), "{:?}", pr.structure);
    }

    #[test]
    fn an_overlay_that_is_only_a_certificate_table_says_so() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-signed-real.exe"))
            .expect("fixture");
        let p = parse(bytes).expect("parse");
        assert!(p.overlay.is_none());
        assert!(!p.certs.is_empty());
        assert_eq!(p.overlay_line(), "no bytes after the last section beyond the certificate table");
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture")
    }

    fn rd32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    #[test]
    fn no_optional_structure_refuses_the_file() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let dd = opt + if u16::from_le_bytes([src[opt], src[opt + 1]]) == 0x20b { 112 } else { 96 };
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        for (i, name) in [
            (1usize, "import"),
            (2, "resource"),
            (3, "exception"),
            (4, "certificate"),
            (5, "relocation"),
            (6, "debug"),
            (12, "iat"),
        ] {
            let rva = rd32(&src, dd + 8 * i);
            if rva == 0 {
                continue;
            }
            let size = rd32(&src, dd + 8 * i + 4);
            for (what, r, s) in [
                ("rva past EOF", 0x7fff_0000u32, size),
                ("size 0x7fffffff", rva, 0x7fff_ffffu32),
                ("rva 0", 0, size),
                ("size 0", rva, 0),
            ] {
                let mut b = src.clone();
                put32(&mut b, dd + 8 * i, r);
                put32(&mut b, dd + 8 * i + 4, s);
                cases.push((format!("{name}: {what}"), b));
            }
        }
        for (i, name) in [(9usize, "tls"), (10, "load config"), (11, "bound imports")] {
            let mut b = src.clone();
            put32(&mut b, dd + 8 * i, 0x7fff_0000);
            put32(&mut b, dd + 8 * i + 4, 0x100);
            cases.push((format!("{name}: rva past EOF"), b));
        }
        for (label, b) in cases {
            let p = parse(b).unwrap_or_else(|e| panic!("{label}: refused: {e}"));
            assert!(!p.sections.is_empty(), "{label}");
        }
    }

    #[test]
    fn a_declared_section_count_beyond_the_table_is_clamped_and_reported() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let mut b = src.clone();
        put16(&mut b, pe + 6, 0xffff);
        let p = parse(b.clone()).expect("must parse");
        let note = p
            .parse_notes
            .iter()
            .find(|n| n.contains("declares 65535 sections"))
            .unwrap_or_else(|| panic!("no note about the count: {:?}", p.parse_notes));
        assert!(note.contains("the section table holds "), "{note}");
        assert!(!p.sections.is_empty());
        assert!(p.bytes == b, "the kept bytes are the file as it is");
        assert_eq!(u16::from_le_bytes([p.bytes[pe + 6], p.bytes[pe + 7]]), 0xffff);
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l.starts_with("file: the file declares 65535 sections")), "{:?}", pr.structure);
    }

    #[test]
    fn a_file_with_no_sections_is_analyzed_and_says_so() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let mut b = src.clone();
        put16(&mut b, pe + 6, 0);
        let p = parse(b).expect("a file with no sections must still parse");
        assert!(p.sections.is_empty());
        assert!(p.parse_notes.iter().any(|n| n.contains("declares no sections")), "{:?}", p.parse_notes);
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l.contains("declares no sections")), "{:?}", pr.structure);
    }

    #[test]
    fn a_file_truncated_into_its_section_table_parses_with_what_is_there() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let table = pe + 24 + u16::from_le_bytes([src[pe + 20], src[pe + 21]]) as usize;
        let cut = table + 40 * 2;
        let mut b = src[..cut].to_vec();
        put16(&mut b, pe + 6, 6);
        let p = parse(b).expect("a file cut inside its section table must parse");
        assert_eq!(p.sections.len(), 2);
        assert!(p.parse_notes.iter().any(|n| n.contains("declares 6 sections")), "{:?}", p.parse_notes);
    }

    #[test]
    fn a_junk_import_directory_is_bounded_and_explained() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let dd = opt + if u16::from_le_bytes([src[opt], src[opt + 1]]) == 0x20b { 112 } else { 96 };
        let rva = rd32(&src, dd + 8);
        let mut b = src.clone();
        for k in 0..0x200usize {
            b[rva as usize + k] = 0xff;
        }
        put32(&mut b, dd + 8, rva);
        put32(&mut b, dd + 8 + 4, 0x200);
        let p = parse(b).expect("junk imports must not refuse the file");
        assert!(p.imports.len() <= 8192, "{}", p.imports.len());
        for imp in &p.imports {
            assert!(!imp.name.is_empty(), "an import with no name: {imp:?}");
        }
    }

    fn tls_dir(b: &mut [u8], rva: u32, size: u32) {
        with_dir(b, 9, rva, size);
    }

    #[test]
    fn tls_absent_says_the_directory_entry_is_zero() {
        let f = parse(sample()).expect("parse").tls_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(f.lines(), vec!["no TLS directory: the TLS data directory entry is zero".to_string()]);
    }

    #[test]
    fn tls_unreadable_says_why() {
        let mut b = sample();
        tls_dir(&mut b, 0x5000, 0x18);
        let f = parse(b).expect("parse").tls_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the TLS directory could not be read: the TLS directory at rva 0x5000 does not map to file bytes"
                    .to_string()
            ]
        );
    }

    fn sample_with_tls(callbacks: &[u32]) -> Vec<u8> {
        let mut b = sample();
        tls_dir(&mut b, 0x1100, 0x18);
        put32(&mut b, 0x300 + 12, 0x40_0000 + 0x1140);
        for (i, va) in callbacks.iter().enumerate() {
            put32(&mut b, 0x340 + i * 4, *va);
        }
        put32(&mut b, 0x340 + callbacks.len() * 4, 0);
        b
    }

    #[test]
    fn tls_present_reports_each_callback_with_where_it_lives() {
        let b = sample_with_tls(&[0x40_1000]);
        let p = parse(b).expect("parse");
        let f = p.tls_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.callbacks.len(), 1);
        assert_eq!(f.callbacks[0].rva, Some(0x1000));
        assert_eq!(f.callbacks[0].section.as_deref(), Some(".text"));
        assert!(f.callbacks[0].maps_to_file_bytes);
        assert!(f.callbacks[0].executable);
        assert!(!f.callbacks[0].outside_image);
        let lines = f.lines();
        assert_eq!(lines[0], "1 TLS callback(s) run before the entry point");
        assert_eq!(lines[1], "TLS callback 1: rva 0x1000 in section .text, bytes on disk (executable)");
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l == "entry point rva 0x1000 in section .text"), "{:?}", pr.structure);
        assert!(pr.structure.iter().any(|l| l == &lines[1]), "{:?}", pr.structure);
    }

    #[test]
    fn tls_present_with_no_callbacks_is_not_absent() {
        let mut b = sample();
        tls_dir(&mut b, 0x1100, 0x18);
        let f = parse(b).expect("parse").tls_facts();
        assert_eq!(f.state, Presence::Present);
        assert!(f.callbacks.is_empty());
        assert_eq!(
            f.lines(),
            vec!["the TLS directory is present and its callback array pointer is zero".to_string()]
        );
    }

    #[test]
    fn a_callback_array_at_the_cap_says_there_may_be_more() {
        let mut b = sample();
        tls_dir(&mut b, 0x1100, 0x18);
        put32(&mut b, 0x300 + 12, 0x40_0000 + 0x1000);
        for i in 0..64u32 {
            put32(&mut b, 0x200 + i as usize * 4, 0x40_1000 + i);
        }
        let f = parse(b).expect("parse").tls_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.callbacks.len(), 64);
        assert!(f.capped);
        let lines = f.lines();
        assert_eq!(lines.len(), 66, "{lines:?}");
        assert_eq!(
            lines[65],
            "the callback array was read to the 64-entry cap without reaching a zero, so there may be more than 64 callbacks"
        );
    }

    #[test]
    fn a_callback_outside_the_image_is_reported_as_that() {
        let b = sample_with_tls(&[0x40_1000, 0x40_5000]);
        let f = parse(b).expect("parse").tls_facts();
        assert_eq!(f.callbacks.len(), 2);
        assert!(!f.callbacks[0].outside_image);
        assert!(f.callbacks[1].outside_image);
        assert_eq!(f.callbacks[1].rva, Some(0x5000));
        assert_eq!(f.callbacks[1].section, None);
        assert!(!f.callbacks[1].maps_to_file_bytes);
        let lines = f.lines();
        assert_eq!(
            lines[2],
            "TLS callback 2: rva 0x5000 outside every section, no bytes on disk, past SizeOfImage"
        );
        assert_eq!(lines[3], "1 of 2 TLS callback(s) point past SizeOfImage, 1 of them have no bytes on disk");
    }

    #[test]
    fn a_real_fixture_with_a_load_config_reports_cookie_and_handler_table() {
        let src = fixture("t64-signed-real.exe");
        let clean = parse(src.clone()).expect("parse");
        let base = clean.headers.image_base;
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let dd = opt + if u16::from_le_bytes([src[opt], src[opt + 1]]) == 0x20b { 112 } else { 96 };
        let rva = room_in_rdata(&src, 0x80);
        let off = clean.rva_to_offset(rva).expect("mapped") as usize;
        let mut b = src.clone();
        put32(&mut b, dd + 8 * 10, rva);
        put32(&mut b, dd + 8 * 10 + 4, 0x78);
        put32(&mut b, off, 0x78);
        put64(&mut b, off + 88, base + 0x14010);
        put64(&mut b, off + 96, base + rva as u64 + 0x78);
        put64(&mut b, off + 104, 2);
        put32(&mut b, off + 0x78, 0x1000);
        put32(&mut b, off + 0x7c, 0x1074);
        let p = parse(b.clone()).expect("a real file with a load config must parse");
        let f = p.load_config_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.declared_size, 0x78);
        let c = f.cookie.as_ref().expect("cookie");
        assert_eq!(c.rva, Some(0x14010));
        assert_eq!(c.section.as_deref(), Some(".data"));
        assert!(c.writable);
        assert!(c.maps_to_file_bytes);
        assert_eq!(f.seh_count, 2);
        assert_eq!(f.seh_entries_readable, 2);
        assert_eq!(
            f.lines()[1],
            "security cookie at rva 0x14010 in section .data, bytes on disk, in a writable section"
        );
        assert_eq!(
            f.lines()[2],
            format!(
                "safe exception handler table: 2 entries, 2 of them map to file bytes; the table is at rva 0x{:x} in section .rdata, bytes on disk",
                rva + 0x78
            )
        );
        assert_eq!(p.sections.len(), clean.sections.len());
        assert!(p.bytes == b, "the kept bytes are the file as it is");
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l.starts_with("load configuration: 120 bytes declared")), "{:?}", pr.structure);
    }

    fn reloc_block(b: &mut [u8], off: usize, page_va: u32, size: u32, entries: &[u16]) {
        put32(b, off, page_va);
        put32(b, off + 4, size);
        for (i, e) in entries.iter().enumerate() {
            put16(b, off + 8 + i * 2, *e);
        }
    }

    #[test]
    fn a_real_section_with_a_blank_name_and_no_bytes_on_disk_says_both() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([src[pe + 20], src[pe + 21]]) as usize;
        let mut b = src.clone();
        b[sh + 40..sh + 48].copy_from_slice(b"        ");
        put32(&mut b, sh + 40 + 16, 0);
        let p = parse(b).expect("parse");
        let pr = crate::profile::build(&p, &[], None);
        let wanted = "section with a blank name (spaces): no bytes on disk to measure (virtual size 14404)";
        assert!(pr.structure.iter().any(|l| l == wanted), "{:?}", pr.structure);
        assert!(
            pr.structure.iter().any(|l| l
                == "section with a blank name (spaces): 14404 bytes of virtual space with nothing on disk"),
            "{:?}",
            pr.structure
        );
        assert!(!pr.structure.iter().any(|l| l.contains("bits/byte over 0 bytes")), "{:?}", pr.structure);
        let sec = pr.sections.iter().find(|s| s.blank_name).expect("blank-named section");
        assert!(sec.no_bytes_on_disk);
        assert_eq!(sec.name, "        ");
    }

    #[test]
    fn a_name_field_of_zero_bytes_and_one_of_spaces_are_named_apart() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([src[pe + 20], src[pe + 21]]) as usize;
        for (fill, kind) in [(b' ', "spaces"), (0u8, "zero bytes")] {
            let mut b = src.clone();
            b[sh + 40..sh + 48].copy_from_slice(&[fill; 8]);
            let p = parse(b).expect("parse");
            let pr = crate::profile::build(&p, &[], None);
            let sec = pr.sections.iter().find(|s| s.blank_name).expect("blank-named section");
            assert!(sec.blank_name);
            assert_eq!(sec.blank_name_kind, kind);
            let prefix = format!("section with a blank name ({kind}):");
            assert!(pr.structure.iter().any(|l| l.starts_with(&prefix)), "{:?}", pr.structure);
            assert!(
                !pr.structure.iter().any(|l| l.starts_with("section with a blank name:")),
                "{:?}",
                pr.structure
            );
        }
    }

    #[test]
    fn the_entropy_tally_counts_only_sections_with_bytes_on_disk() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([src[pe + 20], src[pe + 21]]) as usize;
        let mut b = src.clone();
        put32(&mut b, sh + 16, 0);
        let p = parse(b).expect("parse");
        let pr = crate::profile::build(&p, &[], None);
        let measurable = pr.sections.iter().filter(|s| !s.no_bytes_on_disk).count();
        let hot = pr.sections.iter().filter(|s| !s.no_bytes_on_disk && s.high_entropy).count();
        assert!(pr.sections.len() > measurable, "the fixture lost a section to the patch");
        let wanted = format!("{hot} of {measurable} section(s) with bytes on disk sit at or above 7.0 bits per byte");
        assert!(pr.structure.iter().any(|l| l == &wanted), "{:?}", pr.structure);
    }

    #[test]
    fn the_packing_fact_counts_the_same_population_as_the_structure_line() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([src[pe + 20], src[pe + 21]]) as usize;
        let mut b = src.clone();
        put32(&mut b, sh + 16, 0);
        let p = parse(b).expect("parse");
        let pr = crate::profile::build(&p, &[], None);
        let (hot, measurable) = crate::profile::hot_tally(&pr.sections);
        assert!(pr.sections.len() > measurable, "the fixture lost a section to the patch");
        let line = format!("{hot} of {measurable} section(s) with bytes on disk sit at or above 7.0 bits per byte");
        assert!(pr.structure.iter().any(|l| l == &line), "{:?}", pr.structure);
        if let Some(fact) = &pr.packing {
            for seg in fact.split("; ") {
                if seg.contains("at or above 7.0 bits per byte") {
                    assert!(seg.starts_with(&format!("{hot} of {measurable} section(s) with bytes on disk")), "packing fact and structure line disagree: {fact}");
                }
            }
        }
    }

    #[test]
    fn the_checksum_line_states_the_good_case_and_the_unset_one() {
        let src = fixture("t64-signed-real.exe");
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let sum_off = opt + 64;
        let p = parse(src.clone()).expect("parse");
        let computed = p.checksum_computed.expect("computed checksum");
        let stored = p.headers.checksum;
        assert_ne!(stored, 0, "the fixture should carry a checksum");
        let line = p.checksum_line().expect("line");
        assert!(line.contains(&format!("0x{stored:08x}")), "{line}");
        let mut zero = src.clone();
        put32(&mut zero, sum_off, 0);
        let p = parse(zero).expect("parse");
        let line = p.checksum_line().expect("line");
        assert!(line.starts_with("PE checksum is not set (the field is 0)"), "{line}");
        assert!(line.contains(&format!("0x{computed:08x}")), "{line}");
        let mut off = src.clone();
        put32(&mut off, sum_off, stored ^ 1);
        let p = parse(off).expect("parse");
        let line = p.checksum_line().expect("line");
        assert!(line.contains("stale or edited"), "{line}");
    }

    #[test]
    fn the_renamed_section_fixtures_are_t64_with_only_their_names_changed() {
        let base = fixture("t64.exe");
        let pe = rd32(&base, 0x3c) as usize;
        let nsec = u16::from_le_bytes([base[pe + 6], base[pe + 7]]) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([base[pe + 20], base[pe + 21]]) as usize;
        let name_fields: Vec<(usize, usize)> = (0..nsec).map(|i| (sh + 40 * i, sh + 40 * i + 8)).collect();
        let base_p = parse(base.clone()).expect("parse");
        // t64-renamed-sections-obsidium.exe is the one renamed fixture that is not names-only: it also
        // carries six patched bytes at 0x367c inside the entry-point stub, which is why the packers test
        // looks for "entry-point bytes" on it. Those six bytes are named here and pinned with the rest,
        // not skipped: a byte that differs anywhere else in that file still fails this test.
        const OBSIDIUM_ENTRY_PATCH: (usize, usize) = (0x367c, 0x3682);
        for (name, extra) in [
            ("t64-renamed-sections-themida.exe", None),
            ("t64-renamed-sections-vmprotect.exe", None),
            ("t64-renamed-sections-obsidium.exe", Some(OBSIDIUM_ENTRY_PATCH)),
            ("t64-renamed-sections-enigma.exe", None),
            ("t64-renamed-sections-aspack.exe", None),
        ] {
            let f = fixture(name);
            assert_eq!(f.len(), base.len(), "{name}");
            let mut fields = name_fields.clone();
            if let Some(e) = extra {
                fields.push(e);
            }
            let stray: Vec<usize> = (0..f.len())
                .filter(|i| f[*i] != base[*i])
                .filter(|i| !fields.iter().any(|(a, b)| *i >= *a && *i < *b))
                .collect();
            assert!(stray.is_empty(), "{name} differs outside its name fields at {stray:?}");
            // This test proves the fixture claim - these files are t64.exe with only their section
            // names changed - and deliberately says nothing about the verdict. A section named
            // .themida is protector evidence by design, so the packing verdict on these files is
            // expected to differ from t64.exe's; asserting it here would test the detector's input,
            // not the fixture. What must match is every fact that does not come from a name.
            let p = parse(f).expect("parse");
            assert_eq!(p.parse_facts(), base_p.parse_facts(), "{name}: the name-free facts must match t64.exe");
            assert_eq!(
                p.sections
                    .iter()
                    .map(|s| (s.virtual_address, s.virtual_size, s.raw_offset, s.raw_size))
                    .collect::<Vec<_>>(),
                base_p
                    .sections
                    .iter()
                    .map(|s| (s.virtual_address, s.virtual_size, s.raw_offset, s.raw_size))
                    .collect::<Vec<_>>(),
                "{name}: section geometry must match t64.exe"
            );
            assert_eq!(p.imports.len(), base_p.imports.len(), "{name}");
            assert_eq!(p.exports.len(), base_p.exports.len(), "{name}");
            assert_eq!(p.rich.len(), base_p.rich.len(), "{name}");
            // The computed checksum is over the whole file, section names included, so it changes
            // with them by construction and is not a name-free fact.
            assert_eq!(p.exceptions.len(), base_p.exceptions.len(), "{name}");
            assert_eq!(
                p.relocs.as_ref().map(|r| (r.blocks, r.entries)),
                base_p.relocs.as_ref().map(|r| (r.blocks, r.entries)),
                "{name}"
            );
            assert_eq!(p.debug_entries.len(), base_p.debug_entries.len(), "{name}");
            assert_eq!(p.resources.len(), base_p.resources.len(), "{name}");
            assert_eq!(
                p.pdb.as_ref().map(|d| d.path.clone()),
                base_p.pdb.as_ref().map(|d| d.path.clone()),
                "{name}"
            );
        }
    }

    #[test]
    fn one_of_something_reads_as_one() {
        let d = DebugFacts { state: Presence::Present, reason: None, entries: 1 };
        assert_eq!(d.lines(), vec!["the debug directory has 1 entry".to_string()]);
        let r = RichFacts {
            state: Presence::Present,
            reason: None,
            dans_offset: 0x80,
            entries: vec![RichEntry { product_id: 0x5d, build: 2179, count: 3, tool: "linker".to_string() }],
            ..Default::default()
        };
        assert_eq!(
            r.lines()[0],
            "Rich header starts at file offset 0x80 and holds 1 build tool entry"
        );
    }

    #[test]
    fn relocations_absent_say_the_image_cannot_move() {
        let f = parse(sample()).expect("parse").reloc_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(
            f.lines(),
            vec![
                "no base relocation directory: the base relocation data directory entry is zero".to_string(),
                "with no relocation table the loader cannot move the image, so it only runs at the base it declares"
                    .to_string()
            ]
        );
    }

    #[test]
    fn relocations_unreadable_say_why() {
        let mut b = sample();
        with_dir(&mut b, 5, 0x5000, 0x10);
        let f = parse(b).expect("parse").reloc_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the base relocation table could not be read: the base relocation directory at rva 0x5000 does not map to file bytes"
                    .to_string()
            ]
        );
    }

    #[test]
    fn relocations_report_their_blocks_and_fixups() {
        let mut b = sample();
        with_dir(&mut b, 5, 0x1100, 0x10);
        reloc_block(&mut b, 0x300, 0x1000, 0x10, &[0x3004, 0x3008, 0, 0]);
        let f = parse(b).expect("parse").reloc_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.blocks, 1);
        assert_eq!(f.entries, 2);
        assert_eq!(f.targets_outside_image, 0);
        assert_eq!(f.past_declared_size, 0);
        assert!(f.stop.is_none(), "{:?}", f.stop);
        assert_eq!(f.lines(), vec!["1 relocation block, 2 fixups (by type: HIGHLOW (32-bit) 2)".to_string()]);
    }

    #[test]
    fn relocations_that_point_past_the_image_say_how_many() {
        let mut b = sample();
        with_dir(&mut b, 5, 0x1100, 0x10);
        reloc_block(&mut b, 0x300, 0x4000, 0x10, &[0x3004, 0x3008, 0, 0]);
        let f = parse(b).expect("parse").reloc_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.targets_outside_image, 2);
        assert_eq!(
            f.lines()[1],
            "2 of 2 relocation targets are past SizeOfImage, so applying them would write outside the image"
        );
    }

    #[test]
    fn relocations_that_run_past_the_declared_size_say_so() {
        let mut b = sample();
        with_dir(&mut b, 5, 0x1100, 8);
        reloc_block(&mut b, 0x300, 0x1000, 0x10, &[0x3004, 0, 0, 0]);
        let f = parse(b).expect("parse").reloc_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.declared_size, 8);
        assert_eq!(f.past_declared_size, 8);
        assert_eq!(
            f.lines()[1],
            "the blocks run 8 bytes past the directory's declared size of 8"
        );
    }

    #[test]
    fn a_section_header_that_wraps_does_not_panic_the_mapper() {
        let mut b = sample();
        put32(&mut b, 0x178 + 12, 0xffff_ff00);
        put32(&mut b, 0x178 + 8, 0xffff_fff0);
        let p = parse(b).expect("parse");
        for rva in [0xffff_ff10u32, 0xffff_ffff, 0x8000_0000, 0] {
            if let Some(off) = p.rva_to_offset(rva) {
                assert!(off < p.bytes.len(), "rva {rva:#x} mapped to {off:#x}, past the file");
            }
            let _ = p.section_of_rva(rva);
        }
    }

    #[test]
    fn a_relocation_target_that_wraps_is_counted_past_the_image() {
        let mut b = sample();
        with_dir(&mut b, 5, 0x1100, 0x10);
        reloc_block(&mut b, 0x300, 0xffff_ffff, 0x10, &[0x3ff4, 0x3008, 0, 0]);
        let f = parse(b).expect("parse").reloc_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.entries, 2);
        assert_eq!(f.targets_outside_image, 2);
    }

    #[test]
    fn a_real_relocation_table_reports_blocks_and_fixups() {
        let src = fixture("t64-signed-real.exe");
        let p = parse(src).expect("parse");
        let f = p.reloc_facts();
        assert_eq!(f.state, Presence::Present);
        assert!(f.blocks > 0);
        assert!(f.entries > 0);
        assert_eq!(f.targets_outside_image, 0);
        assert_eq!(f.past_declared_size, 0);
        assert!(f.stop.is_none(), "{:?}", f.stop);
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l.contains("relocation block")), "{:?}", pr.structure);
    }

    #[test]
    fn load_config_absent_says_the_directory_entry_is_zero() {
        let f = parse(sample()).expect("parse").load_config_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(f.lines(), vec!["no load configuration: the load config data directory entry is zero".to_string()]);
    }

    #[test]
    fn load_config_unreadable_says_why() {
        let mut b = sample();
        with_dir(&mut b, 10, 0x5000, 0x40);
        let f = parse(b).expect("parse").load_config_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the load configuration could not be read: the load configuration at rva 0x5000 does not map to file bytes"
                    .to_string()
            ]
        );
    }

    #[test]
    fn load_config_with_nothing_declared_says_so() {
        let mut b = sample();
        with_dir(&mut b, 10, 0x1100, 0x48);
        put32(&mut b, 0x300, 0x48);
        let f = parse(b).expect("parse").load_config_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(
            f.lines(),
            vec![
                "load configuration: 72 bytes declared".to_string(),
                "no security cookie is declared".to_string(),
                "no safe exception handler table is declared".to_string()
            ]
        );
    }

    #[test]
    fn load_config_says_where_the_cookie_and_the_handler_table_live() {
        let mut b = sample();
        with_dir(&mut b, 10, 0x1100, 0x48);
        put32(&mut b, 0x300, 0x48);
        put32(&mut b, 0x300 + 60, 0x40_1000);
        put32(&mut b, 0x300 + 64, 0x40_11f8);
        put32(&mut b, 0x300 + 68, 4);
        put32(&mut b, 0x19c, 0xe000_0020);
        put32(&mut b, 0x3f8, 0x1000);
        put32(&mut b, 0x3fc, 0x1010);
        let f = parse(b).expect("parse").load_config_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.seh_count, 4);
        assert_eq!(f.seh_entries_readable, 2);
        assert_eq!(
            f.lines(),
            vec![
                "load configuration: 72 bytes declared".to_string(),
                "security cookie at rva 0x1000 in section .text, bytes on disk, in a writable section".to_string(),
                "safe exception handler table: 4 entries, 2 of them map to file bytes; the table is at rva 0x11f8 in section .text, bytes on disk, in a writable section".to_string()
            ]
        );
    }

    #[test]
    fn load_config_fields_beyond_its_declared_size_are_not_part_of_it() {
        let mut b = sample();
        with_dir(&mut b, 10, 0x1100, 0x48);
        put32(&mut b, 0x300, 16);
        put32(&mut b, 0x300 + 60, 0x40_1000);
        put32(&mut b, 0x300 + 64, 0x40_11f8);
        put32(&mut b, 0x300 + 68, 4);
        let f = parse(b).expect("parse").load_config_facts();
        assert_eq!(f.state, Presence::Present);
        assert!(f.cookie.is_none());
        assert!(f.cookie_beyond_size);
        assert!(f.seh_table.is_none());
        assert!(f.seh_beyond_size);
        assert_eq!(
            f.lines(),
            vec![
                "load configuration: 16 bytes declared".to_string(),
                "the declared 16 bytes end before the security cookie field, so a cookie there is not part of this structure".to_string(),
                "the declared 16 bytes end before the safe exception handler table fields, so a table there is not part of this structure".to_string()
            ]
        );
    }

    #[test]
    fn exceptions_absent_says_the_directory_entry_is_zero() {
        let f = parse(sample()).expect("parse").exception_facts();
        assert_eq!(f.state, Presence::Absent);
        assert_eq!(f.lines(), vec!["no exception directory: the exception data directory entry is zero".to_string()]);
    }

    #[test]
    fn exceptions_unreadable_says_why() {
        let mut b = sample();
        with_dir(&mut b, 3, 0x5000, 0x18);
        let f = parse(b).expect("parse").exception_facts();
        assert_eq!(f.state, Presence::Unreadable);
        assert_eq!(
            f.lines(),
            vec![
                "the exception table could not be read: the exception directory at rva 0x5000 does not map to file bytes"
                    .to_string()
            ]
        );
    }

    #[test]
    fn exceptions_present_report_their_count() {
        let mut b = sample();
        with_dir(&mut b, 3, 0x1100, 0x24);
        for i in 0..3usize {
            put32(&mut b, 0x300 + i * 12, 0x1000 + i as u32 * 0x10);
            put32(&mut b, 0x304 + i * 12, 0x1010 + i as u32 * 0x10);
            put32(&mut b, 0x308 + i * 12, 0x1180);
        }
        let f = parse(b).expect("parse").exception_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.entries, 3);
        assert!(!f.unfinished);
        assert_eq!(
            f.lines(),
            vec!["3 exception table entries (12 bytes each: begin rva, end rva, unwind rva)".to_string()]
        );
    }

    #[test]
    fn exceptions_that_run_out_of_bytes_say_so() {
        let mut b = sample();
        with_dir(&mut b, 3, 0x11f0, 0x30);
        put32(&mut b, 0x3f0, 0x1000);
        put32(&mut b, 0x3f4, 0x1010);
        put32(&mut b, 0x3f8, 0x1180);
        let f = parse(b).expect("parse").exception_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.entries, 1);
        assert!(f.unfinished);
        assert_eq!(f.stopped_at, Some(0x11fc));
        assert_eq!(
            f.lines(),
            vec![
                "1 exception table entry (12 bytes each: begin rva, end rva, unwind rva)".to_string(),
                "the exception table stops after 1 entry at rva 0x11fc because the bytes ran out mid-entry".to_string()
            ]
        );
    }

    #[test]
    fn a_stale_exception_table_says_the_table_survived_and_nothing_resolves() {
        let src = fixture("t64-upx.exe");
        let p = parse(src).expect("parse");
        let f = p.exception_facts();
        assert_eq!(f.state, Presence::Present);
        assert!(f.entries > 0);
        assert_eq!(f.unwind_unreadable, f.entries);
        assert_eq!(f.unwind_unmapped, f.entries);
        let lines = f.lines();
        assert!(
            lines.iter().any(|l| l
                == "none of them resolves: every unwind rva is outside the file's sections, so the table is stale and names unwind records this file does not hold"),
            "{lines:?}"
        );
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l.contains("the table is stale")), "{:?}", pr.structure);
    }

    #[test]
    fn a_real_exception_table_counts_its_unreadable_unwind_info() {
        let src = fixture("t64-signed-real.exe");
        let clean = parse(src.clone()).expect("parse");
        let f = clean.exception_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.entries, 240);
        assert_eq!(f.unwind_unreadable, 0);
        let (rva, _size) = clean.dir(3);
        let off = clean.rva_to_offset(rva).expect("mapped") as usize;
        let mut b = src.clone();
        put32(&mut b, off + 8, 0x7fff_0000);
        let p = parse(b.clone()).expect("parse");
        let f = p.exception_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.entries, 240);
        assert_eq!(f.unwind_unreadable, 1);
        assert_eq!(
            f.lines()[0],
            "240 exception table entries (12 bytes each: begin rva, end rva, unwind rva), 1 with unwind information that could not be decoded"
        );
        assert_eq!(p.sections.len(), clean.sections.len());
        assert!(p.bytes == b, "the kept bytes are the file as it is");
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l.starts_with("240 exception table entries")), "{:?}", pr.structure);
    }

    fn put64(b: &mut [u8], off: usize, v: u64) {
        put32(b, off, v as u32);
        put32(b, off + 4, (v >> 32) as u32);
    }

    /// The first zero run of `need` bytes inside .rdata that is also inside
    /// the section's virtual size, so a structure placed there maps to file
    /// bytes and lives in a section.
    fn room_in_rdata(b: &[u8], need: usize) -> u32 {
        let pe = rd32(b, 0x3c) as usize;
        let n = u16::from_le_bytes([b[pe + 6], b[pe + 7]]) as usize;
        let opt = pe + 24;
        let sh = opt + u16::from_le_bytes([b[pe + 20], b[pe + 21]]) as usize;
        for i in 0..n {
            let o = sh + i * 40;
            if !b[o..o + 8].starts_with(b".rdata") {
                continue;
            }
            let vs = rd32(b, o + 8);
            let va = rd32(b, o + 12);
            let rs = rd32(b, o + 16);
            let rp = rd32(b, o + 20) as usize;
            let seg = &b[rp..rp + rs as usize];
            let mut run = 0usize;
            for (j, x) in seg.iter().enumerate() {
                if *x == 0 {
                    run += 1;
                    if run == need {
                        let start = j + 1 - need;
                        let rva = va + start as u32;
                        if (start as u32) + need as u32 <= vs {
                            return rva;
                        }
                    }
                } else {
                    run = 0;
                }
            }
        }
        panic!("no zero room in .rdata");
    }

    #[test]
    fn a_real_fixture_with_a_tls_directory_reports_callbacks_and_where_they_live() {
        let src = fixture("t64-signed-real.exe");
        let clean = parse(src.clone()).expect("parse");
        let base = clean.headers.image_base;
        let pe = rd32(&src, 0x3c) as usize;
        let opt = pe + 24;
        let dd = opt + if u16::from_le_bytes([src[opt], src[opt + 1]]) == 0x20b { 112 } else { 96 };
        let rva = room_in_rdata(&src, 0x60);
        let off = clean.rva_to_offset(rva).expect("mapped") as usize;
        let mut b = src.clone();
        put32(&mut b, dd + 8 * 9, rva);
        put32(&mut b, dd + 8 * 9 + 4, 40);
        put64(&mut b, off, base + rva as u64);
        put64(&mut b, off + 8, base + rva as u64);
        put64(&mut b, off + 16, base + rva as u64);
        put64(&mut b, off + 24, base + rva as u64 + 0x30);
        put32(&mut b, off + 32, 0);
        put32(&mut b, off + 36, 0);
        put64(&mut b, off + 0x30, base + 0x1000);
        put64(&mut b, off + 0x38, base + 0x40000);
        put64(&mut b, off + 0x40, 0);

        let p = parse(b.clone()).expect("a real file with a TLS directory must parse");
        assert_eq!(p.sections.len(), clean.sections.len());
        assert!(p.bytes == b, "the kept bytes are the file as it is");
        let f = p.tls_facts();
        assert_eq!(f.state, Presence::Present);
        assert_eq!(f.callbacks.len(), 2);
        assert_eq!(f.callbacks[0].rva, Some(0x1000));
        assert_eq!(f.callbacks[0].section.as_deref(), Some(".text"));
        assert!(f.callbacks[0].maps_to_file_bytes);
        assert!(f.callbacks[0].executable);
        assert!(!f.callbacks[0].outside_image);
        assert_eq!(f.callbacks[1].rva, Some(0x40000));
        assert_eq!(f.callbacks[1].section, None);
        assert!(f.callbacks[1].outside_image);
        let lines = f.lines();
        assert_eq!(lines[0], "2 TLS callback(s) run before the entry point");
        assert_eq!(
            lines[2],
            "TLS callback 2: rva 0x40000 outside every section, no bytes on disk, past SizeOfImage"
        );
        assert_eq!(lines[3], "1 of 2 TLS callback(s) point past SizeOfImage, 1 of them have no bytes on disk");
        let pr = crate::profile::build(&p, &[], None);
        assert!(pr.structure.iter().any(|l| l == &lines[1]), "{:?}", pr.structure);
    }

    #[test]
    fn section_flags_are_named_in_words() {
        let mut b = sample();
        put32(&mut b, 0x178 + 36, 0xe000_0040);
        let p = parse(b).expect("parse");
        let f = p.section_facts();
        assert!(f[0].writable && f[0].executable && !f[0].code);
        assert_eq!(
            f[0].flag_words,
            vec!["writable and executable".to_string(), "executable with no code flag".to_string()]
        );
        let plain = parse(sample()).expect("parse").section_facts();
        assert!(plain[0].flag_words.is_empty(), "{:?}", plain[0].flag_words);
    }

    #[test]
    fn a_named_resource_type_keeps_its_name() {
        let mut b = sample();
        let dir = OH + 96 + 2 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x100);
        let base = 0x300usize;
        put16(&mut b, base + 12, 1);
        put16(&mut b, base + 14, 0);
        put32(&mut b, base + 16, 0x8000_0040);
        put32(&mut b, base + 20, 0x8000_0080);
        let name_at = base + 0x40;
        put16(&mut b, name_at, 12);
        for (i, c) in "CUSTOM".encode_utf16().enumerate() {
            put16(&mut b, name_at + 2 + i * 2, c);
        }
        let sub = base + 0x80;
        put16(&mut b, sub + 12, 0);
        put16(&mut b, sub + 14, 1);
        put32(&mut b, sub + 16, 7);
        put32(&mut b, sub + 20, 0xc0);
        let leaf = base + 0xc0;
        put32(&mut b, leaf, 0x1000);
        put32(&mut b, leaf + 4, 0x40);
        let p = parse(b).expect("parse");
        assert_eq!(p.resources.len(), 1, "{:?}", p.resources.len());
        let r = &p.resources[0];
        assert_eq!(r.type_label.as_deref(), Some("CUSTOM"));
        assert_eq!(r.id, 7);
        assert_eq!(r.size, 0x40);
        assert_eq!(r.lang_name, "neutral");
    }

    #[test]
    fn a_string_table_block_yields_its_strings() {
        let mut b = sample();
        let dir = OH + 96 + 2 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x100);
        let base = 0x300usize;
        put16(&mut b, base + 12, 0);
        put16(&mut b, base + 14, 1);
        put32(&mut b, base + 16, 6);
        put32(&mut b, base + 20, 0x8000_0080);
        let sub = base + 0x80;
        put16(&mut b, sub + 12, 0);
        put16(&mut b, sub + 14, 1);
        put32(&mut b, sub + 16, 1);
        put32(&mut b, sub + 20, 0xc0);
        let leaf = base + 0xc0;
        put32(&mut b, leaf, 0x1140);
        put32(&mut b, leaf + 4, 0x40);
        let data = base + 0x40;
        put16(&mut b, data, 5);
        for (i, c) in "Hello".encode_utf16().enumerate() {
            put16(&mut b, data + 2 + i * 2, c);
        }
        let p = parse(b).expect("parse");
        assert_eq!(p.string_tables, vec!["Hello".to_string()], "{:?}", p.string_tables);
    }

    #[test]
    fn an_icon_group_lists_its_images() {
        let mut b = sample();
        let dir = OH + 96 + 2 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x100);
        let base = 0x300usize;
        put16(&mut b, base + 12, 0);
        put16(&mut b, base + 14, 1);
        put32(&mut b, base + 16, 14);
        put32(&mut b, base + 20, 0x8000_0080);
        let sub = base + 0x80;
        put16(&mut b, sub + 12, 0);
        put16(&mut b, sub + 14, 1);
        put32(&mut b, sub + 16, 1);
        put32(&mut b, sub + 20, 0xc0);
        let leaf = base + 0xc0;
        put32(&mut b, leaf, 0x1140);
        put32(&mut b, leaf + 4, 0x40);
        let data = base + 0x40;
        put16(&mut b, data, 0);
        put16(&mut b, data + 2, 1);
        put16(&mut b, data + 4, 2);
        let e = data + 6;
        b[e] = 16;
        b[e + 1] = 16;
        b[e + 2] = 0;
        put16(&mut b, e + 4, 1);
        put16(&mut b, e + 6, 32);
        put32(&mut b, e + 8, 0x2e8);
        put16(&mut b, e + 12, 1);
        let e2 = e + 14;
        b[e2] = 32;
        b[e2 + 1] = 32;
        put16(&mut b, e2 + 6, 32);
        put16(&mut b, e2 + 12, 2);
        let p = parse(b).expect("parse");
        assert_eq!(p.icon_groups.len(), 1, "{:?}", p.icon_groups.len());
        let g = &p.icon_groups[0];
        assert_eq!(g.kind, "icon");
        assert_eq!(g.count, 2);
        assert_eq!(g.icons.len(), 2);
        assert_eq!(g.icons[0].width, 16);
        assert_eq!(g.icons[0].bit_count, 32);
        assert_eq!(g.icons[0].bytes, 0x2e8);
        assert_eq!(g.icons[0].id, 1);
        assert_eq!(g.icons[1].width, 32);
    }

    #[test]
    fn a_bound_import_table_with_forwarders_stays_aligned() {
        let mut b = sample();
        let dir = OH + 96 + 11 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x80);
        let t = 0x300usize;
        put32(&mut b, t, 1_600_000_000);
        put16(&mut b, t + 4, 0x40);
        put16(&mut b, t + 6, 2);
        put32(&mut b, t + 8, 1_600_000_001);
        put16(&mut b, t + 12, 0x60);
        put32(&mut b, t + 16, 1_600_000_002);
        put16(&mut b, t + 20, 0x70);
        put32(&mut b, t + 24, 1_600_000_003);
        put16(&mut b, t + 28, 0x80);
        put16(&mut b, t + 30, 0);
        b[t + 0x40..t + 0x46].copy_from_slice(b"A.dll\0");
        b[t + 0x60..t + 0x67].copy_from_slice(b"f1.dll\0");
        b[t + 0x70..t + 0x77].copy_from_slice(b"f2.dll\0");
        b[t + 0x80..t + 0x86].copy_from_slice(b"B.dll\0");
        let p = parse(b).expect("parse");
        let got: Vec<(String, String)> = p.bound_imports.iter().map(|x| (x.kind.clone(), x.dll.clone())).collect();
        assert_eq!(
            got,
            vec![
                ("module".to_string(), "A.dll".to_string()),
                ("forwarder".to_string(), "f1.dll".to_string()),
                ("forwarder".to_string(), "f2.dll".to_string()),
                ("module".to_string(), "B.dll".to_string()),
            ],
            "the 0x400-byte synthetic image bound_import_forwarder_sample must keep one entry per descriptor and per forwarder reference"
        );
        assert_eq!(p.bound_imports[0].forwarders, 2);
        assert_eq!(p.bound_imports[3].timestamp, 1_600_000_003);
    }

    #[test]
    fn a_resource_far_larger_than_its_type_is_named_with_its_language() {
        let mut b = sample();
        let dir = OH + 96 + 2 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x100);
        let base = 0x300usize;
        put16(&mut b, base + 12, 0);
        put16(&mut b, base + 14, 1);
        put32(&mut b, base + 16, 24);
        put32(&mut b, base + 20, 0x8000_0060);
        let sub1 = base + 0x60;
        put16(&mut b, sub1 + 12, 0);
        put16(&mut b, sub1 + 14, 1);
        put32(&mut b, sub1 + 16, 1);
        put32(&mut b, sub1 + 20, 0x8000_0080);
        let sub2 = base + 0x80;
        put16(&mut b, sub2 + 12, 0);
        put16(&mut b, sub2 + 14, 1);
        put32(&mut b, sub2 + 16, 0x409);
        put32(&mut b, sub2 + 20, 0xc0);
        let leaf = base + 0xc0;
        put32(&mut b, leaf, 0x1000);
        put32(&mut b, leaf + 4, 0x20_0000);
        let p = parse(b).expect("parse");
        let lines = p.resource_summary();
        assert!(lines[0].contains("en-US"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("above the 1048576-byte mark")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("MANIFEST: 1 entry")), "{lines:?}");
    }

    #[test]
    fn a_bound_import_without_an_import_descriptor_is_reported() {
        let mut b = sample();
        let dir = OH + 96 + 11 * 8;
        put32(&mut b, dir, 0x1100);
        put32(&mut b, dir + 4, 0x40);
        let t = 0x300usize;
        put32(&mut b, t, 1_600_000_000);
        put16(&mut b, t + 4, 0x20);
        put16(&mut b, t + 6, 0);
        b[t + 0x20..t + 0x20 + 13].copy_from_slice(b"KERNEL32.dll\0");
        let p = parse(b).expect("parse");
        assert!(
            p.warnings.iter().any(|w| w.contains("no matching import descriptor")),
            "{:?}",
            p.warnings
        );
    }

    #[test]
    fn language_ids_get_readable_names() {
        assert_eq!(super::lang_name(0x409), "en-US");
        assert_eq!(super::lang_name(0), "neutral");
        assert_eq!(super::lang_name(0x1234), "lang 0x1234");
    }

    #[test]
    fn ordinal_tables_answer_only_for_known_pairs() {
        assert_eq!(crate::ordinals::resolve("WS2_32.dll", 23), Some("socket"));
        assert_eq!(crate::ordinals::resolve("wsock32.dll", 23), Some("recvfrom"));
        assert_eq!(crate::ordinals::resolve("oleaut32.dll", 6), Some("SysFreeString"));
        assert_eq!(crate::ordinals::resolve("kernel32.dll", 6), None);
        assert_eq!(
            crate::ordinals::display_name("ws2_32.dll", "ordinal#23", 23),
            "ordinal#23 (socket, ordinal table)"
        );
    }
}

#[cfg(test)]
mod export_ordinal_tests {
    use super::*;

    fn synth_export_dll(base: u32, names: &[Option<&str>]) -> Vec<u8> {
        let nfuncs = names.len() as u32;
        let named: Vec<(u16, &str)> = names.iter().enumerate().filter_map(|(i, n)| n.map(|s| (i as u16, s))).collect();
        let nnames = named.len() as u32;
        let sec_rva = 0x1000u32;
        let sec_raw = 0x200usize;
        let funcs_at = 0x40usize;
        let names_at = funcs_at + nfuncs as usize * 4;
        let ords_at = names_at + nnames as usize * 4;
        let strs_at = ords_at + nnames as usize * 2;
        let mut strings: Vec<u8> = Vec::new();
        let intern = |t: &str, strings: &mut Vec<u8>| -> u32 {
            let o = strs_at + strings.len();
            strings.extend_from_slice(t.as_bytes());
            strings.push(0);
            sec_rva + o as u32
        };
        let module_rva = intern("synth.dll", &mut strings);
        let name_rvas: Vec<u32> = named.iter().map(|(_, n)| intern(n, &mut strings)).collect();
        let sec_size = (strs_at + strings.len() + 0x1000) & !0xfff;
        let mut sec = vec![0u8; sec_size];
        let put = |sec: &mut Vec<u8>, at: usize, v: u32| sec[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut sec, 0x0c, module_rva);
        put(&mut sec, 0x10, base);
        put(&mut sec, 0x14, nfuncs);
        put(&mut sec, 0x18, nnames);
        put(&mut sec, 0x1c, sec_rva + funcs_at as u32);
        put(&mut sec, 0x20, sec_rva + names_at as u32);
        put(&mut sec, 0x24, sec_rva + ords_at as u32);
        for i in 0..nfuncs as usize {
            put(&mut sec, funcs_at + i * 4, sec_rva + 0x100);
        }
        for (k, (idx, _name)) in named.iter().enumerate() {
            put(&mut sec, names_at + k * 4, name_rvas[k]);
            sec[ords_at + k * 2..ords_at + k * 2 + 2].copy_from_slice(&idx.to_le_bytes());
        }
        sec[strs_at..strs_at + strings.len()].copy_from_slice(&strings);
        let mut f = vec![0u8; sec_raw];
        f[0] = b'M';
        f[1] = b'Z';
        f[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        f[0x80..0x84].copy_from_slice(b"PE\0\0");
        f[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
        f[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        f[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
        f[0x96..0x98].copy_from_slice(&0x2102u16.to_le_bytes());
        let opt = 0x98usize;
        f[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        f[opt + 0x04..opt + 0x08].copy_from_slice(&(sec_size as u32).to_le_bytes());
        f[opt + 0x10..opt + 0x14].copy_from_slice(&sec_rva.to_le_bytes());
        f[opt + 0x1c..opt + 0x20].copy_from_slice(&sec_rva.to_le_bytes());
        f[opt + 0x20..opt + 0x24].copy_from_slice(&0x1000u32.to_le_bytes());
        f[opt + 0x24..opt + 0x28].copy_from_slice(&(sec_raw as u32).to_le_bytes());
        f[opt + 0x38..opt + 0x3c].copy_from_slice(&(sec_rva + sec_size as u32).to_le_bytes());
        f[opt + 0x3c..opt + 0x40].copy_from_slice(&(sec_raw as u32).to_le_bytes());
        f[opt + 0x44..opt + 0x46].copy_from_slice(&3u16.to_le_bytes());
        f[opt + 0x5c..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        f[opt + 0x60..opt + 0x64].copy_from_slice(&sec_rva.to_le_bytes());
        f[opt + 0x64..opt + 0x68].copy_from_slice(&40u32.to_le_bytes());
        let sh = opt + 0xe0;
        f[sh..sh + 5].copy_from_slice(b".edat");
        f[sh + 8..sh + 12].copy_from_slice(&(sec_size as u32).to_le_bytes());
        f[sh + 12..sh + 16].copy_from_slice(&sec_rva.to_le_bytes());
        f[sh + 16..sh + 20].copy_from_slice(&(sec_size as u32).to_le_bytes());
        f[sh + 20..sh + 24].copy_from_slice(&(sec_raw as u32).to_le_bytes());
        f[sh + 36..sh + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        f.extend_from_slice(&sec);
        f
    }

    #[test]
    fn an_export_carries_the_ordinal_the_module_publishes() {
        let p = parse(synth_export_dll(7, &[Some("Alpha"), Some("Beta")])).expect("parse");
        assert_eq!(p.exports.len(), 2, "{:?}", p.exports);
        assert_eq!(p.exports[0].name.as_deref(), Some("Alpha"));
        assert_eq!(p.exports[0].ordinal, Some(7), "the base is added to the table index: {:?}", p.exports);
        assert_eq!(p.exports[1].ordinal, Some(8), "{:?}", p.exports);
    }

    #[test]
    fn an_export_with_no_name_is_kept_with_its_ordinal() {
        let p = parse(synth_export_dll(3, &[Some("Alpha"), None, Some("Gamma")])).expect("parse");
        assert_eq!(p.exports.len(), 3, "every function in the address table is an export: {:?}", p.exports);
        assert_eq!(p.exports[0].name.as_deref(), Some("Alpha"));
        assert_eq!(p.exports[0].ordinal, Some(3));
        assert_eq!(p.exports[1].name, None);
        assert_eq!(p.exports[1].ordinal, Some(4), "{:?}", p.exports[1]);
        assert_eq!(p.exports[2].name.as_deref(), Some("Gamma"));
        assert_eq!(p.exports[2].ordinal, Some(5));
    }

    #[test]
    fn a_module_that_exports_only_by_ordinal_still_lists_them() {
        let p = parse(synth_export_dll(1, &[None, None])).expect("parse");
        assert_eq!(p.exports.len(), 2, "{:?}", p.exports);
        assert!(p.exports.iter().all(|e| e.name.is_none()));
        assert_eq!(p.exports[0].ordinal, Some(1));
        assert_eq!(p.exports[1].ordinal, Some(2));
    }

    #[test]
    fn a_module_with_more_names_than_the_old_ceiling_keeps_them_and_its_ordinals() {
        let names: Vec<String> = (0..4100).map(|i| format!("Export{i}")).collect();
        let refs: Vec<Option<&str>> = names.iter().map(|s| Some(s.as_str())).collect();
        let p = parse(synth_export_dll(1, &refs)).expect("parse");
        assert_eq!(p.exports.len(), 4100, "the table lists 4100 names");
        assert!(p.exports.iter().all(|e| e.ordinal.is_some()), "every entry came from our own table read");
        assert_eq!(p.exports[0].ordinal, Some(1));
        assert_eq!(p.exports[4099].ordinal, Some(4100));
    }

    #[test]
    fn the_forwarder_fixture_keeps_its_forwarder_when_the_tie_goes_to_our_reader() {
        let bytes = std::fs::read("tests/fixtures/t64-proxy.exe").expect("fixture");
        let p = parse(bytes).expect("parse");
        assert_eq!(p.exports.len(), 1);
        assert_eq!(p.exports[0].name.as_deref(), Some("GetFileVersionInfoW"));
        assert_eq!(p.exports[0].forwarded_to.as_deref(), Some("real32.GetFileVersionInfoW"));
    }

    #[test]
    fn a_truncated_export_directory_still_yields_no_panic_and_no_junk() {
        let full = synth_export_dll(3, &[Some("One"), Some("Two")]);
        for cut in [0x200usize, 0x300, 0x400, full.len() / 2, full.len() - 1] {
            let _ = parse(full[..cut.min(full.len())].to_vec());
        }
        let mut junk = full.clone();
        for b in junk.iter_mut().skip(0x200).take(256) {
            *b = 0xff;
        }
        let _ = parse(junk);
    }
}

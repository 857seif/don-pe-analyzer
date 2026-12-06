use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"DONXCAT1";
const VERSION: u16 = 1;
const NONE: u32 = u32::MAX;
const MAX_PAYLOAD: usize = 64 << 20;
const MAX_MODULE_EXPORTS: u32 = 65_536;
const MAX_HOPS: u8 = 8;
const WALK_DEPTH: usize = 8;
const WALK_FILES: usize = 20_000;

pub const DEFAULT_INPUTS: &[&str] = &["tests/fixtures/t64-proxy.exe"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    ExportTable,
    OrdinalTable,
    ApiMetadata,
}

impl Source {
    fn code(self) -> u8 {
        match self {
            Source::ExportTable => 1,
            Source::OrdinalTable => 2,
            Source::ApiMetadata => 3,
        }
    }

    fn from_code(c: u8) -> Option<Source> {
        match c {
            1 => Some(Source::ExportTable),
            2 => Some(Source::OrdinalTable),
            3 => Some(Source::ApiMetadata),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Source::ExportTable => "export table",
            Source::OrdinalTable => "ordinal table",
            Source::ApiMetadata => "API metadata",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub ordinal: Option<u32>,
    pub name: Option<String>,
    pub forwarder: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Module {
    pub name: String,
    pub bits: u8,
    pub source: Source,
    pub exports: Vec<Entry>,
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Stats {
    pub modules: usize,
    pub exports: usize,
    pub named: usize,
    pub forwarders: usize,
    pub ordinal_tables: usize,
    pub metadata_modules: usize,
    pub bytes_on_disk: usize,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Wanted {
    Ordinal(u32),
    Name(String),
}

impl Wanted {
    pub fn text(&self) -> String {
        match self {
            Wanted::Ordinal(o) => format!("ordinal {o}"),
            Wanted::Name(n) => format!("the name {n}"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Why {
    NoSuchModule,
    NoSuchOrdinal,
    NoSuchName,
    OrdinalTableOnly,
    MetadataOnly,
    OtherBitness(u8),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Miss {
    pub module: String,
    pub wanted: Wanted,
    pub why: Why,
    pub carried: usize,
    pub bits: u8,
}

impl Miss {
    pub fn sentence(&self) -> String {
        let m = &self.module;
        let w = self.wanted.text();
        match self.why {
            Why::NoSuchModule => format!(
                "{m}: not in the export catalogue, so {w} is a miss and not a guess (no export table for that module was available when the catalogue was built)"
            ),
            Why::NoSuchOrdinal => format!(
                "{m} {w}: a miss - the catalogue carries {} entr{} for that module and that ordinal is not one of them; it never substitutes a nearby name",
                self.carried,
                if self.carried == 1 { "y" } else { "ies" }
            ),
            Why::NoSuchName => format!(
                "{m}: {w} is a miss - the catalogue carries {} entr{} for that module and that name is not one of them",
                self.carried,
                if self.carried == 1 { "y" } else { "ies" }
            ),
            Why::OrdinalTableOnly => format!(
                "{m}: {w} is a miss, and the catalogue carries only an ordinal table for that module ({} entr{}), so absence there says nothing about exports the table does not cover",
                self.carried,
                if self.carried == 1 { "y" } else { "ies" }
            ),
            Why::MetadataOnly => format!(
                "{m}: {w} is a miss - the catalogue carries {} name(s) for that module from the API metadata and no ordinal table for it, so an ordinal import there stays a number",
                self.carried
            ),
            Why::OtherBitness(b) => format!(
                "{m}: the catalogue carries that module for {b}-bit only, so a {}-bit lookup is a miss rather than a guess",
                self.bits
            ),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Resolution {
    pub module: String,
    pub bits: u8,
    pub ordinal: Option<u32>,
    pub name: Option<String>,
    pub source: Source,
    pub chain: Vec<String>,
}

impl Resolution {
    pub fn sentence(&self) -> String {
        let bits = if self.bits == 0 { String::new() } else { format!(", {}-bit", self.bits) };
        let ord = match self.ordinal {
            Some(o) => format!("ordinal {o}"),
            None => "no ordinal".to_string(),
        };
        let via = if self.chain.is_empty() { String::new() } else { format!(", reached through {}", self.chain.join(" then ")) };
        match &self.name {
            Some(n) => format!("{}!{n}: {ord} from the {}{bits}{via}", self.module, self.source.label()),
            None => format!("{} {ord}: exported without a name in the catalogue, so an import of it stays a number{bits}{via}", self.module),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Forwarded {
    pub module: String,
    pub name: Option<String>,
    pub ordinal: Option<u32>,
    pub target: String,
    pub chain: Vec<String>,
}

impl Forwarded {
    pub fn sentence(&self) -> String {
        let what = match (&self.name, self.ordinal) {
            (Some(n), _) => format!("{}!{n}", self.module),
            (None, Some(o)) => format!("{} ordinal {o}", self.module),
            (None, None) => self.module.clone(),
        };
        let host = self.target.split('.').next().unwrap_or(&self.target);
        format!(
            "{what}: the export is a forwarder to {}, and the catalogue does not carry {host}, so the module that implements it is unknown",
            self.target
        )
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Lookup {
    Resolved(Resolution),
    Forwarded(Forwarded),
    Miss(Miss),
}

impl Lookup {
    pub fn sentence(&self) -> String {
        match self {
            Lookup::Resolved(r) => r.sentence(),
            Lookup::Forwarded(f) => f.sentence(),
            Lookup::Miss(m) => m.sentence(),
        }
    }

    pub fn name(&self) -> Option<&str> {
        match self {
            Lookup::Resolved(r) => r.name.as_deref(),
            Lookup::Forwarded(f) => f.name.as_deref(),
            Lookup::Miss(_) => None,
        }
    }

    pub fn is_miss(&self) -> bool {
        matches!(self, Lookup::Miss(_))
    }
}

pub struct Catalogue {
    modules: Vec<Module>,
    stats: Stats,
}

impl Catalogue {
    pub fn load() -> Result<Catalogue, String> {
        Catalogue::from_file_bytes(include_bytes!("../data/export-catalogue.bin"))
    }

    pub fn from_file_bytes(raw: &[u8]) -> Result<Catalogue, String> {
        if raw.len() < 16 {
            return Err(format!("catalogue is {} bytes, too short to hold a header", raw.len()));
        }
        if &raw[..8] != MAGIC {
            return Err("catalogue header does not start with the catalogue magic".to_string());
        }
        let len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let want = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if len == 0 || len > MAX_PAYLOAD {
            return Err(format!("catalogue payload length {len} is outside 1..={MAX_PAYLOAD}"));
        }
        let body = raw.get(16..).ok_or_else(|| "catalogue has no payload".to_string())?;
        let payload = miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_PAYLOAD)
            .map_err(|e| format!("catalogue payload does not inflate: {e:?}"))?;
        if payload.len() != len {
            return Err(format!("catalogue says {len} bytes of payload and inflates to {}", payload.len()));
        }
        if fnv1a(&payload) != want {
            return Err("catalogue payload checksum does not match its header".to_string());
        }
        let mut c = Catalogue::decode(&payload)?;
        c.stats.bytes_on_disk = raw.len();
        Ok(c)
    }

    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn sentence(&self) -> String {
        let s = &self.stats;
        format!(
            "export catalogue: {} module(s), {} entr{}, {} named, {} forwarder(s), {} module(s) covered by an ordinal table only, {} module(s) from API metadata, {} bytes on disk",
            s.modules,
            s.exports,
            if s.exports == 1 { "y" } else { "ies" },
            s.named,
            s.forwarders,
            s.ordinal_tables,
            s.metadata_modules,
            s.bytes_on_disk
        )
    }

    pub fn by_ordinal(&self, module: &str, bits: u8, ordinal: u32) -> Lookup {
        self.lookup(module, bits, Wanted::Ordinal(ordinal), &mut Vec::new(), 0)
    }

    pub fn by_name(&self, module: &str, bits: u8, name: &str) -> Lookup {
        self.lookup(module, bits, Wanted::Name(name.to_string()), &mut Vec::new(), 0)
    }

    fn candidates(&self, name: &str, bits: u8) -> Vec<&Module> {
        let mut v: Vec<&Module> = self.modules.iter().filter(|m| m.name.eq_ignore_ascii_case(name)).collect();
        v.sort_by_key(|m| {
            let rank = match m.source {
                Source::ExportTable => 0,
                Source::OrdinalTable => 1,
                Source::ApiMetadata => 2,
            };
            let bit_rank = if bits != 0 && m.bits == bits { 0 } else if m.bits == 0 { 1 } else { 2 };
            (rank, bit_rank, m.bits)
        });
        v
    }

    fn lookup(&self, module: &str, bits: u8, wanted: Wanted, chain: &mut Vec<String>, hops: u8) -> Lookup {
        let cands = self.candidates(module, bits);
        if cands.is_empty() {
            return Lookup::Miss(Miss { module: module.to_string(), wanted, why: Why::NoSuchModule, carried: 0, bits });
        }
        let mut first_miss: Option<Miss> = None;
        for m in cands {
            if bits != 0 && m.bits != 0 && m.bits != bits {
                first_miss.get_or_insert(Miss { module: m.name.clone(), wanted: wanted.clone(), why: Why::OtherBitness(m.bits), carried: m.exports.len(), bits });
                continue;
            }
            let found = match &wanted {
                Wanted::Ordinal(o) => m
                    .exports
                    .binary_search_by(|e| match e.ordinal {
                        Some(eo) => eo.cmp(o),
                        None => Ordering::Greater,
                    })
                    .ok()
                    .map(|i| &m.exports[i]),
                Wanted::Name(n) => m.exports.iter().find(|e| e.name.as_deref() == Some(n.as_str())),
            };
            let Some(entry) = found else {
                let why = match (&wanted, m.source) {
                    (Wanted::Ordinal(_), Source::OrdinalTable) => Why::NoSuchOrdinal,
                    (Wanted::Ordinal(_), Source::ApiMetadata) => Why::MetadataOnly,
                    (Wanted::Name(_), Source::OrdinalTable) => Why::OrdinalTableOnly,
                    (Wanted::Name(_), Source::ApiMetadata) => Why::NoSuchName,
                    _ => Why::NoSuchName,
                };
                first_miss.get_or_insert(Miss { module: m.name.clone(), wanted: wanted.clone(), why, carried: m.exports.len(), bits: m.bits });
                continue;
            };
            if let Some(fwd) = &entry.forwarder {
                return self.follow(m, entry, fwd, chain, hops, bits);
            }
            return Lookup::Resolved(Resolution {
                module: m.name.clone(),
                bits: m.bits,
                ordinal: entry.ordinal,
                name: entry.name.clone(),
                source: m.source,
                chain: chain.clone(),
            });
        }
        Lookup::Miss(first_miss.unwrap_or(Miss { module: module.to_string(), wanted, why: Why::NoSuchModule, carried: 0, bits }))
    }

    fn follow(&self, m: &Module, entry: &Entry, fwd: &str, chain: &mut Vec<String>, hops: u8, bits: u8) -> Lookup {
        let label = match &entry.name {
            Some(n) => format!("{}!{n}", m.name),
            None => match entry.ordinal {
                Some(o) => format!("{} ordinal {o}", m.name),
                None => m.name.clone(),
            },
        };
        chain.push(format!("{label} -> {fwd}"));
        let (target_module, target_name) = match fwd.split_once('.') {
            Some((a, b)) if !a.is_empty() && !b.is_empty() => (a, b),
            _ => {
                return Lookup::Forwarded(Forwarded {
                    module: m.name.clone(),
                    name: entry.name.clone(),
                    ordinal: entry.ordinal,
                    target: fwd.to_string(),
                    chain: chain.clone(),
                })
            }
        };
        if hops + 1 >= MAX_HOPS {
            return Lookup::Resolved(Resolution {
                module: m.name.clone(),
                bits: m.bits,
                ordinal: entry.ordinal,
                name: entry.name.clone(),
                source: m.source,
                chain: chain.clone(),
            });
        }
        let mut next = Lookup::Miss(Miss { module: target_module.to_string(), wanted: Wanted::Name(target_name.to_string()), why: Why::NoSuchModule, carried: 0, bits });
        for cand in [target_module.to_string(), format!("{target_module}.dll")] {
            next = self.lookup(&cand, bits, Wanted::Name(target_name.to_string()), chain, hops + 1);
            if !next.is_miss() {
                break;
            }
        }
        match next {
            Lookup::Miss(_) => Lookup::Forwarded(Forwarded {
                module: m.name.clone(),
                name: entry.name.clone(),
                ordinal: entry.ordinal,
                target: fwd.to_string(),
                chain: chain.clone(),
            }),
            other => other,
        }
    }

    fn decode(payload: &[u8]) -> Result<Catalogue, String> {
        let mut r = Reader { b: payload, at: 0 };
        let version = r.u16()?;
        if version != VERSION {
            return Err(format!("catalogue payload version {version} is not {VERSION}"));
        }
        let _flags = r.u16()?;
        let module_count = r.u32()? as usize;
        let export_count = r.u32()? as usize;
        let pool_len = r.u32()? as usize;
        if module_count > 100_000 {
            return Err(format!("catalogue claims {module_count} modules"));
        }
        if export_count > 4_000_000 {
            return Err(format!("catalogue claims {export_count} entries"));
        }
        let mods_at = r.at;
        let exports_at = mods_at + module_count * 16;
        let pool_at = exports_at + export_count * 12;
        if pool_at + pool_len > payload.len() {
            return Err("catalogue tables run past the end of the payload".to_string());
        }
        let pool = &payload[pool_at..pool_at + pool_len];
        let mut modules = Vec::with_capacity(module_count);
        for i in 0..module_count {
            let o = mods_at + i * 16;
            let name_off = u32::from_le_bytes([payload[o], payload[o + 1], payload[o + 2], payload[o + 3]]) as usize;
            let first = u32::from_le_bytes([payload[o + 4], payload[o + 5], payload[o + 6], payload[o + 7]]) as usize;
            let count = u32::from_le_bytes([payload[o + 8], payload[o + 9], payload[o + 10], payload[o + 11]]) as usize;
            let bits = payload[o + 12];
            let source = Source::from_code(payload[o + 13]).ok_or_else(|| format!("module {i} has source code {}", payload[o + 13]))?;
            if first + count > export_count {
                return Err(format!("module {i} claims entries past the entry table"));
            }
            let name = pool_str(pool, name_off)?.to_string();
            let mut exports = Vec::with_capacity(count);
            for j in first..first + count {
                let e = exports_at + j * 12;
                let ordinal = u32::from_le_bytes([payload[e], payload[e + 1], payload[e + 2], payload[e + 3]]);
                let name_off = u32::from_le_bytes([payload[e + 4], payload[e + 5], payload[e + 6], payload[e + 7]]) as usize;
                let fwd_off = u32::from_le_bytes([payload[e + 8], payload[e + 9], payload[e + 10], payload[e + 11]]) as usize;
                exports.push(Entry {
                    ordinal: if ordinal == NONE { None } else { Some(ordinal) },
                    name: if name_off == NONE as usize { None } else { Some(pool_str(pool, name_off)?.to_string()) },
                    forwarder: if fwd_off == NONE as usize { None } else { Some(pool_str(pool, fwd_off)?.to_string()) },
                });
            }
            modules.push(Module { name, bits, source, exports });
        }
        let mut stats = Stats { modules: modules.len(), ..Stats::default() };
        for m in &modules {
            stats.exports += m.exports.len();
            stats.named += m.exports.iter().filter(|e| e.name.is_some()).count();
            stats.forwarders += m.exports.iter().filter(|e| e.forwarder.is_some()).count();
            match m.source {
                Source::OrdinalTable => stats.ordinal_tables += 1,
                Source::ApiMetadata => stats.metadata_modules += 1,
                Source::ExportTable => {}
            }
        }
        Ok(Catalogue { modules, stats })
    }
}

fn pool_str(pool: &[u8], off: usize) -> Result<&str, String> {
    if off >= pool.len() {
        return Err(format!("string offset {off} is past the pool of {} bytes", pool.len()));
    }
    let tail = &pool[off..];
    let end = tail.iter().position(|&c| c == 0).ok_or_else(|| format!("string at offset {off} is not terminated"))?;
    std::str::from_utf8(&tail[..end]).map_err(|e| format!("string at offset {off} is not utf-8: {e}"))
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn u16(&mut self) -> Result<u16, String> {
        let s = self.b.get(self.at..self.at + 2).ok_or_else(|| "payload ends inside a header field".to_string())?;
        self.at += 2;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let s = self.b.get(self.at..self.at + 4).ok_or_else(|| "payload ends inside a header field".to_string())?;
        self.at += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
}

fn fnv1a(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &c in b {
        h ^= c as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

pub struct BuildReport {
    pub stats: Stats,
    pub skipped: Vec<String>,
    pub written: usize,
}

pub fn shared() -> Option<&'static Catalogue> {
    static LOADED: std::sync::OnceLock<Option<Catalogue>> = std::sync::OnceLock::new();
    LOADED.get_or_init(|| Catalogue::load().ok()).as_ref()
}

pub fn read_api_bindings(text: &str) -> Vec<RawModule> {
    let mut out: BTreeMap<String, RawModule> = BTreeMap::new();
    for line in text.lines() {
        let Some(at) = line.find("link!(\"") else { continue };
        let rest = &line[at + 7..];
        let Some(end) = rest.find('"') else { continue };
        let module = &rest[..end];
        if !module.to_ascii_lowercase().ends_with(".dll") {
            continue;
        }
        let Some(fn_at) = rest[end..].find("fn ") else { continue };
        let after = &rest[end + fn_at + 3..];
        let name: String = after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.is_empty() || name.len() > 200 {
            continue;
        }
        let key = module.to_ascii_lowercase();
        let e = out.entry(key).or_insert_with(|| RawModule { name: module.to_string(), bits: 0, source: Source::ApiMetadata, exports: Vec::new() });
        if !e.exports.iter().any(|x| x.name.as_deref() == Some(name.as_str())) {
            e.exports.push(Entry { ordinal: None, name: Some(name), forwarder: None });
        }
    }
    out.into_values().collect()
}

pub fn api_bindings_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let reg = PathBuf::from(home).join(".cargo").join("registry").join("src");
    for e in std::fs::read_dir(reg).ok()?.flatten() {
        let p = e.path().join("windows-sys-0.59.0").join("src");
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

pub fn default_inputs() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = DEFAULT_INPUTS.iter().map(PathBuf::from).collect();
    if let Some(d) = api_bindings_dir() {
        v.push(d);
    }
    v
}

pub fn build(inputs: &[PathBuf]) -> Result<(Vec<u8>, BuildReport), String> {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    for p in inputs {
        let mut found = Vec::new();
        collect(p, 0, &mut found)?;
        found.sort();
        if found.is_empty() {
            skipped.push(format!("{}: no files", p.display()));
        }
        files.extend(found);
    }
    let mut modules = Vec::new();
    for f in &files {
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(e) => {
                skipped.push(format!("{}: {e}", f.display()));
                continue;
            }
        };
        if f.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = String::from_utf8_lossy(&bytes).to_string();
            let found = read_api_bindings(&text);
            if found.is_empty() {
                skipped.push(format!("{}: no bindings", f.display()));
            }
            modules.extend(found);
            continue;
        }
        match read_export_module(&bytes) {
            Some(m) => modules.push(m),
            None => skipped.push(format!("{}: no export table", f.display())),
        }
    }
    let (file, stats) = assemble(modules);
    Ok((file, BuildReport { stats, skipped, written: files.len() }))
}

pub fn build_default() -> Result<(Vec<u8>, BuildReport), String> {
    build(&default_inputs())
}

fn assemble(found: Vec<RawModule>) -> (Vec<u8>, Stats) {
    let mut table: BTreeMap<(String, u8, u8), Module> = BTreeMap::new();
    for m in found {
        let key = (m.name.to_ascii_lowercase(), m.bits, m.source.code());
        let slot = table.entry(key).or_insert_with(|| Module { name: m.name.clone(), bits: m.bits, source: m.source, exports: Vec::new() });
        for e in m.exports {
            if !slot.exports.iter().any(|x| x.ordinal == e.ordinal && x.name == e.name) {
                slot.exports.push(e);
            }
        }
    }
    for dll in crate::ordinals::TABLED_MODULES {
        if table.keys().any(|(n, _, sc)| n == &dll.to_ascii_lowercase() && *sc == Source::ExportTable.code()) {
            continue;
        }
        let mut exports = Vec::new();
        for ord in 0..=u16::MAX {
            if let Some(name) = crate::ordinals::resolve(dll, ord) {
                exports.push(Entry { ordinal: Some(ord as u32), name: Some(name.to_string()), forwarder: None });
            }
        }
        if exports.is_empty() {
            continue;
        }
        table.insert((dll.to_ascii_lowercase(), 0, Source::OrdinalTable.code()), Module { name: dll.to_string(), bits: 0, source: Source::OrdinalTable, exports });
    }
    let mut modules: Vec<Module> = table.into_values().collect();
    for m in &mut modules {
        m.exports.sort_by(|a, b| match (a.ordinal, b.ordinal) {
            (Some(x), Some(y)) => x.cmp(&y).then_with(|| a.name.cmp(&b.name)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => a.name.cmp(&b.name),
        });
    }
    modules.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then(a.bits.cmp(&b.bits)).then(a.source.code().cmp(&b.source.code())));
    let payload = encode(&modules);
    let file = pack(&payload);
    let mut stats = Stats { modules: modules.len(), ..Stats::default() };
    for m in &modules {
        stats.exports += m.exports.len();
        stats.named += m.exports.iter().filter(|e| e.name.is_some()).count();
        stats.forwarders += m.exports.iter().filter(|e| e.forwarder.is_some()).count();
        match m.source {
            Source::OrdinalTable => stats.ordinal_tables += 1,
            Source::ApiMetadata => stats.metadata_modules += 1,
            Source::ExportTable => {}
        }
    }
    stats.bytes_on_disk = file.len();
    (file, stats)
}

fn collect(p: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if md.is_file() {
        if out.len() < WALK_FILES {
            out.push(p.to_path_buf());
        }
        return Ok(());
    }
    if !md.is_dir() || depth > WALK_DEPTH || out.len() >= WALK_FILES {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(p).map_err(|e| format!("{}: {e}", p.display()))?.flatten().map(|e| e.path()).collect();
    entries.sort();
    for e in entries {
        collect(&e, depth + 1, out)?;
    }
    Ok(())
}

fn encode(modules: &[Module]) -> Vec<u8> {
    let mut pool: Vec<u8> = Vec::new();
    let mut interned: BTreeMap<String, u32> = BTreeMap::new();
    let mut intern = |s: &str, pool: &mut Vec<u8>| -> u32 {
        if let Some(o) = interned.get(s) {
            return *o;
        }
        let o = pool.len() as u32;
        pool.extend_from_slice(s.as_bytes());
        pool.push(0);
        interned.insert(s.to_string(), o);
        o
    };
    let mut recs: Vec<(u32, u32, u32, u8, u8, u32)> = Vec::new();
    let mut entries: Vec<(u32, u32, u32)> = Vec::new();
    for m in modules {
        let name_off = intern(&m.name, &mut pool);
        let first = entries.len() as u32;
        for e in &m.exports {
            let name_off = match &e.name {
                Some(n) => intern(n, &mut pool),
                None => NONE,
            };
            let fwd_off = match &e.forwarder {
                Some(f) => intern(f, &mut pool),
                None => NONE,
            };
            entries.push((e.ordinal.unwrap_or(NONE), name_off, fwd_off));
        }
        recs.push((name_off, first, (entries.len() as u32) - first, m.bits, m.source.code(), 0));
    }
    let mut out = Vec::with_capacity(16 + recs.len() * 16 + entries.len() * 12 + pool.len());
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(recs.len() as u32).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pool.len() as u32).to_le_bytes());
    for (name_off, first, count, bits, source, pad) in recs {
        out.extend_from_slice(&name_off.to_le_bytes());
        out.extend_from_slice(&first.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.push(bits);
        out.push(source);
        out.extend_from_slice(&(pad as u16).to_le_bytes());
    }
    for (ordinal, name_off, fwd_off) in entries {
        out.extend_from_slice(&ordinal.to_le_bytes());
        out.extend_from_slice(&name_off.to_le_bytes());
        out.extend_from_slice(&fwd_off.to_le_bytes());
    }
    out.extend_from_slice(&pool);
    out
}

fn pack(payload: &[u8]) -> Vec<u8> {
    let body = miniz_oxide::deflate::compress_to_vec(payload, 9);
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&fnv1a(payload).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[derive(Debug)]
struct RawModule {
    name: String,
    bits: u8,
    source: Source,
    exports: Vec<Entry>,
}

fn read_export_module(bytes: &[u8]) -> Option<RawModule> {
    if bytes.len() < 0x40 || bytes.get(..2)? != b"MZ" {
        return None;
    }
    let u16_at = |o: usize| -> Option<u16> { bytes.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]])) };
    let u32_at = |o: usize| -> Option<u32> { bytes.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])) };
    let pe = u32_at(0x3c)? as usize;
    if bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = u16_at(pe + 6)? as usize;
    let optsz = u16_at(pe + 20)? as usize;
    let opt = pe + 24;
    let magic = u16_at(opt)?;
    let bits = match magic {
        0x10b => 32u8,
        0x20b => 64u8,
        _ => return None,
    };
    let ddoff = opt + if bits == 32 { 0x60 } else { 0x70 };
    let dir_rva = u32_at(ddoff)?;
    let dir_size = u32_at(ddoff + 4)?;
    if dir_rva == 0 {
        return None;
    }
    let secs = opt + optsz;
    let section = |rva: u32| -> Option<usize> {
        for i in 0..nsec.min(96) {
            let s = secs + i * 40;
            let vsize = u32_at(s + 8)?;
            let va = u32_at(s + 12)?;
            let rsize = u32_at(s + 16)?;
            let raw = u32_at(s + 20)?;
            let span = vsize.max(rsize);
            if rva >= va && rva < va.saturating_add(span) {
                let off = raw as usize + (rva - va) as usize;
                return if off < bytes.len() { Some(off) } else { None };
            }
        }
        None
    };
    let cstr = |off: usize| -> Option<String> {
        let tail = bytes.get(off..)?;
        let end = tail.iter().position(|&c| c == 0)?;
        let s = std::str::from_utf8(&tail[..end]).ok()?;
        if s.is_empty() || s.len() > 512 || !s.chars().all(|c| c.is_ascii_graphic()) {
            return None;
        }
        Some(s.to_string())
    };
    let d = section(dir_rva)?;
    let name_rva = u32_at(d + 0x0c)?;
    let nfuncs = u32_at(d + 0x14)?;
    let nnames = u32_at(d + 0x18)?;
    let funcs_rva = u32_at(d + 0x1c)?;
    let names_rva = u32_at(d + 0x20)?;
    let ords_rva = u32_at(d + 0x24)?;
    let module = cstr(section(name_rva)?)?;
    if nfuncs == 0 || nfuncs > MAX_MODULE_EXPORTS || nnames > MAX_MODULE_EXPORTS {
        return None;
    }
    let funcs = section(funcs_rva)?;
    let forwarder_of = |ord: u32| -> Option<String> {
        let rva = u32_at(funcs + ord as usize * 4)?;
        if rva >= dir_rva && rva < dir_rva.saturating_add(dir_size.max(1)) {
            section(rva).and_then(cstr)
        } else {
            None
        }
    };
    let mut live: Vec<u32> = Vec::new();
    for i in 0..nfuncs as usize {
        let Some(rva) = u32_at(funcs + i * 4) else { break };
        if rva != 0 {
            live.push(i as u32);
        }
    }
    let mut named: Vec<(u32, String)> = Vec::new();
    if nnames > 0 {
        let names = section(names_rva)?;
        let ords = section(ords_rva)?;
        for i in 0..nnames as usize {
            let (Some(nr), Some(ord)) = (u32_at(names + i * 4), u16_at(ords + i * 2)) else { break };
            if ord as u32 >= nfuncs {
                continue;
            }
            let Some(name) = section(nr).and_then(cstr) else { continue };
            if !named.iter().any(|(o, n)| *o == ord as u32 && n == &name) {
                named.push((ord as u32, name));
            }
        }
    }
    named.sort();
    let mut exports = Vec::with_capacity(named.len().max(live.len()));
    for (ord, name) in &named {
        exports.push(Entry { ordinal: Some(*ord), name: Some(name.clone()), forwarder: forwarder_of(*ord) });
    }
    for ord in live {
        if !named.iter().any(|(o, _)| *o == ord) {
            exports.push(Entry { ordinal: Some(ord), name: None, forwarder: None });
        }
    }
    if exports.is_empty() {
        return None;
    }
    Some(RawModule { name: module, bits, source: Source::ExportTable, exports })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bindings_source() -> Option<PathBuf> {
        if let Some(d) = api_bindings_dir() {
            return Some(d);
        }
        if std::env::var_os("DON_OFFLINE").is_some() {
            return None;
        }
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut child = std::process::Command::new(cargo)
            .args(["fetch", "--target", "x86_64-pc-windows-msvc"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            match child.try_wait().ok()? {
                Some(status) if status.success() => break,
                Some(_) => return None,
                None if std::time::Instant::now() > deadline => {
                    let _ = child.kill();
                    return None;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(200)),
            }
        }
        api_bindings_dir()
    }

    fn catalogue() -> Catalogue {
        Catalogue::load().expect("the committed catalogue loads")
    }

    fn synth_dll(module: &str, named: &[(u32, &str)], forwarded: &[(u32, &str)], unnamed: &[u32]) -> Vec<u8> {
        let mut highest = 0u32;
        for (o, _) in named {
            highest = highest.max(*o);
        }
        for (o, _) in forwarded {
            highest = highest.max(*o);
        }
        for o in unnamed {
            highest = highest.max(*o);
        }
        let nfuncs = highest + 1;
        let sec_rva = 0x1000u32;
        let sec_raw = 0x200usize;
        let sec_size = 0x600usize;
        let dir_size = 0x200u32;
        let str_base = 0x100usize;
        let mut strings: Vec<u8> = Vec::new();
        let intern = |t: &str, strings: &mut Vec<u8>| -> u32 {
            let off = str_base + strings.len();
            strings.extend_from_slice(t.as_bytes());
            strings.push(0);
            off as u32 + sec_rva
        };
        let module_rva = intern(module, &mut strings);
        let name_rvas: Vec<u32> = named.iter().map(|(_, n)| intern(n, &mut strings)).collect();
        let fwd_rvas: Vec<u32> = forwarded.iter().map(|(_, t)| intern(t, &mut strings)).collect();
        let put32 = |sec: &mut Vec<u8>, at: usize, v: u32| sec[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let mut sec = vec![0u8; sec_size];
        put32(&mut sec, 0x0c, module_rva);
        put32(&mut sec, 0x10, 0);
        put32(&mut sec, 0x14, nfuncs);
        put32(&mut sec, 0x18, named.len() as u32);
        put32(&mut sec, 0x1c, sec_rva + 0x40);
        put32(&mut sec, 0x20, sec_rva + 0x80);
        put32(&mut sec, 0x24, sec_rva + 0xc0);
        for i in 0..nfuncs as usize {
            let mut v = sec_rva + 0x400;
            if let Some(pos) = forwarded.iter().position(|(o, _)| *o == i as u32) {
                v = fwd_rvas[pos];
            }
            put32(&mut sec, 0x40 + i * 4, v);
        }
        for (i, (o, _)) in named.iter().enumerate() {
            put32(&mut sec, 0x80 + i * 4, name_rvas[i]);
            let o = *o as u16;
            sec[0xc0 + i * 2..0xc0 + i * 2 + 2].copy_from_slice(&o.to_le_bytes());
        }
        sec[str_base..str_base + strings.len()].copy_from_slice(&strings);
        let mut f = vec![0u8; sec_raw];
        f[0] = b'M';
        f[1] = b'Z';
        f[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        f[0x80..0x84].copy_from_slice(b"PE\0\0");
        f[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
        f[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        f[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
        f[0x96..0x98].copy_from_slice(&0x102u16.to_le_bytes());
        let opt = 0x98usize;
        f[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        f[opt + 0x10..opt + 0x14].copy_from_slice(&sec_rva.to_le_bytes());
        f[opt + 0x1c..opt + 0x20].copy_from_slice(&sec_rva.to_le_bytes());
        f[opt + 0x20..opt + 0x24].copy_from_slice(&0x1000u32.to_le_bytes());
        f[opt + 0x24..opt + 0x28].copy_from_slice(&(sec_raw as u32).to_le_bytes());
        f[opt + 0x38..opt + 0x3c].copy_from_slice(&(sec_rva + sec_size as u32).to_le_bytes());
        f[opt + 0x5c..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        f[opt + 0x60..opt + 0x64].copy_from_slice(&sec_rva.to_le_bytes());
        f[opt + 0x64..opt + 0x68].copy_from_slice(&dir_size.to_le_bytes());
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

    fn built_from(bytes: &[Vec<u8>]) -> Catalogue {
        let mut mods = Vec::new();
        for b in bytes {
            mods.push(read_export_module(b).expect("the generated module parses"));
        }
        let (file, _) = assemble(mods);
        Catalogue::from_file_bytes(&file).expect("the assembled catalogue loads")
    }

    #[test]
    fn the_committed_catalogue_is_byte_identical_to_a_fresh_build() {
        let Some(dir) = bindings_source() else {
            eprintln!("not run: the API bindings source is absent and could not be fetched (offline or DON_OFFLINE set), so the committed catalogue is not re-verified here");
            return;
        };
        assert!(dir.is_dir());
        let (first, report) = build_default().expect("build");
        let (second, _) = build_default().expect("build again");
        assert_eq!(first, second, "two builds from the same inputs differ");
        let committed = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/data/export-catalogue.bin")).expect("read the committed catalogue");
        assert_eq!(
            first.len(),
            committed.len(),
            "the committed catalogue is {} bytes and a fresh build is {}: rebuild it with cargo run --example exportcat -- --defaults data/export-catalogue.bin",
            committed.len(),
            first.len()
        );
        assert!(first == committed, "the committed catalogue is not what the generator makes from its inputs: rebuild it with cargo run --example exportcat -- --defaults data/export-catalogue.bin");
        assert_eq!(report.stats.bytes_on_disk, first.len());
        assert!(report.stats.ordinal_tables >= 3, "{:?}", report.stats);
        assert!(report.stats.forwarders >= 1, "{:?}", report.stats);
        assert!(report.stats.metadata_modules >= 100, "{:?}", report.stats);
    }

    #[test]
    fn a_build_without_the_bindings_source_is_still_deterministic() {
        let thin: Vec<PathBuf> = DEFAULT_INPUTS.iter().map(PathBuf::from).collect();
        let (a, _) = build(&thin).expect("build");
        let (b, _) = build(&thin).expect("build again");
        assert_eq!(a, b, "two builds from the same inputs differ");
        let c = Catalogue::from_file_bytes(&a).expect("loads");
        assert!(c.stats().ordinal_tables >= 3, "{:?}", c.stats());
    }

    #[test]
    fn a_metadata_module_answers_by_name_and_misses_by_ordinal() {
        let c = catalogue();
        let hit = c.by_name("kernel32.dll", 64, "CreateFileW");
        assert!(!hit.is_miss(), "{}", hit.sentence());
        assert!(hit.sentence().contains("API metadata"), "{}", hit.sentence());
        let miss = c.by_ordinal("kernel32.dll", 64, 5);
        assert!(miss.is_miss(), "{}", miss.sentence());
        let s = miss.sentence();
        assert!(s.contains("no ordinal table"), "{s}");
        assert!(s.contains("stays a number"), "{s}");
        assert_eq!(miss.name(), None);
    }

    #[test]
    fn the_bindings_reader_takes_the_module_and_the_name_from_a_link_line() {
        let text = "windows_targets::link!(\"kernel32.dll\" \"system\" fn CreateFileW(a : u32) -> u32);\nwindows_targets::link!(\"kernel32.dll\" \"system\" fn CreateFileW(a : u32) -> u32);\nwindows_targets::link!(\"api-ms-win-core-file-l1-1-0.dll\" \"system\" fn CompareFileTime(a : u32) -> u32);\nnot a binding\n";
        let mods = read_api_bindings(text);
        assert_eq!(mods.len(), 2, "{mods:?}");
        let k = mods.iter().find(|m| m.name.eq_ignore_ascii_case("kernel32.dll")).expect("kernel32");
        assert_eq!(k.exports.len(), 1, "a repeated line is one entry: {:?}", k.exports);
        assert_eq!(k.exports[0].name.as_deref(), Some("CreateFileW"));
        assert_eq!(k.exports[0].ordinal, None);
        assert_eq!(k.source, Source::ApiMetadata);
        assert!(mods.iter().any(|m| m.name.starts_with("api-ms-win-core-file")));
        assert!(read_api_bindings("").is_empty());
    }

    #[test]
    fn a_known_ordinal_resolves_and_an_unknown_one_misses_without_a_nearby_name() {
        let c = catalogue();
        let hit = c.by_ordinal("WS2_32.dll", 32, 23);
        assert_eq!(hit.name(), Some("socket"), "{}", hit.sentence());
        assert!(hit.sentence().contains("ordinal table"), "{}", hit.sentence());
        let miss = c.by_ordinal("ws2_32.dll", 32, 9000);
        assert!(miss.is_miss(), "{}", miss.sentence());
        let s = miss.sentence();
        assert!(s.contains("9000"), "{s}");
        assert!(s.contains("never substitutes a nearby name"), "{s}");
        assert_eq!(miss.name(), None);
    }

    #[test]
    fn a_module_the_catalogue_does_not_carry_misses_and_says_why() {
        let c = catalogue();
        let miss = c.by_ordinal("no-such-module.dll", 32, 5);
        assert!(miss.is_miss(), "{}", miss.sentence());
        let s = miss.sentence();
        assert!(s.contains("not in the export catalogue"), "{s}");
        assert!(s.contains("miss and not a guess"), "{s}");
    }

    #[test]
    fn a_forwarder_names_its_target_and_admits_the_target_is_not_carried() {
        let c = catalogue();
        let l = c.by_name("version.dll", 64, "GetFileVersionInfoW");
        match &l {
            Lookup::Forwarded(f) => {
                assert_eq!(f.target, "real32.GetFileVersionInfoW");
                let s = f.sentence();
                assert!(s.contains("real32.GetFileVersionInfoW"), "{s}");
                assert!(s.contains("the module that implements it is unknown"), "{s}");
            }
            other => panic!("expected a forwarder, got {}", other.sentence()),
        }
        assert_eq!(l.name(), Some("GetFileVersionInfoW"));
    }

    #[test]
    fn a_forwarder_inside_the_catalogue_is_followed_and_the_chain_is_named() {
        let c = built_from(&[
            synth_dll("alpha.dll", &[(0, "DoThing")], &[(0, "beta.RealThing")], &[]),
            synth_dll("beta.dll", &[(7, "RealThing")], &[], &[]),
        ]);
        let l = c.by_name("alpha.dll", 32, "DoThing");
        match &l {
            Lookup::Resolved(r) => {
                assert_eq!(r.module, "beta.dll");
                assert_eq!(r.ordinal, Some(7));
                assert_eq!(r.chain.len(), 1);
                assert!(r.chain[0].contains("beta.RealThing"), "{:?}", r.chain);
                let s = r.sentence();
                assert!(s.contains("reached through"), "{s}");
                assert!(s.contains("beta.dll!RealThing"), "{s}");
            }
            other => panic!("expected the forwarder to resolve inside the catalogue, got {}", other.sentence()),
        }
    }

    #[test]
    fn two_names_on_one_ordinal_both_resolve() {
        let c = built_from(&[synth_dll("alias.dll", &[(3, "First"), (3, "Second")], &[], &[])]);
        for n in ["First", "Second"] {
            let l = c.by_name("alias.dll", 32, n);
            assert!(!l.is_miss(), "{n}: {}", l.sentence());
            assert_eq!(l.name(), Some(n));
        }
        let by_ord = c.by_ordinal("alias.dll", 32, 3);
        assert!(!by_ord.is_miss(), "{}", by_ord.sentence());
    }

    #[test]
    fn an_export_without_a_name_resolves_to_a_number_and_says_so() {
        let c = built_from(&[synth_dll("anon.dll", &[(1, "Named")], &[], &[2])]);
        let l = c.by_ordinal("anon.dll", 32, 2);
        assert!(!l.is_miss(), "{}", l.sentence());
        assert_eq!(l.name(), None);
        let s = l.sentence();
        assert!(s.contains("exported without a name"), "{s}");
        assert!(s.contains("stays a number"), "{s}");
    }

    #[test]
    fn a_module_from_the_other_bitness_is_a_miss_not_a_guess() {
        let c = catalogue();
        let l = c.by_ordinal("version.dll", 32, 1);
        assert!(l.is_miss(), "{}", l.sentence());
        let s = l.sentence();
        assert!(s.contains("64-bit only"), "{s}");
        assert!(s.contains("miss rather than a guess"), "{s}");
    }

    #[test]
    fn the_reader_agrees_with_the_parser_on_the_named_exports() {
        for name in ["tests/fixtures/t64-proxy.exe", "tests/fixtures/t-dll-exports.dll"] {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/").to_string() + name;
            let bytes = std::fs::read(&path).expect(&path);
            let parsed = crate::pe_info::parse(bytes.clone()).expect("parse");
            let mut theirs: Vec<(String, Option<String>)> = parsed.exports.iter().filter_map(|e| e.name.clone().map(|n| (n, e.forwarded_to.clone()))).collect();
            theirs.sort();
            match read_export_module(&bytes) {
                Some(mine) => {
                    let mut ours: Vec<(String, Option<String>)> = mine.exports.iter().filter_map(|e| e.name.clone().map(|n| (n, e.forwarder.clone()))).collect();
                    ours.sort();
                    assert_eq!(ours, theirs, "{name}: the catalogue reader and the parser disagree");
                    assert_eq!(Some(mine.name.to_ascii_lowercase()), parsed.export_dll_name.map(|n| n.to_ascii_lowercase()), "{name}: module name disagrees");
                }
                None => assert!(theirs.is_empty(), "{name}: the catalogue reader refused a table the parser read: {theirs:?}"),
            }
        }
    }

    #[test]
    fn a_malformed_export_table_is_refused_rather_than_guessed() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-proxy.exe")).expect("fixture");
        for cut in [0usize, 2, 0x3c, 0x100, bytes.len() / 2, bytes.len() - 1] {
            let _ = read_export_module(&bytes[..cut.min(bytes.len())]);
        }
        let mut junk = bytes.clone();
        for b in junk.iter_mut().skip(0x100).take(4096) {
            *b = 0xff;
        }
        let _ = read_export_module(&junk);
        assert!(read_export_module(b"not a pe").is_none());
        assert!(read_export_module(&[]).is_none());
        let broken = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t-dll-exports.dll")).expect("fixture");
        assert!(read_export_module(&broken).is_none(), "the fixture whose address table is invalid must be refused");
    }

    #[test]
    fn a_corrupt_catalogue_file_is_refused_rather_than_half_read() {
        let raw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/data/export-catalogue.bin")).expect("read");
        assert!(Catalogue::from_file_bytes(&raw).is_ok());
        assert!(Catalogue::from_file_bytes(&[]).is_err());
        assert!(Catalogue::from_file_bytes(&raw[..8]).is_err());
        let mut bad = raw.clone();
        let n = bad.len();
        bad[n - 3] ^= 0xff;
        assert!(Catalogue::from_file_bytes(&bad).is_err(), "a flipped payload byte must not load");
        let mut wrong_magic = raw.clone();
        wrong_magic[0] = b'X';
        assert!(Catalogue::from_file_bytes(&wrong_magic).is_err());
    }

    #[test]
    fn the_summary_line_counts_what_the_tables_carry() {
        let c = catalogue();
        let s = c.sentence();
        let stats = c.stats().clone();
        assert_eq!(stats.modules, c.modules().len());
        assert_eq!(stats.exports, c.modules().iter().map(|m| m.exports.len()).sum::<usize>());
        assert!(s.contains(&format!("{} module(s)", stats.modules)), "{s}");
        assert!(s.contains(&format!("{} bytes on disk", stats.bytes_on_disk)), "{s}");
        assert!(stats.ordinal_tables >= 3, "{stats:?}");
        assert!(stats.forwarders >= 1, "{stats:?}");
    }
}

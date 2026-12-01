//! Detect It Easy script engine: runs the real DIE signature database (.sg JavaScript files)
//! inside an embedded pure-Rust JavaScript engine (boa), with a native host that mimics the
//! DIE `PE` object. Database: https://github.com/horsicq/Detect-It-Easy (MIT, Copyright (c)
//! 2012-2026 hors and contributors, see assets/DIE-LICENSE.txt). Nothing from the analysed file
//! is ever executed: scripts only read bytes through the host functions below.
//!
//! Coverage is measured, not assumed: every script is counted as ran / failed / skipped, and
//! native DIE functions that this host does not implement yet are listed by how many scripts need them.
use crate::die_pat;
use crate::pe_info::Parsed;
use boa_engine::object::ObjectInitializer;
use boa_engine::property::Attribute;
use boa_engine::{js_string, Context, JsError, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

static DB: &[u8] = include_bytes!("data/die-db-pe.bin");
static DB_BIN: &[u8] = include_bytes!("data/die-db-binary.bin");

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct DieResult {
    pub kind: String,
    pub name: String,
    pub version: String,
    pub options: String,
    /// database script that produced this detection (the matched rule)
    pub script: String,
    /// concrete evidence collected while the script ran (matched conditions, offsets)
    pub evidence: Vec<String>,
}

/// Where execution starts in the file (the packer stub on packed files).
#[derive(Serialize, Clone, Debug)]
pub struct DieEntry {
    pub ep_offset: u64,
    pub ep_rva: u64,
    pub ep_va: u64,
    pub ep_section: String,
    pub overlay_offset: u64,
    pub overlay_size: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct DieReport {
    pub results: Vec<DieResult>,
    pub scripts_total: usize,
    pub scripts_ran: usize,
    pub scripts_failed: usize,
    /// scripts that needed a DIE function this host does not implement: native name -> script count
    pub unsupported_natives: BTreeMap<String, usize>,
    /// first few failures (script, message)
    pub errors: Vec<(String, String)>,
    /// entry-point / stub location, PE files only
    pub entry: Option<DieEntry>,
}

struct Host {
    p: Option<Parsed>,
    raw: Vec<u8>,
    binary_mode: bool,
    libs: Vec<(String, Vec<String>)>,
    results: RefCell<Vec<DieResult>>,
    current: RefCell<String>,
    evidence: RefCell<Vec<String>>,
    files: Vec<(String, String)>,
    included: RefCell<Vec<String>>,
    net_names: std::collections::HashSet<String>,
    net_ustrings: Vec<String>,
}

thread_local! {
    static HOST: RefCell<Option<Rc<Host>>> = const { RefCell::new(None) };
}

fn host() -> Rc<Host> {
    HOST.with(|h| h.borrow().clone().expect("die host not set"))
}

/// Record a matched condition for the script currently running (capped).
fn ev(h: &Host, s: String) {
    let mut b = h.evidence.borrow_mut();
    if b.len() < 8 {
        b.push(s);
    }
}

fn load_db() -> Vec<(String, String)> {
    load_db_from(DB)
}

fn load_db_from(blob: &[u8]) -> Vec<(String, String)> {
    let raw = miniz_oxide::inflate::decompress_to_vec_zlib(blob).unwrap_or_default();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 <= raw.len() {
        let nl = u16::from_le_bytes([raw[i], raw[i + 1]]) as usize;
        i += 2;
        let name = String::from_utf8_lossy(&raw[i..i + nl]).into_owned();
        i += nl;
        let dl = u32::from_le_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]) as usize;
        i += 4;
        out.push((name, String::from_utf8_lossy(&raw[i..i + dl]).into_owned()));
        i += dl;
    }
    out
}

fn num(v: f64) -> JsValue {
    JsValue::from(v)
}
fn boolv(b: bool) -> JsValue {
    JsValue::from(b)
}
fn strv(s: &str) -> JsValue {
    JsValue::from(JsString::from(s))
}

fn arg_f(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<f64> {
    match args.get(i) {
        Some(v) if !v.is_undefined() => v.to_number(ctx),
        _ => Ok(0.0),
    }
}
fn arg_i(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<i64> {
    let f = arg_f(args, i, ctx)?;
    Ok(if f.is_finite() { f as i64 } else { 0 })
}
fn arg_s(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<String> {
    match args.get(i) {
        Some(v) if !v.is_undefined() && !v.is_null() => Ok(v.to_string(ctx)?.to_std_string_escaped()),
        _ => Ok(String::new()),
    }
}
fn has(args: &[JsValue], i: usize) -> bool {
    args.get(i).map_or(false, |v| !v.is_undefined())
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

impl Host {
    fn d(&self) -> &[u8] {
        &self.raw
    }
    fn pe(&self) -> &Parsed {
        self.p.as_ref().expect("PE function called in binary mode")
    }
    fn ep_off(&self) -> usize {
        match self.p.as_ref() { Some(p) => p.rva_to_offset(p.headers.entry_rva).unwrap_or(0), None => 0 }
    }
    fn overlay(&self) -> (usize, usize) {
        self.p.as_ref().and_then(|p| p.overlay.as_ref()).map(|o| (o.offset, o.size)).unwrap_or((0, 0))
    }
    fn rd(&self, off: i64, n: usize) -> Option<&[u8]> {
        if off < 0 {
            return None;
        }
        let o = off as usize;
        self.d().get(o..o.checked_add(n)?)
    }
    fn rd_u(&self, off: i64, n: usize) -> f64 {
        match self.rd(off, n) {
            Some(b) => {
                let mut v = 0u64;
                for (i, x) in b.iter().enumerate() {
                    v |= (*x as u64) << (8 * i);
                }
                v as f64
            }
            None => 0.0,
        }
    }
    fn section_range(&self, n: i64) -> Option<(usize, usize)> {
        let s = self.pe().sections.get(usize::try_from(n).ok()?)?;
        Some((s.raw_offset as usize, s.raw_size as usize))
    }
    fn version_string(&self, key: &str) -> String {
        self.p
            .as_ref()
            .and_then(|p| p.version_info.as_ref())
            .and_then(|v| v.strings.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, x)| x.clone()))
            .unwrap_or_default()
    }
    fn linker(&self) -> (f64, f64) {
        let mut it = self.pe().headers.linker_version.split('.');
        let a = it.next().and_then(|x| x.trim().parse::<f64>().ok()).unwrap_or(0.0);
        let b = it.next().and_then(|x| x.trim().parse::<f64>().ok()).unwrap_or(0.0);
        (a, b)
    }
}

fn sig_find(h: &Host, off: i64, size: i64, sig: &str) -> Option<usize> {
    let toks = die_pat::compile(sig)?;
    if off < 0 || size < 0 {
        return None;
    }
    die_pat::find(&toks, h.d(), off as usize, size as usize)
}

fn sig_at(h: &Host, off: i64, sig: &str) -> bool {
    match die_pat::compile(sig) {
        Some(t) if off >= 0 => die_pat::matches_at(&t, h.d(), off as usize),
        _ => false,
    }
}

/// Host functions that work without a PE structure (generic file mode).
const BINARY_OK: &[&str] = &[
    "getSize", "getSignature", "compare", "compareOverlay", "isSignaturePresent", "findSignature", "findString", "findDword",
    "readByte", "readSByte", "readWord", "readDword", "readSDword", "read_uint8", "read_uint16", "read_uint32", "read_uint64",
    "read_int32", "getString", "read_ansiString", "calculateEntropy", "cleanString", "isDeepScan", "isVerbose", "isHeuristicScan",
    "getOverlayOffset", "getOverlaySize", "isOverlayPresent", "readBytes",
];

/// Every host function name this engine implements.
const IMPLEMENTED: &[&str] = &[
    "getSize", "getSignature", "compare", "compareEP", "compareOverlay", "isSignaturePresent", "findSignature",
    "findString", "findDword", "isSignatureInSectionPresent", "isAnySignatureInSectionPresent", "readByte", "readSByte", "readWord",
    "readDword", "readSDword", "read_uint8", "read_uint16", "read_uint32", "read_uint64", "read_int32", "getString", "read_ansiString",
    "calculateEntropy", "getNumberOfImports", "getImportLibraryName", "getNumberOfImportThunks", "getImportFunctionName",
    "isLibraryPresent", "isFunctionPresent", "isLibraryFunctionPresent", "getNumberOfExportFunctions", "getExportFunctionName",
    "getNumberOfSections", "getSectionName", "getSectionVirtualSize", "getSectionVirtualAddress", "getSectionFileSize",
    "getSectionFileOffset", "getSectionCharacteristics", "getNumberOfResources", "getResourceIdByNumber", "getResourceNameByNumber",
    "getResourceOffsetByNumber", "getResourceSizeByNumber", "getResourceTypeByNumber", "is64", "is32", "isDll", "isConsole", "isNet",
    "isSigned", "isSignedFile", "isDriver", "isRichSignaturePresent", "isTLSPresent", "isOverlayPresent", "getOverlayOffset", "getOverlaySize",
    "getEntryPointOffset", "getAddressOfEntryPoint", "getImageBase", "getSizeOfCode", "getSizeOfUninitializedData", "getEntryPointSection",
    "getNumberOfRichIDs", "getMajorLinkerVersion", "getMinorLinkerVersion", "getVersionStringInfo", "getManifest", "getGeneralOptions",
    "VAToOffset", "RVAToOffset", "OffsetToVA", "OffsetToRVA", "isDeepScan", "isVerbose", "isHeuristicScan", "isResourcesPresent",
    "isResourceGroupNamePresent", "getFileVersion", "getDosStubOffset", "isDosStubPresent", "getNumberOfExports", "cleanString", "getSectionNumber", "isSectionNamePresent", "isExportFunctionPresent", "isResourceNamePresent", "getNumberOfNamedExportFunctions", "isResourceGroupIdPresent", "getNumberOfDebugDataRecords", "isNetObjectPresent", "isNetUStringPresent", "readBytes",
];

fn call(name: &str, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let h = host();
    if h.binary_mode && !BINARY_OK.contains(&name) {
        return Err(JsNativeError::typ().with_message(format!("DIE_UNSUPPORTED:{name}")).into());
    }
    let f = |ctx: &mut Context, i| arg_i(args, i, ctx);
    Ok(match name {
        "getSize" => num(h.d().len() as f64),
        "getSignature" => {
            let (o, n) = (f(ctx, 0)?, f(ctx, 1)?.max(0) as usize);
            strv(&h.rd(o, n).map(hex_of).unwrap_or_default())
        }
        "compare" => {
            let (sig, off) = (arg_s(args, 0, ctx)?, f(ctx, 1)?);
            let ok = sig_at(&h, off, &sig);
            if ok { ev(&h, format!("signature '{sig}' matched at file offset {off:#x}")); }
            boolv(ok)
        }
        "compareEP" => {
            let (sig, rel) = (arg_s(args, 0, ctx)?, f(ctx, 1)?);
            let at = h.ep_off() as i64 + rel;
            let ok = sig_at(&h, at, &sig);
            if ok { ev(&h, format!("signature '{sig}' matched at entry point + {rel:#x} (file offset {at:#x})")); }
            boolv(ok)
        }
        "compareOverlay" => {
            let (o, n) = h.overlay();
            let (sig, rel) = (arg_s(args, 0, ctx)?, f(ctx, 1)?);
            let ok = n > 0 && sig_at(&h, o as i64 + rel, &sig);
            if ok { ev(&h, format!("signature '{sig}' matched in overlay at file offset {:#x}", o as i64 + rel)); }
            boolv(ok)
        }
        "isSignaturePresent" => {
            let sig = arg_s(args, 2, ctx)?;
            let r = sig_find(&h, f(ctx, 0)?, f(ctx, 1)?, &sig);
            if let Some(x) = r { ev(&h, format!("signature '{sig}' found at file offset {x:#x}")); }
            boolv(r.is_some())
        }
        "findSignature" => {
            let sig = arg_s(args, 2, ctx)?;
            let r = sig_find(&h, f(ctx, 0)?, f(ctx, 1)?, &sig);
            if let Some(x) = r { ev(&h, format!("signature '{sig}' found at file offset {x:#x}")); }
            num(r.map(|x| x as f64).unwrap_or(-1.0))
        }
        "findString" => {
            let (o, n, s) = (f(ctx, 0)?, f(ctx, 1)?, arg_s(args, 2, ctx)?);
            let hay = h.d();
            let st = (o.max(0) as usize).min(hay.len());
            let en = st.saturating_add(n.max(0) as usize).min(hay.len());
            let nb = s.as_bytes();
            let r = if nb.is_empty() || en < st + nb.len() { None } else { hay[st..en].windows(nb.len()).position(|w| w == nb) };
            if let Some(x) = r { ev(&h, format!("string '{s}' found at file offset {:#x}", x + st)); }
            num(r.map(|x| (x + st) as f64).unwrap_or(-1.0))
        }
        "findDword" => {
            let (o, n, v) = (f(ctx, 0)?, f(ctx, 1)?, f(ctx, 2)? as u32);
            let hay = h.d();
            let st = (o.max(0) as usize).min(hay.len());
            let en = st.saturating_add(n.max(0) as usize).min(hay.len());
            let nb = v.to_le_bytes();
            let r = if en < st + 4 { None } else { hay[st..en].windows(4).position(|w| w == nb) };
            if let Some(x) = r { ev(&h, format!("value {v:#x} found at file offset {:#x}", x + st)); }
            num(r.map(|x| (x + st) as f64).unwrap_or(-1.0))
        }
        "isSignatureInSectionPresent" => {
            let sig = arg_s(args, 1, ctx)?;
            match h.section_range(f(ctx, 0)?) {
                Some((o, n)) => {
                    let r = sig_find(&h, o as i64, n as i64, &sig);
                    if let Some(x) = r { ev(&h, format!("signature '{sig}' found in section at file offset {x:#x}")); }
                    boolv(r.is_some())
                }
                None => boolv(false),
            }
        }
        "isAnySignatureInSectionPresent" => {
            let Some((o, n)) = h.section_range(f(ctx, 0)?) else { return Ok(boolv(false)) };
            let mut sigs = Vec::new();
            if let Some(obj) = args.get(1).and_then(|v| v.as_object()) {
                let len = obj.get(js_string!("length"), ctx)?.to_number(ctx)? as u32;
                for i in 0..len {
                    sigs.push(obj.get(i, ctx)?.to_string(ctx)?.to_std_string_escaped());
                }
            }
            if sigs.is_empty() {
                return Ok(boolv(false));
            }
            let mut any = false;
            for s in &sigs {
                if die_pat::compile(s).is_none() {
                    return Ok(boolv(false));
                }
                if sig_find(&h, o as i64, n as i64, s).is_some() {
                    any = true;
                }
            }
            boolv(any)
        }
        "readByte" | "read_uint8" => num(h.rd_u(f(ctx, 0)?, 1)),
        "readBytes" => {
            let (o, n) = (f(ctx, 0)?, f(ctx, 1)?.max(0) as usize);
            let arr = boa_engine::object::builtins::JsArray::new(ctx)?;
            if let Some(b) = h.rd(o, n.min(1 << 20)) {
                for x in b {
                    arr.push(JsValue::from(*x as f64), ctx)?;
                }
            }
            JsValue::from(arr)
        }
        "readSByte" => num(h.rd_u(f(ctx, 0)?, 1) as u8 as i8 as f64),
        "readWord" | "read_uint16" => num(h.rd_u(f(ctx, 0)?, 2)),
        "readDword" | "read_uint32" => num(h.rd_u(f(ctx, 0)?, 4)),
        "readSDword" | "read_int32" => num(h.rd_u(f(ctx, 0)?, 4) as u32 as i32 as f64),
        "read_uint64" => num(h.rd_u(f(ctx, 0)?, 8)),
        "getString" | "read_ansiString" => {
            let (o, max) = (f(ctx, 0)?, if has(args, 1) { f(ctx, 1)?.max(0) as usize } else { 256 });
            let mut s = String::new();
            if o >= 0 {
                for &b in h.d().iter().skip(o as usize).take(max.min(4096)) {
                    if b == 0 {
                        break;
                    }
                    s.push(b as char);
                }
            }
            strv(&s)
        }
        "cleanString" => strv(arg_s(args, 0, ctx)?.trim_matches(|c: char| c == '\0' || c.is_whitespace())),
        "calculateEntropy" => {
            let (o, n) = (f(ctx, 0)?, f(ctx, 1)?.max(0) as usize);
            num(h.rd(o, n).map(crate::pe_info::shannon_entropy).unwrap_or(0.0))
        }
        "getNumberOfImports" => num(h.libs.len() as f64),
        "getImportLibraryName" => strv(h.libs.get(f(ctx, 0)?.max(0) as usize).map(|l| l.0.as_str()).unwrap_or("")),
        "getNumberOfImportThunks" => num(h.libs.get(f(ctx, 0)?.max(0) as usize).map(|l| l.1.len()).unwrap_or(0) as f64),
        "getImportFunctionName" => {
            let (a, b) = (f(ctx, 0)?.max(0) as usize, f(ctx, 1)?.max(0) as usize);
            strv(h.libs.get(a).and_then(|l| l.1.get(b)).map(|s| s.as_str()).unwrap_or(""))
        }
        "isLibraryPresent" => {
            let n = arg_s(args, 0, ctx)?.to_ascii_lowercase();
            let ok = h.libs.iter().any(|l| l.0.to_ascii_lowercase() == n);
            if ok { ev(&h, format!("import library {n} is present")); }
            boolv(ok)
        }
        "isFunctionPresent" => {
            let n = arg_s(args, 0, ctx)?;
            let ok = h.libs.iter().any(|l| l.1.iter().any(|x| *x == n));
            if ok { ev(&h, format!("import function {n} is present")); }
            boolv(ok)
        }
        "isLibraryFunctionPresent" => {
            let (l, n) = (arg_s(args, 0, ctx)?.to_ascii_lowercase(), arg_s(args, 1, ctx)?);
            let ok = h.libs.iter().any(|x| x.0.to_ascii_lowercase() == l && x.1.iter().any(|y| *y == n));
            if ok { ev(&h, format!("import {l}!{n} is present")); }
            boolv(ok)
        }
        "getNumberOfExportFunctions" | "getNumberOfExports" => num(h.pe().exports.len() as f64),
        "getExportFunctionName" => strv(h.pe().exports.get(f(ctx, 0)?.max(0) as usize).and_then(|e| e.name.as_deref()).unwrap_or("")),
        "getNumberOfSections" => num(h.pe().sections.len() as f64),
        "getSectionName" => strv(h.pe().sections.get(f(ctx, 0)?.max(0) as usize).map(|s| s.name.as_str()).unwrap_or("")),
        "getSectionVirtualSize" => num(h.pe().sections.get(f(ctx, 0)?.max(0) as usize).map(|s| s.virtual_size as f64).unwrap_or(0.0)),
        "getSectionVirtualAddress" => num(h.pe().sections.get(f(ctx, 0)?.max(0) as usize).map(|s| s.virtual_address as f64).unwrap_or(0.0)),
        "getSectionFileSize" => num(h.pe().sections.get(f(ctx, 0)?.max(0) as usize).map(|s| s.raw_size as f64).unwrap_or(0.0)),
        "getSectionFileOffset" => num(h.pe().sections.get(f(ctx, 0)?.max(0) as usize).map(|s| s.raw_offset as f64).unwrap_or(0.0)),
        "getSectionCharacteristics" => num(h.pe().sections.get(f(ctx, 0)?.max(0) as usize).map(|s| s.characteristics as f64).unwrap_or(0.0)),
        "getSectionNumber" => {
            let n = arg_s(args, 0, ctx)?;
            num(h.pe().sections.iter().position(|s| s.name == n).map(|x| x as f64).unwrap_or(-1.0))
        }
        "getEntryPointSection" => {
            let rva = h.pe().headers.entry_rva;
            num(h.pe().sections.iter().position(|s| rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size.max(s.raw_size)).map(|x| x as f64).unwrap_or(-1.0))
        }
        "getNumberOfResources" => num(h.pe().resources.len() as f64),
        "getResourceIdByNumber" => num(h.pe().resources.get(f(ctx, 0)?.max(0) as usize).map(|r| r.id as f64).unwrap_or(0.0)),
        "getResourceNameByNumber" => strv(h.pe().resources.get(f(ctx, 0)?.max(0) as usize).map(|r| r.id.to_string()).unwrap_or_default().as_str()),
        "getResourceOffsetByNumber" => num(h.pe().resources.get(f(ctx, 0)?.max(0) as usize).and_then(|r| h.pe().rva_to_offset(r.rva)).map(|x| x as f64).unwrap_or(0.0)),
        "getResourceSizeByNumber" => num(h.pe().resources.get(f(ctx, 0)?.max(0) as usize).map(|r| r.size as f64).unwrap_or(0.0)),
        "getResourceTypeByNumber" => num(h.pe().resources.get(f(ctx, 0)?.max(0) as usize).map(|r| r.type_id as f64).unwrap_or(0.0)),
        "isResourcesPresent" => boolv(!h.pe().resources.is_empty()),
        "isResourceGroupNamePresent" => boolv(false),
        "is64" => boolv(h.pe().headers.bits == 64),
        "is32" => boolv(h.pe().headers.bits == 32),
        "isDll" => boolv(h.pe().headers.is_dll),
        "isDriver" => boolv(h.pe().headers.subsystem.to_ascii_lowercase().contains("native")),
        "isConsole" => boolv(h.pe().headers.subsystem.to_ascii_lowercase().contains("console")),
        "isNet" => boolv(h.pe().headers.is_dotnet),
        "isSigned" | "isSignedFile" => boolv(!h.pe().certs.is_empty()),
        "isRichSignaturePresent" => boolv(!h.pe().rich.is_empty()),
        "getNumberOfRichIDs" => num(h.pe().rich.len() as f64),
        "isTLSPresent" => boolv(h.pe().tls.is_some()),
        "isOverlayPresent" => boolv(h.overlay().1 > 0),
        "getOverlayOffset" => num(h.overlay().0 as f64),
        "getOverlaySize" => num(h.overlay().1 as f64),
        "getEntryPointOffset" => num(h.ep_off() as f64),
        "getAddressOfEntryPoint" => num(h.pe().headers.entry_rva as f64),
        "getImageBase" => num(h.pe().headers.image_base as f64),
        "getSizeOfCode" => num(h.pe().headers.size_of_code as f64),
        "getSizeOfUninitializedData" => num(h.pe().headers.size_of_uninitialized_data as f64),
        "getMajorLinkerVersion" => num(h.linker().0),
        "getMinorLinkerVersion" => num(h.linker().1),
        "getVersionStringInfo" => strv(&h.version_string(&arg_s(args, 0, ctx)?)),
        "getFileVersion" => strv(h.pe().version_info.as_ref().and_then(|v| v.file_version.as_deref()).unwrap_or("")),
        "getManifest" => strv(h.pe().manifest.as_deref().unwrap_or("")),
        "getGeneralOptions" => strv(""),
        "VAToOffset" | "RVAToOffset" => {
            let mut v = f(ctx, 0)?;
            if name == "VAToOffset" {
                v -= h.pe().headers.image_base as i64;
            }
            num(if v >= 0 { h.pe().rva_to_offset(v as u32).map(|x| x as f64).unwrap_or(-1.0) } else { -1.0 })
        }
        "OffsetToRVA" | "OffsetToVA" => {
            let o = f(ctx, 0)?;
            let mut r = -1.0;
            for s in &h.pe().sections {
                if o >= s.raw_offset as i64 && o < s.raw_offset as i64 + s.raw_size as i64 {
                    r = (o - s.raw_offset as i64 + s.virtual_address as i64) as f64;
                    if name == "OffsetToVA" {
                        r += h.pe().headers.image_base as f64;
                    }
                    break;
                }
            }
            num(r)
        }
        "isSectionNamePresent" => {
            let n = arg_s(args, 0, ctx)?;
            let ok = h.pe().sections.iter().any(|s| s.name == n);
            if ok { ev(&h, format!("section named '{n}' is present")); }
            boolv(ok)
        }
        "isExportFunctionPresent" => {
            let n = arg_s(args, 0, ctx)?;
            boolv(h.pe().exports.iter().any(|e| e.name.as_deref() == Some(n.as_str())))
        }
        "getNumberOfNamedExportFunctions" => num(h.pe().exports.iter().filter(|e| e.name.is_some()).count() as f64),
        "isResourceNamePresent" => {
            let n = arg_s(args, 0, ctx)?;
            boolv(h.pe().resources.iter().any(|r| r.id.to_string() == n || r.type_name == n))
        }
        "isResourceGroupIdPresent" => boolv(false),
        "isNetObjectPresent" => boolv(h.net_names.contains(&arg_s(args, 0, ctx)?)),
        "isNetUStringPresent" => {
            let n = arg_s(args, 0, ctx)?;
            boolv(h.net_ustrings.iter().any(|s| *s == n))
        }
        "getNumberOfDebugDataRecords" => num(h.pe().debug_entries.len() as f64),
        "isDeepScan" | "isVerbose" | "isHeuristicScan" => boolv(false),
        "getDosStubOffset" => num(64.0),
        "isDosStubPresent" => boolv(true),
        _ => return Err(JsNativeError::typ().with_message(format!("DIE_UNSUPPORTED:{name}")).into()),
    })
}

fn global_call(name: &str, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let h = host();
    Ok(match name {
        "_log" => JsValue::undefined(),
        "_isStop" => boolv(false),
        "_setResult" => {
            let r = DieResult {
                kind: arg_s(args, 0, ctx)?,
                name: arg_s(args, 1, ctx)?,
                version: arg_s(args, 2, ctx)?,
                options: arg_s(args, 3, ctx)?,
                script: h.current.borrow().clone(),
                evidence: h.evidence.borrow().clone(),
            };
            if r.kind != "dev-output" {
                h.results.borrow_mut().push(r);
            }
            JsValue::undefined()
        }
        "_getNumberOfResults" => {
            let k = arg_s(args, 0, ctx)?;
            num(h.results.borrow().iter().filter(|r| r.kind == k).count() as f64)
        }
        "_isResultPresent" => {
            let (k, n) = (arg_s(args, 0, ctx)?, arg_s(args, 1, ctx)?);
            boolv(h.results.borrow().iter().any(|r| r.kind == k && (n.is_empty() || r.name == n)))
        }
        "_removeResult" => {
            let (k, n) = (arg_s(args, 0, ctx)?, arg_s(args, 1, ctx)?);
            h.results.borrow_mut().retain(|r| !(r.kind == k && (n.is_empty() || r.name == n)));
            JsValue::undefined()
        }
        "includeScript" => {
            let n = arg_s(args, 0, ctx)?;
            if h.included.borrow().contains(&n) {
                return Ok(JsValue::undefined());
            }
            h.included.borrow_mut().push(n.clone());
            let src = h.files.iter().find(|(k, _)| *k == n || *k == format!("{}{n}", if h.binary_mode { "Binary/" } else { "PE/" })).map(|(_, s)| s.clone());
            if let Some(s) = src {
                ctx.eval(Source::from_bytes(s.as_bytes()))?;
            }
            JsValue::undefined()
        }
        _ => JsValue::undefined(),
    })
}

fn unsupported_name(e: &JsError) -> Option<String> {
    let s = e.to_string();
    s.find("DIE_UNSUPPORTED:").map(|i| s[i + 16..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect())
}

fn make_context(h: &Host, all_names: &[String]) -> Context {
    let mut ctx = Context::default();
    // small ECMAScript additions the DIE scripts rely on
    let _ = ctx.eval(Source::from_bytes("if(!String.prototype.substr)String.prototype.substr=function(s,l){s=s<0?Math.max(this.length+s,0):s;return this.substring(s,l===undefined?this.length:s+l)};"));
    ctx.runtime_limits_mut().set_loop_iteration_limit(3_000_000);
    ctx.runtime_limits_mut().set_recursion_limit(200);
    for g in ["_log", "_isStop", "_setResult", "_getNumberOfResults", "_isResultPresent", "_removeResult", "includeScript"] {
        let f = NativeFunction::from_copy_closure(move |_t, a, c| global_call(g, a, c));
        let _ = ctx.register_global_callable(JsString::from(g), 1, f);
    }
    for objname in ["PE", "Binary"] {
        let mut oi = ObjectInitializer::new(&mut ctx);
        let mut names: Vec<&str> = IMPLEMENTED.to_vec();
        for n in all_names {
            if !IMPLEMENTED.contains(&n.as_str()) {
                names.push(Box::leak(n.clone().into_boxed_str()));
            }
        }
        for n in names {
            let f = NativeFunction::from_copy_closure(move |_t, a, c| call(n, a, c));
            oi.function(f, JsString::from(n), 1);
        }
        let ep = h.ep_off() as f64;
        oi.property(js_string!("nEP"), JsValue::from(ep), Attribute::all());
        let obj = oi.build();
        let _ = ctx.register_global_property(JsString::from(objname), obj, Attribute::all());
    }
    ctx
}

fn script_order(name: &str) -> (u32, String) {
    // "compiler_Go.4.sg" -> priority 4
    let stem = name.strip_suffix(".sg").unwrap_or(name);
    let pri = stem.rsplit('.').next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(5);
    (pri, name.to_string())
}

pub fn script_count() -> usize {
    load_db().iter().filter(|(n, _)| n.starts_with("PE/") && n.ends_with(".sg")).count()
}

/// Run every bundled PE script against the file. `limit` caps the number of scripts (0 = all).
pub fn analyze(bytes: &[u8], limit: usize) -> DieReport {
    run(bytes, limit, false)
}

/// Generic file-type identification (archives, documents, images, scripts, ...): the DIE "Binary" scripts.
pub fn analyze_binary(bytes: &[u8], limit: usize) -> DieReport {
    run(bytes, limit, true)
}

fn run(bytes: &[u8], limit: usize, binary: bool) -> DieReport {
    let parsed = if binary { None } else { match crate::pe_info::parse(bytes.to_vec()) { Ok(p) => Some(p), Err(_) => return DieReport::default() } };
    let dir = if binary { "Binary/" } else { "PE/" };
    let files = if binary { load_db_from(DB_BIN) } else { load_db() };
    let mut libs: Vec<(String, Vec<String>)> = Vec::new();
    let (mut net_names, mut net_ustrings) = (std::collections::HashSet::new(), Vec::new());
    if let Some(p) = parsed.as_ref() {
    for im in p.imports.iter() {
        let name = if im.name.is_empty() { format!("#{}", im.ordinal) } else { im.name.clone() };
        match libs.iter_mut().find(|l| l.0.eq_ignore_ascii_case(&im.dll)) {
            Some(l) => l.1.push(name),
            None => libs.push((im.dll.clone(), vec![name])),
        }
    }
    if let (Some(clr), Some(info)) = (p.clr.as_ref(), crate::dotnet::info(p)) {
        if let Some(md) = p.rva_to_offset(clr.metadata_rva) {
            if let Some(s) = info.streams.iter().find(|s| s.name == "#Strings") {
                let a = md + s.offset as usize;
                if let Some(raw) = p.bytes.get(a..(a + s.size as usize).min(p.bytes.len())) {
                    for part in raw.split(|&b| b == 0) {
                        if !part.is_empty() {
                            net_names.insert(String::from_utf8_lossy(part).into_owned());
                        }
                    }
                }
            }
        }
        net_ustrings = info.user_strings.clone();
    }
    }
    let entry = parsed.as_ref().map(|p| {
        let ep_rva = p.headers.entry_rva;
        let ep_off = p.rva_to_offset(ep_rva).unwrap_or(0) as u64;
        let (oo, os) = p.overlay.as_ref().map(|o| (o.offset as u64, o.size as u64)).unwrap_or((0, 0));
        DieEntry {
            ep_offset: ep_off,
            ep_rva: ep_rva as u64,
            ep_va: p.headers.image_base + ep_rva as u64,
            ep_section: p.section_of_rva(ep_rva).map(|s| s.name.clone()).unwrap_or_else(|| "headers".into()),
            overlay_offset: oo,
            overlay_size: os,
        }
    });
    let host_rc = Rc::new(Host { net_names, net_ustrings, p: parsed, raw: bytes.to_vec(), binary_mode: binary, libs, results: RefCell::new(Vec::new()), current: RefCell::new(String::new()), evidence: RefCell::new(Vec::new()), files: files.clone(), included: RefCell::new(Vec::new()) });
    HOST.with(|h| *h.borrow_mut() = Some(host_rc.clone()));
    // every PE.xxx name the scripts mention: unimplemented ones become stubs that report themselves
    let mut names: Vec<String> = Vec::new();
    for (_, src) in files.iter() {
        for part in src.split(if binary { "Binary." } else { "PE." }).skip(1) {
            let n: String = part.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if !n.is_empty() && n.chars().next().map_or(false, |c| c.is_alphabetic()) && !names.contains(&n) {
                names.push(n);
            }
        }
    }
    // names the scripts define themselves (PE.x = function ...) are not host functions
    for (_, src) in files.iter() {
        for part in src.split(if binary { "Binary." } else { "PE." }).skip(1) {
            let n: String = part.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            let rest = part[n.len()..].trim_start();
            if rest.starts_with('=') && !rest.starts_with("==") {
                names.retain(|x| *x != n);
            }
        }
    }
    names.retain(|x| x != "getNextNamedExportFunctionIndex");
    let mut ctx = make_context(&host_rc, &names);
    let mut rep = DieReport::default();
    rep.entry = entry;

    let get = |n: &str| files.iter().find(|(k, _)| k == n).map(|(_, s)| s.clone());
    for init in ["_init", if binary { "Binary/_init" } else { "PE/_init" }] {
        if let Some(s) = get(init) {
            host_rc.included.borrow_mut().push(init.to_string());
            if let Err(e) = ctx.eval(Source::from_bytes(s.as_bytes())) {
                rep.errors.push((init.to_string(), e.to_string()));
            }
        }
    }
    let mut scripts: Vec<&(String, String)> = files.iter().filter(|(n, _)| n.starts_with(dir) && n.ends_with(".sg")).collect();
    scripts.sort_by_key(|(n, _)| script_order(&n[dir.len()..]));
    if limit > 0 {
        scripts.truncate(limit);
    }
    rep.scripts_total = scripts.len();
    for (name, src) in scripts {
        *host_rc.current.borrow_mut() = name.clone();
        host_rc.evidence.borrow_mut().clear();
        let _ = ctx.eval(Source::from_bytes("globalThis.detect = undefined;"));
        let mut res: JsResult<JsValue> = ctx.eval(Source::from_bytes(src.as_bytes()));
        if res.is_ok() {
            res = ctx.eval(Source::from_bytes("typeof detect === 'function' ? detect(true, true, true) : undefined"));
        }
        match res {
            Ok(_) => rep.scripts_ran += 1,
            Err(e) => {
                rep.scripts_failed += 1;
                if let Some(n) = unsupported_name(&e) {
                    *rep.unsupported_natives.entry(n).or_insert(0) += 1;
                } else if rep.errors.len() < 12 {
                    rep.errors.push((name.clone(), e.to_string().chars().take(160).collect()));
                }
            }
        }
    }
    rep.results = host_rc.results.borrow().clone();
    HOST.with(|h| *h.borrow_mut() = None);
    rep
}

fn line(d: &DieResult) -> String {
    let mut s = format!("{}: {}", d.kind, d.name);
    if !d.version.is_empty() {
        s.push_str(&format!(" {}", d.version));
    }
    if !d.options.is_empty() {
        s.push_str(&format!(" ({})", d.options));
    }
    s
}

fn coverage(r: &DieReport) -> String {
    format!("{} of {} DIE scripts ran ({} could not run: host functions missing)", r.scripts_ran, r.scripts_total, r.scripts_failed)
}

pub fn append_markdown(md: &str, r: &DieReport) -> String {
    let mut s = md.to_string();
    s.push_str("\n## Detect It Easy database (MIT, github.com/horsicq/Detect-It-Easy)\n\n");
    if let Some(e) = &r.entry {
        s.push_str(&format!("Entry point (stub on packed files): file offset {:#x}, RVA {:#x}, VA {:#x}, section {}\n", e.ep_offset, e.ep_rva, e.ep_va, e.ep_section));
        if e.overlay_size > 0 {
            s.push_str(&format!("Overlay: file offset {:#x}, {} bytes\n", e.overlay_offset, e.overlay_size));
        }
        s.push('\n');
    }
    if r.results.is_empty() {
        s.push_str("no detections\n");
    }
    for d in &r.results {
        s.push_str(&format!("- {} (rule: {})\n", line(d), d.script));
        for e in &d.evidence {
            s.push_str(&format!("  - {e}\n"));
        }
    }
    s.push_str(&format!("\nCoverage: {}\n", coverage(r)));
    s
}

pub fn append_html(html: &str, r: &DieReport) -> String {
    let esc = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut b = String::from("<h2>Detect It Easy database</h2>");
    if let Some(e) = &r.entry {
        b.push_str(&format!("<p>Entry point (stub on packed files): file offset {:#x}, RVA {:#x}, VA {:#x}, section {}</p>", e.ep_offset, e.ep_rva, e.ep_va, esc(&e.ep_section)));
        if e.overlay_size > 0 {
            b.push_str(&format!("<p>Overlay: file offset {:#x}, {} bytes</p>", e.overlay_offset, e.overlay_size));
        }
    }
    b.push_str("<ul>");
    if r.results.is_empty() {
        b.push_str("<li>no detections</li>");
    }
    for d in &r.results {
        b.push_str(&format!("<li>{} (rule: {})", esc(&line(d)), esc(&d.script)));
        if !d.evidence.is_empty() {
            b.push_str("<ul>");
            for e in &d.evidence {
                b.push_str(&format!("<li>{}</li>", esc(e)));
            }
            b.push_str("</ul>");
        }
        b.push_str("</li>");
    }
    b.push_str(&format!("</ul><p>Coverage: {}</p>", esc(&coverage(r))));
    match html.rfind("</body>") {
        Some(i) => format!("{}{}{}", &html[..i], b, &html[i..]),
        None => format!("{html}{b}"),
    }
}

pub fn merge_json(json: &str, r: &DieReport) -> String {
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(mut v) => {
            v["detect_it_easy"] = serde_json::json!({"results": r.results, "entry": r.entry, "scripts_total": r.scripts_total, "scripts_ran": r.scripts_ran, "scripts_failed": r.scripts_failed});
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| json.to_string())
        }
        Err(_) => json.to_string(),
    }
}

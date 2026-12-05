//! PE anomaly checks: structural oddities that packers, injectors and sloppy
//! builders leave behind. Each finding is a fact about the file plus why it
//! is unusual - not a verdict by itself.
use crate::pe_info::{ManifestInfo, Parsed};
use serde::Serialize;

/// UAC/manifest facts worth flagging. Split out so it can be unit-tested on a
/// synthetic ManifestInfo without a full PE fixture.
pub fn manifest_anomalies(mi: &ManifestInfo) -> Vec<Anomaly> {
    let mut out = Vec::new();
    if let Some(level) = &mi.requested_level {
        match level.as_str() {
            "requireAdministrator" => out.push(Anomaly {
                severity: "info",
                title: "manifest requests administrator".into(),
                detail: "requestedExecutionLevel=requireAdministrator - the file always triggers a UAC prompt. Droppers do this to get full rights early".into(),
            }),
            "highestAvailable" => {}
            _ => {}
        }
    }
    if mi.auto_elevate.as_deref() == Some("true") {
        out.push(Anomaly {
            severity: "alert",
            title: "manifest sets autoElevate".into(),
            detail: "autoElevate=true silently elevates without a UAC prompt - meant for signed Windows components, and a known UAC-bypass flag in anything else".into(),
        });
    }
    if mi.ui_access.as_deref() == Some("true") {
        out.push(Anomaly {
            severity: "warn",
            title: "manifest sets uiAccess".into(),
            detail: "uiAccess=true lets the app drive other apps' windows (accessibility privilege) - used by some RATs and automation tools".into(),
        });
    }
    out
}

/// DLL names routinely abused for side-loading / proxying (search-order hijack):
/// a DLL whose export-directory name is one of these, sitting outside its
/// System32 home, is a classic proxy payload.
pub const SIDELOAD_NAMES: &[&str] = &[
    "version.dll", "winmm.dll", "dbghelp.dll", "dbgcore.dll", "uxtheme.dll",
    "dwmapi.dll", "cryptsp.dll", "profapi.dll", "wtsapi32.dll", "apphelp.dll",
    "sfc.dll", "hid.dll", "wininet.dll", "psapi.dll", "msasn1.dll",
    "bcryptprimitives.dll", "msfte.dll", "slc.dll", "wbemcomn.dll",
];

pub fn is_commonly_sideloaded(name: &str) -> bool {
    SIDELOAD_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

#[derive(Serialize, Debug, Clone)]
pub struct Anomaly {
    pub severity: &'static str, // "info" | "warn" | "alert"
    pub title: String,
    pub detail: String,
}

/// Cheap byte-marker test: true when any of these strings is in the file.
fn has_marker(bytes: &[u8], markers: &[&[u8]]) -> bool {
    markers.iter().any(|m| bytes.windows(m.len()).any(|w| w == *m))
}

pub fn scan(p: &Parsed) -> Vec<Anomaly> {
    let mut out = Vec::new();
    let h = &p.headers;

    // writable+executable sections
    let wx: Vec<&str> = p
        .sections
        .iter()
        .filter(|s| s.writable && s.executable)
        .map(|s| s.name.as_str())
        .collect();
    if !wx.is_empty() {
        out.push(Anomaly {
            severity: "alert",
            title: "writable + executable section(s)".into(),
            detail: format!(
                "{} is both writable and executable - normal loaders never need this; packers and injected shellcode do",
                wx.join(", ")
            ),
        });
    }

    // a section header whose raw extent does not fit in 32 bits: the range it
    // describes cannot exist, so every scan clamps it instead of trusting it
    let over: Vec<&str> = p
        .sections
        .iter()
        .filter(|s| s.raw_offset.checked_add(s.raw_size).is_none())
        .map(|s| s.name.as_str())
        .collect();
    if !over.is_empty() {
        out.push(Anomaly {
            severity: "alert",
            title: "section raw extent overflows a 32-bit offset".into(),
            detail: format!(
                "{} section(s) ({}) give a raw offset plus a raw size that does not fit in 32 bits, so the range they describe cannot exist in this file; scans clamp them to the file length rather than trust the number",
                over.len(),
                over.join(", ")
            ),
        });
    }

    // entry point placement
    match p.sections.iter().find(|s| {
        let start = s.virtual_address;
        let end = start + s.virtual_size.max(s.raw_size);
        start <= h.entry_rva && h.entry_rva < end
    }) {
        None if h.entry_rva != 0 => out.push(Anomaly {
            severity: "alert",
            title: "entry point outside all sections".into(),
            detail: format!("entry RVA {:#x} is not inside any section - the loader will fail or the file is malformed", h.entry_rva),
        }),
        Some(s) if !s.executable => out.push(Anomaly {
            severity: "alert",
            title: "entry point in a non-executable section".into(),
            detail: format!("entry RVA {:#x} lands in {} which is not marked executable - common in packers that fix permissions at runtime", h.entry_rva, s.name),
        }),
        Some(s) if p.sections.len() > 1 && s.name == p.sections.last().unwrap().name => out.push(Anomaly {
            severity: "warn",
            title: "entry point in the last section".into(),
            detail: format!("code normally starts in the first section; starting in {} ({}) is typical of appended-shellcode stubs", s.name, if s.executable { "executable" } else { "non-executable" }),
        }),
        _ => {}
    }

    // export proxy / side-load signs
    if !p.exports.is_empty() {
        let fwd = p.exports.iter().filter(|e| e.forwarded_to.is_some()).count();
        if fwd * 10 >= p.exports.len() * 9 && fwd > 0 {
            out.push(Anomaly {
                severity: "warn",
                title: "exports forwarded to another DLL".into(),
                detail: format!(
                    "{}/{} exports just forward to another DLL - this is how proxy DLLs (DLL side-loading) pass calls through while their own code runs first",
                    fwd, p.exports.len()
                ),
            });
        }
        if let Some(name) = &p.export_dll_name {
            if is_commonly_sideloaded(name) {
                out.push(Anomaly {
                    severity: "warn",
                    title: "export name matches a commonly side-loaded DLL".into(),
                    detail: format!(
                        "the export directory names this module '{}' - a name routinely abused for search-order hijacking. Check where this file was loaded from; a stray copy outside System32 is a classic proxy payload",
                        name
                    ),
                });
            }
        }
    }

    // raw size 0 with virtual size
    for s in &p.sections {
        if s.raw_size == 0 && s.virtual_size > 0x1000 {
            out.push(Anomaly {
                severity: "warn",
                title: format!("section {} has no file content", s.name),
                detail: format!("raw size 0 but virtual size {:#x} - reserved space a packer fills at load time (UPX does this)", s.virtual_size),
            });
        }
    }

    // imports
    if p.imports.is_empty() && p.delay_imports.is_empty() && h.entry_rva != 0 {
        out.push(Anomaly {
            severity: "warn",
            title: "no imports".into(),
            detail: "a normal Windows program imports system APIs; none at all means hand-rolled resolution (shellcode, packers, some Go/Rust statics)".into(),
        });
    }

    // overlay
    if let Some(o) = &p.overlay {
        if o.size > 0x1000 && o.entropy > 7.0 {
            out.push(Anomaly {
                severity: "warn",
                title: "high-entropy overlay".into(),
                detail: format!("{} bytes appended after the last section with entropy {:.2} - possibly an embedded payload or config blob", o.size, o.entropy),
            });
        } else if o.size > 0x1000 {
            out.push(Anomaly {
                severity: "info",
                title: "overlay present".into(),
                detail: format!("{} bytes appended after the last section (entropy {:.2}) - installers and signed tools do this legitimately", o.size, o.entropy),
            });
        }
        if !o.embedded.is_empty() {
            let list = o.embedded.iter().take(6).map(|(off, kind)| format!("{kind} @ {off:#x}")).collect::<Vec<_>>().join(", ");
            out.push(Anomaly {
                severity: "warn",
                title: "overlay contains embedded file(s)".into(),
                detail: format!("file signatures found in the overlay: {list}. Dropped payloads hide here; legitimate installers also embed archives"),
            });
        }
    }

    // manifest / UAC
    if let Some(mi) = &p.manifest_info {
        out.extend(manifest_anomalies(mi));
    }

    // oversized resource: a payload container (droppers keep the next stage in a resource)
    let file_len = p.bytes.len() as u64;
    for r in &p.resources {
        if r.size as u64 >= 100_000 && (r.size as u64) * 100 / file_len.max(1) >= 40 {
            out.push(Anomaly {
                severity: "warn",
                title: format!("one resource is {}% of the file", (r.size as u64) * 100 / file_len.max(1)),
                detail: format!("resource {} id {} is {} bytes. Programs that carry a hidden next stage keep it in a big resource: check the High-entropy regions and run `don FILE carve`", r.type_name, r.id, r.size),
            });
            break;
        }
    }
    // masquerade: claims to be a Microsoft file but carries no signature
    if let Some(vi) = &p.version_info {
        let claims_ms = vi.strings.iter().any(|(k, v)| (k == "CompanyName" || k == "LegalCopyright") && v.to_ascii_lowercase().contains("microsoft"));
        if claims_ms && p.certs.is_empty() {
            out.push(Anomaly {
                severity: "warn",
                title: "claims to be a Microsoft file but is not signed".into(),
                detail: "version info says Microsoft, but there is no Authenticode signature. Real Windows files are signed (or catalog-signed); malware copies the names to blend in. Catalog-signed system files can look like this too, so compare the path and hash".into(),
            });
        }
    }

    // timestamp
    let go_like = has_marker(&p.bytes, &[b"Go build ID:", b"go.buildid", b"runtime.goexit", b"runtime.morestack"]);
    let rust_like = has_marker(&p.bytes, &[b"rust_begin_unwind", b"rust_eh_personality", b"/rustc/"]);
    if h.timestamp == 0 {
        out.push(Anomaly {
            severity: "info",
            title: "zero compile timestamp".into(),
            detail: if go_like {
                "the Go linker writes a zero timestamp on purpose (reproducible builds), so this is normal for a Go program".into()
            } else if rust_like {
                "rustc does not fill the MSVC-style timestamp, so a zero here is normal for a Rust program".into()
            } else {
                "the linker timestamp was wiped - some packers and privacy-conscious builders do this".into()
            },
        });
    } else {
        let now = crate::wallclock::unix_now();
        if h.timestamp as u64 > now + 86400 {
            out.push(Anomaly {
                severity: "warn",
                title: "compile timestamp in the future".into(),
                detail: format!("timestamp {} is later than now - forged or broken build clock", h.timestamp_utc),
            });
        }
    }

    // TLS callbacks
    if let Some(t) = &p.tls {
        if !t.callbacks.is_empty() {
            out.push(Anomaly {
                severity: "warn",
                title: format!("{} TLS callback(s)", t.callbacks.len()),
                detail: "TLS callbacks run BEFORE the entry point - a classic place to hide anti-debug and unpacking code".into(),
            });
        }
    }

    // section name oddities
    for s in &p.sections {
        if !s.name.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            out.push(Anomaly {
                severity: "info",
                title: format!("non-ASCII section name {:?}", s.name),
                detail: "unusual section name bytes - some packers mark sections this way".into(),
            });
        }
    }

    // COFF symbol table leftovers
    if h.pointer_to_symbol_table != 0 || h.number_of_symbols != 0 {
        out.push(Anomaly {
            severity: "info",
            title: "COFF symbol table present".into(),
            detail: if go_like {
                "the Go linker keeps a COFF symbol table by design, so this is normal for a Go program and not a sign of an unstripped release".into()
            } else {
                "deprecated debug symbols were not stripped - rare in release builds".into()
            },
        });
    }

    if let Some(off) = checksum_field_off(&p.bytes) {
        if h.checksum != 0 {
            let calc = pe_checksum(&p.bytes, off);
            if calc != h.checksum {
                out.push(Anomaly {
                    severity: "warn",
                    title: "header checksum does not match the file".into(),
                    detail: format!("the header says {:#010x}, the bytes add up to {calc:#010x} - the file was changed after it was linked, or the checksum was written by hand", h.checksum),
                });
            }
        }
    }

    let ts = h.timestamp;
    if ts == 0 {
        out.push(Anomaly {
            severity: "warn",
            title: "compilation timestamp is zero".into(),
            detail: "the linker timestamp was cleared. Reproducible builds do this, and so does anything that wants its build date hidden".into(),
        });
    } else if ts < 315_532_800 {
        out.push(Anomaly {
            severity: "warn",
            title: "compilation timestamp is before 1980".into(),
            detail: format!("timestamp {} decodes to a date the PE format cannot represent - the header was written by something other than a linker", ts),
        });
    } else {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        if ts as u64 > now + 172_800 {
            out.push(Anomaly {
                severity: "warn",
                title: "compilation timestamp is in the future".into(),
                detail: format!("{} is later than now - a patched or hand-written header", h.timestamp_utc),
            });
        }
    }

    let mut spans: Vec<(u32, u32, &str)> = p
        .sections
        .iter()
        .filter(|s| s.virtual_size > 0 || s.raw_size > 0)
        .map(|s| (s.virtual_address, s.virtual_address.saturating_add(s.virtual_size.max(s.raw_size)), s.name.as_str()))
        .collect();
    spans.sort_by_key(|x| x.0);
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            out.push(Anomaly {
                severity: "alert",
                title: "two sections map the same memory".into(),
                detail: format!("{} runs to {:#x} and {} starts at {:#x} - overlapping sections are malformed and are used to confuse parsers and loaders", w[0].2, w[0].1, w[1].2, w[1].0),
            });
            break;
        }
    }
    let mut names: Vec<&str> = p.sections.iter().map(|s| s.name.as_str()).collect();
    names.sort();
    if let Some(n) = names.windows(2).find(|w| w[0] == w[1]).map(|w| w[0]) {
        out.push(Anomaly {
            severity: "warn",
            title: format!("two sections share the name {n:?}"),
            detail: "duplicate section names are not produced by a normal linker: a section was added or renamed by hand".into(),
        });
    }
    let end_of_image = spans.iter().map(|s| s.1).max().unwrap_or(0);
    if end_of_image > 0 && h.size_of_image != 0 && h.size_of_image < end_of_image {
        out.push(Anomaly {
            severity: "alert",
            title: "size of image is smaller than the sections it must map".into(),
            detail: format!("SizeOfImage is {:#x} but the last section ends at {:#x} - the loader maps a truncated image, a known trick for hiding code from tools that trust this field", h.size_of_image, end_of_image),
        });
    }
    if p.sections.len() > 12 {
        out.push(Anomaly {
            severity: "info",
            title: format!("{} sections", p.sections.len()),
            detail: "a normal program has three to seven sections; large counts come from packed or merged images and from files that carry several embedded payloads".into(),
        });
    }
    if let Some(s) = p.sections.iter().find(|s| {
        let start = s.virtual_address;
        start <= h.entry_rva && h.entry_rva < start.saturating_add(s.virtual_size.max(s.raw_size))
    }) {
        if s.raw_size == 0 {
            out.push(Anomaly {
                severity: "alert",
                title: "entry point in a section with no file data".into(),
                detail: format!("the entry RVA {:#x} lands in {} which has raw size 0 - the code there only exists after the loader writes it", h.entry_rva, s.name),
            });
        }
    }
    if let Some(t) = &p.tls {
        let hi = h.image_base.saturating_add(h.size_of_image as u64);
        let outside: Vec<u64> = t.callbacks.iter().copied().filter(|va| *va < h.image_base || *va >= hi).collect();
        if !outside.is_empty() {
            out.push(Anomaly {
                severity: "alert",
                title: "TLS callback points outside the image".into(),
                detail: format!("{} of {} callback address(es) fall outside the image range - callbacks are meant to be code in this file", outside.len(), t.callbacks.len()),
            });
        }
    }
    let patched: Vec<&str> = p.import_bindings.iter().filter(|b| b.differing > 0).map(|b| b.dll.as_str()).collect();
    if !patched.is_empty() {
        out.push(Anomaly {
            severity: "warn",
            title: "on-disk address table does not match the lookup table".into(),
            detail: format!("{} - the imports were bound at build time, or the addresses were patched on disk after linking", patched.join(", ")),
        });
    }

    out
}

fn checksum_field_off(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 {
        return None;
    }
    let e = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if e + 24 + 68 > bytes.len() || &bytes[e..e + 4] != b"PE\0\0" {
        return None;
    }
    Some(e + 24 + 64)
}

fn pe_checksum(bytes: &[u8], skip: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if i == skip || i == skip + 1 {
            i += 2;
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
    ((sum as u32) & 0xffff) + bytes.len() as u32
}

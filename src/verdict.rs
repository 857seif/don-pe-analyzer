//! Packed / encrypted heuristics. Each signal adds to a score and gets a reason.
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct Verdict {
    pub level: &'static str, // "normal" | "suspicious" | "likely packed" | "encrypted / not statically resolvable"
    pub score: u32,
    pub reasons: Vec<String>,
    /// The payload is encrypted or custom-crypted: the interesting code is not
    /// visible to static analysis at all. A verdict for such a file must never
    /// read as quiet.
    pub opaque: bool,
}

const PACKER_SECTIONS: &[(&str, &str)] = &[
    ("upx0", "UPX"), ("upx1", "UPX"), ("upx2", "UPX"), (".aspack", "ASPack"), (".adata", "ASPack"),
    (".themida", "Themida"), (".vmp0", "VMProtect"), (".vmp1", "VMProtect"), (".petite", "Petite"),
    (".mpress1", "MPRESS"), (".mpress2", "MPRESS"), (".nsp0", "NsPack"), (".nsp1", "NsPack"),
    ("pec1", "PECompact"), (".enigma1", "Enigma"), (".boom", "Boomerang"), (".yp", "Y0da"),
];

/// The decision behind the "encrypted / not statically resolvable" finding.
/// A payload is opaque when most of its bytes are one high-entropy blob (or the
/// entry point itself sits in one), with very few imports and very few sections:
/// that is a crypter stub with ciphertext behind it, not a program.
pub fn is_opaque(hot_share: f64, entry_hot: bool, imports: usize, sections: usize, hot_bytes: u64) -> bool {
    is_opaque_full(hot_share, entry_hot, false, imports, sections, hot_bytes)
}

/// Same decision, with the data-section case spelled out: a crypter often keeps a
/// normal stub in .text and hides the payload in one huge high-entropy .rdata /
/// .data section. That is opaque too, whatever the import count.
pub fn is_opaque_full(hot_share: f64, entry_hot: bool, data_hot_big: bool, imports: usize, sections: usize, hot_bytes: u64) -> bool {
    let big = hot_bytes > 4096 && sections <= 8;
    big && (entry_hot || data_hot_big || (hot_share >= 0.30 && imports <= 10))
}

pub fn analyze(p: &Parsed) -> Verdict {
    let mut score = 0u32;
    let mut reasons = Vec::new();
    let mut add = |n: u32, r: String| {
        score += n;
        reasons.push(format!("+{n}: {r}"));
    };
    for s in &p.sections {
        let lname = s.name.to_ascii_lowercase();
        // Compressed DWARF (.zdebug_*, .debug_*) is expected to look random. Scoring its entropy
        // as packing evidence flagged every Go binary built with debug info as "likely packed".
        let compressed_debug = lname.starts_with(".zdebug") || lname.starts_with(".debug");
        if let Some((_, packer)) = PACKER_SECTIONS.iter().find(|(n, _)| *n == lname) {
            add(3, format!("section '{}' is typical of {packer}", s.name));
        }
        if !compressed_debug && s.entropy > 7.2 && s.raw_size > 512 {
            add(2, format!("section '{}' has very high entropy {:.2} (compressed/encrypted data)", s.name, s.entropy));
        } else if !compressed_debug && s.entropy > 6.8 && s.executable && s.raw_size > 512 {
            add(1, format!("code section '{}' has high entropy {:.2}", s.name, s.entropy));
        }
        if s.raw_size == 0 && s.virtual_size > 0x1000 {
            add(2, format!("section '{}' is empty on disk but {} bytes in memory (unpacks at runtime)", s.name, s.virtual_size));
        } else if s.raw_size > 0 && s.virtual_size > s.raw_size.saturating_mul(10) && s.virtual_size > 0x10000 {
            add(1, format!("section '{}' virtual size is >10x its raw size", s.name));
        }
        if s.writable && s.executable {
            add(2, format!("section '{}' is writable AND executable", s.name));
        }
        if s.name.is_empty() || !s.name.chars().all(|c| c.is_ascii_graphic()) {
            add(1, "a section has an empty or non-printable name".into());
        }
    }
    match p.section_of_rva(p.headers.entry_rva) {
        None => add(3, format!("entry point RVA 0x{:x} is outside every section", p.headers.entry_rva)),
        Some(s) => {
            if !s.executable {
                add(2, format!("entry point is in non-executable section '{}'", s.name));
            }
            if p.sections.len() > 1 && p.sections.last().map(|l| l.name == s.name).unwrap_or(false) && p.sections.len() > 2 {
                add(1, format!("entry point is in the LAST section '{}' (common for packers)", s.name));
            }
        }
    }
    let n = p.imports.len() + p.delay_imports.len();
    let loader = p.imports.iter().any(|i| i.name == "LoadLibraryA" || i.name == "LoadLibraryW")
        && p.imports.iter().any(|i| i.name == "GetProcAddress");
    if n <= 10 && loader {
        add(2, format!("only {n} imports and they include LoadLibrary+GetProcAddress (imports resolved at runtime)"));
    } else if n == 0 && !p.headers.is_dll {
        add(2, "no imports at all".into());
    } else if n <= 10 {
        add(1, format!("very few imports ({n})"));
    }
    if let Some(tls) = &p.tls {
        if !tls.callbacks.is_empty() {
            add(1, format!("{} TLS callback(s): code runs BEFORE the entry point (packers/injectors use this)", tls.callbacks.len()));
        }
    }
    if let Some(o) = &p.overlay {
        if o.size > 0x8000 && o.entropy > 7.0 {
            add(1, format!("high-entropy overlay appended after the sections ({} bytes, entropy {:.2}) - hidden payload?", o.size, o.entropy));
        }
    }
    if p.headers.file_entropy > 7.4 {
        add(1, format!("whole-file entropy is {:.2}", p.headers.file_entropy));
    }
    // --- encrypted / custom crypter -------------------------------------
    // A file whose payload is one big high-entropy blob, with almost no imports
    // and almost no sections, is opaque: everything past the stub is ciphertext.
    // Reporting that as "nothing found" is the one result this tool must never
    // produce, so it becomes a named finding with the evidence and its own
    // verdict level.
    let total_raw: u64 = p.sections.iter().map(|s| s.raw_size as u64).sum();
    let hot: Vec<&crate::pe_info::Section> =
        p.sections.iter().filter(|s| s.entropy >= 7.2 && s.raw_size > 512).collect();
    let hot_bytes: u64 = hot.iter().map(|s| s.raw_size as u64).sum();
    let hot_share = if total_raw > 0 { hot_bytes as f64 / total_raw as f64 } else { 0.0 };
    let entry_hot = p.section_of_rva(p.headers.entry_rva).map(|s| s.entropy >= 7.2).unwrap_or(false);
    // a single huge high-entropy data section (the encrypted payload) counts even
    // when the stub in .text looks normal and imports are not tiny
    let data_hot_big = p.sections.iter().any(|s| {
        !s.executable && s.entropy >= 7.5 && s.raw_size >= 32768 && (total_raw == 0 || s.raw_size as f64 / total_raw as f64 >= 0.30)
    });
    let opaque = is_opaque_full(hot_share, entry_hot, data_hot_big, n, p.sections.len(), hot_bytes);
    if opaque {
        let where_ = hot
            .iter()
            .map(|s| format!("'{}' {:.2}", s.name, s.entropy))
            .collect::<Vec<_>>()
            .join(", ");
        add(
            10,
            format!(
                "encrypted payload: {} section(s) at entropy >= 7.2 covering {:.0}% of the file's bytes ({where_})",
                hot.len(),
                hot_share * 100.0
            ),
        );
        add(
            2,
            format!(
                "only {} import(s) and {} section(s): the real code stays encrypted until the stub decrypts it",
                n,
                p.sections.len()
            ),
        );
        reasons.push(
            "NOT STATICALLY RESOLVABLE: this is an encrypted or custom-crypted sample. Don does not unpack unknown crypters, so everything listed here is what the outer stub exposes - the payload itself is ciphertext. Direct syscalls and user-mode injection into a real system process are also beyond this tool's emulator, which only interprets a subset of instructions against fake files, registry and network. The honest verdict is: encrypted, statically opaque, needs a sandbox or kernel-level tracing."
                .into(),
        );
    }
    let named_high: Vec<String> = crate::packers::detect(p)
        .into_iter()
        .filter(|h| h.confidence == "high")
        .map(|h| format!("{} ({})", h.name, h.kind))
        .collect();
    if !named_high.is_empty() {
        score += 5;
        reasons.push(format!("+5: named detection: {}", named_high.join(", ")));
    }
    let level = if opaque {
        "encrypted / not statically resolvable"
    } else if score >= 5 {
        "likely packed"
    } else if score >= 2 {
        "suspicious"
    } else {
        "normal"
    };
    Verdict { level, score, reasons, opaque }
}

/// Fold dynamic evidence into the verdict: a CAPE run on the user's own server
/// and/or an isolated-VM run's correlated artifacts. Dynamic points are capped
/// (+6) and can lift the level at most to "suspicious" on their own; only when
/// static signals already agree does the top level apply. Reasons always say
/// where the evidence came from.
pub fn add_dynamic_reasons(v: &mut Verdict, cape: Option<&crate::cape_client::DynamicSummary>, corr: Option<&crate::vmcorr::Correlation>) {
    let mut extra = 0u32;
    if let Some(d) = cape {
        if let Some(sc) = d.score {
            if sc >= 7.0 {
                extra += 3;
                v.reasons.push(format!("dynamic (your CAPE server): sandbox score {sc}/10 - strongly malicious behavior observed in the guest VM"));
            } else if sc >= 4.0 {
                extra += 2;
                v.reasons.push(format!("dynamic (your CAPE server): sandbox score {sc}/10 - suspicious behavior observed in the guest VM"));
            } else if sc > 0.0 {
                extra += 1;
                v.reasons.push(format!("dynamic (your CAPE server): sandbox score {sc}/10 - minor behavior noted in the guest VM"));
            }
        }
        for sig in d.signatures.iter().filter(|x| x.severity >= 3).take(3) {
            extra += 1;
            v.reasons.push(format!("dynamic (your CAPE server): high-severity signature \"{}\" fired in the guest VM", sig.name));
        }
        if !d.hosts.is_empty() || !d.http_requests.is_empty() {
            extra += 1;
            v.reasons.push(format!("dynamic (your CAPE server): contacted {} host(s), {} HTTP request(s) from the guest VM", d.hosts.len(), d.http_requests.len()));
        }
        if !d.dropped.is_empty() {
            extra += 1;
            v.reasons.push(format!("dynamic (your CAPE server): dropped {} file(s) in the guest VM", d.dropped.len()));
        }
    }
    if let Some(c) = corr {
        let n = c.confirmed.len();
        if n >= 3 {
            extra += 2;
            v.reasons.push(format!("dynamic (your isolated VM): the run CONFIRMED {n} static findings (paths, keys, DLLs, behaviors)"));
        } else if n > 0 {
            extra += 1;
            v.reasons.push(format!("dynamic (your isolated VM): the run confirmed {n} static finding(s)"));
        }
        if !c.dynamic_only.is_empty() {
            extra += 1;
            v.reasons.push(format!("dynamic (your isolated VM): {} behavior(s) appeared only at runtime, invisible in strings/imports", c.dynamic_only.len()));
        }
    }
    if extra > 0 {
        let static_score = v.score;
        v.score += extra.min(6);
        // dynamic evidence alone never reaches the top band
        if static_score < 5 && v.score > 4 {
            v.score = 4;
        }
        if !v.opaque {
            v.level = if v.score >= 5 { "likely packed" } else if v.score >= 2 { "suspicious" } else { "normal" };
        }
    }
}

#[cfg(test)]
mod opaque_tests {
    use super::*;

    #[test]
    fn encrypted_payload_is_never_quiet() {
        // 90% of the bytes are one 7.9-entropy blob, 3 imports, 2 sections
        assert!(is_opaque(0.90, true, 3, 2, 60000));
        // entry point inside the blob is enough on its own
        assert!(is_opaque(0.10, true, 0, 2, 8000));
        // a normal program: high entropy in a small resource, many imports
        assert!(!is_opaque(0.05, false, 120, 8, 3000));
        // an installer with a big compressed blob but hundreds of imports and
        // its entry point in normal code
        assert!(!is_opaque(0.60, false, 400, 12, 900000));
        // entry point in a high-entropy section: encrypted code, whatever the imports
        assert!(is_opaque(0.60, true, 86, 3, 900000));
        // nothing big enough to matter
        assert!(!is_opaque(0.9, true, 3, 2, 100));
        // the reviewer's sample: normal stub, huge high-entropy .rdata payload,
        // imports not tiny - still opaque
        assert!(is_opaque_full(0.62, false, true, 40, 4, 900000));
        // same shape but the big section is not hot enough: not opaque
        assert!(!is_opaque_full(0.20, false, false, 40, 4, 900000));
    }

    #[test]
    fn opaque_level_is_kept_when_dynamic_evidence_arrives() {
        let mut v = Verdict {
            level: "encrypted / not statically resolvable",
            score: 12,
            reasons: vec![],
            opaque: true,
        };
        add_dynamic_reasons(&mut v, None, None);
        assert_eq!(v.level, "encrypted / not statically resolvable");
    }
}

#[cfg(test)]
mod dyn_tests {
    use super::*;

    #[test]
    fn dynamic_reasons_lift_level_but_never_to_top_alone() {
        let mut v = Verdict { level: "normal", score: 0, reasons: vec![], opaque: false };
        let cape = crate::cape_client::DynamicSummary {
            score: Some(9.0),
            signatures: vec![crate::cape_client::Sig { name: "steals passwords".into(), description: String::new(), severity: 3 }],
            hosts: vec!["evil.example".into()],
            http_requests: vec!["POST /gate".into()],
            dropped: vec![crate::cape_client::Dropped { name: "x.exe".into(), sha256: String::new(), size: 10 }],
            ..Default::default()
        };
        add_dynamic_reasons(&mut v, Some(&cape), None);
        assert!(v.score >= 4 && v.score <= 5, "score {} capped", v.score);
        assert_eq!(v.level, "suspicious", "dynamic-only evidence must not reach the top band: {}", v.level);
        assert!(v.reasons.iter().all(|r| r.starts_with("dynamic")), "every added reason names its source: {:?}", v.reasons);
        // when static signals already agree, the top band stays reachable
        let mut v2 = Verdict { level: "likely packed", score: 5, reasons: vec!["static: packed".into()], opaque: false };
        add_dynamic_reasons(&mut v2, Some(&cape), None);
        assert_eq!(v2.level, "likely packed");
        assert!(v2.score > 5);
    }

    #[test]
    fn vm_correlation_adds_confirmation_reasons() {
        let mut v = Verdict { level: "normal", score: 1, reasons: vec![], opaque: false };
        let c = crate::vmcorr::Correlation {
            confirmed: vec!["a".into(), "b".into(), "c".into()],
            dynamic_only: vec!["only-at-runtime".into()],
            static_not_observed: vec![],
        };
        add_dynamic_reasons(&mut v, None, Some(&c));
        assert_eq!(v.level, "suspicious");
        assert!(v.reasons.iter().any(|r| r.contains("CONFIRMED 3 static findings")), "{:?}", v.reasons);
        assert!(v.reasons.iter().any(|r| r.contains("only at runtime")), "{:?}", v.reasons);
    }
}

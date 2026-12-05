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
    pub threat: Threat,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Threat {
    pub level: &'static str,
    pub score: u32,
    pub confidence: &'static str,
    pub reasons: Vec<String>,
    pub benign_signals: Vec<String>,
    pub caveats: Vec<String>,
    pub behaviours: usize,
    pub signals: Vec<Signal>,
    pub techniques: Vec<String>,
}

const CAT_WEIGHT: &[(&str, u32)] = &[
    ("credential access", 34),
    ("impact", 30),
    ("exfiltration", 26),
    ("process injection", 26),
    ("keylogging", 22),
    ("privilege escalation", 20),
    ("lateral movement", 18),
    ("syscall evasion", 18),
    ("defense evasion", 16),
    ("persistence", 14),
    ("collection", 12),
    ("api hashing", 12),
    ("execution", 10),
    ("network", 10),
    ("shellcode shape", 10),
    ("obfuscation", 8),
    ("anti-VM / anti-sandbox", 8),
    ("anti-vm", 8),
    ("anti-sandbox", 8),
    ("anti-analysis", 8),
    ("screen capture", 8),
    ("surveillance", 8),
    ("anti-debug", 6),
    ("discovery", 5),
    ("encoding", 4),
    ("crypto", 3),
];

fn conf_factor(c: &str) -> f64 {
    match c {
        "high" => 1.0,
        "medium" => 0.6,
        _ => 0.2,
    }
}

fn cat_weight(c: &str) -> u32 {
    CAT_WEIGHT.iter().find(|(n, _)| *n == c).map(|(_, w)| *w).unwrap_or(4)
}

/// One line of evidence behind the assessment: what fired, where it was seen,
/// how much it counted and why. Additive to the Threat object; consumers can
/// render these as the "why this verdict" list.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Signal {
    pub kind: &'static str,
    pub category: String,
    pub name: String,
    pub points: i32,
    pub confidence: &'static str,
    pub technique: &'static str,
    pub evidence: Vec<String>,
    pub why: String,
}

fn clip(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if t.len() < s.len() { format!("{t}...") } else { t }
}

pub fn signal_from_behavior(b: &crate::behavior::Behavior, points: i32) -> Signal {
    let technique = crate::mitre::category_technique(b.category).map(|(id, _)| id).unwrap_or("");
    Signal {
        kind: "behaviour",
        category: b.category.to_string(),
        name: b.name.to_string(),
        points,
        confidence: b.confidence,
        technique,
        evidence: b.evidence.iter().take(6).cloned().collect(),
        why: b.explanation.to_string(),
    }
}

fn reason_line(s: &Signal) -> String {
    let mut out = format!("{}  {}: {} [{}", s.points, s.category, s.name, s.confidence);
    if !s.technique.is_empty() {
        out.push_str(&format!(", {}", s.technique));
    }
    out.push(']');
    if !s.why.is_empty() {
        out.push_str(&format!(" - {}", clip(&s.why, 220)));
    }
    if !s.evidence.is_empty() {
        out.push_str(&format!("; seen: {}", clip(&s.evidence.join(", "), 180)));
    }
    out
}

/// Band for a score. Kept apart from the scoring maths so the thresholds can be
/// reasoned about and tested without a file.
pub fn band(score: u32, corroborated: bool) -> &'static str {
    if score >= 55 && corroborated {
        "malicious"
    } else if score >= 30 || score >= 55 {
        "suspicious"
    } else if score >= 10 {
        "low suspicion"
    } else {
        "benign-looking"
    }
}

/// Fold every behaviour, evasion, structural and rule finding into one
/// malicious / benign assessment. The score is a heuristic and says so; every
/// point and every subtraction is a Signal carrying the detector that fired,
/// the evidence it saw and a one-line reason.
pub fn assess(p: &Parsed, behaviors: &[crate::behavior::Behavior], strings: &[crate::strings::Found], opaque: bool, packing: u32) -> Threat {
    let mut signals: Vec<Signal> = Vec::new();
    let mut cats: Vec<(&'static str, f64, usize, bool, Vec<&crate::behavior::Behavior>)> = Vec::new();
    for b in behaviors {
        let pts = cat_weight(b.category) as f64 * conf_factor(b.confidence);
        match cats.iter_mut().find(|(c, _, _, _, _)| *c == b.category) {
            Some((_, best, count, high, list)) => {
                if pts > *best {
                    *best = pts;
                }
                *count += 1;
                *high |= b.confidence == "high";
                list.push(b);
            }
            None => cats.push((b.category, pts, 1, b.confidence == "high", vec![b])),
        }
    }
    cats.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let mut raw = 0f64;
    for (_, best, count, _, list) in &cats {
        let bonus = (count.saturating_sub(1)) as f64 * 2.0;
        raw += best + bonus;
        let mut ordered: Vec<&crate::behavior::Behavior> = list.clone();
        ordered.sort_by(|a, b| conf_factor(b.confidence).partial_cmp(&conf_factor(a.confidence)).unwrap_or(std::cmp::Ordering::Equal));
        for (i, b) in ordered.iter().enumerate() {
            let pts = if i == 0 { best.round() as i32 } else { 2 };
            signals.push(signal_from_behavior(b, pts));
        }
    }
    let mut rule_points = 0u32;
    if let Ok(matches) = crate::rules::match_rules(&p.bytes, crate::rules::BUNDLED, Some(p)) {
        let mut ranked: Vec<&crate::rules::RuleMatch> = matches.iter().collect();
        ranked.sort_by(|a, b| b.severity_rank().cmp(&a.severity_rank()).then(b.weight.cmp(&a.weight)));
        for m in ranked {
            let pts = match m.severity.as_str() {
                "high" => 8u32,
                "warn" => 4u32,
                _ => 0u32,
            };
            if pts == 0 || rule_points + pts > 12 {
                continue;
            }
            rule_points += pts;
            signals.push(Signal {
                kind: "rule",
                category: "signature rule".into(),
                name: m.rule.clone(),
                points: pts as i32,
                confidence: if m.severity == "high" { "high" } else { "medium" },
                technique: "",
                evidence: m.matched_strings.iter().take(4).cloned().collect(),
                why: format!("{} rule fired: {}", m.severity, m.description),
            });
        }
    }
    raw += rule_points as f64;
    for a in crate::anomaly::scan(p) {
        let pts = match a.severity {
            "alert" => 6i32,
            "warn" => 2i32,
            _ => 0i32,
        };
        if pts == 0 {
            continue;
        }
        raw += pts as f64;
        signals.push(Signal {
            kind: "structure",
            category: "structure".into(),
            name: a.title.clone(),
            points: pts,
            confidence: if a.severity == "alert" { "high" } else { "medium" },
            technique: "",
            evidence: Vec::new(),
            why: a.detail.clone(),
        });
    }
    let mut benign_signals = Vec::new();
    let mut credit = 0f64;
    let sig = crate::authenticode::check(p);
    if sig.signed && sig.digest_matches == Some(true) {
        let self_signed = sig.flags.iter().any(|f| f.to_lowercase().contains("self-signed"));
        if self_signed {
            benign_signals.push("no credit taken: the signature is self-signed, so it does not say who built the file".to_string());
        } else {
            credit += 25.0;
            let why = "the Authenticode digest matches the file, so it was signed after it was built and has not been altered since".to_string();
            benign_signals.push(format!("-25  signed: {why}"));
            signals.push(Signal {
                kind: "benign",
                category: "benign context".into(),
                name: "valid Authenticode signature".into(),
                points: -25,
                confidence: "high",
                technique: "",
                evidence: sig.algorithm.clone().map(|a| vec![a]).unwrap_or_default(),
                why,
            });
        }
    }
    let dets = crate::compiler::detect(p, strings);
    let runtime = dets.iter().find(|d| d.confidence == "high" && d.kind == "language" && (d.toolchain.contains("Go") || d.toolchain.contains("Rust") || d.toolchain.contains(".NET") || d.toolchain.contains("C#") || d.toolchain.contains("Java") || d.toolchain.contains("Python")));
    if let Some(d) = runtime {
        credit += 8.0;
        let why = "the runtime and its libraries explain a large import table, dynamic loading and their own string set".to_string();
        benign_signals.push(format!("-8  built with {}: {why}", d.toolchain));
        signals.push(Signal {
            kind: "benign",
            category: "benign context".into(),
            name: format!("built with {}", d.toolchain),
            points: -8,
            confidence: "high",
            technique: "",
            evidence: d.evidence.iter().take(3).cloned().collect(),
            why,
        });
    }
    if let Some(v) = &p.version_info {
        let company = v.strings.iter().find(|(k, _)| k.eq_ignore_ascii_case("CompanyName")).map(|(_, x)| x.trim().to_string()).unwrap_or_default();
        if !company.is_empty() {
            credit += 5.0;
            let why = "a release normally carries a version resource, and a named publisher is worth checking against the certificate".to_string();
            benign_signals.push(format!("-5  carries a version resource naming a publisher ({company})"));
            signals.push(Signal {
                kind: "benign",
                category: "benign context".into(),
                name: format!("publisher named in the version resource: {company}"),
                points: -5,
                confidence: "medium",
                technique: "",
                evidence: Vec::new(),
                why,
            });
        }
    }
    signals.sort_by(|a, b| b.points.cmp(&a.points));
    let raw = (raw - credit).max(0.0);
    let score = raw.min(100.0).round() as u32;
    let strong_cats = cats.iter().filter(|(_, best, _, _, _)| *best >= 12.0).count();
    let top_high = cats.iter().any(|(_, best, _, high, _)| *high && *best >= 26.0);
    let corroborated = strong_cats >= 2 || top_high;
    let mut caveats = Vec::new();
    let raw_level = band(score, corroborated);
    let level = if opaque {
        "suspicious"
    } else if packing >= 5 && raw_level == "benign-looking" {
        "low suspicion"
    } else {
        raw_level
    };
    if level != raw_level {
        caveats.push(format!(
            "the score alone reads {raw_level}, and the level is held at {level}: {}",
            if opaque { "the payload is packed or encrypted, so nothing here can call it quiet" } else { "the file is packed, and a packed file is never reported as benign-looking" }
        ));
    }
    if score >= 55 && !corroborated {
        caveats.push("one strong signal only: the score would reach the malicious band but nothing else corroborates it, so it is held at suspicious".to_string());
    }
    if opaque {
        caveats.push("the payload is packed or encrypted: behaviour detection only sees the outer stub, so a low score here is not a clean bill of health".to_string());
    }
    caveats.push("static analysis only: a capability present in the imports or strings is not proof that the code runs it".to_string());
    let confidence = if (score >= 55 && corroborated) || (score <= 9 && !benign_signals.is_empty()) {
        "high"
    } else if score >= 10 && behaviors.iter().all(|b| b.confidence == "low") {
        "low"
    } else {
        "medium"
    };
    let mut techniques: Vec<String> = signals.iter().filter(|s| !s.technique.is_empty()).map(|s| s.technique.to_string()).collect();
    techniques.sort();
    techniques.dedup();
    let reasons: Vec<String> = signals.iter().map(reason_line).collect();
    Threat { level, score, confidence, reasons, benign_signals, caveats, behaviours: behaviors.len(), signals, techniques }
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
    let found = crate::strings::extract(&p.bytes, 5);
    let plain: Vec<String> = found.iter().map(|f| f.text.clone()).collect();
    let behaviours = crate::behavior::scan_parsed(p, &plain);
    let threat = assess(p, &behaviours, &found, opaque, score);
    let mut head = Vec::new();
    head.push(format!(
        "malicious / benign: {} ({} / 100, {} confidence, {} behaviour signal(s) weighted, {} benign offset(s))",
        threat.level.to_uppercase(),
        threat.score,
        threat.confidence,
        threat.behaviours,
        threat.benign_signals.iter().filter(|s| s.starts_with('-')).count()
    ));
    head.extend(threat.reasons.iter().cloned());
    head.extend(threat.benign_signals.iter().cloned());
    head.extend(threat.caveats.iter().map(|c| format!("note: {c}")));
    head.extend(reasons);
    Verdict { level, score, reasons: head, opaque, threat }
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
            threat: Threat::default(),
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
        let mut v = Verdict { level: "normal", score: 0, reasons: vec![], opaque: false, threat: Threat::default() };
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
        let mut v2 = Verdict { level: "likely packed", score: 5, reasons: vec!["static: packed".into()], opaque: false, threat: Threat::default() };
        add_dynamic_reasons(&mut v2, Some(&cape), None);
        assert_eq!(v2.level, "likely packed");
        assert!(v2.score > 5);
    }

    #[test]
    fn vm_correlation_adds_confirmation_reasons() {
        let mut v = Verdict { level: "normal", score: 1, reasons: vec![], opaque: false, threat: Threat::default() };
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

//! Packed / encrypted heuristics. Each signal adds to a score and gets a reason.
use crate::pe_info::Parsed;
use serde::Serialize;

/// The check a packing contribution came from. A closed vocabulary on purpose: a
/// typo is a compile error instead of a new undocumented id in someone's JSON.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckId {
    PackerSection,
    SectionEntropy,
    SectionLayout,
    SectionWritableExecutable,
    SectionName,
    EntryOutsideSections,
    EntryNonExecutable,
    EntryLastSection,
    ImportsRuntimeResolved,
    NoImports,
    FewImports,
    TlsCallbacks,
    OverlayEntropy,
    FileEntropy,
    EncryptedPayload,
    EncryptedPayloadImports,
    NamedDetection,
    SectionTable,
    Rules,
    ImportShape,
    StringContent,
}

impl CheckId {
    /// The words a reader sees for this check. Kept beside the id so the id and
    /// the sentence can never drift apart.
    pub fn label(self) -> &'static str {
        match self {
            CheckId::PackerSection => "packer section name",
            CheckId::SectionEntropy => "section entropy",
            CheckId::SectionLayout => "section layout",
            CheckId::SectionWritableExecutable => "writable+executable section",
            CheckId::SectionName => "section name",
            CheckId::EntryOutsideSections => "entry point",
            CheckId::EntryNonExecutable => "entry point",
            CheckId::EntryLastSection => "entry point",
            CheckId::ImportsRuntimeResolved => "import shape",
            CheckId::NoImports => "import shape",
            CheckId::FewImports => "import shape",
            CheckId::TlsCallbacks => "TLS callbacks",
            CheckId::OverlayEntropy => "overlay",
            CheckId::FileEntropy => "file entropy",
            CheckId::EncryptedPayload => "encrypted payload",
            CheckId::EncryptedPayloadImports => "encrypted payload",
            CheckId::NamedDetection => "named detection",
            CheckId::SectionTable => "section table",
            CheckId::Rules => "signature rules",
            CheckId::ImportShape => "import shape",
            CheckId::StringContent => "string content",
        }
    }
}

/// One line of the packing verdict: which check produced it, what it measured,
/// what it was worth, and the sentence that already appears in `reasons`. Built
/// in one place with that sentence so the two cannot disagree.
#[derive(Serialize, Debug, Clone)]
pub struct Contribution {
    pub check: CheckId,
    pub measurement: String,
    pub points: u32,
    pub reason: String,
}

/// A check the run did not measure at all, as opposed to one that measured zero.
#[derive(Serialize, Debug, Clone)]
pub struct NotMeasured {
    pub check: CheckId,
    pub reason: String,
}

/// Accumulates the packing score, its reasons and its audit trail in one object,
/// so every point on the score has exactly one entry in the audit list.
#[derive(Default)]
struct Ledger {
    score: u32,
    reasons: Vec<String>,
    audit: Vec<Contribution>,
    not_measured: Vec<NotMeasured>,
}

impl Ledger {
    fn add(&mut self, check: CheckId, n: u32, measurement: String) {
        self.score += n;
        let reason = format!("+{n}: {}: {measurement}", check.label());
        self.audit.push(Contribution { check, measurement, points: n, reason: reason.clone() });
        self.reasons.push(reason);
    }
}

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
    /// Every check that put points on the packing score, with the measurement it
    /// saw and the weight it carried, in the order the score was built.
    pub audit: Vec<Contribution>,
    /// Checks this run did not measure at all. A check that measured zero belongs
    /// in `audit`, not here.
    pub not_measured: Vec<NotMeasured>,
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
    /// Why the verdict landed on its band, in the words of the signals that
    /// moved it, biggest mover first.
    pub band_reason: Vec<String>,
    /// Checks this run did not measure at all, so the reader can see what the
    /// assessment did not consider.
    pub not_measured: Vec<NotMeasured>,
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

/// Why the verdict landed on its band, in the words of the signals that moved
/// it, biggest mover first, so a reader who disagrees can name the line to argue
/// with instead of the score.
pub fn band_reason_lines(signals: &[Signal], band: &str, score: u32, corroborated: bool, clean: &[CleanCheck]) -> Vec<String> {
    let mut out = vec![match band {
        "malicious" => format!("band malicious at {score}/100: past the 55-point line, with a second category or one high-confidence category backing it"),
        "suspicious" if score >= 55 => format!("band suspicious at {score}/100: past 55 points, but only one category carries it, so it stops one band short of malicious"),
        "suspicious" => format!("band suspicious at {score}/100: past the 30-point line"),
        "low suspicion" => format!("band low suspicion at {score}/100: past 10 points, under 30"),
        _ => format!("band benign-looking at {score}/100: nothing reached the 10-point line"),
    }];
    let mut ranked: Vec<&Signal> = signals.iter().filter(|s| s.points > 0).collect();
    ranked.sort_by(|a, b| b.points.cmp(&a.points));
    for s in ranked.iter().take(3) {
        out.push(format!(
            "moved it +{} {} - {} [{}{}]{}",
            s.points,
            s.category,
            s.name,
            s.confidence,
            if s.technique.is_empty() { String::new() } else { format!(", {}", s.technique) },
            if s.evidence.is_empty() { String::new() } else { format!(", seen {}", clip(&s.evidence.join(", "), 120)) }
        ));
    }
    if ranked.is_empty() {
        out.push("nothing moved it: no signal added a point".to_string());
        for c in clean.iter().take(2) {
            out.push(format!("checked clean: {} ({})", c.name, c.evidence));
        }
    }
    let mut credits: Vec<&Signal> = signals.iter().filter(|s| s.points < 0).collect();
    credits.sort_by(|a, b| a.points.cmp(&b.points));
    if let Some(s) = credits.first() {
        out.push(format!("held it down {} {}", s.points, s.name));
    }
    if !corroborated && !ranked.is_empty() && score >= 10 {
        out.push("no second category corroborates the top one".to_string());
    }
    out
}

/// What the scan actually looked at, so a quiet verdict can say what came back
/// clean instead of staying silent about it.
pub struct CheckInputs<'a> {
    pub behaviors: &'a [crate::behavior::Behavior],
    pub import_names: &'a [String],
    pub strings: &'a [crate::strings::Found],
    pub sections: usize,
    pub rule_points: u32,
    pub rules_ran: bool,
    pub structure_alerts: usize,
    pub writable_executable_section: bool,
    pub entry_in_code: bool,
    pub max_section_entropy: f64,
}

/// One thing that was looked for and not found: the check, what was seen, and
/// what its absence means.
#[derive(Debug)]
pub struct CleanCheck {
    pub name: &'static str,
    pub evidence: String,
    pub confidence: &'static str,
    pub why: &'static str,
}

const INJECTION_APIS: &[&str] = &[
    "WriteProcessMemory", "NtWriteVirtualMemory", "VirtualAllocEx", "NtAllocateVirtualMemory",
    "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
    "NtQueueApcThread", "SetThreadContext", "NtSetContextThread", "NtMapViewOfSection",
    "NtUnmapViewOfSection",
];

const CREDENTIAL_APIS: &[&str] = &[
    "ReadProcessMemory", "NtReadVirtualMemory", "MiniDumpWriteDump", "LsaOpenPolicy",
    "LsaEnumerateLogonSessions", "CryptUnprotectData", "CredEnumerate",
];

const AUTOSTART_APIS: &[&str] = &["RegSetValueEx", "RegCreateKey", "CreateService", "ChangeServiceConfig", "StartService"];

const DOWNLOAD_APIS: &[&str] = &[
    "URLDownloadToFile", "InternetOpenUrl", "InternetReadFile", "WinHttpOpen", "WinHttpSendRequest",
    "HttpOpenRequest", "HttpSendRequest", "ShellExecute",
];

const ENCRYPT_APIS: &[&str] = &[
    "CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "BCryptGenerateSymmetricKey",
    "CryptAcquireContext", "BCryptOpenAlgorithmProvider",
];

fn none_imported(imports: &[String], apis: &[&str]) -> bool {
    !apis.iter().any(|a| imports.iter().any(|n| n.starts_with(a)))
}

/// What was checked and came back clean. Only checks that actually passed get a
/// line, so the list is evidence rather than a template. Capped because a wall
/// of green lines stops being read.
pub fn clean_evidence(c: &CheckInputs) -> Vec<CleanCheck> {
    let mut out: Vec<CleanCheck> = Vec::new();
    let n = c.import_names.len();
    // A check that passes because the parser handed over nothing is not a clean
    // result, so every check below states what it inspected and stays silent
    // when that was empty or too small to mean anything.
    let imports_seen = n > 0;
    let strings_seen = c.strings.len() >= 20;
    let sections_seen = c.sections > 0;
    let heavy = [
        "credential access",
        "process injection",
        "impact",
        "keylogging",
        "persistence",
        "defense evasion",
        "privilege escalation",
        "exfiltration",
    ];
    let fired: Vec<&str> = heavy.iter().copied().filter(|cat| c.behaviors.iter().any(|b| b.category == *cat)).collect();
    if (imports_seen || strings_seen) && fired.is_empty() {
        out.push(CleanCheck {
            name: "no behaviour detector fired for credential access, injection, persistence, evasion or impact",
            evidence: format!(
                "{} behaviour detector(s) fired over {n} imports and {} strings, none in those categories",
                c.behaviors.len(),
                c.strings.len()
            ),
            confidence: "high",
            why: "those are the categories that separate a tool from something that steals, hides or destroys",
        });
    }
    if imports_seen && none_imported(c.import_names, INJECTION_APIS) {
        out.push(CleanCheck {
            name: "no cross-process write, remote thread or APC call is imported",
            evidence: format!("{} injection APIs searched, none among {n} imports", INJECTION_APIS.len()),
            confidence: "high",
            why: "running code inside another process needs these calls, and the import table has none of them",
        });
    }
    if imports_seen && none_imported(c.import_names, CREDENTIAL_APIS) {
        out.push(CleanCheck {
            name: "nothing imports a credential read or a process-memory dump",
            evidence: format!("{} credential APIs searched, none among {n} imports", CREDENTIAL_APIS.len()),
            confidence: "high",
            why: "stealing logins or browser secrets needs one of these, and none is imported",
        });
    }
    if imports_seen && none_imported(c.import_names, AUTOSTART_APIS) {
        out.push(CleanCheck {
            name: "no autostart, service-install or registry-write call is imported",
            evidence: format!("{} autostart APIs searched, none among {n} imports", AUTOSTART_APIS.len()),
            confidence: "medium",
            why: "surviving a reboot normally means writing one of those keys or installing a service",
        });
    }
    if imports_seen && none_imported(c.import_names, DOWNLOAD_APIS) {
        out.push(CleanCheck {
            name: "nothing in the import table downloads or launches a second program",
            evidence: format!("{} download and shell APIs searched, none among {n} imports", DOWNLOAD_APIS.len()),
            confidence: "high",
            why: "a dropper or a loader needs a download call or a way to start another image",
        });
    }
    if imports_seen && none_imported(c.import_names, ENCRYPT_APIS) {
        out.push(CleanCheck {
            name: "no file-encryption call is imported",
            evidence: format!("{} encryption APIs searched, none among {n} imports", ENCRYPT_APIS.len()),
            confidence: "high",
            why: "ransomware has to encrypt something, and the crypto calls it uses are absent",
        });
    }
    let class = crate::classify::classify(c.strings);
    if strings_seen && class.commands.is_empty() {
        out.push(CleanCheck {
            name: "no command line, script host or shell one-liner in the strings",
            evidence: format!("{} strings read, none of them a command line", c.strings.len()),
            confidence: "high",
            why: "most loaders hand their work to cmd, powershell, mshta or a similar host by name",
        });
    }
    if strings_seen && class.exfil_endpoints.is_empty() && class.crypto_addresses.is_empty() {
        out.push(CleanCheck {
            name: "no upload endpoint, webhook or wallet address in the strings",
            evidence: format!("{} strings read, 0 exfiltration endpoints, 0 crypto addresses", c.strings.len()),
            confidence: "medium",
            why: "stolen data and ransom payments need somewhere to go, and nothing here names a destination",
        });
    }
    if sections_seen && c.max_section_entropy < 7.2 {
        out.push(CleanCheck {
            name: "no section is compressed or encrypted",
            evidence: format!("{} sections measured, highest entropy {:.2}, below the 7.2 packed range", c.sections, c.max_section_entropy),
            confidence: "high",
            why: "packed and encrypted payloads sit above 7.2, so the code here is readable as code",
        });
    }
    if c.rules_ran && c.rule_points == 0 {
        out.push(CleanCheck {
            name: "the bundled signature rules matched nothing at warn or high severity",
            evidence: "the bundled rule set ran over the whole file and returned no warn or high match".to_string(),
            confidence: "medium",
            why: "the rule set covers the shapes seen in the wild, and this file matches none of the loud ones",
        });
    }
    if sections_seen && c.structure_alerts == 0 {
        out.push(CleanCheck {
            name: "the section layout raised no structural anomaly",
            evidence: format!("{} sections checked for entropy, flags, entry point and overlay, 0 alerts", c.sections),
            confidence: "medium",
            why: "packers and crypters usually leave a layout the anomaly pass notices",
        });
    }
    if sections_seen && !c.writable_executable_section {
        out.push(CleanCheck {
            name: "no section is both writable and executable",
            evidence: format!("{} sections checked, none writable and executable at once", c.sections),
            confidence: "medium",
            why: "self-modifying or unpacking code needs a section it can write to and run from",
        });
    }
    if sections_seen && c.entry_in_code {
        out.push(CleanCheck {
            name: "the entry point sits in an executable section",
            evidence: format!("entry RVA resolved into one of the {} sections, flagged executable", c.sections),
            confidence: "medium",
            why: "an entry point in data or outside every section is how a stub starts instead of the real code",
        });
    }
    out.truncate(10);
    out
}

/// Confidence is derived, never a constant: it weighs how specific the signals
/// behind the score are, how many independent categories agree, and for a quiet
/// file how much was actually checked and came back clean.
pub fn confidence_for(positive: &[(i32, &'static str)], corroborated: bool, score: u32, clean_checks: usize, signed: bool) -> &'static str {
    if positive.is_empty() || score < 10 {
        return if clean_checks >= 3 {
            "high"
        } else if clean_checks >= 1 || signed {
            "medium"
        } else {
            "low"
        };
    }
    let (mut weighted, mut total) = (0f64, 0f64);
    for (p, c) in positive {
        let p = (*p).max(0) as f64;
        weighted += p * conf_factor(c);
        total += p;
    }
    let weighted = if total > 0.0 { weighted / total } else { 0.0 };
    let out = if score >= 55 && corroborated {
        "high"
    } else if weighted >= 0.8 && corroborated {
        "high"
    } else if weighted >= 0.5 {
        "medium"
    } else {
        "low"
    };
    if out == "low" && signed {
        "medium"
    } else {
        out
    }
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
    let bundled = crate::rules::bundled_parsed();
    let rules_ran = !bundled.is_empty();
    {
        let matches = crate::rules::match_parsed(bundled, &p.bytes, Some(p));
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
    let mut structure_alerts = 0usize;
    for a in crate::anomaly::scan(p) {
        let pts = match a.severity {
            "alert" => 6i32,
            "warn" => 2i32,
            _ => 0i32,
        };
        if pts == 0 {
            continue;
        }
        structure_alerts += 1;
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
    let mut signed = false;
    let sig = crate::authenticode::check(p);
    if sig.signed && sig.digest_matches == Some(true) {
        let self_signed = sig.flags.iter().any(|f| f.to_lowercase().contains("self-signed"));
        if self_signed {
            benign_signals.push("no credit taken: the signature is self-signed, so it does not say who built the file".to_string());
        } else {
            signed = true;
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
    let mut clean_checks: Vec<CleanCheck> = Vec::new();
    if level == raw_level && (level == "benign-looking" || level == "low suspicion") {
        let import_names: Vec<String> = p.imports.iter().chain(p.delay_imports.iter()).map(|i| i.name.clone()).collect();
        let max_section_entropy = p.sections.iter().map(|s| s.entropy).fold(0.0f64, f64::max);
        clean_checks = clean_evidence(&CheckInputs {
            behaviors,
            import_names: &import_names,
            strings,
            sections: p.sections.len(),
            rule_points,
            rules_ran,
            structure_alerts,
            writable_executable_section: p.sections.iter().any(|s| s.writable && s.executable),
            entry_in_code: p.section_of_rva(p.headers.entry_rva).map(|s| s.executable).unwrap_or(false),
            max_section_entropy,
        });
        for chk in &clean_checks {
            signals.push(Signal {
                kind: "clean",
                category: "checked clean".into(),
                name: chk.name.to_string(),
                points: 0,
                confidence: chk.confidence,
                technique: "",
                evidence: vec![chk.evidence.clone()],
                why: chk.why.to_string(),
            });
        }
    }
    let positive: Vec<(i32, &'static str)> = signals.iter().filter(|s| s.points > 0).map(|s| (s.points, s.confidence)).collect();
    let confidence = confidence_for(&positive, corroborated, score, clean_checks.len(), signed);
    let mut techniques: Vec<String> = signals.iter().filter(|s| !s.technique.is_empty()).map(|s| s.technique.to_string()).collect();
    techniques.sort();
    techniques.dedup();
    let reasons: Vec<String> = signals.iter().map(reason_line).collect();
    let band_reason = band_reason_lines(&signals, raw_level, score, corroborated, &clean_checks);
    // What this assessment did not look at. A check that ran and found nothing is
    // a measurement of zero and belongs in the signals, not here.
    let mut not_measured: Vec<NotMeasured> = Vec::new();
    if !rules_ran {
        not_measured.push(NotMeasured {
            check: CheckId::Rules,
            reason: "no rule set was bundled, so no signature rule was evaluated".into(),
        });
    }
    if p.import_dir != 0 && p.imports.is_empty() {
        not_measured.push(NotMeasured {
            check: CheckId::ImportShape,
            reason: format!("the import directory at RVA {:#x} yielded no entry, so import-shape checks were not run", p.import_dir),
        });
    }
    if strings.len() < 20 {
        not_measured.push(NotMeasured {
            check: CheckId::StringContent,
            reason: format!("only {} usable string(s) were extracted, so the string-derived checks were not run", strings.len()),
        });
    }
    if p.sections.is_empty() {
        not_measured.push(NotMeasured {
            check: CheckId::SectionTable,
            reason: "the file has no section table, so the section-shape checks were not run".into(),
        });
    }
    Threat { level, score, confidence, reasons, benign_signals, caveats, behaviours: behaviors.len(), signals, techniques, band_reason, not_measured }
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
    analyze_with_behaviours(p).0
}

pub fn analyze_with_behaviours(p: &Parsed) -> (Verdict, Vec<crate::behavior::Behavior>) {
    analyze_with_behaviours_and_strings(p, None)
}

/// The verdict together with the behaviour findings it was scored from, so a caller
/// that also prints behaviours (triage) takes both from one call instead of running
/// the whole behaviour pass, string extraction included, a second time.
/// The verdict, with a string list the caller already extracted at floor 4.
///
/// `pre` must be what `strings::extract(&p.bytes, 4)` would return: the verdict's
/// string checks are defined at that floor, so a caller holding a list at a
/// different floor passes None and lets this function extract its own.
pub fn analyze_with_behaviours_and_strings(p: &Parsed, pre: Option<&[crate::strings::Found]>) -> (Verdict, Vec<crate::behavior::Behavior>) {
    let mut led = Ledger::default();
    for s in &p.sections {
        let lname = s.name.to_ascii_lowercase();
        // Compressed DWARF (.zdebug_*, .debug_*) is expected to look random. Scoring its entropy
        // as packing evidence flagged every Go binary built with debug info as "likely packed".
        let compressed_debug = lname.starts_with(".zdebug") || lname.starts_with(".debug");
        if let Some((_, packer)) = PACKER_SECTIONS.iter().find(|(n, _)| *n == lname) {
            led.add(CheckId::PackerSection, 3, format!("'{}', created by {packer}", s.name));
        }
        if s.raw_size == 0 {
            led.not_measured.push(NotMeasured {
                check: CheckId::SectionEntropy,
                reason: format!("section '{}' has no data on disk, so its entropy was never computed", s.name),
            });
        }
        if !compressed_debug && s.entropy > 7.2 && s.raw_size > 512 {
            led.add(CheckId::SectionEntropy, 2, format!("'{}' is {:.2}, which is compressed or encrypted data", s.name, s.entropy));
        } else if !compressed_debug && s.entropy > 6.8 && s.executable && s.raw_size > 512 {
            led.add(CheckId::SectionEntropy, 1, format!("'{}' is {:.2} in executable code, which suggests compressed code", s.name, s.entropy));
        }
        if s.raw_size == 0 && s.virtual_size > 0x1000 {
            led.add(CheckId::SectionLayout, 2, format!("'{}' has no data on disk but {} bytes in memory, so it is built at run time", s.name, s.virtual_size));
        } else if s.raw_size > 0 && s.virtual_size > s.raw_size.saturating_mul(10) && s.virtual_size > 0x10000 {
            led.add(CheckId::SectionLayout, 1, format!("'{}' is more than 10x larger in memory than on disk", s.name));
        }
        if s.writable && s.executable {
            led.add(CheckId::SectionWritableExecutable, 2, format!("'{}' is both", s.name));
        }
        if s.name.is_empty() || !s.name.chars().all(|c| c.is_ascii_graphic()) {
            led.add(CheckId::SectionName, 1, "one is empty or not printable".into());
        }
    }
    match p.section_of_rva(p.headers.entry_rva) {
        None => led.add(CheckId::EntryOutsideSections, 3, format!("RVA {:#x} is outside every section", p.headers.entry_rva)),
        Some(s) => {
            if !s.executable {
                led.add(CheckId::EntryNonExecutable, 2, format!("sits in the non-executable section '{}'", s.name));
            }
            if p.sections.len() > 1 && p.sections.last().map(|l| l.name == s.name).unwrap_or(false) && p.sections.len() > 2 {
                led.add(CheckId::EntryLastSection, 1, format!("sits in the last section '{}', which packers favour", s.name));
            }
        }
    }
    let n = p.imports.len() + p.delay_imports.len();
    let loader = p.imports.iter().any(|i| i.name == "LoadLibraryA" || i.name == "LoadLibraryW")
        && p.imports.iter().any(|i| i.name == "GetProcAddress");
    if n <= 10 && loader {
        led.add(CheckId::ImportsRuntimeResolved, 2, format!("only {n} imports, and they include LoadLibrary+GetProcAddress, so imports are resolved at run time"));
    } else if n == 0 && !p.headers.is_dll {
        led.add(CheckId::NoImports, 2, "none at all".into());
    } else if n <= 10 {
        led.add(CheckId::FewImports, 1, format!("only {n}"));
    }
    if let Some(tls) = &p.tls {
        if !tls.callbacks.is_empty() {
            led.add(CheckId::TlsCallbacks, 1, format!("{} callback(s): code runs before the entry point", tls.callbacks.len()));
        }
    }
    if let Some(o) = &p.overlay {
        if o.size > 0x8000 && o.entropy > 7.0 {
            led.add(CheckId::OverlayEntropy, 1, format!("{} bytes at entropy {:.2} appended after the sections - hidden payload?", o.size, o.entropy));
        }
    }
    if p.headers.file_entropy > 7.4 {
        led.add(CheckId::FileEntropy, 1, format!("{:.2} over the whole file", p.headers.file_entropy));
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
        led.add(CheckId::EncryptedPayload, 10, format!(
                "{} section(s) at entropy >= 7.2 covering {:.0}% of the file's bytes ({where_})",
                hot.len(),
                hot_share * 100.0
            ),
        );
        led.add(CheckId::EncryptedPayloadImports, 2, format!(
                "only {} import(s) and {} section(s), so the real code stays encrypted until the stub decrypts it",
                n,
                p.sections.len()
            ),
        );
        led.reasons.push(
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
        led.add(CheckId::NamedDetection, 5, format!("{}", named_high.join(", ")));
    }
    let level = if opaque {
        "encrypted / not statically resolvable"
    } else if led.score >= 5 {
        "likely packed"
    } else if led.score >= 2 {
        "suspicious"
    } else {
        "normal"
    };
    // The behaviour scan reads every string at this floor; the assessment reads
    // only those of five characters or more. Filtering the extracted list in
    // place gives both the lists they had before - the same strings, in the same
    // order, for the same checks - without a second copy of every string: on a
    // 213 MiB file that copy was 200 MiB of the peak.
    let mut s4 = match pre {
        Some(v) => v.to_vec(),
        None => crate::strings::extract(&p.bytes, 4),
    };
    let behaviours = crate::behavior::scan_parsed_found(p, &s4);
    s4.retain(|f| f.text.len() >= 5);
    s4.shrink_to_fit();
    let threat = assess(p, &behaviours, &s4, opaque, led.score);
    let mut head = Vec::new();
    head.push(format!(
        "malicious / benign: {} ({} / 100, {} confidence, {} behaviour signal(s) weighted, {} benign offset(s))",
        threat.level.to_uppercase(),
        threat.score,
        threat.confidence,
        threat.behaviours,
        threat.benign_signals.iter().filter(|s| s.starts_with('-')).count()
    ));
    head.extend(threat.band_reason.iter().cloned());
    head.extend(threat.reasons.iter().cloned());
    head.extend(threat.benign_signals.iter().cloned());
    head.extend(threat.caveats.iter().map(|c| format!("note: {c}")));
    head.extend(led.reasons.drain(..));
    (Verdict { level, score: led.score, reasons: head, opaque, threat, audit: led.audit, not_measured: led.not_measured }, behaviours)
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
            audit: vec![],
            not_measured: vec![],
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
        let mut v = Verdict { level: "normal", score: 0, reasons: vec![], opaque: false, threat: Threat::default(), audit: vec![], not_measured: vec![] };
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
        let mut v2 = Verdict { level: "likely packed", score: 5, reasons: vec!["static: packed".into()], opaque: false, threat: Threat::default(), audit: vec![], not_measured: vec![] };
        add_dynamic_reasons(&mut v2, Some(&cape), None);
        assert_eq!(v2.level, "likely packed");
        assert!(v2.score > 5);
    }

    #[test]
    fn vm_correlation_adds_confirmation_reasons() {
        let mut v = Verdict { level: "normal", score: 1, reasons: vec![], opaque: false, threat: Threat::default(), audit: vec![], not_measured: vec![] };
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

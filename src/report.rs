//! Self-contained HTML + Markdown reports. (backlog #71, #72)
use crate::compiler::Detection;
use crate::deobf::DecodePreview;
use crate::hashes::Hashes;
use crate::mitre::{CapabilityScore, MitreHit};
use crate::netscan::{EndpointScan, NetImport};
use crate::packers::PackerHit;
use crate::pe_info::Parsed;
use crate::stackstr::StackString;
use crate::strings::Iocs;
use crate::verdict::Verdict;


/// ATT&CK technique for one behaviour category: the id and name the report
/// prints next to the behaviour that produced it.
pub fn technique_for(cat: &str) -> Option<(&'static str, &'static str)> {
    Some(match cat {
        "credential access" => ("T1555", "Credentials from Password Stores"),
        "impact" => ("T1486", "Data Encrypted for Impact"),
        "exfiltration" => ("T1041", "Exfiltration Over C2 Channel"),
        "process injection" => ("T1055", "Process Injection"),
        "keylogging" => ("T1056.001", "Keylogging"),
        "privilege escalation" => ("T1068", "Exploitation for Privilege Escalation"),
        "lateral movement" => ("T1021", "Remote Services"),
        "syscall evasion" => ("T1106", "Native API"),
        "defense evasion" => ("T1562", "Impair Defenses"),
        "persistence" => ("T1547", "Boot or Logon Autostart Execution"),
        "collection" => ("T1005", "Data from Local System"),
        "api hashing" => ("T1027", "Obfuscated Files or Information"),
        "execution" => ("T1106", "Native API"),
        "network" => ("T1071", "Application Layer Protocol"),
        "shellcode shape" => ("T1027.009", "Embedded Payloads"),
        "obfuscation" | "encoding" => ("T1027", "Obfuscated Files or Information"),
        "anti-vm / anti-sandbox" | "anti-vm" | "anti-sandbox" | "anti-analysis" => ("T1497", "Virtualization/Sandbox Evasion"),
        "anti-debug" => ("T1622", "Debugger Evasion"),
        "discovery" => ("T1082", "System Information Discovery"),
        "crypto" => ("T1573", "Encrypted Channel"),
        "screen capture" | "surveillance" => ("T1113", "Screen Capture"),
        _ => return None,
    })
}

/// One line per behaviour category in the threat assessment, with its technique.
/// The reasons carry the category as their prefix, so the report reads the same
/// evidence the score was built from instead of scoring the file twice.
pub fn threat_techniques(t: &crate::verdict::Threat) -> Vec<(&'static str, &'static str, String)> {
    let mut out: Vec<(&'static str, &'static str, String)> = Vec::new();
    for r in &t.reasons {
        let body = r.trim_start_matches('+');
        let Some((_pts, rest)) = body.split_once("  ") else { continue };
        let Some((cat, detail)) = rest.split_once(": ") else { continue };
        let cat = cat.trim();
        if let Some((id, name)) = technique_for(cat) {
            if !out.iter().any(|(i, _, _)| *i == id) {
                out.push((id, name, format!("{cat}: {}", detail.trim())));
            }
        }
    }
    out
}

/// HTML block that carries behaviour-derived techniques next to the import ones
fn behaviour_html(t: &crate::verdict::Threat) -> String {
    let techs = threat_techniques(t);
    if techs.is_empty() && t.reasons.is_empty() {
        return String::new();
    }
    let mut body = String::new();
    if !techs.is_empty() {
        body.push_str("<p class=dim>derived from the behaviours the static scan found, not from imports</p><ul>");
        for (id, name, detail) in &techs {
            body.push_str(&format!("<li><b>{}</b> {} - {}</li>", esc(id), esc(name), esc(detail)));
        }
        body.push_str("</ul>");
    }
    if !t.benign_signals.is_empty() {
        body.push_str("<p class=dim>benign offsets</p><ul>");
        for b in &t.benign_signals {
            body.push_str(&format!("<li>{}</li>", esc(b)));
        }
        body.push_str("</ul>");
    }
    if !t.caveats.is_empty() {
        body.push_str("<p class=dim>caveats</p><ul>");
        for c in &t.caveats {
            body.push_str(&format!("<li>{}</li>", esc(c)));
        }
        body.push_str("</ul>");
    }
    format!(
        "<div class=card><h2 style=margin-top:0>ATT&amp;CK from behaviour - threat {} {}/100 ({} confidence, {} behaviour(s))</h2>{}</div>",
        esc(t.level), t.score, esc(t.confidence), t.behaviours, body
    )
}


/// Append the two-file comparison to a Markdown report.
pub fn append_comparison_md(body: &str, cmp: &crate::diff::Diff) -> String {
    format!("{}\n\n{}", body, crate::diff::to_markdown(cmp))
}

/// Append the same comparison to an HTML report, keeping its headings and list.
pub fn append_comparison_html(body: &str, cmp: &crate::diff::Diff) -> String {
    let md = crate::diff::to_markdown(cmp);
    let mut s = String::from("<div class=card><h2 style=margin-top:0>Two-file comparison</h2>");
    let mut in_list = false;
    for line in md.lines() {
        let t = line.trim();
        if t.is_empty() || t == "## Two-file comparison" {
            continue;
        }
        if let Some(h) = t.strip_prefix("### ") {
            if in_list { s.push_str("</ul>"); in_list = false; }
            s.push_str(&format!("<h3>{}</h3>", esc(h)));
            continue;
        }
        if let Some(h) = t.strip_prefix("## ") {
            if in_list { s.push_str("</ul>"); in_list = false; }
            s.push_str(&format!("<h3>{}</h3>", esc(h)));
            continue;
        }
        if let Some(i) = t.strip_prefix("- ") {
            if !in_list { s.push_str("<ul>"); in_list = true; }
            s.push_str(&format!("<li>{}</li>", esc(i)));
            continue;
        }
        if in_list { s.push_str("</ul>"); in_list = false; }
        s.push_str(&format!("<p>{}</p>", esc(t.trim_matches('*').trim_end_matches(':'))));
    }
    if in_list { s.push_str("</ul>"); }
    s.push_str("</div>");
    format!("{body}\n{s}")
}

/// The comparison as one object, for the JSON export.
pub fn comparison_json(cmp: &crate::diff::Diff) -> serde_json::Value {
    serde_json::json!({
        "a": cmp.file_a,
        "b": cmp.file_b,
        "identical": cmp.same_file,
        "shared_blocks_pct": cmp.shared_blocks_pct,
        "lines": crate::diff::human_lines(cmp),
        "markdown": crate::diff::to_markdown(cmp),
    })
}

/// Put the comparison into a JSON report body that is already a JSON object.
pub fn merge_comparison_json(body: &str, cmp: &crate::diff::Diff) -> String {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(mut v) => {
            if let Some(o) = v.as_object_mut() {
                o.insert("comparison".to_string(), comparison_json(cmp));
            }
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| body.to_string())
        }
        Err(_) => body.to_string(),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub struct ReportData<'a> {
    pub path: &'a str,
    pub p: &'a Parsed,
    pub hashes: &'a Hashes,
    pub verdict: &'a Verdict,
    pub compiler: &'a [Detection],
    pub packers: &'a [PackerHit],
    pub net_imports: &'a [NetImport],
    pub iocs: &'a Iocs,
    pub endpoints: &'a EndpointScan,
    pub mitre: &'a [MitreHit],
    pub score: &'a CapabilityScore,
    pub stack_strings: &'a [StackString],
    /// How much each empty result was based on: what was examined, in units
    pub stack_functions: usize,
    pub api_hits_checked: usize,
    pub strings_examined: usize,
    pub strings_floor: usize,
    pub api_sites: &'a [(String, Vec<u64>)],
    pub previews: &'a [DecodePreview],
    /// The yara-x pass over the bundled rule sets. Separate from the verdict's
    /// own rule scoring: a different engine over a different rule set, so the
    /// report keeps them in separate fields and never adds them into one count.
    pub rules: Option<&'a RuleSection>,
}

/// One rule that matched, flattened for the report.
#[derive(Debug, Clone)]
pub struct RuleRow {
    pub name: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub severity: String,
    pub description: String,
    /// (string identifier, offset) for each hit the engine reported.
    pub hits: Vec<(String, usize)>,
}

/// The result of one yara-x pass: what was loaded, what failed to compile, and
/// what matched. `failed` is set when the engine did not run at all, so a
/// report can never read "no matches" for "the rules did not compile".
#[derive(Debug, Clone)]
pub struct RuleSection {
    pub engine: &'static str,
    pub origin: String,
    pub rules: usize,
    pub files: usize,
    pub errors: Vec<String>,
    pub failed: Option<String>,
    pub matches: Vec<RuleRow>,
}

/// The bundled sets this report scans with, named so a reader can tell them
/// apart from the verdict's own rule set.
pub const RULE_ORIGIN: &str = "bundled: don-default.rules + die-yara-gpl.rules";

/// The compiled bundled sets, built once per process. Compiling 107 rules
/// costs about a quarter of a second, which is fine once and wrong once per
/// file: a triage run over a folder would pay it for every sample.
static BUNDLED: std::sync::OnceLock<Result<crate::yara_engine::Engine, String>> =
    std::sync::OnceLock::new();

fn bundled() -> &'static Result<crate::yara_engine::Engine, String> {
    BUNDLED.get_or_init(|| {
        let files = vec![
            ("don-default.rules".to_string(), crate::rules::BUNDLED.to_string()),
            ("die-yara-gpl.rules".to_string(), crate::rules::DIE_YARA_GPL.to_string()),
        ];
        crate::yara_engine::load_pairs(files, RULE_ORIGIN.to_string())
    })
}

/// Run the yara-x engine over the bundled rule sets for this file. Never
/// panics and never hides a compile error: a failure is part of the result.
pub fn scan_bundled(bytes: &[u8]) -> RuleSection {
    let mut sec = RuleSection { engine: "yara-x", origin: RULE_ORIGIN.to_string(), rules: 0, files: 0, errors: Vec::new(), failed: None, matches: Vec::new() };
    let engine = match bundled() {
        Ok(e) => e,
        Err(e) => {
            sec.failed = Some(e.clone());
            return sec;
        }
    };
    sec.rules = engine.rule_count;
    sec.files = engine.files;
    sec.errors = engine.errors.clone();
    match engine.scan(bytes) {
        Ok(ms) => {
            sec.matches = ms
                .iter()
                .map(|m| RuleRow {
                    name: m.rule.clone(),
                    namespace: m.namespace.clone(),
                    tags: m.tags.clone(),
                    severity: m.severity.clone(),
                    description: m.description.clone(),
                    hits: m.strings.iter().map(|s| (s.id.clone(), s.offset)).collect(),
                })
                .collect();
        }
        Err(e) => sec.failed = Some(e),
    }
    sec
}

fn rule_html(r: Option<&RuleSection>) -> String {
    let Some(r) = r else { return String::new() };
    let mut s = String::from("<div class=card><h2 style=margin-top:0>Rules (yara-x engine)</h2>");
    s.push_str(&format!(
        "<p>engine <b>{}</b>, {} rule(s) from {} ({} file(s)), {} matched</p>",
        esc(r.engine), r.rules, esc(&r.origin), r.files, r.matches.len()
    ));
    if let Some(f) = &r.failed {
        s.push_str(&format!("<p><b>the engine did not run:</b> {} - this is not a clean result</p>", esc(f)));
    }
    if !r.errors.is_empty() {
        s.push_str("<p><b>rules that did not compile</b> (they were not evaluated):</p><ul>");
        for e in &r.errors {
            s.push_str(&format!("<li><code>{}</code></li>", esc(e)));
        }
        s.push_str("</ul>");
    }
    if r.matches.is_empty() && r.failed.is_none() {
        s.push_str("<p class=dim>no rule matched</p>");
    }
    if !r.matches.is_empty() {
        s.push_str("<ul>");
        for m in &r.matches {
            let tags = if m.tags.is_empty() { String::new() } else { format!(" tags: {}", esc(&m.tags.join(", "))) };
            s.push_str(&format!(
                "<li><b>{}</b> [{}] from {}{} - {}</li>",
                esc(&m.name), esc(&m.severity), esc(&m.namespace), tags, esc(&m.description)
            ));
            for (id, off) in m.hits.iter().take(6) {
                s.push_str(&format!("<li><code>{}</code> at offset {:#x}</li>", esc(id), off));
            }
        }
        s.push_str("</ul>");
    }
    s.push_str("<p class=dim>This is the yara-x engine over the bundled rule files. The verdict's own rule score comes from Don's built-in matcher over its own rule set and is counted separately.</p></div>");
    s
}

fn rule_md(r: Option<&RuleSection>) -> String {
    let Some(r) = r else { return String::new() };
    let mut s = String::new();
    s.push_str("## rules (yara-x engine)

");
    s.push_str(&format!("- engine: **{}**, {} rule(s) from {} ({} file(s)), {} matched
", r.engine, r.rules, r.origin, r.files, r.matches.len()));
    if let Some(f) = &r.failed {
        s.push_str(&format!("- **the engine did not run:** {f} - this is not a clean result
"));
    }
    for e in &r.errors {
        s.push_str(&format!("- rule that did not compile: `{e}`
"));
    }
    if r.matches.is_empty() && r.failed.is_none() {
        s.push_str("- no rule matched
");
    }
    for m in &r.matches {
        s.push_str(&format!("- **{}** [{}] from {}{} - {}
", m.name, m.severity, m.namespace, if m.tags.is_empty() { String::new() } else { format!(" (tags: {})", m.tags.join(", ")) }, m.description));
        for (id, off) in m.hits.iter().take(6) {
            s.push_str(&format!("  - `{id}` at offset {off:#x}
"));
        }
    }
    s.push_str("
This is the yara-x engine over the bundled rule files; the verdict's own rule score comes from Don's built-in matcher and is counted separately.

");
    s
}

fn rule_json(r: &RuleSection) -> serde_json::Value {
    serde_json::json!({
        "engine": r.engine,
        "origin": r.origin,
        "rules": r.rules,
        "rule_files": r.files,
        "compile_errors": r.errors,
        "failed": r.failed,
        "matches": r.matches.iter().map(|m| serde_json::json!({
            "name": m.name, "namespace": m.namespace, "tags": m.tags,
            "severity": m.severity, "description": m.description,
            "strings": m.hits.iter().map(|(id, off)| serde_json::json!({"id": id, "offset": off})).collect::<Vec<_>>()
        })).collect::<Vec<_>>()
    })
}

fn row(k: &str, v: &str) -> String {
    format!("<tr><td class=k>{}</td><td>{}</td></tr>", esc(k), esc(v))
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return "<span class=dim>none</span>".into();
    }
    let mut s = String::from("<ul>");
    for i in items {
        s.push_str(&format!("<li><code>{}</code></li>", esc(i)));
    }
    s.push_str("</ul>");
    s
}

pub fn html(d: &ReportData) -> String {
    let p = d.p;
    let h = &p.headers;
    let mut sections = String::new();
    for s in &p.sections {
        sections.push_str(&format!(
            "<tr><td>{}</td><td>{:#x}</td><td>{:#x}</td><td>{:.2}</td><td>{}</td></tr>",
            esc(&s.name), s.virtual_address, s.raw_size, s.entropy, esc(&s.flags)
        ));
    }
    let mut imports = String::new();
    for i in p.imports.iter().chain(p.delay_imports.iter()) {
        imports.push_str(&format!("<li><code>{}!{}</code></li>", esc(&i.dll), esc(&i.name)));
    }
    let compiler_html: String = d
        .compiler
        .iter()
        .map(|c| {
            format!(
                "<p><b>{}</b> [{} confidence]</p><ul>{}</ul>",
                esc(&c.toolchain),
                esc(&c.confidence),
                c.evidence.iter().map(|e| format!("<li>{}</li>", esc(e))).collect::<String>()
            )
        })
        .collect();
    let packer_html: String = if d.packers.is_empty() {
        "<span class=dim>no packer/protector signatures matched</span>".into()
    } else {
        d.packers
            .iter()
            .map(|pk| {
                format!(
                    "<p><b>{}</b> [{} | {} confidence]</p><ul>{}</ul>",
                    esc(&pk.name),
                    esc(&pk.kind),
                    esc(&pk.confidence),
                    pk.evidence.iter().map(|e| format!("<li>{}</li>", esc(e))).collect::<String>()
                )
            })
            .collect()
    };
    let hot_html: String = {
        // 7.2 bits/byte over at least 4096 bytes on disk is the report's question: is
        // this region worth extracting. The profile asks a different question at 7.0
        // (is this section hot), so the two thresholds are meant to differ.
        let hot = crate::entropy::hot_regions(p);
        if hot.is_empty() {
            format!("<span class=dim>none - {} section(s) checked for at least 4096 bytes on disk at or above 7.2 bits/byte, debug sections excluded</span>", p.sections.len())
        } else {
            let items: String = hot
                .iter()
                .take(4)
                .map(|(n, sz, e, sh)| {
                    format!(
                        "<li><code>{}</code> - {} bytes, entropy {:.2}, {:.0}% of the file: compressed or encrypted payload, not recovered by the static report</li>",
                        esc(n), sz, e, sh
                    )
                })
                .collect();
            format!("<p class=dim>a large high-entropy region holds the real code, not the stub; <code>don FILE unpack --emu</code> follows the stub in the interpreter and tries to pull it out</p><ul>{items}</ul>")
        }
    };
    let mut mitre_html: String = d
        .mitre
        .iter()
        .map(|m| {
            format!(
                "<p><b>{}</b> {}</p><ul>{}</ul>",
                esc(&m.technique),
                esc(&m.name),
                m.apis.iter().map(|a| format!("<li><code>{}</code></li>", esc(a))).collect::<String>()
            )
        })
        .collect();
    mitre_html.push_str(&behaviour_html(&d.verdict.threat));
    let ioc_html = format!(
        "<h3>URLs ({})</h3>{}<h3>IPv4 ({})</h3>{}<h3>domains ({})</h3>{}<h3>emails ({})</h3>{}<p class=dim>searched {} extracted string(s) at a floor of {}; no other source feeds these lists</p>",
        d.iocs.urls.len(),
        list(&d.iocs.urls),
        d.iocs.ips.len(),
        list(&d.iocs.ips),
        d.iocs.domains.len(),
        list(&d.iocs.domains),
        d.iocs.emails.len(),
        list(&d.iocs.emails),
        d.strings_examined,
        d.strings_floor,
    );
    let ep_html: String = {
        let mut t = String::new();
        if d.endpoints.endpoints.is_empty() {
            t.push_str("<p class=dim>none found in the bytes that were read</p>");
        } else {
            t.push_str("<table><tr><td class=k>kind</td><td class=k>value</td><td class=k>where it sits</td></tr>");
            for e in d.endpoints.endpoints.iter().take(80) {
                t.push_str(&format!("<tr><td>{}</td><td><code>{}{}</code></td><td>{}</td></tr>", esc(e.family), esc(&e.value), e.encoding_label(), esc(&e.regions)));
            }
            t.push_str("</table>");
        }
        let regs: Vec<String> = d.endpoints.regions.iter().map(|(n, sz, ex)| format!("{n} {sz} bytes{}", if *ex { " (executable)" } else { "" })).collect();
        let line = if regs.is_empty() { "none (no section table)".to_string() } else { regs.join(", ") };
        t.push_str(&format!("<p class=dim>regions read: {}</p>", esc(&line)));
        t
    };
    let netimp: String = d
        .net_imports
        .iter()
        .map(|n| format!("<li><code>{}!{}</code> — {}</li>", esc(&n.dll), esc(&n.function), esc(n.category)))
        .collect();
    let signals: String = d
        .verdict
        .reasons
        .iter()
        .map(|s| format!("<li>{}</li>", esc(s)))
        .collect();
    let sites_html: String = if d.api_sites.is_empty() {
        format!("<span class=dim>none resolved - looked for code references to {} interesting API(s) in the disassembly; direct calls + IAT loads only</span>", d.api_hits_checked)
    } else {
        let items: String = d.api_sites.iter()
            .map(|(api, sites)| {
                let list: Vec<String> = sites.iter().take(8).map(|s| format!("{s:#x}")).collect();
                format!("<li><code>{}</code> - {} site(s): {}{}</li>", esc(api), sites.len(), list.join(", "), if sites.len() > 8 { " \u{2026}" } else { "" })
            })
            .collect();
        format!("<p class=dim>code references from disassembly; direct calls + IAT loads only</p><ul>{items}</ul>")
    };
    let stack_html: String = if d.stack_strings.is_empty() {
        if d.stack_functions == 0 {
            "<span class=dim>none found - not examined: stack-string scanning needs x86/x64 disassembly</span>".into()
        } else {
            format!("<span class=dim>none found - scanned {} function(s) for strings assembled on the stack</span>", d.stack_functions)
        }
    } else {
        let items: String = d.stack_strings.iter().take(100)
            .map(|s| format!("<li><code>{}</code> {}</li>", esc(&s.va), esc(&s.text)))
            .collect();
        format!("<p class=dim>assembled by immediate-to-stack movs - heuristic, nothing executed</p><ul>{items}</ul>")
    };
    let prev_html: String = if d.previews.is_empty() {
        "<span class=dim>no decode preview</span>".into()
    } else {
        let mut s = String::from("<p class=dim>heuristic keys applied statically - no execution, keys unverified, output may be garbage</p>");
        for pv in d.previews.iter().take(8) {
            s.push_str(&format!("<h3>{} key {} on {} [{}]</h3><ul>", esc(&pv.op), esc(&pv.key), esc(&pv.scope), esc(&pv.confidence)));
            for ds in pv.strings.iter().take(24) {
                let enc = if ds.encoding == "utf16le" { " (utf16le)" } else { "" };
                s.push_str(&format!("<li><code>{}</code> {}{}</li>", esc(&ds.va), esc(&ds.text), enc));
            }
            s.push_str("</ul>");
        }
        s
    };
    format!(
        r#"<!doctype html><html><head><meta charset=utf-8><title>don — {name}</title>
<style>
body{{background:#0d1117;color:#c9d4e3;font:14px/1.5 system-ui,sans-serif;max-width:1000px;margin:2em auto;padding:0 1em}}
h1{{color:#4fc3f7}}h2{{color:#4fc3f7;border-bottom:1px solid #2a3543;padding-bottom:4px;margin-top:2em}}
code,pre{{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}}
table{{border-collapse:collapse}}td{{padding:3px 14px 3px 0;vertical-align:top}}
td.k{{color:#6a7788}}ul{{margin:4px 0}}li{{margin:1px 0}}
.card{{background:#161d27;border:1px solid #2a3543;border-radius:10px;padding:16px 20px;margin:1em 0}}
.dim{{color:#6a7788}}.bad{{color:#ff6b6b}}.warn{{color:#ffb454}}.ok{{color:#5ad187}}
</style></head><body>
<h1>don report</h1>
<div class=card><h2 style=margin-top:0>Summary</h2><table>
{file}{md5}{sha}{imphash}{verdict}{score}{toolchain}{machine}{bits}{stamp}
</table></div>
<div class=card><h2 style=margin-top:0>Verdict signals</h2><ul>{signals}</ul></div>
<div class=card><h2 style=margin-top:0>Sections ({nsec})</h2><table><tr><td class=k>name</td><td class=k>VA</td><td class=k>raw size</td><td class=k>entropy</td><td class=k>flags</td></tr>{sections}</table></div>
<div class=card><h2 style=margin-top:0>Compiler / toolchain</h2>{compiler}</div>
<div class=card><h2 style=margin-top:0>Packer detection</h2>{packers}</div>
<div class=card><h2 style=margin-top:0>High-entropy regions</h2>{regions}</div>
<div class=card><h2 style=margin-top:0>Decode preview (static)</h2>{previews}</div>
<div class=card><h2 style=margin-top:0>Stack strings (heuristic)</h2>{stacks}</div>
<div class=card><h2 style=margin-top:0>Interesting-API call sites</h2>{sites}</div>
<div class=card><h2 style=margin-top:0>MITRE ATT&amp;CK (from imports) — capability score {score2}/100 ({level})</h2>{mitre}</div>
<div class=card><h2 style=margin-top:0>Network imports</h2><ul>{netimp}</ul></div>
<div class=card><h2 style=margin-top:0>Endpoints by region</h2>{endpoints}</div>
<div class=card><h2 style=margin-top:0>Indicators</h2>{iocs}</div>
<div class=card><h2 style=margin-top:0>Imports ({nimp})</h2><ul>{imports}</ul></div>
<p class=dim>generated by don — static analysis only; the file was never executed. Empty indicator lists do not prove a file is clean.</p>
{rules}
</body></html>"#,
        name = esc(d.path),
        file = row("file", d.path),
        md5 = row("MD5", &d.hashes.md5),
        sha = row("SHA-256", &d.hashes.sha256),
        imphash = row("imphash", &d.hashes.imphash.clone().unwrap_or_else(|| "n/a".into())),
        verdict = format!(
            "{}{}",
            row("verdict", &format!("{} (score {})", d.verdict.level, d.verdict.score)),
            row("threat", &format!("{} {}/100, {} confidence, {} behaviour(s)", d.verdict.threat.level, d.verdict.threat.score, d.verdict.threat.confidence, d.verdict.threat.behaviours))
        ),
        score = row("capability score", &format!("{}/100 ({})", d.score.score, d.score.level)),
        toolchain = row("toolchain", &d.compiler.first().map(|c| c.toolchain.clone()).unwrap_or_else(|| "unknown".into())),
        machine = row("machine", &h.machine),
        bits = row("bits", &h.bits.to_string()),
        stamp = row("timestamp", &format!("{} (forgeable)", h.timestamp_utc)),
        signals = if signals.is_empty() { "<li class=dim>none - no rule in the verdict set fired; we did not count how many rules were evaluated</li>".into() } else { signals },
        nsec = p.sections.len(),
        sections = sections,
        compiler = compiler_html,
        packers = packer_html,
        regions = hot_html,
        previews = prev_html,
        stacks = stack_html,
        sites = sites_html,
        mitre = mitre_html,
        score2 = d.score.score,
        level = esc(&d.score.level),
        netimp = if netimp.is_empty() { format!("<li class=dim>none - 0 of {} import(s) fall in a network category</li>", p.imports.len() + p.delay_imports.len()) } else { netimp },
        endpoints = ep_html,
        iocs = ioc_html,
        nimp = p.imports.len() + p.delay_imports.len(),
        imports = imports,
        rules = rule_html(d.rules),
    )
}

pub fn markdown(d: &ReportData) -> String {
    let p = d.p;
    let h = &p.headers;
    let mut s = String::new();
    s.push_str(&format!("# don report — {}\n\n", d.path));
    s.push_str(&format!("- MD5: `{}`\n- SHA-256: `{}`\n- imphash: `{}`\n", d.hashes.md5, d.hashes.sha256, d.hashes.imphash.clone().unwrap_or_else(|| "n/a".into())));
    s.push_str(&format!("- verdict: **{}** (score {})\n", d.verdict.level, d.verdict.score));
    {
        let t = &d.verdict.threat;
        s.push_str(&format!("- threat: **{}** {}/100, {} confidence, {} behaviour(s)\n", t.level, t.score, t.confidence, t.behaviours));
        for b in &t.benign_signals {
            s.push_str(&format!("  - benign offset: {b}\n"));
        }
        for c in &t.caveats {
            s.push_str(&format!("  - caveat: {c}\n"));
        }
    }
    s.push_str(&format!("- capability score: **{}/100 ({})**\n", d.score.score, d.score.level));
    s.push_str(&format!("- machine: {} ({}-bit)\n- timestamp: {} (forgeable)\n\n", h.machine, h.bits, h.timestamp_utc));
    s.push_str("## verdict signals\n\n");
    for sig in &d.verdict.reasons {
        s.push_str(&format!("- {sig}\n"));
    }
    s.push_str("\n## verdict audit\n\n");
    if d.verdict.audit.is_empty() {
        s.push_str("no check put a point on the packing score\n");
    } else {
        s.push_str("| points | check | measurement |\n|---|---|---|\n");
        for c in &d.verdict.audit {
            s.push_str(&format!("| +{} | {} | {} |\n", c.points, c.check.label(), c.measurement));
        }
    }
    s.push_str("\n### not measured\n\n");
    let skipped: Vec<&crate::verdict::NotMeasured> =
        d.verdict.not_measured.iter().chain(d.verdict.threat.not_measured.iter()).collect();
    if skipped.is_empty() {
        s.push_str("every check in the packing and threat paths ran\n");
    } else {
        for n in skipped {
            s.push_str(&format!("- {} - {}\n", n.check.label(), n.reason));
        }
    }
    s.push_str("\n## sections\n\n| name | VA | raw size | entropy | flags |\n|---|---|---|---|---|\n");
    for sec in &p.sections {
        s.push_str(&format!("| {} | {:#x} | {:#x} | {:.2} | {} |\n", sec.name, sec.virtual_address, sec.raw_size, sec.entropy, sec.flags));
    }
    s.push_str("\n## compiler / toolchain\n\n");
    for c in d.compiler {
        s.push_str(&format!("**{}** [{} confidence]\n", c.toolchain, c.confidence));
        for e in &c.evidence {
            s.push_str(&format!("- {e}\n"));
        }
        s.push('\n');
    }
    s.push_str("## packer detection\n\n");
    if d.packers.is_empty() {
        s.push_str("no packer/protector signatures matched\n");
    }
    for pk in d.packers {
        s.push_str(&format!("**{}** [{} | {} confidence]\n", pk.name, pk.kind, pk.confidence));
        for e in &pk.evidence {
            s.push_str(&format!("- {e}\n"));
        }
        s.push('\n');
    }
    s.push_str("## high-entropy regions\n\n");
    {
        let hot = crate::entropy::hot_regions(p);
        if hot.is_empty() {
            s.push_str(&format!("none - {} section(s) checked for at least 4096 bytes on disk at or above 7.2 bits/byte, debug sections excluded\n\n", p.sections.len()));
        }
        for (n, sz, e, sh) in hot.iter().take(4) {
            s.push_str(&format!("- `{}` - {} bytes, entropy {:.2}, {:.0}% of the file: compressed or encrypted payload, not recovered by the static report\n", n, sz, e, sh));
        }
        if !hot.is_empty() {
            s.push_str("\na large high-entropy region holds the real code, not the stub; `don FILE unpack --emu` follows the stub in the interpreter and tries to pull it out\n\n");
        }
    }
    s.push_str("## decode preview (static)\n\n");
    if d.previews.is_empty() {
        s.push_str("no decode preview\n\n");
    }
    for pv in d.previews.iter().take(8) {
        s.push_str(&format!("**{} key {}** on {} [{}] - {} new string(s)\n\n", pv.op, pv.key, pv.scope, pv.confidence, pv.new_count));
        for ds in pv.strings.iter().take(24) {
            let enc = if ds.encoding == "utf16le" { " (utf16le)" } else { "" };
            s.push_str(&format!("- `{}` {}{}\n", ds.va, ds.text, enc));
        }
        s.push('\n');
    }
    s.push_str("heuristic keys applied statically - no execution, keys unverified, output may be garbage\n\n");
    s.push_str("## stack strings (heuristic)\n\n");
    if d.stack_strings.is_empty() {
        if d.stack_functions == 0 {
            s.push_str("none found - not examined: stack-string scanning needs x86/x64 disassembly\n\n");
        } else {
            s.push_str(&format!("none found - scanned {} function(s) for strings assembled on the stack\n\n", d.stack_functions));
        }
    }
    for ss in d.stack_strings.iter().take(100) {
        s.push_str(&format!("- `{}` {}\n", ss.va, ss.text));
    }
    s.push_str("\nassembled by immediate-to-stack movs - static only, nothing executed\n\n");
    s.push_str("## interesting-API call sites\n\n");
    if d.api_sites.is_empty() {
        s.push_str(&format!("none resolved - looked for code references to {} interesting API(s) in the disassembly; direct calls + IAT loads only\n\n", d.api_hits_checked));
    }
    for (api, sites) in d.api_sites {
        let list: Vec<String> = sites.iter().take(8).map(|x| format!("{x:#x}")).collect();
        s.push_str(&format!("- `{}` - {} site(s): {}{}\n", api, sites.len(), list.join(", "), if sites.len() > 8 { " ..." } else { "" }));
    }
    s.push_str("\nfrom disassembly; direct calls + IAT loads only\n\n");
    s.push_str("## MITRE ATT&CK\n\n");
    for m in d.mitre {
        s.push_str(&format!("**{}** {}\n", m.technique, m.name));
        for a in &m.apis {
            s.push_str(&format!("- `{a}`\n"));
        }
        s.push('\n');
    }
    let techs = threat_techniques(&d.verdict.threat);
    if !techs.is_empty() {
        s.push_str("### ATT&CK from behaviour\n\n");
        for (id, name, detail) in techs {
            s.push_str(&format!("- **{id}** {name} - {detail}\n"));
        }
        s.push('\n');
    }
    s.push_str("## network indicators\n\n");
    for (name, v) in [("URLs", &d.iocs.urls), ("IPv4", &d.iocs.ips), ("domains", &d.iocs.domains), ("emails", &d.iocs.emails)] {
        s.push_str(&format!("### {name} ({})\n\n", v.len()));
        for i in v {
            s.push_str(&format!("- `{i}`\n"));
        }
        s.push('\n');
    }
    s.push_str(&format!("searched {} extracted string(s) at a floor of {} for these four kinds; no other source feeds these lists\n\n", d.strings_examined, d.strings_floor));
    s.push_str("### endpoints by region\n\n");
    if d.endpoints.endpoints.is_empty() {
        s.push_str("- none found in the bytes that were read\n");
    } else {
        for e in d.endpoints.endpoints.iter().take(80) {
            s.push_str(&format!("- `{}`{} - {} - {}\n", e.value, e.encoding_label(), e.family, e.regions));
        }
    }
    let regs: Vec<String> = d.endpoints.regions.iter().map(|(n, sz, ex)| format!("{n} {sz} bytes{}", if *ex { " (executable)" } else { "" })).collect();
    s.push_str(&format!("\nregions read: {}\n\n", if regs.is_empty() { "none (no section table)".to_string() } else { regs.join(", ") }));
    s.push_str(&rule_md(d.rules));
    s.push_str("\n---\ngenerated by don — static analysis only; the file was never executed.\n");
    s
}

/// Compact machine-readable report (static facts only), for scripting and diffing.
pub fn json(d: &ReportData) -> String {
    let p = d.p;
    let v = serde_json::json!({
        "tool": "don",
        "file": d.path,
        "md5": d.hashes.md5,
        "sha256": d.hashes.sha256,
        "imphash": d.hashes.imphash,
        "machine": p.headers.machine.to_string(),
        "bits": p.headers.bits,
        "verdict": {
            "level": d.verdict.level.to_string(),
            "score": d.verdict.score,
            "reasons": d.verdict.reasons,
            "audit": d.verdict.audit.iter().map(|c| serde_json::json!({
                "check": c.check, "points": c.points, "measurement": c.measurement, "reason": c.reason
            })).collect::<Vec<_>>(),
            "not_measured": d.verdict.not_measured.iter().map(|n| serde_json::json!({
                "check": n.check, "reason": n.reason
            })).collect::<Vec<_>>()
        },
        "threat": {
            "level": d.verdict.threat.level,
            "score": d.verdict.threat.score,
            "confidence": d.verdict.threat.confidence,
            "behaviours": d.verdict.threat.behaviours,
            "reasons": d.verdict.threat.reasons,
            "benign_offsets": d.verdict.threat.benign_signals,
            "caveats": d.verdict.threat.caveats,
            "techniques": threat_techniques(&d.verdict.threat).iter().map(|(id, name, detail)| serde_json::json!({"id": id, "name": name, "evidence": detail})).collect::<Vec<_>>(),
            "not_measured": d.verdict.threat.not_measured.iter().map(|n| serde_json::json!({
                "check": n.check, "reason": n.reason
            })).collect::<Vec<_>>()
        },
        "capability": { "score": d.score.score, "level": d.score.level.to_string() },
        "sections": p.sections.iter().map(|s| serde_json::json!({
            "name": s.name, "va": s.virtual_address, "raw_size": s.raw_size,
            "entropy": s.entropy, "flags": s.flags.to_string() })).collect::<Vec<_>>(),
        "compiler": d.compiler.iter().map(|c| serde_json::json!({
            "toolchain": c.toolchain.to_string(), "confidence": c.confidence.to_string(), "evidence": c.evidence })).collect::<Vec<_>>(),
        "packers": d.packers.iter().map(|k| serde_json::json!({
            "name": k.name.to_string(), "kind": k.kind.to_string(), "confidence": k.confidence.to_string(), "evidence": k.evidence })).collect::<Vec<_>>(),
        "signature": crate::authenticode::check(p),
        "static_config": crate::capecfg::extract(&crate::strings::extract(&p.bytes, 5)),
        "dotnet": crate::dotnet::info(p),
        "embedded_payloads": crate::carve::carve(&p.bytes),
        "rules": match d.rules { Some(r) => rule_json(r), None => serde_json::Value::Null },
        "note": "static analysis only; the file was never executed",
    });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// Report for non-PE files (scripts, Office, APK): same Markdown/HTML outputs as for PE files.
pub fn generic_markdown(path: &str, md5: &str, sha256: &str, size: usize, r: &crate::script_scan::ScriptReport) -> String {
    let mut s = String::new();
    s.push_str(&format!("# don report \u{2014} {path}\n\n"));
    s.push_str(&format!("- file type: {}\n- size: {} bytes\n- MD5: `{md5}`\n- SHA-256: `{sha256}`\n", r.file_kind, size));
    s.push_str(&format!("- verdict score: {}/100 ({} decode layer(s) scanned)\n\n", r.score, r.layers));
    s.push_str("Static text scan, nothing was executed. A clean result does not prove a file is safe.\n\n## findings\n\n");
    if r.findings.is_empty() { s.push_str("none\n"); }
    for f in &r.findings {
        s.push_str(&format!("- **{}** `{}` (layer {}): {} {}\n", f.severity, f.kind, f.layer, f.value.replace('`', "'"), f.note));
    }
    let m = crate::script_scan::mitre(r);
    if !m.is_empty() {
        s.push_str("\n## MITRE ATT&CK (capability, not proof)\n\n");
        for (id, name) in &m { s.push_str(&format!("- {id} {name}\n")); }
    }
    s
}

pub fn generic_html(path: &str, md5: &str, sha256: &str, size: usize, r: &crate::script_scan::ScriptReport) -> String {
    let mut s = String::from("<!doctype html><html><head><meta charset=\"utf-8\"><title>don report</title><style>body{font-family:sans-serif;max-width:900px;margin:2em auto}code{background:#eee;padding:1px 4px}</style></head><body>");
    s.push_str(&format!("<h1>don report: {}</h1><p>{} | {} bytes | MD5 <code>{md5}</code> | SHA-256 <code>{sha256}</code></p>", esc(path), esc(&r.file_kind), size));
    s.push_str(&format!("<p>Verdict score {}/100, {} decode layer(s). Static text scan, nothing was executed.</p><h2>Findings</h2><ul>", r.score, r.layers));
    for f in &r.findings {
        s.push_str(&format!("<li><b>{}</b> <code>{}</code> (layer {}): {} {}</li>", esc(&f.severity), esc(&f.kind), f.layer, esc(&f.value), esc(&f.note)));
    }
    s.push_str("</ul><h2>MITRE ATT&amp;CK (capability, not proof)</h2><ul>");
    for (id, name) in crate::script_scan::mitre(r) { s.push_str(&format!("<li>{} {}</li>", esc(&id), esc(&name))); }
    s.push_str("</ul></body></html>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn the_rules_section_names_its_engine_and_its_rule_set() {
        let sec = scan_bundled(&fixture("t64.exe"));
        assert_eq!(sec.engine, "yara-x");
        assert_eq!(sec.rules, 107, "21 in don-default.rules + 86 in die-yara-gpl.rules");
        assert_eq!(sec.files, 2);
        assert!(sec.failed.is_none() && sec.errors.is_empty());
        assert!(sec.matches.iter().any(|m| m.name == "dynamic_api_resolution"), "{:?}", sec.matches.iter().map(|m| &m.name).collect::<Vec<_>>());
        let md = rule_md(Some(&sec));
        assert!(md.contains("engine: **yara-x**"), "{md}");
        assert!(md.contains("107 rule(s)"), "{md}");
        assert!(md.contains("dynamic_api_resolution"), "{md}");
        let j = rule_json(&sec);
        assert_eq!(j["engine"], "yara-x");
        assert_eq!(j["rules"], 107);
    }

    #[test]
    fn a_rule_that_did_not_compile_never_reads_as_no_match() {
        let sec = RuleSection {
            engine: "yara-x",
            origin: "a test rule file".into(),
            rules: 3,
            files: 1,
            errors: vec!["broken.yar: line 4: syntax error".into()],
            failed: None,
            matches: Vec::new(),
        };
        let md = rule_md(Some(&sec));
        assert!(md.contains("did not compile"), "{md}");
        let failed = RuleSection { failed: Some("compiler refused the file".into()), ..sec.clone() };
        let md = rule_md(Some(&failed));
        assert!(md.contains("did not run") && !md.contains("no rule matched"), "{md}");
        let html = rule_html(Some(&failed));
        assert!(html.contains("did not run"), "{html}");
    }

    #[test]
    fn the_section_is_absent_when_no_scan_was_made() {
        assert!(rule_md(None).is_empty() && rule_html(None).is_empty());
    }
}

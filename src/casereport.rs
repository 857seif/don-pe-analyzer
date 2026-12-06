use crate::compiler;
use crate::entropy;
use crate::hashes;
use crate::pe_info::Parsed;
use crate::strings;
use serde::Serialize;

#[derive(Serialize, Debug, Default)]
pub struct CaseFacts {
    pub name: String,
    pub size: usize,
    pub kind: String,
    pub md5: String,
    pub sha256: String,
    pub imphash: Option<String>,
    pub verdict: String,
    pub score: u32,
    pub capability: u32,
    pub capability_level: String,
    pub toolchain: String,
    pub packers: Vec<String>,
    pub reasons: Vec<String>,
    pub regions: Vec<(String, u64, f64, f64)>,
    pub sections: Vec<(String, u32, u32, f64, String)>,
    pub mitre: Vec<(String, String)>,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub emails: Vec<String>,
    pub unpack: Option<String>,
    pub recovered: Vec<(String, usize)>,
    pub recovered_iocs: Vec<String>,
}

fn esc(t: &str) -> String {
    t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn facts(name: &str, bytes: &[u8], unpack: Option<(String, Vec<(String, usize)>)>) -> CaseFacts {
    let mut f = CaseFacts { name: name.to_string(), size: bytes.len(), ..Default::default() };
    let found = strings::extract(bytes, 5);
    let io = strings::find_iocs(&found);
    f.urls = io.urls;
    f.ips = io.ips;
    f.domains = io.domains;
    f.emails = io.emails;
    if let Some((_, rec)) = &unpack {
        for (path, _) in rec {
            let Ok(rb) = std::fs::read(path) else { continue };
            let rs = strings::extract(&rb, 5);
            let rio = strings::find_iocs(&rs);
            let mut gained = 0usize;
            gained += merge(&mut f.urls, rio.urls);
            gained += merge(&mut f.ips, rio.ips);
            gained += merge(&mut f.domains, rio.domains);
            gained += merge(&mut f.emails, rio.emails);
            if gained > 0 {
                f.recovered_iocs.push(path.clone());
            }
        }
    }
    if let Ok(p) = crate::pe_info::parse(bytes.to_vec()) {
        f.kind = format!("{} PE ({} bit)", p.headers.machine, p.headers.bits);
        let h = hashes::compute(bytes, &p.imports, &p.sections);
        f.md5 = h.md5;
        f.sha256 = h.sha256;
        f.imphash = h.imphash;
        let v = crate::verdict::analyze(&p);
        f.verdict = format!("{} (score {})", v.level, v.score);
        f.score = v.score;
        f.reasons = v.reasons;
        let hits = crate::apis::scan(&p.imports, &p.delay_imports);
        let cap = crate::mitre::score(&hits);
        f.capability = cap.score;
        f.capability_level = cap.level;
        f.mitre = crate::mitre::map(&hits).into_iter().map(|m| (m.technique, m.name)).collect();
        f.toolchain = compiler::detect(&p, &found).first().map(|d| format!("{} [{} confidence]", d.toolchain, d.confidence)).unwrap_or_else(|| "unknown".into());
        f.packers = crate::packers::detect(&p).into_iter().map(|h| format!("{} [{} | {} confidence]", h.name, h.kind, h.confidence)).collect();
        f.regions = entropy::hot_regions(&p);
        f.sections = p.sections.iter().map(|s| (s.name.clone(), s.virtual_address, s.raw_size, s.entropy, s.flags.clone())).collect();
    } else {
        f.kind = crate::filetype::true_type(bytes);
        f.md5 = hashes::hex(&hashes::md5(bytes));
        f.sha256 = hashes::hex(&hashes::sha256(bytes));
    }
    if let Some((text, rec)) = unpack {
        f.unpack = Some(text);
        f.recovered = rec;
    }
    f
}

fn merge(into: &mut Vec<String>, from: Vec<String>) -> usize {
    let mut gained = 0;
    for v in from {
        if !into.iter().any(|x| x == &v) {
            into.push(v);
            gained += 1;
        }
    }
    gained
}

fn card(title: &str, body: &str) -> String {
    format!("<section class=card><h2>{}</h2>{}</section>", esc(title), body)
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return "<p class=dim>none</p>".into();
    }
    let mut s = String::from("<ul>");
    for i in items {
        s.push_str(&format!("<li>{}</li>", esc(i)));
    }
    s.push_str("</ul>");
    s
}

fn entropy_bar(e: f64) -> String {
    let pct = (e / 8.0 * 100.0).clamp(0.0, 100.0);
    let color = if e >= 7.2 { "#ff6b6b" } else if e >= 6.0 { "#ffb454" } else { "#5ad187" };
    format!("<span class=bar><span style=\"width:{pct:.0}%;background:{color}\"></span></span> {e:.2}")
}

pub fn html(f: &CaseFacts) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><title>Don case: {}</title><style>{}</style></head><body>",
        esc(&f.name),
        "body{background:#0d1117;color:#c9d4e3;font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;max-width:960px;margin:2.2em auto;padding:0 1.2em}h1{color:#4fc3f7;margin:0 0 .2em}h2{color:#4fc3f7;font-size:15px;border-bottom:1px solid #22303f;padding-bottom:5px;margin:0 0 .7em}pre{white-space:pre-wrap;word-break:break-word;background:#0d141f;border:1px solid #22303f;border-radius:8px;padding:10px 12px;margin:0 0 .6em;overflow:auto}h3{color:#8fa6bd;font-size:13px;margin:1em 0 .3em}ul{margin:.2em 0 .6em;padding-left:1.2em}.card{background:#161d27;border:1px solid #22303f;border-radius:10px;padding:16px 20px;margin:1em 0}.dim{color:#6a7788}.mono,code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px}table{border-collapse:collapse;width:100%}td,th{padding:3px 12px 3px 0;text-align:left;vertical-align:top}th{color:#6a7788;font-weight:500}.bad{color:#ff6b6b}.warn{color:#ffb454}.ok{color:#5ad187}.bar{display:inline-block;width:110px;height:8px;background:#22303f;border-radius:4px;overflow:hidden;vertical-align:middle}.bar>span{display:block;height:8px}footer{color:#6a7788;margin:2em 0 1em;font-size:12px}"
    ));
    o.push_str(&format!("<h1>Don case report</h1><p class=dim>{} · {} · {} bytes</p>", esc(&f.name), esc(&f.kind), f.size));
    let mut summary = format!(
        "<table><tr><th>MD5</th><td class=mono>{}</td></tr><tr><th>SHA-256</th><td class=mono>{}</td></tr>",
        esc(&f.md5),
        esc(&f.sha256)
    );
    if let Some(i) = &f.imphash {
        summary.push_str(&format!("<tr><th>imphash</th><td class=mono>{}</td></tr>", esc(i)));
    }
    summary.push_str(&format!(
        "<tr><th>structure</th><td><b>{}</b></td></tr><tr><th>capability</th><td>{} / 100 ({})</td></tr><tr><th>toolchain</th><td>{}</td></tr></table>",
        esc(&f.verdict),
        f.capability,
        esc(&f.capability_level),
        esc(&f.toolchain)
    ));
    o.push_str(&card("Summary", &summary));
    if !f.reasons.is_empty() {
        o.push_str(&card("Why", &list(&f.reasons)));
    }
    if !f.packers.is_empty() {
        o.push_str(&card("Packers and protectors", &list(&f.packers)));
    }
    if !f.regions.is_empty() {
        let mut body = String::from("<p class=dim>a large high-entropy region holds the real code, not the stub</p><table><tr><th>section</th><th>bytes</th><th>entropy</th><th>share of file</th></tr>");
        for (name, size, e, share) in &f.regions {
            body.push_str(&format!(
                "<tr><td class=mono>{}</td><td>{}</td><td>{}</td><td>{:.0}%</td></tr>",
                esc(name),
                size,
                entropy_bar(*e),
                share
            ));
        }
        body.push_str("</table>");
        o.push_str(&card("High-entropy regions", &body));
    }
    if !f.sections.is_empty() {
        let mut body = String::from("<table><tr><th>name</th><th>VA</th><th>raw size</th><th>entropy</th><th>flags</th></tr>");
        for (name, va, size, e, flags) in &f.sections {
            body.push_str(&format!(
                "<tr><td class=mono>{}</td><td class=mono>{:#x}</td><td>{:#x}</td><td>{}</td><td class=mono>{}</td></tr>",
                esc(name),
                va,
                size,
                entropy_bar(*e),
                esc(flags)
            ));
        }
        body.push_str("</table>");
        o.push_str(&card("Sections", &body));
    }
    if let Some(text) = &f.unpack {
        let mut body = format!("<pre>{}</pre>", esc(text));
        if !f.recovered.is_empty() {
            body.push_str("<table><tr><th>recovered file</th><th>bytes</th></tr>");
            for (p, n) in &f.recovered {
                body.push_str(&format!("<tr><td class=mono>{}</td><td>{}</td></tr>", esc(p), n));
            }
            body.push_str("</table><p class=dim>recovered bytes are structurally parsed only - never run, never claimed runnable</p>");
        }
        o.push_str(&card("Unpacking", &body));
    }
    if !f.mitre.is_empty() {
        let mut body = String::from("<table><tr><th>technique</th><th>name</th></tr>");
        for (t, n) in &f.mitre {
            body.push_str(&format!("<tr><td class=mono>{}</td><td>{}</td></tr>", esc(t), esc(n)));
        }
        body.push_str("</table><p class=dim>from imports: capability, not proof</p>");
        o.push_str(&card("MITRE ATT&CK", &body));
    }
    let mut ind = String::new();
    for (label, items) in [("URLs", &f.urls), ("IPv4", &f.ips), ("domains", &f.domains), ("emails", &f.emails)] {
        ind.push_str(&format!("<h3>{} ({})</h3>", label, items.len()));
        if items.is_empty() {
            ind.push_str("<p class=dim>none</p>");
        } else {
            ind.push_str("<ul class=mono>");
            for i in items.iter().take(120) {
                ind.push_str(&format!("<li>{}</li>", esc(i)));
            }
            ind.push_str("</ul>");
            if items.len() > 120 {
                ind.push_str(&format!("<p class=dim>{} more not shown</p>", items.len() - 120));
            }
        }
    }
    if !f.recovered_iocs.is_empty() {
        ind.push_str(&format!(
            "<p class=warn>this list includes indicators found inside the recovered image ({})</p>",
            esc(&f.recovered_iocs.join(", "))
        ));
    }
    ind.push_str("<p class=dim>extracted from strings and structure; a list being empty proves nothing about safety</p>");
    o.push_str(&card("Indicators", &ind));
    o.push_str("<footer>Generated by Don. Static analysis only: the file was never executed and is not embedded in this report. Nothing in this report says the file is safe.</footer></body></html>");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_is_one_self_contained_page() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpress-real.exe");
        if !std::path::Path::new(path).exists() {
            return;
        }
        let bytes = std::fs::read(path).unwrap();
        let f = facts("mpress-real.exe", &bytes, Some(("unpack text here".into(), vec![("/tmp/x.recovered1.exe".into(), 2048)])));
        let h = html(&f);
        assert!(h.starts_with("<!doctype html>"));
        assert!(h.contains("Don case report"));
        assert!(h.contains("High-entropy regions"), "a packed file must show its region");
        assert!(h.contains(".MPRESS1"));
        assert!(h.contains("Unpacking"));
        assert!(h.contains("structurally parsed only"));
        assert!(h.contains("never executed"));
        assert!(!h.contains("<link") && !h.contains("<script"), "the page must not pull anything in");
        assert!(h.contains(&f.sha256));
    }

    #[test]
    fn a_non_pe_still_gets_hashes_and_a_verdict_line() {
        let f = facts("notes.txt", b"http://evil.example/a.exe\n", None);
        let h = html(&f);
        assert!(h.contains("evil.example") || h.contains("http://evil.example/a.exe"));
        assert!(h.contains(&f.sha256));
        assert!(!h.contains("High-entropy regions"));
    }
}

/// Write the two-file comparison into a case folder as its own file, so a case
/// judged next to another build keeps that comparison with it.
pub fn write_comparison(dir: &std::path::Path, cmp: &crate::diff::Diff) -> std::io::Result<String> {
    std::fs::create_dir_all(dir)?;
    let name = "comparison.md";
    std::fs::write(dir.join(name), crate::diff::to_markdown(cmp))?;
    Ok(name.to_string())
}

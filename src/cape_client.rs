//! Client for a CAPE sandbox server that the USER hosts (CAPEv2 REST API, `/apiv2/`).
//!
//! Don never runs the sample itself. The only thing this module does is send the file to
//! the user's own CAPE server (which runs it inside its own guest VM), poll the task and
//! read the JSON report back. Nothing here executes the file locally.
//!
//! Limits, stated plainly:
//! * Plain `http://` only. There is no TLS code in this build (no extra dependencies).
//!   Use it on an isolated lab network, or put a local TLS proxy in front.
//! * Written from CAPE's documented API (`/apiv2/tasks/create/file/`, `/apiv2/tasks/view/<id>/`,
//!   `/apiv2/tasks/get/report/<id>/json/`, header `Authorization: Token <token>`).
//!   Tested only against a mock server in this repository, never against a real CAPE install.
use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct CapeConfig {
    pub url: String,
    pub token: Option<String>,
    pub machine: Option<String>,
    pub timeout_secs: u64,
}

pub const UPLOAD_WARNING: &str = "WARNING: the sample file will be UPLOADED to the CAPE server below and run there inside its guest VM. \
It leaves this machine. Only use a server you control, with an isolated analysis network. Don itself never runs the file.";

struct Target {
    host: String,
    port: u16,
    base: String,
}

fn parse_url(url: &str) -> Result<Target, String> {
    let u = url.trim();
    if u.starts_with("https://") {
        return Err("https:// is not supported in this build (no TLS code). Use http:// on an isolated lab network or a local TLS proxy".into());
    }
    let rest = u.strip_prefix("http://").ok_or("server URL must start with http://")?;
    let (hostport, path) = rest.split_once('/').map(|(a, b)| (a, format!("/{b}"))).unwrap_or((rest, String::new()));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port in server URL")?),
        None => (hostport.to_string(), 80),
    };
    if host.is_empty() {
        return Err("empty host in server URL".into());
    }
    Ok(Target { host, port, base: path.trim_end_matches('/').to_string() })
}

struct Resp {
    status: u16,
    body: Vec<u8>,
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = b.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[..nl]).ok()?.split(';').next()?.trim(), 16).ok()?;
        b = &b[nl + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

fn http(cfg: &CapeConfig, method: &str, path: &str, body: Option<(&str, Vec<u8>)>) -> Result<Resp, String> {
    let t = parse_url(&cfg.url)?;
    let timeout = Duration::from_secs(cfg.timeout_secs.max(5));
    let addr = (t.host.as_str(), t.port).to_socket_addrs().map_err(|e| format!("cannot resolve {}: {e}", t.host))?.next().ok_or("no address for host")?;
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("cannot connect to {}:{}: {e}", t.host, t.port))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let mut req = format!("{method} {}{path} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: don-static-analyzer\r\nAccept: application/json\r\nConnection: close\r\n", t.base, t.host, t.port);
    if let Some(tok) = &cfg.token {
        req.push_str(&format!("Authorization: Token {tok}\r\n"));
    }
    match &body {
        Some((ct, b)) => req.push_str(&format!("Content-Type: {ct}\r\nContent-Length: {}\r\n\r\n", b.len())),
        None => req.push_str("\r\n"),
    }
    s.write_all(req.as_bytes()).map_err(|e| format!("send failed: {e}"))?;
    if let Some((_, b)) = &body {
        s.write_all(b).map_err(|e| format!("upload failed: {e}"))?;
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 300 << 20 {
                    return Err("response larger than 300 MB, aborted".into());
                }
            }
            Err(e) if raw.is_empty() => return Err(format!("read failed: {e}")),
            Err(_) => break,
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).ok_or("bad HTTP status line")?;
    let body = &raw[split + 4..];
    let chunked = head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let body = if chunked { dechunk(body).ok_or("bad chunked body")? } else { body.to_vec() };
    Ok(Resp { status, body })
}

fn json_of(r: &Resp, what: &str) -> Result<Value, String> {
    if r.status == 401 || r.status == 403 {
        return Err(format!("{what}: server refused the request (HTTP {}). Check the API token", r.status));
    }
    if r.status >= 400 {
        return Err(format!("{what}: HTTP {} {}", r.status, String::from_utf8_lossy(&r.body).chars().take(200).collect::<String>()));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("{what}: reply is not JSON ({e})"))?;
    if v["error"].as_bool() == Some(true) {
        return Err(format!("{what}: server error: {}", v["error_value"].as_str().or(v["message"].as_str()).unwrap_or("unknown")));
    }
    Ok(v)
}

fn multipart(filename: &str, file: &[u8], fields: &[(&str, String)]) -> (String, Vec<u8>) {
    let boundary = format!("----donboundary{:016x}", file.len() as u64 ^ 0x9e3779b97f4a7c15);
    let mut b = Vec::new();
    for (k, v) in fields {
        b.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes());
    }
    let safe: String = filename.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')).collect();
    b.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    b.extend_from_slice(file);
    b.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), b)
}

/// Upload a sample. The caller must already have shown UPLOAD_WARNING and got consent.
pub fn submit(cfg: &CapeConfig, filename: &str, file: &[u8]) -> Result<u64, String> {
    let mut fields: Vec<(&str, String)> = Vec::new();
    if let Some(m) = &cfg.machine {
        fields.push(("machine", m.clone()));
    }
    let (ct, body) = multipart(filename, file, &fields);
    let r = http(cfg, "POST", "/apiv2/tasks/create/file/", Some((&ct, body)))?;
    let v = json_of(&r, "submit")?;
    v["data"]["task_ids"].as_array().and_then(|a| a.first()).and_then(|x| x.as_u64()).ok_or_else(|| "submit: reply has no data.task_ids".to_string())
}

pub fn status(cfg: &CapeConfig, task_id: u64) -> Result<String, String> {
    let r = http(cfg, "GET", &format!("/apiv2/tasks/view/{task_id}/"), None)?;
    let v = json_of(&r, "status")?;
    v["data"]["status"].as_str().or(v["data"]["task"]["status"].as_str()).map(String::from).ok_or_else(|| "status: reply has no data.status".to_string())
}

pub fn fetch_report(cfg: &CapeConfig, task_id: u64) -> Result<Value, String> {
    let r = http(cfg, "GET", &format!("/apiv2/tasks/get/report/{task_id}/json/"), None)?;
    json_of(&r, "report")
}

/// Poll until the task is reported (or failed / timed out). `tick` gets each status string.
pub fn wait_for_report(cfg: &CapeConfig, task_id: u64, max_wait_secs: u64, interval_secs: u64, mut tick: impl FnMut(&str)) -> Result<Value, String> {
    let start = std::time::Instant::now();
    loop {
        let st = status(cfg, task_id)?;
        tick(&st);
        match st.as_str() {
            "reported" => return fetch_report(cfg, task_id),
            s if s.starts_with("failed") => return Err(format!("CAPE reports the task as {s}")),
            _ => {}
        }
        if start.elapsed().as_secs() >= max_wait_secs {
            return Err(format!("timed out after {max_wait_secs}s, last status {st}"));
        }
        std::thread::sleep(Duration::from_secs(interval_secs.max(1)));
    }
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Sig {
    pub name: String,
    pub description: String,
    pub severity: i64,
}
#[derive(Serialize, Debug, Clone, Default)]
pub struct Proc {
    pub name: String,
    pub pid: i64,
    pub command_line: String,
}
#[derive(Serialize, Debug, Clone, Default)]
pub struct Dropped {
    pub name: String,
    pub sha256: String,
    pub size: i64,
}
#[derive(Serialize, Debug, Clone, Default)]
pub struct DynamicSummary {
    pub source: String,
    pub task_id: Option<u64>,
    pub score: Option<f64>,
    pub signatures: Vec<Sig>,
    pub processes: Vec<Proc>,
    pub hosts: Vec<String>,
    pub domains: Vec<String>,
    pub http_requests: Vec<String>,
    pub commands: Vec<String>,
    pub mutexes: Vec<String>,
    pub dropped: Vec<Dropped>,
    pub payloads: Vec<Dropped>,
    pub config_families: Vec<String>,
    pub ttps: Vec<String>,
}

fn s(v: &Value) -> String {
    v.as_str().map(String::from).unwrap_or_default()
}
fn strs(v: &Value, cap: usize) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).take(cap).collect()).unwrap_or_default()
}

/// Reduce a CAPE JSON report to the parts Don shows. Missing sections are left empty.
pub fn summarize(rep: &Value, task_id: Option<u64>) -> DynamicSummary {
    let mut d = DynamicSummary { source: "CAPE server report (executed in the server's guest VM, not by Don)".into(), task_id, ..Default::default() };
    d.score = rep["malscore"].as_f64().or(rep["info"]["score"].as_f64());
    if let Some(a) = rep["signatures"].as_array() {
        for x in a.iter().take(200) {
            d.signatures.push(Sig { name: s(&x["name"]), description: s(&x["description"]), severity: x["severity"].as_i64().unwrap_or(0) });
        }
    }
    if let Some(a) = rep["behavior"]["processes"].as_array() {
        for x in a.iter().take(200) {
            d.processes.push(Proc { name: s(&x["process_name"]), pid: x["process_id"].as_i64().unwrap_or(0), command_line: s(&x["command_line"]) });
        }
    }
    d.commands = strs(&rep["behavior"]["summary"]["executed_commands"], 100);
    d.mutexes = strs(&rep["behavior"]["summary"]["mutexes"], 100);
    if let Some(a) = rep["network"]["hosts"].as_array() {
        for h in a.iter().take(200) {
            let ip = h.as_str().map(String::from).unwrap_or_else(|| s(&h["ip"]));
            if !ip.is_empty() {
                d.hosts.push(ip);
            }
        }
    }
    if let Some(a) = rep["network"]["domains"].as_array() {
        for h in a.iter().take(200) {
            let dm = s(&h["domain"]);
            if !dm.is_empty() {
                d.domains.push(if s(&h["ip"]).is_empty() { dm } else { format!("{dm} -> {}", s(&h["ip"])) });
            }
        }
    }
    if let Some(a) = rep["network"]["http"].as_array() {
        for h in a.iter().take(200) {
            let u = s(&h["uri"]);
            if !u.is_empty() {
                d.http_requests.push(format!("{} {}", s(&h["method"]), u).trim().to_string());
            }
        }
    }
    let files = |v: &Value| -> Vec<Dropped> {
        v.as_array().map(|a| a.iter().take(200).map(|x| Dropped { name: s(&x["name"]), sha256: s(&x["sha256"]), size: x["size"].as_i64().unwrap_or(0) }).collect()).unwrap_or_default()
    };
    d.dropped = files(&rep["dropped"]);
    d.payloads = files(&rep["CAPE"]["payloads"]);
    if let Some(a) = rep["CAPE"]["configs"].as_array() {
        for c in a {
            if let Some(o) = c.as_object() {
                d.config_families.extend(o.keys().cloned());
            }
        }
    }
    if let Some(a) = rep["ttps"].as_array() {
        for t in a.iter().take(200) {
            let id = t["ttp"].as_str().or(t.as_str()).unwrap_or("");
            if !id.is_empty() {
                d.ttps.push(id.to_string());
            }
        }
    }
    d
}

pub fn append_html(html: &str, d: &DynamicSummary) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut h = String::from("<h2>Dynamic analysis (from the user's CAPE server)</h2><p><em>The sample was run by the CAPE server inside its guest VM, never by Don.</em></p>");
    h.push_str(&format!("<p>task {}, score {}</p><h3>Signatures</h3><ul>", d.task_id.map(|t| t.to_string()).unwrap_or_default(), d.score.map(|s| s.to_string()).unwrap_or_default()));
    for x in &d.signatures {
        h.push_str(&format!("<li><b>{}</b> (severity {}): {}</li>", esc(&x.name), x.severity, esc(&x.description)));
    }
    h.push_str("</ul>");
    for (t, v) in [("Network hosts", &d.hosts), ("Domains", &d.domains), ("HTTP requests", &d.http_requests), ("Executed commands", &d.commands), ("Mutexes", &d.mutexes)] {
        if !v.is_empty() {
            h.push_str(&format!("<h3>{t}</h3><ul>{}</ul>", v.iter().map(|x| format!("<li>{}</li>", esc(x))).collect::<String>()));
        }
    }
    if !d.dropped.is_empty() {
        h.push_str("<h3>Dropped files</h3><ul>");
        for x in &d.dropped {
            h.push_str(&format!("<li>{} ({} bytes) {}</li>", esc(&x.name), x.size, esc(&x.sha256)));
        }
        h.push_str("</ul>");
    }
    match html.rfind("</body>") {
        Some(i) => format!("{}{}{}", &html[..i], h, &html[i..]),
        None => format!("{html}{h}"),
    }
}

pub fn append_markdown(md: &str, d: &DynamicSummary) -> String {
    let mut m = format!("{md}\n\n## Dynamic analysis (from the user's CAPE server)\n\n_Run by the CAPE server in its guest VM, never by Don._ task {:?}, score {:?}\n\n### Signatures\n", d.task_id, d.score);
    for x in &d.signatures {
        m.push_str(&format!("- **{}** (severity {}): {}\n", x.name, x.severity, x.description));
    }
    for (t, v) in [("Network hosts", &d.hosts), ("Domains", &d.domains), ("HTTP requests", &d.http_requests), ("Executed commands", &d.commands)] {
        if !v.is_empty() {
            m.push_str(&format!("\n### {t}\n"));
            for x in v {
                m.push_str(&format!("- {x}\n"));
            }
        }
    }
    if !d.dropped.is_empty() {
        m.push_str("\n### Dropped files\n");
        for x in &d.dropped {
            m.push_str(&format!("- {} ({} bytes) {}\n", x.name, x.size, x.sha256));
        }
    }
    m
}

/// Add the dynamic section to a JSON report string.
pub fn merge_json(report_json: &str, d: &DynamicSummary) -> String {
    let mut v: Value = serde_json::from_str(report_json).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.insert("dynamic".into(), serde_json::to_value(d).unwrap_or(Value::Null));
    }
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

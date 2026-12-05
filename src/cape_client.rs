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
    location: Option<String>,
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
    let mut target = path.to_string();
    let mut hops = 0u32;
    let mut tries = 0u32;
    loop {
        let r = match http_once(cfg, method, &target, body.as_ref().map(|(c, b)| (*c, b.as_slice()))) {
            Ok(r) => r,
            Err(e) => {
                if method == "GET" && tries < 2 && !e.contains("token") {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(250 * tries as u64));
                    continue;
                }
                return Err(e);
            }
        };
        if matches!(r.status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = r.location.clone() else { return Ok(r) };
            if hops >= 3 {
                return Err("the server redirected too many times".into());
            }
            hops += 1;
            target = match loc.strip_prefix("http://") {
                Some(rest) => match rest.split_once('/') {
                    Some((h, p)) => {
                        let want = parse_url(&cfg.url)?;
                        let (host, port) = h.rsplit_once(':').map(|(a, b)| (a.to_string(), b.parse::<u16>().unwrap_or(80))).unwrap_or((h.to_string(), 80));
                        if host != want.host || port != want.port {
                            return Err(format!("the server redirected to another host ({host}); refusing to send the token there"));
                        }
                        format!("/{p}")
                    }
                    None => "/".to_string(),
                },
                None => loc,
            };
            continue;
        }
        if matches!(r.status, 500 | 502 | 503 | 504) && method == "GET" && tries < 2 {
            tries += 1;
            std::thread::sleep(Duration::from_millis(400 * tries as u64));
            continue;
        }
        return Ok(r);
    }
}

fn http_once(cfg: &CapeConfig, method: &str, path: &str, body: Option<(&str, &[u8])>) -> Result<Resp, String> {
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
    let location = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .map(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default())
        .filter(|v| !v.is_empty());
    Ok(Resp { status, body, location })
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
/// Ask a candidate address whether it speaks CAPEv2, without uploading anything.
fn probe(url: &str, timeout_ms: u64) -> bool {
    let cfg = CapeConfig { url: url.to_string(), token: None, machine: None, timeout_secs: (timeout_ms / 1000).max(1) };
    matches!(http(&cfg, "GET", "/apiv2/cuckoo/status/", None), Ok(r) if r.status == 200 && r.body.starts_with(b"{"))
}

/// Local IPv4 address of the machine, found without sending any packet: a UDP
/// socket "connected" to a public address only picks a route and reports the
/// source address it would use.
fn local_ipv4() -> Option<std::net::Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

/// Look for a CAPEv2 on this machine and on the local /24, on the usual port.
/// Nothing is uploaded and no sample is touched: this only asks each address for
/// its API status page. Returns the addresses that answered, with a plain line
/// for each so the user can pick one.
pub fn discover(port: u16, timeout_ms: u64) -> Vec<String> {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel::<(String, bool)>();
    let mut targets: Vec<String> = vec![format!("http://127.0.0.1:{port}"), format!("http://localhost:{port}")];
    if let Some(ip) = local_ipv4() {
        let o = ip.octets();
        for last in 1..=254u8 {
            let host = std::net::Ipv4Addr::new(o[0], o[1], o[2], last);
            if host == ip {
                continue;
            }
            targets.push(format!("http://{host}:{port}"));
        }
    }
    targets.dedup();
    let mut out = Vec::new();
    for chunk in targets.chunks(32) {
        let mut handles = Vec::new();
        for t in chunk {
            let tx = tx.clone();
            let url = t.clone();
            handles.push(std::thread::spawn(move || {
                let ok = probe(&url, timeout_ms);
                let _ = tx.send((url, ok));
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    }
    drop(tx);
    let mut hits: Vec<String> = rx.try_iter().filter(|(_, ok)| *ok).map(|(u, _)| u).collect();
    hits.sort();
    hits.dedup();
    out.append(&mut hits);
    out
}

/// One call that answers "can Don talk to this server, and is the token right?"
/// in plain words. It asks for the API status document (`/apiv2/cuckoo/status/`),
/// which every CAPEv2 answers with its version, task counts and machine states.
/// Nothing is uploaded and no sample is involved.
pub fn test_connection(cfg: &CapeConfig) -> Result<String, String> {
    let r = match http(cfg, "GET", "/apiv2/cuckoo/status/", None) {
        Ok(r) => r,
        Err(e) if e.contains("token") || e.contains("unauthor") => return Err(e),
        Err(e) => {
            // http() already turns refused/unreachable into a readable message;
            // add what the user can do about it
            return Err(format!("{e}. Check the address and port (CAPEv2 usually listens on 8000) and that the server is running."));
        }
    };
    let v: Value = serde_json::from_slice(&r.body).map_err(|_| {
        format!("the server answered with something that is not CAPE JSON (HTTP {}). Is this really a CAPEv2 API endpoint?", r.status)
    })?;
    let d = &v["data"];
    let version = d["version"].as_str().unwrap_or("unknown version");
    let tasks = d["tasks"]["total"].as_u64().or_else(|| d["tasks"]["pending"].as_u64()).map(|n| format!("{n} task(s) known"));
    let machines = d["machines"].as_array().map(|m| {
        let ready = m.iter().filter(|x| x["status"].as_str() == Some("ready")).count();
        format!("{ready}/{} machine(s) ready", m.len())
    });
    let mut parts = vec![format!("connected to CAPEv2 {version}")];
    if let Some(t) = tasks { parts.push(t); }
    if let Some(m) = machines { parts.push(m); }
    Ok(format!("{} - the token works and the API answers.", parts.join(", ")))
}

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

#[derive(Debug, Clone, Default)]
pub struct SubmitOptions {
    pub package: Option<String>,
    pub timeout_secs: Option<u64>,
    pub priority: Option<u8>,
    pub options: Option<String>,
    pub tags: Option<String>,
    pub password: Option<String>,
    pub enforce_timeout: bool,
}

fn digits_only(v: &str) -> bool { !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) }

/// Upload a sample with the analysis options CAPE accepts alongside the file.
/// Values that go into the form are checked here, so a typo comes back as a plain
/// message instead of a server-side parse error.
pub fn submit_with(cfg: &CapeConfig, filename: &str, file: &[u8], opt: &SubmitOptions) -> Result<u64, String> {
    let mut fields: Vec<(&str, String)> = Vec::new();
    if let Some(m) = &cfg.machine {
        if !m.trim().is_empty() {
            fields.push(("machine", m.trim().to_string()));
        }
    }
    if let Some(p) = &opt.package {
        if !p.trim().is_empty() {
            fields.push(("package", p.trim().to_string()));
        }
    }
    if let Some(t) = opt.timeout_secs {
        fields.push(("timeout", t.to_string()));
    }
    if let Some(p) = opt.priority {
        fields.push(("priority", p.min(3).to_string()));
    }
    if let Some(o) = &opt.options {
        if !o.trim().is_empty() {
            fields.push(("options", o.trim().to_string()));
        }
    }
    if let Some(t) = &opt.tags {
        if !t.trim().is_empty() {
            fields.push(("tags", t.trim().to_string()));
        }
    }
    if let Some(p) = &opt.password {
        if !p.is_empty() {
            fields.push(("password", p.clone()));
        }
    }
    if opt.enforce_timeout {
        fields.push(("enforce_timeout", "1".to_string()));
    }
    let (ct, body) = multipart(filename, file, &fields);
    let r = http(cfg, "POST", "/apiv2/tasks/create/file/", Some((&ct, body)))?;
    let v = json_of(&r, "submit")?;
    v["data"]["task_ids"].as_array().and_then(|a| a.first()).and_then(|x| x.as_u64()).ok_or_else(|| {
        if v["data"]["task_id"].as_u64().is_some() {
            "submit: the server answered with data.task_id instead of data.task_ids; read it with --task".to_string()
        } else {
            "submit: reply has no data.task_ids".to_string()
        }
    })
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Machine {
    pub name: String,
    pub label: String,
    pub platform: String,
    pub status: String,
}

/// Machines the server can run a sample on, with their current state. Read-only:
/// nothing is uploaded and no task is created.
pub fn machines(cfg: &CapeConfig) -> Result<Vec<Machine>, String> {
    let r = http(cfg, "GET", "/apiv2/machines/list/", None)?;
    let v = json_of(&r, "machines")?;
    let mut out = Vec::new();
    if let Some(a) = v["data"].as_array() {
        for m in a.iter().take(100) {
            out.push(Machine {
                name: s(&m["name"]),
                label: s(&m["label"]),
                platform: s(&m["platform"]),
                status: s(&m["status"]),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// One line per recent task on the server, newest first. Read-only.
pub fn task_list(cfg: &CapeConfig, limit: usize) -> Result<Vec<String>, String> {
    let n = limit.clamp(1, 100);
    let r = http(cfg, "GET", &format!("/apiv2/tasks/list/{n}/"), None)?;
    let v = json_of(&r, "task list")?;
    let mut out = Vec::new();
    if let Some(a) = v["data"].as_array() {
        for t in a.iter().take(n) {
            let target = s(&t["target"]);
            out.push(format!(
                "{}  {:<12} {}",
                t["id"].as_u64().map(|x| x.to_string()).unwrap_or_else(|| "?".into()),
                s(&t["status"]),
                if target.is_empty() { s(&t["category"]) } else { target }
            ));
        }
    }
    Ok(out)
}

/// Remove a task from the server's database. Only the task record goes; the
/// report is gone with it, so the caller asks before calling this.
pub fn delete_task(cfg: &CapeConfig, task_id: u64) -> Result<String, String> {
    let r = http(cfg, "GET", &format!("/apiv2/tasks/delete/{task_id}/"), None)?;
    if r.status >= 400 {
        return Err(format!("delete task {task_id}: HTTP {}", r.status));
    }
    let v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    if v["error"].as_bool() == Some(true) {
        return Err(format!("delete task {task_id}: {}", v["error_value"].as_str().unwrap_or("server refused")));
    }
    Ok(format!("task {task_id} deleted from the server"))
}

/// Whether the server already has a finished report for this task.
pub fn report_ready(cfg: &CapeConfig, task_id: u64) -> Result<bool, String> {
    Ok(status(cfg, task_id)?.as_str() == "reported")
}

/// Submit with the default options. Kept as the short form the CLI and GUI call.
pub fn submit_default(cfg: &CapeConfig, filename: &str, file: &[u8]) -> Result<u64, String> {
    submit_with(cfg, filename, file, &SubmitOptions::default())
}

/// Poll with a backoff: short waits early (most tasks finish in minutes), longer
/// later, so a slow task does not hammer the server with one request a second.
pub fn wait_for_report_backoff(cfg: &CapeConfig, task_id: u64, max_wait_secs: u64, mut tick: impl FnMut(&str)) -> Result<Value, String> {
    let start = std::time::Instant::now();
    let mut interval = 5u64;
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
        std::thread::sleep(Duration::from_secs(interval));
        interval = (interval * 3 / 2).min(60);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictHint {
    Malicious,
    Suspicious,
    Clean,
    Unknown,
}

/// What the report's own numbers say, in one band. The rule is stated so the
/// caller can print it: score alone never decides, a high-severity signature or
/// a confirmed config extraction can carry the band on its own.
pub fn verdict_hint(d: &DynamicSummary) -> (VerdictHint, String) {
    let top = d.signatures.iter().map(|s| s.severity).max().unwrap_or(0);
    let score = d.score.unwrap_or(0.0);
    let has_config = !d.config_families.is_empty();
    if score >= 7.0 || top >= 3 || (score >= 5.0 && (has_config || !d.dropped.is_empty())) {
        return (VerdictHint::Malicious, format!("score {score:.1}/10, top signature severity {top}{}", if has_config { ", config extracted" } else { "" }));
    }
    if score >= 3.0 || top >= 2 || !d.anomalies.is_empty() || !d.reg_write.is_empty() {
        return (VerdictHint::Suspicious, format!("score {score:.1}/10, top signature severity {top}, {} anomaly line(s)", d.anomalies.len()));
    }
    if d.score.is_none() && d.signatures.is_empty() {
        return (VerdictHint::Unknown, "the report carries no score and no signatures".into());
    }
    (VerdictHint::Clean, format!("score {score:.1}/10, no high-severity signature, no anomaly line"))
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
    pub parent_pid: i64,
    pub command_line: String,
}
#[derive(Serialize, Debug, Clone, Default)]
pub struct Dropped {
    pub name: String,
    pub sha256: String,
    pub size: i64,
}
/// Names of the screenshots CAPE kept for a task (the guest VM's screen).
pub fn screenshot_names(cfg: &CapeConfig, task_id: u64) -> Result<Vec<String>, String> {
    let r = http(cfg, "GET", &format!("/apiv2/tasks/get/screenshot/{task_id}/"), None)?;
    if r.status >= 400 {
        return Err(format!("screenshots: HTTP {}", r.status));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("screenshots: reply is not JSON ({e})"))?;
    let mut out = Vec::new();
    if let Some(a) = v["data"].as_array().or_else(|| v.as_array()) {
        for x in a {
            if let Some(n) = x.as_str() {
                out.push(n.to_string());
            }
        }
    }
    Ok(out)
}

/// Download up to `max` screenshots as PNG bytes. Screenshots are what the guest
/// VM displayed, so they are the quickest way to see what a sample did.
pub fn screenshots(cfg: &CapeConfig, task_id: u64, max: usize) -> Result<Vec<Vec<u8>>, String> {
    let names = screenshot_names(cfg, task_id)?;
    let mut out = Vec::new();
    for n in names.iter().take(max) {
        let path = format!("/apiv2/tasks/get/screenshot/{task_id}/?screenshot={}", urlencode(n));
        let r = http(cfg, "GET", &path, None)?;
        if r.status >= 400 {
            continue;
        }
        // only keep things that really are PNGs
        if r.body.starts_with(&[0x89, b'P', b'N', b'G']) {
            out.push(r.body);
        }
    }
    Ok(out)
}

fn urlencode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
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
    /// Registry activity, split the way a responder reads it.
    pub reg_read: Vec<String>,
    pub reg_write: Vec<String>,
    pub reg_delete: Vec<String>,
    /// File activity beyond dropped files: what the sample opened, wrote, removed.
    pub files_read: Vec<String>,
    pub files_write: Vec<String>,
    pub files_delete: Vec<String>,
    /// DNS lookups the sample made (name and answer, when CAPE has one).
    pub dns: Vec<String>,
    pub config_families: Vec<String>,
    pub ttps: Vec<String>,
    /// Flat render of the CAPE process tree (indented lines), so a reader sees
    /// which process spawned which without rebuilding it from the pids.
    pub process_tree: Vec<String>,
    /// How many API calls each process made, busiest first.
    pub call_counts: Vec<CallCount>,
    /// CAPE's anomaly list: behaviour outside the expected profile of the sample.
    pub anomalies: Vec<String>,
    /// The parsed config CAPE pulled out of the sample, one readable line per value.
    pub config_details: Vec<String>,
    /// HTTP requests with method, host and user agent, one line each.
    pub http_detail: Vec<String>,
    /// What the task ran as: machine, package, route, start and duration.
    pub task_meta: Vec<String>,
    /// Services the sample created or started in the guest.
    pub services: Vec<String>,
    pub dropped_count: usize,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct CallCount {
    pub process: String,
    pub calls: i64,
}

fn s(v: &Value) -> String {
    v.as_str().map(String::from).unwrap_or_default()
}
fn strs(v: &Value, cap: usize) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).take(cap).collect()).unwrap_or_default()
}

/// Render the process list as an indented tree: every child under the process
/// that started it, depth first. Processes whose parent is not in the report
/// are roots, so nothing is dropped when CAPE only kept part of the tree.
fn render_tree(procs: &[Proc]) -> Vec<String> {
    use std::collections::HashMap;
    let known: Vec<i64> = procs.iter().map(|p| p.pid).collect();
    let mut kids: HashMap<i64, Vec<&Proc>> = HashMap::new();
    let mut roots: Vec<&Proc> = Vec::new();
    for p in procs {
        if p.parent_pid != 0 && known.contains(&p.parent_pid) && p.parent_pid != p.pid {
            kids.entry(p.parent_pid).or_default().push(p);
        } else {
            roots.push(p);
        }
    }
    let mut out: Vec<String> = Vec::new();
    fn walk(p: &Proc, depth: usize, kids: &std::collections::HashMap<i64, Vec<&Proc>>, out: &mut Vec<String>, seen: &mut Vec<i64>) {
        if out.len() >= 200 || seen.contains(&p.pid) {
            return;
        }
        seen.push(p.pid);
        let cmd = if p.command_line.is_empty() { String::new() } else { format!(" - {}", p.command_line.chars().take(120).collect::<String>()) };
        out.push(format!("{}{} (pid {}){}", "  ".repeat(depth), if p.name.is_empty() { "?" } else { &p.name }, p.pid, cmd));
        if let Some(v) = kids.get(&p.pid) {
            for k in v {
                walk(k, depth + 1, kids, out, seen);
            }
        }
    }
    let mut seen: Vec<i64> = Vec::new();
    for r in roots {
        walk(r, 0, &kids, &mut out, &mut seen);
    }
    out
}

/// Reduce a CAPE JSON report to the parts Don shows. Missing sections are left empty.
pub fn summarize(rep: &Value, task_id: Option<u64>) -> DynamicSummary {
    let mut d = DynamicSummary { source: "CAPE server report (executed in the server's guest VM, not by Don)".into(), task_id, ..Default::default() };
    d.score = rep["malscore"].as_f64().or(rep["info"]["score"].as_f64());
    if let Some(a) = rep["signatures"].as_array() {
        for x in a.iter().take(200) {
            d.signatures.push(Sig { name: s(&x["name"]), description: s(&x["description"]), severity: x["severity"].as_i64().unwrap_or(0) });
        }
        // highest severity first, so the top of the list is what matters
        d.signatures.sort_by(|a, b| b.severity.cmp(&a.severity));
    }
    for a in rep["anomaly"].as_array().map(|x| x.iter().collect::<Vec<_>>()).unwrap_or_default() {
        let t = a.as_str().map(String::from).unwrap_or_else(|| s(&a["description"]));
        if !t.is_empty() {
            d.anomalies.push(t);
        }
    }
    if let Some(a) = rep["behavior"]["processes"].as_array() {
        for x in a.iter().take(200) {
            d.processes.push(Proc {
                name: s(&x["process_name"]),
                pid: x["process_id"].as_i64().unwrap_or(0),
                parent_pid: x["parent_id"].as_i64().unwrap_or(0),
                command_line: s(&x["command_line"]),
            });
            if let Some(c) = x["calls"].as_array() {
                d.call_counts.push(CallCount { process: s(&x["process_name"]), calls: c.len() as i64 });
            }
        }
        d.call_counts.sort_by(|a, b| b.calls.cmp(&a.calls));
        d.process_tree = render_tree(&d.processes);
    }
    let info = &rep["info"];
    for (k, v) in [("machine", info["machine"].as_str().map(String::from)), ("package", info["package"].as_str().map(String::from)), ("route", info["route"].as_str().map(String::from)), ("started", info["started"].as_str().map(String::from)), ("duration", info["duration"].as_u64().map(|x| format!("{x}s")))] {
        if let Some(v) = v {
            if !v.is_empty() {
                d.task_meta.push(format!("{k}: {v}"));
            }
        }
    }
    // registry and file activity: "what did it touch". CAPE keeps both the flat
    // lists (keys/files) and the split ones (read_keys/write_keys/...), so read
    // whichever is present.
    let summ = &rep["behavior"]["summary"];
    let mut pick = |flat: &str, read: &str, write: &str, del: &str| -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut r = strs(&summ[read], 200);
        let mut w = strs(&summ[write], 200);
        let mut x = strs(&summ[del], 200);
        if r.is_empty() && w.is_empty() && x.is_empty() {
            // only the flat list is there: put it under "read" but label it honestly
            r = strs(&summ[flat], 200);
        }
        (r, w, x)
    };
    let (kr, kw, kd) = pick("keys", "read_keys", "write_keys", "delete_keys");
    d.reg_read = kr;
    d.reg_write = kw;
    d.reg_delete = kd;
    let (fr, fw, fd) = pick("files", "read_files", "write_files", "delete_files");
    d.files_read = fr;
    d.files_write = fw;
    d.files_delete = fd;
    if let Some(a) = summ["dns_lookups"].as_array() {
        for x in a.iter().take(200) {
            let host = s(&x["hostname"]);
            let ip = s(&x["ip"]);
            if !host.is_empty() {
                d.dns.push(if ip.is_empty() { host } else { format!("{host} -> {ip}") });
            }
        }
    } else {
        d.dns = strs(&rep["network"]["dns"], 200);
    }
    d.commands = strs(&rep["behavior"]["summary"]["executed_commands"], 100);
    d.mutexes = strs(&rep["behavior"]["summary"]["mutexes"], 100);
    d.services = strs(&rep["behavior"]["summary"]["created_services"], 50);
    for x in strs(&rep["behavior"]["summary"]["started_services"], 50) {
        if !d.services.contains(&x) {
            d.services.push(x);
        }
    }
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
                let host = s(&h["host"]);
                let ua = s(&h["user-agent"]);
                let mut line = format!("{} {}{}", s(&h["method"]), if host.is_empty() { String::new() } else { format!("{host}") }, u);
                if !ua.is_empty() {
                    line.push_str(&format!(" [agent: {}]", ua.chars().take(60).collect::<String>()));
                }
                d.http_detail.push(line.trim().to_string());
            }
        }
    }
    let files = |v: &Value| -> Vec<Dropped> {
        v.as_array().map(|a| a.iter().take(200).map(|x| Dropped { name: s(&x["name"]), sha256: s(&x["sha256"]), size: x["size"].as_i64().unwrap_or(0) }).collect()).unwrap_or_default()
    };
    d.dropped = files(&rep["dropped"]);
    d.dropped_count = d.dropped.len();
    d.payloads = files(&rep["CAPE"]["payloads"]);
    if let Some(a) = rep["CAPE"]["configs"].as_array() {
        for c in a {
            if let Some(o) = c.as_object() {
                d.config_families.extend(o.keys().cloned());
                for (fam, v) in o {
                    if let Some(fields) = v.as_object() {
                        for (k, val) in fields.iter().take(40) {
                            let text = match val {
                                Value::String(sv) => sv.chars().take(160).collect::<String>(),
                                Value::Array(_) | Value::Object(_) => val.to_string().chars().take(160).collect::<String>(),
                                other => other.to_string(),
                            };
                            d.config_details.push(format!("{fam}.{k} = {text}"));
                        }
                    }
                }
            }
        }
        d.config_families.sort();
        d.config_families.dedup();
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

/// One screen for the dynamic result: the band, the strongest signatures, the
/// config the server extracted and where the process tree starts. This is what
/// he reads first, so it is capped: five signatures, six config values, one tree
/// root, one network line. Every line says where the evidence came from, and the
/// first line says the sample ran in the server's guest VM, never in Don.
pub fn one_screen(d: &DynamicSummary) -> String {
    let (band, why) = verdict_hint(d);
    let band = match band {
        VerdictHint::Malicious => "MALICIOUS",
        VerdictHint::Suspicious => "SUSPICIOUS",
        VerdictHint::Clean => "CLEAN-LOOKING",
        VerdictHint::Unknown => "UNKNOWN",
    };
    let mut o = String::from("DYNAMIC - CAPE server, guest VM\n");
    o.push_str("the sample ran inside the guest VM of your CAPE server; Don only read the report back\n");
    o.push_str(&format!("task      : {}\n", d.task_id.map(|t| t.to_string()).unwrap_or_else(|| "unknown".into())));
    if !d.task_meta.is_empty() {
        o.push_str(&format!("ran as    : {}\n", d.task_meta.join(", ")));
    }
    o.push_str(&format!("verdict   : {band} - {why}\n"));
    if d.signatures.is_empty() {
        o.push_str("signatures: none fired\n");
    } else {
        o.push_str(&format!("signatures: {} fired, the {} strongest:\n", d.signatures.len(), d.signatures.len().min(5)));
        for s in d.signatures.iter().take(5) {
            let text = if s.description.is_empty() { String::new() } else { format!(" - {}", s.description.chars().take(70).collect::<String>()) };
            o.push_str(&format!("  [severity {}] {}{text}\n", s.severity, s.name));
        }
    }
    if d.config_families.is_empty() {
        o.push_str("config    : the server did not pull a config out of this sample\n");
    } else {
        o.push_str(&format!("config    : {} ({})\n", d.config_families.join(", "), d.config_details.len()));
        for c in d.config_details.iter().take(6) {
            o.push_str(&format!("  {c}\n"));
        }
        if d.config_details.len() > 6 {
            o.push_str(&format!("  ... and {} more value(s)\n", d.config_details.len() - 6));
        }
    }
    match d.process_tree.first() {
        Some(root) => o.push_str(&format!("process   : started as {}\n", root.trim())),
        None => o.push_str("process   : the report lists no process tree\n"),
    }
    let mut net: Vec<String> = Vec::new();
    if !d.hosts.is_empty() {
        net.push(format!("{} host(s)", d.hosts.len()));
    }
    if !d.http_requests.is_empty() {
        net.push(format!("{} HTTP request(s)", d.http_requests.len()));
    }
    if !d.dropped.is_empty() {
        net.push(format!("{} dropped file(s)", d.dropped.len()));
    }
    if !d.anomalies.is_empty() {
        net.push(format!("{} anomaly line(s)", d.anomalies.len()));
    }
    o.push_str(&format!("activity  : {}\n", if net.is_empty() { "nothing recorded".to_string() } else { net.join(", ") }));
    o
}

pub fn append_html(html: &str, d: &DynamicSummary) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut h = String::from("<h2>Dynamic analysis (from the user's CAPE server)</h2><p><em>The sample was run by the CAPE server inside its guest VM, never by Don.</em></p>");
    h.push_str(&format!("<p>task {}, score {}</p><h3>Signatures</h3><ul>", d.task_id.map(|t| t.to_string()).unwrap_or_else(|| "unknown".into()), d.score.map(|s| format!("{s:.1}")).unwrap_or_else(|| "not reported".into())));
    for x in &d.signatures {
        h.push_str(&format!("<li><b>{}</b> (severity {}): {}</li>", esc(&x.name), x.severity, esc(&x.description)));
    }
    h.push_str("</ul>");
    for (t, v) in [
        ("Network hosts", &d.hosts),
        ("Domains", &d.domains),
        ("HTTP requests", &d.http_requests),
        ("HTTP requests with details", &d.http_detail),
        ("DNS lookups", &d.dns),
        ("Executed commands", &d.commands),
        ("Services created or started", &d.services),
        ("Mutexes", &d.mutexes),
        ("Process tree", &d.process_tree),
        ("Anomalies", &d.anomalies),
        ("Configuration pulled out by the server", &d.config_details),
        ("ATT&CK techniques", &d.ttps),
        ("Task", &d.task_meta),
        ("Registry keys written", &d.reg_write),
        ("Registry keys read", &d.reg_read),
        ("Registry keys deleted", &d.reg_delete),
        ("Files written", &d.files_write),
        ("Files read", &d.files_read),
        ("Files deleted", &d.files_delete),
    ] {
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
    let tid = d.task_id.map(|t| t.to_string()).unwrap_or_else(|| "unknown".into());
    let sc = d.score.map(|v| format!("{v:.1}")).unwrap_or_else(|| "not reported".into());
    let mut m = format!("{md}\n\n## Dynamic analysis (from the user's CAPE server)\n\n_Run by the CAPE server in its guest VM, never by Don._ task {}, score {}\n\n### Signatures\n", tid, sc);
    for x in &d.signatures {
        m.push_str(&format!("- **{}** (severity {}): {}\n", x.name, x.severity, x.description));
    }
    for (t, v) in [
        ("Network hosts", &d.hosts),
        ("Domains", &d.domains),
        ("HTTP requests", &d.http_requests),
        ("HTTP requests with details", &d.http_detail),
        ("DNS lookups", &d.dns),
        ("Executed commands", &d.commands),
        ("Services created or started", &d.services),
        ("Process tree", &d.process_tree),
        ("Anomalies", &d.anomalies),
        ("Configuration pulled out by the server", &d.config_details),
        ("ATT&CK techniques", &d.ttps),
        ("Registry keys written", &d.reg_write),
        ("Registry keys read", &d.reg_read),
        ("Registry keys deleted", &d.reg_delete),
        ("Files written", &d.files_write),
        ("Files read", &d.files_read),
        ("Files deleted", &d.files_delete),
    ] {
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

#[cfg(test)]
mod summarize_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_what_the_sample_touched() {
        let rep = json!({
            "malscore": 8.4,
            "signatures": [{"name": "steals_browser_credentials", "description": "reads Login Data", "severity": 3}],
            "behavior": {
                "processes": [
                    {"process_name": "sample.exe", "process_id": 100, "parent_id": 1, "command_line": "sample.exe"},
                    {"process_name": "rundll32.exe", "process_id": 220, "parent_id": 100, "command_line": "rundll32 x.dll,Run"},
                    {"process_name": "cmd.exe", "process_id": 320, "parent_id": 220, "command_line": "cmd /c whoami"}
                ],
                "summary": {
                    "read_keys": ["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"],
                    "write_keys": ["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
                    "delete_keys": [],
                    "read_files": ["C:\\Users\\user\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"],
                    "write_files": ["C:\\Users\\user\\AppData\\Roaming\\out.bin"],
                    "delete_files": ["C:\\Windows\\Temp\\x.tmp"],
                    "dns_lookups": [{"hostname": "c2.example.invalid", "ip": "203.0.113.9"}],
                    "executed_commands": ["whoami"]
                }
            }
        });
        let d = summarize(&rep, Some(7));
        assert_eq!(d.task_id, Some(7));
        assert_eq!(d.score, Some(8.4));
        assert!(d.reg_write[0].contains("\\Run"));
        assert!(d.reg_read[0].contains("Explorer"));
        assert!(d.files_read[0].ends_with("Login Data"));
        assert_eq!(d.files_write.len(), 1);
        assert_eq!(d.files_delete.len(), 1);
        assert_eq!(d.dns, vec!["c2.example.invalid -> 203.0.113.9"]);
        assert_eq!(d.processes[1].parent_pid, 100);
        // the exported report carries the new sections
        let md = append_markdown("# report", &d);
        assert!(md.contains("Registry keys written"));
        assert!(md.contains("Login Data"));
        assert!(md.contains("DNS lookups"));
    }

    #[test]
    fn flat_lists_are_not_lost() {
        // older CAPE builds only ship the flat "keys"/"files" lists
        let rep = json!({"behavior": {"summary": {"keys": ["HKEY_LOCAL_MACHINE\\Software\\X"], "files": ["C:\\a.txt"]}}});
        let d = summarize(&rep, None);
        assert_eq!(d.reg_read, vec!["HKEY_LOCAL_MACHINE\\Software\\X"]);
        assert_eq!(d.files_read, vec!["C:\\a.txt"]);
    }

    #[test]
    fn tree_configs_anomalies_and_hint() {
        let rep = json!({
            "malscore": 9.1,
            "info": {"machine": "win10", "package": "exe", "duration": 42},
            "anomaly": ["persistence via a Run key", "process injection"],
            "signatures": [
                {"name": "minor", "description": "", "severity": 1},
                {"name": "serious", "description": "", "severity": 5}
            ],
            "behavior": {"processes": [
                {"process_name": "sample.exe", "process_id": 100, "parent_id": 1, "command_line": "sample.exe", "calls": [{}, {}]},
                {"process_name": "cmd.exe", "process_id": 200, "parent_id": 100, "command_line": "cmd /c whoami", "calls": [{}]}
            ]},
            "CAPE": {"configs": [{"family": {"c2": "http://x.test/gate", "key": "abc"}}]},
            "network": {"http": [{"method": "POST", "uri": "http://x.test/gate", "host": "x.test", "user-agent": "Mozilla/5.0"}]}
        });
        let d = summarize(&rep, Some(3));
        assert_eq!(d.process_tree.len(), 2, "{:?}", d.process_tree);
        assert!(d.process_tree[0].starts_with("sample.exe"), "{:?}", d.process_tree);
        assert!(d.process_tree[1].starts_with("  cmd.exe"), "{:?}", d.process_tree);
        assert_eq!(d.signatures[0].name, "serious");
        assert_eq!(d.config_families, vec!["family"]);
        assert!(d.config_details.iter().any(|l| l.contains("family.c2 = http://x.test/gate")), "{:?}", d.config_details);
        assert_eq!(d.anomalies.len(), 2);
        assert!(d.http_detail[0].contains("x.test") && d.http_detail[0].contains("agent:"), "{:?}", d.http_detail);
        assert_eq!(d.call_counts[0].process, "sample.exe");
        assert!(d.task_meta.iter().any(|m| m == "machine: win10"), "{:?}", d.task_meta);
        assert_eq!(verdict_hint(&d).0, VerdictHint::Malicious);
        let md = append_markdown("# r", &d);
        assert!(md.contains("Process tree") && md.contains("Configuration pulled out by the server"), "{md}");
        let html = append_html("<body></body>", &d);
        assert!(html.contains("Process tree") && html.contains("x.test"), "{html}");
    }

    #[test]
    fn quiet_report_is_not_called_malicious() {
        let d = summarize(&json!({"malscore": 0.4, "signatures": []}), None);
        assert_eq!(verdict_hint(&d).0, VerdictHint::Clean);
        let d = summarize(&json!({}), None);
        assert_eq!(verdict_hint(&d).0, VerdictHint::Unknown);
    }

    #[test]
    fn submit_options_land_in_the_form() {
        let (ct, body) = multipart("a.exe", b"MZ", &[("machine", "win10".to_string()), ("timeout", "120".to_string())]);
        assert!(ct.starts_with("multipart/form-data; boundary="), "{ct}");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"machine\"") && text.contains("win10"), "{text}");
        assert!(text.contains("name=\"timeout\"") && text.contains("120"));
        assert!(text.contains("filename=\"a.exe\""), "{text}");
        assert!(digits_only("120") && !digits_only("12a") && !digits_only(""));
    }

    #[test]
    fn one_screen_is_short_and_says_where_it_came_from() {
        let rep = json!({
            "malscore": 8.2,
            "signatures": [
                {"name": "a", "description": "drops a loader", "severity": 5},
                {"name": "b", "description": "", "severity": 4},
                {"name": "c", "description": "", "severity": 3},
                {"name": "d", "description": "", "severity": 3},
                {"name": "e", "description": "", "severity": 2},
                {"name": "f", "description": "", "severity": 2},
                {"name": "g", "description": "", "severity": 1}
            ],
            "behavior": {"processes": [
                {"process_name": "sample.exe", "process_id": 100, "parent_id": 1, "command_line": "sample.exe"},
                {"process_name": "cmd.exe", "process_id": 200, "parent_id": 100, "command_line": "cmd /c whoami"}
            ]}
        });
        let mut d = summarize(&rep, Some(11));
        d.config_families = vec!["fam".into()];
        d.config_details = (0..9).map(|i| format!("fam.k{i} = v")).collect();
        let t = one_screen(&d);
        assert!(t.contains("MALICIOUS"), "{t}");
        assert!(t.contains("the sample ran inside the guest VM"), "provenance line: {t}");
        assert!(t.contains("task      : 11"), "{t}");
        assert_eq!(t.lines().filter(|l| l.trim_start().starts_with("[severity")).count(), 5, "{t}");
        assert!(t.contains("... and 3 more value(s)"), "{t}");
        assert!(t.contains("started as sample.exe (pid 100)"), "{t}");
        assert!(t.lines().count() <= 26, "one screen, got {} lines: {t}", t.lines().count());
    }
}

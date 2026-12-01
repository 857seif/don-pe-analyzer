//! VirusTotal client (API v3). Hash lookup is the default and sends ONLY the sha256.
//! Uploading the file is a separate, explicit call. The API key lives in its own local file
//! (vt_key.txt next to don.conf, or env DON_VT_KEY / VT_API_KEY), is never printed, never
//! logged, never written to reports, and is passed to curl through stdin (not the command line).
//! Transport is the system `curl` (present on Windows 10+ and Linux/macOS) so the build needs no TLS code.
use serde::Serialize;
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

pub const UPLOAD_WARNING: &str = "WARNING: uploading sends the FILE itself to VirusTotal. It becomes available to VirusTotal, its \
security-vendor partners and its paying customers, and it CANNOT be unshared or recalled. Only upload files you are allowed to share.";

pub const MAX_SIMPLE_UPLOAD: usize = 32 * 1024 * 1024;

pub fn key_path() -> std::path::PathBuf {
    crate::config::config_path().with_file_name("vt_key.txt")
}

pub fn load_key() -> Option<String> {
    for var in ["DON_VT_KEY", "VT_API_KEY"] {
        if let Ok(k) = std::env::var(var) {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
    }
    let raw = std::fs::read(key_path()).ok()?;
    let plain = if crate::keyfile::looks_protected(&raw) { crate::keyfile::unprotect(&raw).ok()? } else { raw };
    String::from_utf8(plain).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn save_key(key: &str) -> std::io::Result<()> {
    let p = key_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let blob = crate::keyfile::protect(key.trim().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    std::fs::write(&p, blob)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn delete_key() -> std::io::Result<bool> {
    match std::fs::remove_file(key_path()) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// masked form for display: first 4 + dots + last 2
pub fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n <= 8 { return "*".repeat(n); }
    format!("{}{}{}", key.chars().take(4).collect::<String>(), "*".repeat(n - 6), key.chars().skip(n - 2).collect::<String>())
}

fn base() -> String {
    std::env::var("DON_VT_BASE").unwrap_or_else(|_| "https://www.virustotal.com/api/v3".into())
}

struct Resp {
    status: u16,
    body: String,
}

fn curl(key: &str, method: &str, path: &str, upload: Option<&str>) -> Result<Resp, String> {
    let url = format!("{}{}", base().trim_end_matches('/'), path);
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{}\"\n", esc(&url)));
    cfg.push_str(&format!("header = \"x-apikey: {}\"\n", esc(key)));
    cfg.push_str("header = \"accept: application/json\"\nuser-agent = \"don-static-analyzer\"\nsilent\nmax-time = 120\n");
    if let Some(f) = upload {
        cfg.push_str(&format!("form = \"file=@{}\"\n", esc(f)));
    } else if method != "GET" {
        cfg.push_str(&format!("request = \"{method}\"\n"));
    }
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");
    let mut cmd = Command::new("curl");
    cmd.args(["--config", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flash from the GUI
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not start curl ({e}). Install curl (included with Windows 10/11) to use VirusTotal"))?;
    child.stdin.take().unwrap().write_all(cfg.as_bytes()).map_err(|e| format!("curl: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() && out.stdout.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("network error talking to VirusTotal: {}", err.lines().next().unwrap_or("curl failed")));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').ok_or("malformed reply")?;
    let status: u16 = code.trim().parse().map_err(|_| "bad HTTP status from curl")?;
    Ok(Resp { status, body: body.to_string() })
}

fn explain_status(r: &Resp) -> String {
    let msg = serde_json::from_str::<Value>(&r.body).ok().and_then(|v| v["error"]["message"].as_str().map(String::from)).unwrap_or_default();
    match r.status {
        401 => "VirusTotal refused the API key (HTTP 401). Check the key in the VirusTotal tab".into(),
        403 => "VirusTotal says this key may not do that (HTTP 403). Your plan may not include this call".into(),
        429 => "VirusTotal rate limit or daily quota reached (HTTP 429). The free key allows about 4 requests per minute and 500 per day. Wait a minute and try again, or try tomorrow".into(),
        413 => "file too large for a simple upload (HTTP 413)".into(),
        s if s >= 500 => format!("VirusTotal had a server problem (HTTP {s}). Try again later"),
        s => format!("VirusTotal returned HTTP {s} {msg}"),
    }
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Vendor {
    pub engine: String,
    pub category: String,
    pub result: String,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct VtReport {
    pub found: bool,
    pub sha256: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    pub total: u32,
    pub vendors: Vec<Vendor>,
    pub names: Vec<String>,
    pub tags: Vec<String>,
    pub type_description: String,
    pub threat_label: String,
    pub first_seen: String,
    pub last_seen: String,
    pub last_analysis: String,
    pub reputation: i64,
    pub votes_harmless: u64,
    pub votes_malicious: u64,
    pub comments: Vec<String>,
    pub relations: Vec<(String, Vec<String>)>,
    pub gui_link: String,
}

fn when(v: &Value) -> String {
    match v.as_i64() {
        Some(t) if t > 0 => format!("{} UTC", crate::knowngood::when_text(t as u64)),
        _ => String::new(),
    }
}

pub fn parse_file_report(sha: &str, v: &Value) -> VtReport {
    let a = &v["data"]["attributes"];
    let st = &a["last_analysis_stats"];
    let n = |k: &str| st[k].as_u64().unwrap_or(0) as u32;
    let mut r = VtReport { found: true, sha256: sha.into(), ..Default::default() };
    r.malicious = n("malicious");
    r.suspicious = n("suspicious");
    r.harmless = n("harmless");
    r.undetected = n("undetected");
    r.total = r.malicious + r.suspicious + r.harmless + r.undetected + n("timeout") + n("type-unsupported") + n("failure") + n("confirmed-timeout");
    r.total = r.malicious + r.suspicious + r.harmless + r.undetected;
    if let Some(m) = a["last_analysis_results"].as_object() {
        for (e, x) in m {
            r.vendors.push(Vendor { engine: e.clone(), category: x["category"].as_str().unwrap_or("").into(), result: x["result"].as_str().unwrap_or("").into() });
        }
        let rank = |c: &str| match c { "malicious" => 0, "suspicious" => 1, "undetected" => 2, "harmless" => 3, _ => 4 };
        r.vendors.sort_by(|x, y| rank(&x.category).cmp(&rank(&y.category)).then(x.engine.to_lowercase().cmp(&y.engine.to_lowercase())));
    }
    let strs = |k: &str| a[k].as_array().map(|x| x.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_else(Vec::new);
    r.names = strs("names");
    if r.names.is_empty() {
        if let Some(m) = a["meaningful_name"].as_str() { r.names.push(m.into()); }
    }
    r.tags = strs("tags");
    r.type_description = a["type_description"].as_str().unwrap_or("").into();
    r.threat_label = a["popular_threat_classification"]["suggested_threat_label"].as_str().unwrap_or("").into();
    r.first_seen = when(&a["first_submission_date"]);
    r.last_seen = when(&a["last_submission_date"]);
    r.last_analysis = when(&a["last_analysis_date"]);
    r.reputation = a["reputation"].as_i64().unwrap_or(0);
    r.votes_harmless = a["total_votes"]["harmless"].as_u64().unwrap_or(0);
    r.votes_malicious = a["total_votes"]["malicious"].as_u64().unwrap_or(0);
    r.gui_link = format!("https://www.virustotal.com/gui/file/{sha}");
    r
}

/// Hash lookup. Sends only the sha256. Ok(report) with found=false when VT does not know the file.
pub fn lookup(key: &str, sha256: &str, relations: bool) -> Result<VtReport, String> {
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("not a sha256".into());
    }
    let r = curl(key, "GET", &format!("/files/{sha256}"), None)?;
    if r.status == 404 {
        return Ok(VtReport { found: false, sha256: sha256.into(), gui_link: format!("https://www.virustotal.com/gui/file/{sha256}"), ..Default::default() });
    }
    if r.status != 200 {
        return Err(explain_status(&r));
    }
    let v: Value = serde_json::from_str(&r.body).map_err(|e| format!("VirusTotal reply is not JSON ({e})"))?;
    let mut rep = parse_file_report(sha256, &v);
    // optional extras: failures here never hide the main result
    if let Ok(c) = curl(key, "GET", &format!("/files/{sha256}/comments?limit=5"), None) {
        if c.status == 200 {
            if let Ok(cv) = serde_json::from_str::<Value>(&c.body) {
                if let Some(a) = cv["data"].as_array() {
                    rep.comments = a.iter().filter_map(|x| x["attributes"]["text"].as_str()).map(|t| t.chars().take(300).collect()).collect();
                }
            }
        }
    }
    if relations {
        for rel in ["contacted_domains", "contacted_ips", "dropped_files"] {
            if let Ok(c) = curl(key, "GET", &format!("/files/{sha256}/{rel}?limit=10"), None) {
                if c.status == 200 {
                    if let Ok(cv) = serde_json::from_str::<Value>(&c.body) {
                        if let Some(a) = cv["data"].as_array() {
                            let items: Vec<String> = a.iter().filter_map(|x| x["id"].as_str().map(String::from)).collect();
                            if !items.is_empty() { rep.relations.push((rel.to_string(), items)); }
                        }
                    }
                }
            }
        }
    }
    Ok(rep)
}

/// Upload the file itself. Caller must have shown UPLOAD_WARNING and got explicit confirmation.
pub fn upload(key: &str, path: &str, size: usize) -> Result<String, String> {
    if size > MAX_SIMPLE_UPLOAD {
        return Err(format!("file is {} MB; this build uploads files up to 32 MB. Use the VirusTotal website for larger files", size >> 20));
    }
    let r = curl(key, "POST", "/files", Some(path))?;
    if r.status != 200 {
        return Err(explain_status(&r));
    }
    let v: Value = serde_json::from_str(&r.body).map_err(|e| format!("VirusTotal reply is not JSON ({e})"))?;
    Ok(v["data"]["id"].as_str().unwrap_or("").to_string())
}

pub fn print_human(r: &VtReport) {
    if !r.found {
        println!("VirusTotal does not know this file (sha256 {}).\nNothing was uploaded. Use the upload button/flag only if you accept the terms.", r.sha256);
        return;
    }
    println!("VirusTotal: {}/{} engines flag this file as malicious ({} suspicious)", r.malicious, r.total, r.suspicious);
    if !r.threat_label.is_empty() { println!("threat label: {}", r.threat_label); }
    if !r.type_description.is_empty() { println!("type: {}", r.type_description); }
    if !r.names.is_empty() { println!("names: {}", r.names.iter().take(6).cloned().collect::<Vec<_>>().join(", ")); }
    if !r.tags.is_empty() { println!("tags: {}", r.tags.join(", ")); }
    println!("first seen: {}   last seen: {}   last analysis: {}", r.first_seen, r.last_seen, r.last_analysis);
    println!("reputation: {}   community votes: {} harmless / {} malicious", r.reputation, r.votes_harmless, r.votes_malicious);
    println!("\nflagging vendors:");
    let flagged: Vec<&Vendor> = r.vendors.iter().filter(|v| v.category == "malicious" || v.category == "suspicious").collect();
    if flagged.is_empty() { println!("  none"); }
    for v in flagged { println!("  {:<24} {:<10} {}", v.engine, v.category, v.result); }
    for c in &r.comments { println!("comment: {c}"); }
    for (k, items) in &r.relations { println!("{k}: {}", items.join(", ")); }
    println!("\n{}", r.gui_link);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mask_hides_middle() {
        assert_eq!(mask("abcdefghijkl"), "abcd******kl");
        assert_eq!(mask("abc"), "***");
    }
    #[test]
    fn parses_report() {
        let v: Value = serde_json::json!({"data":{"attributes":{
            "last_analysis_stats":{"malicious":2,"suspicious":1,"harmless":3,"undetected":4},
            "last_analysis_results":{"EngA":{"category":"malicious","result":"Trojan.Fake"},"EngB":{"category":"undetected","result":null}},
            "names":["a.exe"],"tags":["peexe"],"reputation":-5,"total_votes":{"harmless":1,"malicious":7},
            "first_submission_date":0,"popular_threat_classification":{"suggested_threat_label":"trojan.fake/test"}}}});
        let r = parse_file_report(&"a".repeat(64), &v);
        assert_eq!((r.malicious, r.total), (2, 10));
        assert_eq!(r.vendors[0].engine, "EngA");
        assert_eq!(r.threat_label, "trojan.fake/test");
        assert_eq!(r.votes_malicious, 7);
    }
}

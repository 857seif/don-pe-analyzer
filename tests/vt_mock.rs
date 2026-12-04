//! VirusTotal client against a local mock server (no real VT, no real key).
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{mpsc, Arc};
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;

fn read_req(s: &mut std::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..p]).to_lowercase();
                    let clen: usize = head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                    if raw.len() >= p + 4 + clen { break; }
                }
            }
        }
    }
    String::from_utf8_lossy(&raw).to_string()
}

fn start(mode: Arc<AtomicU8>) -> (String, mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/api/v3", l.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = match s { Ok(s) => s, Err(_) => break };
            let req = read_req(&mut s);
            let line = req.lines().next().unwrap_or("").to_string();
            let has_key = req.to_lowercase().contains("x-apikey: testkey-0123456789abcdef");
            tx.send(format!("{line} key={has_key}")).ok();
            let m = mode.load(Ordering::SeqCst);
            let (status, body) = if line.starts_with("POST /api/v3/files") {
                ("200 OK", r#"{"data":{"type":"analysis","id":"mock-analysis-id"}}"#.to_string())
            } else if m == 2 {
                ("429 Too Many Requests", r#"{"error":{"code":"QuotaExceededError","message":"quota"}}"#.to_string())
            } else if m == 1 && line.contains("/files/") && !line.contains("comments") {
                ("404 Not Found", r#"{"error":{"code":"NotFoundError","message":"nf"}}"#.to_string())
            } else if line.contains("/comments") {
                ("200 OK", r#"{"data":[{"attributes":{"text":"mock community comment"}}]}"#.to_string())
            } else if line.contains("/contacted_domains") {
                ("200 OK", r#"{"data":[{"id":"example.invalid"}]}"#.to_string())
            } else if line.contains("/contacted_ips") || line.contains("/dropped_files") {
                ("200 OK", r#"{"data":[]}"#.to_string())
            } else {
                ("200 OK", r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":0,"harmless":0,"undetected":58},"last_analysis_results":{"MockEngine":{"category":"malicious","result":"Mock.Test.Family"},"OtherEngine":{"category":"undetected","result":null}},"names":["lookalike.exe"],"tags":["peexe","mock"],"reputation":-3,"total_votes":{"harmless":0,"malicious":2},"popular_threat_classification":{"suggested_threat_label":"trojan.mock/test"},"type_description":"Win32 EXE","first_submission_date":1700000000,"last_submission_date":1790000000}}}"#.to_string())
            };
            let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (url, rx)
}

fn don(url: &str, args: &[&str], stdin: Option<&str>) -> (String, String, bool) {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe");
    let dir = std::env::temp_dir().join(format!("don_vt_cfg_{}", std::process::id()));
    let mut c = Command::new(env!("CARGO_BIN_EXE_don"));
    c.env("DON_VT_BASE", url).env("DON_VT_KEY", "testkey-0123456789abcdef").env("HOME", &dir).env("APPDATA", &dir).arg(f).args(args);
    if stdin.is_some() { c.stdin(std::process::Stdio::piped()); }
    c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut ch = c.spawn().unwrap();
    if let Some(s) = stdin { ch.stdin.take().unwrap().write_all(s.as_bytes()).unwrap(); }
    let o = ch.wait_with_output().unwrap();
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string(), o.status.success())
}

#[test]
fn lookup_parses_report_sends_only_hash_and_key_header() {
    let mode = Arc::new(AtomicU8::new(0));
    let (url, rx) = start(mode);
    let (o, _e, ok) = don(&url, &["vt", "--relations"], None);
    assert!(ok, "{o}");
    assert!(o.contains("12/70"), "{o}");
    assert!(o.contains("Mock.Test.Family") && o.contains("trojan.mock/test"), "{o}");
    assert!(o.contains("mock community comment") && o.contains("example.invalid"), "{o}");
    assert!(!o.contains("testkey-0123456789abcdef"), "key leaked: {o}");
    let reqs: Vec<String> = rx.try_iter().collect();
    assert!(reqs.iter().all(|r| r.starts_with("GET ")), "lookup must only GET: {reqs:?}");
    assert!(reqs.iter().all(|r| r.ends_with("key=true")), "{reqs:?}");
}

#[test]
fn unknown_file_is_reported_not_uploaded() {
    let mode = Arc::new(AtomicU8::new(1));
    let (url, rx) = start(mode);
    let (o, _e, ok) = don(&url, &["vt"], None);
    assert!(ok && o.contains("does not know this file") && o.contains("Nothing was uploaded"), "{o}");
    assert!(rx.try_iter().all(|r| r.starts_with("GET ")));
}

#[test]
fn quota_error_is_clear() {
    let mode = Arc::new(AtomicU8::new(2));
    let (url, _rx) = start(mode);
    let (_o, e, ok) = don(&url, &["vt"], None);
    assert!(!ok);
    assert!(e.contains("rate limit or daily quota"), "{e}");
}

#[test]
fn upload_needs_yes_then_posts() {
    let mode = Arc::new(AtomicU8::new(0));
    let (url, rx) = start(mode);
    let (_o, e, ok) = don(&url, &["vt", "--upload"], None);
    assert!(!ok && e.contains("CANNOT be unshared") && e.contains("--yes"), "{e}");
    assert_eq!(rx.try_iter().count(), 0, "nothing may be sent without --yes");
    let (o, _e, ok) = don(&url, &["vt", "--upload", "--yes"], None);
    assert!(ok && o.contains("mock-analysis-id"), "{o}");
    assert!(rx.try_iter().any(|r| r.starts_with("POST /api/v3/files")));
}

#[test]
fn key_is_stored_locally_and_masked() {
    let (url, _rx) = start(Arc::new(AtomicU8::new(0)));
    let (o, _e, ok) = don(&url, &["vt", "--set-key"], Some("abcd1234efgh5678ijkl\n"));
    assert!(ok && o.contains("abcd") && !o.contains("abcd1234efgh5678ijkl"), "{o}");
    let (o, _e, _) = don(&url, &["vt", "--forget-key"], None);
    assert!(o.contains("API key deleted"), "{o}");
}

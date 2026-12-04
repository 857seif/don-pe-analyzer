//! AI provider client against a local mock server (no real provider, no real key).
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{mpsc, Arc};
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;

fn read_req(s: &mut std::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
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
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = match s { Ok(s) => s, Err(_) => break };
            let req = read_req(&mut s);
            tx.send(req.clone()).ok();
            let line = req.lines().next().unwrap_or("").to_string();
            let (status, body) = match mode.load(Ordering::SeqCst) {
                1 => ("401 Unauthorized", r#"{"error":{"message":"bad key"}}"#.to_string()),
                2 => ("402 Payment Required", r#"{"error":{"message":"needs credits"}}"#.to_string()),
                3 => ("200 OK", r#"{"choices":[]}"#.to_string()),
                _ => {
                    if line.contains("/v1/messages") {
                        ("200 OK", r#"{"content":[{"type":"text","text":"anthropic summary"}]}"#.to_string())
                    } else if line.contains(":generateContent") {
                        ("200 OK", r#"{"candidates":[{"content":{"parts":[{"text":"gemini summary"}]}}]}"#.to_string())
                    } else {
                        ("200 OK", r#"{"choices":[{"message":{"role":"assistant","content":"openai summary"}}]}"#.to_string())
                    }
                }
            };
            let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (url, rx)
}

fn setup() -> (String, mpsc::Receiver<String>, Arc<AtomicU8>) {
    let mode = Arc::new(AtomicU8::new(0));
    let (url, rx) = start(mode.clone());
    unsafe { std::env::set_var("DON_AI_BASE", &url) };
    unsafe { std::env::set_var("DON_AI_KEY_OPENROUTER", "sk-or-testkey1234567890") };
    unsafe { std::env::set_var("DON_AI_KEY_ANTHROPIC", "sk-ant-testkey1234567890") };
    unsafe { std::env::set_var("DON_AI_KEY_GEMINI", "gem-testkey1234567890") };
    (url, rx, mode)
}

#[test]
fn openrouter_request_shape_and_exact_model() {
    let (_url, rx, _m) = setup();
    let out = don::ai::summarize(don::ai::Provider::OpenRouter, None, "nvidia/nemotron-3-ultra-550b-a55b:free", "FILE: t64.exe\nverdict: benign").unwrap();
    assert_eq!(out, "openai summary");
    let req = rx.recv().unwrap();
    assert!(req.starts_with("POST /chat/completions"), "{}", req.lines().next().unwrap());
    let low = req.to_lowercase();
    assert!(low.contains("authorization: bearer sk-or-testkey1234567890"), "{low}");
    assert!(low.contains("x-title: don static analyzer"), "{low}");
    // the exact model id passes through verbatim - never a paid fallback
    assert!(req.contains(r#""model":"nvidia/nemotron-3-ultra-550b-a55b:free""#), "{req}");
    assert!(req.contains("t64.exe"), "report text is the user message");
}

#[test]
fn anthropic_request_shape() {
    let (_url, rx, _m) = setup();
    let out = don::ai::summarize(don::ai::Provider::Anthropic, None, "claude-haiku-4-5", "report text").unwrap();
    assert_eq!(out, "anthropic summary");
    let req = rx.recv().unwrap();
    assert!(req.starts_with("POST /v1/messages"), "{}", req.lines().next().unwrap());
    let low = req.to_lowercase();
    assert!(low.contains("x-api-key: sk-ant-testkey1234567890"), "{low}");
    assert!(low.contains("anthropic-version: 2023-06-01"), "{low}");
    assert!(req.contains(r#""model":"claude-haiku-4-5""#), "{req}");
}

#[test]
fn gemini_request_shape() {
    let (_url, rx, _m) = setup();
    let out = don::ai::summarize(don::ai::Provider::Gemini, None, "gemini-2.0-flash", "report text").unwrap();
    assert_eq!(out, "gemini summary");
    let req = rx.recv().unwrap();
    assert!(req.starts_with("POST /v1beta/models/gemini-2.0-flash:generateContent"), "{}", req.lines().next().unwrap());
    assert!(req.to_lowercase().contains("x-goog-api-key: gem-testkey1234567890"));
}

#[test]
fn errors_are_clear_and_never_fallback() {
    let (_url, _rx, mode) = setup();
    mode.store(1, Ordering::SeqCst);
    let e = don::ai::summarize(don::ai::Provider::OpenRouter, None, "m", "x").unwrap_err();
    assert!(e.contains("refused the API key"), "{e}");
    mode.store(2, Ordering::SeqCst);
    let e = don::ai::summarize(don::ai::Provider::OpenRouter, None, "m", "x").unwrap_err();
    assert!(e.contains("needs payment or credits") && e.contains("never falls back"), "{e}");
    mode.store(3, Ordering::SeqCst);
    let e = don::ai::summarize(don::ai::Provider::OpenRouter, None, "m", "x").unwrap_err();
    assert!(e.contains("empty reply"), "{e}");
}

#[test]
fn key_storage_local_and_masked() {
    let k = "sk-or-abcdef1234567890";
    assert_eq!(don::ai::mask(k), "sk-o****************90");
    assert!(don::ai::mask("short") == "*****");
}

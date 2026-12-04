//! Integration test for the CAPE client against a local mock server.
//! No real CAPE server, no real sample: the mock is a tiny std::net HTTP server
//! that answers the three API calls the client makes and records what it received.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

struct Mock {
    url: String,
    hits: mpsc::Receiver<String>,
    join: Option<thread::JoinHandle<()>>,
}

fn read_request(s: &mut std::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    // read until headers end; bodies (multipart upload) are read to Content-Length
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..p]).to_string();
                    let clen: usize = head.lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                        .unwrap_or(0);
                    if raw.len() >= p + 4 + clen { break; }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&raw).to_string()
}

fn respond(s: &mut std::net::TcpStream, json: &str) {
    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", json.len(), json);
    s.write_all(r.as_bytes()).unwrap();
    s.flush().unwrap();
}

fn mock_cape() -> Mock {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let join = thread::spawn(move || {
        for _ in 0..3 {
            let (mut s, _) = match l.accept() { Ok(x) => x, Err(_) => break };
            let req = read_request(&mut s);
            let line = req.lines().next().unwrap_or("").to_string();
            tx.send(line.clone()).unwrap();
            if line.starts_with("POST /apiv2/tasks/create/file/") {
                assert!(req.contains("multipart/form-data"), "upload is not multipart");
                assert!(req.contains("filename=\"sample.bin\""), "filename missing from upload");
                respond(&mut s, r#"{"data":{"task_ids":[42]}}"#);
            } else if line.starts_with("GET /apiv2/tasks/view/42/") {
                respond(&mut s, r#"{"data":{"status":"reported"}}"#);
            } else if line.starts_with("GET /apiv2/tasks/get/report/42/json/") {
                respond(&mut s, r#"{"data":{},"network":{"hosts":["1.2.3.4"],"domains":[{"domain":"evil.example"}]},"behavior":{"summary":{"files":["C:\\a.txt"],"keys":["HKCU\\Run\\x"],"mutexes":["m1"]}},"target":{"file":{"sha256":"abc"}}}"#);
            } else {
                respond(&mut s, r#"{"error":true,"error_value":"unknown path"}"#);
            }
        }
    });
    Mock { url: format!("http://127.0.0.1:{port}"), hits: rx, join: Some(join) }
}

#[test]
fn cape_client_full_flow_against_mock() {
    let m = mock_cape();
    let cfg = don::cape_client::CapeConfig { url: m.url.clone(), token: Some("tok".into()), machine: None, timeout_secs: 10 };
    let id = don::cape_client::submit(&cfg, "sample.bin", b"MZ fake bytes").unwrap();
    assert_eq!(id, 42);
    let st = don::cape_client::status(&cfg, id).unwrap();
    assert_eq!(st, "reported");
    let rep = don::cape_client::fetch_report(&cfg, id).unwrap();
    let sum = don::cape_client::summarize(&rep, Some(id));
    let hits: Vec<String> = (0..3).filter_map(|_| m.hits.recv_timeout(std::time::Duration::from_secs(5)).ok()).collect();
    m.join.unwrap().join().unwrap();
    assert_eq!(hits.len(), 3, "expected 3 API calls, got {hits:?}");
    assert!(hits[0].starts_with("POST /apiv2/tasks/create/file/"), "{}", hits[0]);
    assert!(hits[1].starts_with("GET /apiv2/tasks/view/42/"), "{}", hits[1]);
    assert!(hits[2].starts_with("GET /apiv2/tasks/get/report/42/json/"), "{}", hits[2]);
    let txt = format!("{sum:?}");
    assert!(txt.contains("1.2.3.4") || rep["network"]["hosts"][0] == "1.2.3.4", "report content lost: {txt}");
}

#[test]
fn cape_client_surfaces_server_errors() {
    // a mock that answers 403 to everything
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let join = thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = read_request(&mut s);
            let body = "forbidden";
            let r = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            s.write_all(r.as_bytes()).unwrap();
            s.flush().unwrap();
        }
    });
    let cfg = don::cape_client::CapeConfig { url: format!("http://127.0.0.1:{port}"), token: None, machine: None, timeout_secs: 10 };
    let err = don::cape_client::submit(&cfg, "sample.bin", b"x").unwrap_err();
    join.join().unwrap();
    assert!(err.contains("refused") && err.contains("token"), "unhelpful error: {err}");
}

#[test]
fn connection_test_says_what_the_server_is() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let join = thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let req = read_request(&mut s);
            assert!(req.starts_with("GET /apiv2/cuckoo/status/"), "{req}");
            assert!(req.contains("Authorization: Token tok"), "token not sent: {req}");
            respond(&mut s, r#"{"data":{"version":"2.2","tasks":{"total":3,"pending":1},"machines":[{"status":"ready"},{"status":"ready"},{"status":"running"}]}}"#);
        }
    });
    let cfg = don::cape_client::CapeConfig { url: format!("http://127.0.0.1:{port}"), token: Some("tok".into()), machine: None, timeout_secs: 10 };
    let msg = don::cape_client::test_connection(&cfg).unwrap();
    join.join().unwrap();
    assert!(msg.contains("CAPEv2 2.2"), "{msg}");
    assert!(msg.contains("3 task(s)"), "{msg}");
    assert!(msg.contains("2/3 machine(s) ready"), "{msg}");
}

#[test]
fn connection_test_explains_an_unreachable_server() {
    // nothing listening on this port
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let cfg = don::cape_client::CapeConfig { url: format!("http://127.0.0.1:{port}"), token: None, machine: None, timeout_secs: 5 };
    let err = don::cape_client::test_connection(&cfg).unwrap_err();
    assert!(err.contains("cannot connect"), "{err}");
    assert!(err.contains("8000"), "the message should say where to look: {err}");
}

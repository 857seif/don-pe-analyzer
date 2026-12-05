fn octal(v: usize, width: usize) -> Vec<u8> {
    let mut s = format!("{v:o}");
    while s.len() < width - 1 { s.insert(0, '0'); }
    s.push('\0');
    s.into_bytes()
}

fn tar_header(name: &str, size: usize) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let n = name.as_bytes();
    h[..n.len()].copy_from_slice(n);
    h[100..108].copy_from_slice(&octal(0o644, 8));
    h[108..116].copy_from_slice(&octal(0, 8));
    h[116..124].copy_from_slice(&octal(0, 8));
    h[124..136].copy_from_slice(&octal(size, 12));
    h[136..148].copy_from_slice(&octal(0, 12));
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..262].copy_from_slice(b"ustar");
    h[263..265].copy_from_slice(b"00");
    let sum: usize = h.iter().map(|&c| c as usize).sum();
    h[148..155].copy_from_slice(&octal(sum, 8)[..7]);
    h[155] = b' ';
    h
}

fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        out.extend_from_slice(&tar_header(name, data.len()));
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

fn gzip(raw: &[u8], name: Option<&str>) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, if name.is_some() { 8 } else { 0 }, 0, 0, 0, 0, 0, 0xff];
    if let Some(n) = name {
        out.extend_from_slice(n.as_bytes());
        out.push(0);
    }
    let mut body = Vec::new();
    let mut rest = raw;
    loop {
        let take = rest.len().min(65535);
        let last = take == rest.len();
        body.push(if last { 1 } else { 0 });
        body.extend_from_slice(&(take as u16).to_le_bytes());
        body.extend_from_slice(&(!(take as u16)).to_le_bytes());
        body.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
        if last { break; }
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    out
}

#[test]
fn plain_tar_is_opened_and_scanned() {
    let t = tar(&[("readme.txt", b"hello, nothing to see"), ("tool.exe", b"MZ\x90\x00\x03\x00\x00\x00")]);
    let r = don::archive::scan_archive(&t, "x.tar").unwrap();
    assert_eq!(r.container, "TAR");
    assert_eq!(r.entries_scanned, 2);
    let names: Vec<&str> = r.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(names, vec!["readme.txt", "tool.exe"]);
    let pe = r.entries.iter().find(|e| e.path == "tool.exe").unwrap();
    assert!(pe.true_type.contains("PE") || pe.true_type.contains("MZ"), "{}", pe.true_type);
}

#[test]
fn gzip_tar_is_opened_as_a_container() {
    let t = tar(&[("inner.vbs", b"CreateObject(\"WScript.Shell\").Run \"calc\"")]);
    let g = gzip(&t, Some("inner.tar"));
    let r = don::archive::scan_archive(&g, "x.tar.gz").unwrap();
    assert_eq!(r.container, "gzip-compressed TAR");
    assert!(r.entries.iter().any(|e| e.path == "inner.vbs"), "{:?}", r.entries.iter().map(|e| &e.path).collect::<Vec<_>>());
}

#[test]
fn single_gzip_stream_keeps_its_stored_name() {
    let g = gzip(b"just some text", Some("note.txt"));
    let r = don::archive::scan_archive(&g, "note.gz").unwrap();
    assert_eq!(r.container, "gzip stream");
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].path, "note.txt");
    assert_eq!(r.entries[0].size, 14);
}

#[test]
fn tar_slip_path_is_flagged_and_never_written() {
    let t = tar(&[("../evil.dat", b"payload")]);
    let r = don::archive::scan_archive(&t, "x.tar").unwrap();
    assert!(r.findings.iter().any(|f| f.contains("zip-slip")), "{:?}", r.findings);
    assert!(r.entries[0].flags.iter().any(|f| f.contains("never written")), "{:?}", r.entries[0].flags);
}

#[test]
fn non_container_is_not_claimed() {
    assert!(don::archive::scan_archive(b"MZ\x90\x00\x03\x00\x00\x00", "t.exe").is_none());
    assert!(don::archive::scan_archive(b"hello", "t.txt").is_none());
}

#[test]
fn entry_bytes_walks_into_a_gzip_tar() {
    let t = tar(&[("a.txt", b"first"), ("b.txt", b"second")]);
    let g = gzip(&t, None);
    assert_eq!(don::archive::entry_bytes(&g, "b.txt").as_deref(), Some(&b"second"[..]));
}

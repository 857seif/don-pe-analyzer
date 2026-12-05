use crate::pe_info::Parsed;

pub struct Recovered {
    pub sections: Vec<(String, usize, usize)>,
    pub streams: Vec<usize>,
    pub missing: Vec<String>,
    pub import_names: bool,
    pub modules: Vec<String>,
    pub apis: Vec<String>,
}

const DICT: u32 = 1 << 24;

fn decode(src: &[u8], take: usize, hint: Option<usize>) -> Vec<u8> {
    let n = take.min(src.len());
    let mut buf: Vec<u8> = Vec::with_capacity(n + 13);
    buf.push(0x5d);
    buf.extend_from_slice(&DICT.to_le_bytes());
    let size = hint.map(|s| s as u64).unwrap_or(u64::MAX);
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&src[..n]);
    let Ok(mut st) = xz2::stream::Stream::new_lzma_decoder(u64::MAX) else {
        return Vec::new();
    };
    let cap = hint.unwrap_or(n.saturating_mul(3));
    let mut out = vec![0u8; cap];
    let _ = st.process(&buf, &mut out, xz2::stream::Action::Finish);
    let produced = (st.total_out() as usize).min(out.len());
    out.truncate(produced);
    out
}

fn varied(data: &[u8]) -> bool {
    let head = &data[..0x1000.min(data.len())];
    let mut seen = [false; 256];
    let mut n = 0;
    for b in head {
        if !seen[*b as usize] {
            seen[*b as usize] = true;
            n += 1;
        }
    }
    n >= 16
}

fn natural(bytes: &[u8], off: usize, cap: usize) -> Option<(usize, Vec<u8>)> {
    if bytes[off] != 0 {
        return None;
    }
    let probe = decode(&bytes[off..], 0x2000, None);
    if probe.len() < 0x200 || !varied(&probe) {
        return None;
    }
    let out = decode(&bytes[off..], cap.saturating_mul(2).saturating_add(0x1000), None);
    if out.len() < 0x200 || out.len() > cap || out.len() % 0x200 != 0 {
        return None;
    }
    if !varied(&out) {
        return None;
    }
    Some((out.len(), out))
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b)
}

fn run_back(d: &[u8], end: usize, max: usize) -> usize {
    let mut i = end;
    let mut n = 0;
    while i > 0 && n < max && printable(d[i - 1]) {
        i -= 1;
        n += 1;
    }
    i
}

fn names_in(d: &[u8], modules: &mut Vec<String>, apis: &mut Vec<String>) {
    let mut i = 0;
    while i + 4 <= d.len() {
        if !d[i..i + 4].eq_ignore_ascii_case(b".dll") {
            i += 1;
            continue;
        }
        let start = run_back(d, i, 64);
        let end = i + 4;
        if end - start >= 5 && d[start..end].iter().all(|b| printable(*b) && *b != b' ') {
            let name = String::from_utf8_lossy(&d[start..end]).to_string();
            if !modules.contains(&name) {
                modules.push(name);
            }
            let mut j = start;
            let mut zeros = 0;
            while j > 0 && d[j - 1] == 0 && zeros < 16 {
                j -= 1;
                zeros += 1;
            }
            if zeros > 0 {
                let api_start = run_back(d, j, 64);
                if j - api_start >= 3 && d[api_start..j].iter().all(|b| printable(*b) && *b != b' ') {
                    let api = String::from_utf8_lossy(&d[api_start..j]).to_string();
                    if !apis.contains(&api) {
                        apis.push(api);
                    }
                }
            }
        }
        i = end;
    }
}

fn round_up(v: usize) -> usize {
    if v % 0x200 != 0 {
        (v + 0x1ff) & !0x1ff
    } else {
        v
    }
}

pub fn recover(bytes: &[u8], p: &Parsed) -> Option<Recovered> {
    let mut targets: Vec<(String, usize, usize)> = Vec::new();
    for s in p.sections.iter() {
        if s.raw_size == 0 && s.virtual_size >= 0x100 {
            targets.push((s.name.clone(), round_up(s.virtual_size as usize), s.virtual_address as usize));
        }
    }
    if targets.is_empty() {
        return None;
    }
    let cap = targets.iter().map(|(_, e, _)| *e).max().unwrap_or(0);
    let mut found: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for off in 0..bytes.len() {
        if bytes[off] != 0 {
            continue;
        }
        if let Some((n, data)) = natural(bytes, off, cap) {
            found.push((off, n, data));
        }
    }
    let mut used = vec![false; found.len()];
    let mut assigned: Vec<(String, usize, usize, usize)> = Vec::new();
    let mut open: Vec<usize> = (0..targets.len()).collect();
    for ti in open.clone() {
        let (ref name, want, rva) = targets[ti];
        if let Some(ki) = (0..found.len()).find(|k| !used[*k] && found[*k].1 == want) {
            used[ki] = true;
            assigned.push((name.clone(), rva, found[ki].1, found[ki].0));
            open.retain(|x| *x != ti);
        }
    }
    if open.len() == 1 {
        let ti = open[0];
        let want = targets[ti].1;
        let mut best: Option<usize> = None;
        let mut tie = false;
        for k in (0..found.len()).filter(|k| !used[*k]) {
            if found[k].1 > want {
                continue;
            }
            match best {
                None => best = Some(k),
                Some(b) if found[k].1 > found[b].1 => {
                    best = Some(k);
                    tie = false;
                }
                Some(b) if found[k].1 == found[b].1 => {
                    if found[k].0 != found[b].0 {
                        tie = true;
                    }
                }
                _ => {}
            }
        }
        if let Some(k) = best {
            if !tie {
                let (ref name, _, rva) = targets[ti];
                assigned.push((name.clone(), rva, found[k].1, found[k].0));
                open.clear();
            }
        }
    }
    if assigned.is_empty() {
        return None;
    }
    assigned.sort_by_key(|(_, rva, _, _)| *rva);
    let missing: Vec<String> = open.iter().map(|ti| targets[*ti].0.clone()).collect();
    let import_names = assigned.iter().any(|(_, _, _, off)| {
        found
            .iter()
            .find(|(o, _, _)| o == off)
            .map(|(_, _, d)| {
                let low: Vec<u8> = d.iter().map(|b| b.to_ascii_lowercase()).collect();
                low.windows(4).any(|w| w == b".dll")
            })
            .unwrap_or(false)
    });
    let mut modules: Vec<String> = Vec::new();
    let mut apis: Vec<String> = Vec::new();
    for (_, _, _, off) in assigned.iter() {
        if let Some((_, _, d)) = found.iter().find(|(o, _, _)| o == off) {
            names_in(d, &mut modules, &mut apis);
        }
    }
    Some(Recovered {
        sections: assigned.iter().map(|(n, r, s, _)| (n.clone(), *r, *s)).collect(),
        streams: assigned.iter().map(|(_, _, _, o)| *o).collect(),
        missing,
        import_names,
        modules,
        apis,
    })
}

pub fn section_at(bytes: &[u8], off: usize, size: usize) -> Option<Vec<u8>> {
    if off >= bytes.len() || size == 0 {
        return None;
    }
    let data = decode(&bytes[off..], size.saturating_mul(2).saturating_add(0x1000), Some(size));
    if data.len() != size {
        return None;
    }
    Some(data)
}

pub fn write_section(bytes: &[u8], off: usize, size: usize, out_path: &str) -> bool {
    match section_at(bytes, off, size) {
        Some(data) => std::fs::write(out_path, data).is_ok(),
        None => false,
    }
}

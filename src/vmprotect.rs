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

pub struct BlockWalk {
    pub array_off: usize,
    pub props: [u8; 5],
    pub blocks: Vec<(u32, u32)>,
    pub decoded: Vec<(u32, Vec<u8>)>,
    pub stopped: Option<String>,
}

const UNINITIALIZED: u32 = 0x80;

fn block_pattern(sections: &[crate::pe_info::Section]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut val = Vec::new();
    let mut mask = Vec::new();
    for s in sections {
        if s.raw_size != 0 || s.virtual_size == 0 || s.characteristics & UNINITIALIZED != 0 {
            continue;
        }
        val.extend_from_slice(&0u32.to_le_bytes());
        val.extend_from_slice(&s.virtual_address.to_le_bytes());
        mask.extend_from_slice(&[0u8; 4]);
        mask.extend_from_slice(&[0xffu8; 4]);
    }
    if val.is_empty() {
        return None;
    }
    Some((val, mask))
}

fn scan_all(bytes: &[u8], val: &[u8], mask: &[u8], limit: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    if val.is_empty() || bytes.len() < val.len() {
        return hits;
    }
    let first = val[0];
    let mut i = 0;
    while i + val.len() <= bytes.len() {
        if mask[0] == 0xff && bytes[i] != first {
            i += 1;
            continue;
        }
        let ok = val
            .iter()
            .zip(mask.iter())
            .enumerate()
            .all(|(k, (v, m))| *m == 0 || bytes[i + k] == *v);
        if ok {
            hits.push(i);
            if hits.len() >= limit {
                return hits;
            }
        }
        i += 1;
    }
    hits
}

fn off_of(sections: &[crate::pe_info::Section], rva: u32) -> Option<usize> {
    for s in sections {
        let lo = s.virtual_address;
        if rva < lo {
            continue;
        }
        let d = rva - lo;
        if d < s.raw_size {
            return Some(s.raw_offset as usize + d as usize);
        }
    }
    None
}

fn entry_walk(
    bytes: &[u8],
    sections: &[crate::pe_info::Section],
    array_off: usize,
    image_size: u32,
) -> Result<(Vec<(u32, u32)>, Option<String>), String> {
    let read = |i: usize| -> Option<(u32, u32)> {
        let at = array_off.checked_add(i.checked_mul(8)?)?;
        let b = bytes.get(at..at + 8)?;
        Some((
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        ))
    };
    let (props_src, props_len) = read(0).ok_or("the properties record runs past the end of the file")?;
    if off_of(sections, props_src).is_none() {
        return Err(format!(
            "the properties record points at RVA {props_src:#x}, which no section maps to file bytes"
        ));
    }
    if !(5..=0x100).contains(&props_len) {
        return Err(format!(
            "the properties record says its blob is {props_len:#x} bytes, which is not a properties length"
        ));
    }
    let mut out = Vec::new();
    let mut stopped = None;
    let mut last_dst = 0u32;
    let mut i = 1usize;
    loop {
        let Some((src, dst)) = read(i) else {
            stopped = Some(format!("the array ends at entry {i}, past the end of the file"));
            break;
        };
        if src == 0 && dst == 0 {
            stopped = Some(format!("entry {i} is all zeros"));
            break;
        }
        if off_of(sections, src).is_none() {
            stopped = Some(format!(
                "entry {i} points at RVA {src:#x}, which no section maps to file bytes"
            ));
            break;
        }
        if dst >= image_size {
            stopped = Some(format!(
                "entry {i} lands at RVA {dst:#x}, past the image end {image_size:#x}"
            ));
            break;
        }
        if dst < last_dst {
            stopped = Some(format!(
                "entry {i} lands at RVA {dst:#x}, behind the previous block at {last_dst:#x}"
            ));
            break;
        }
        last_dst = dst;
        out.push((src, dst));
        i += 1;
        if i > 0x1000 {
            stopped = Some("the walk reached 4096 entries".to_string());
            break;
        }
    }
    Ok((out, stopped))
}

fn decode_block(bytes: &[u8], start: usize, end: usize, props: &[u8; 5], cap: usize) -> Vec<u8> {
    if start >= end || end > bytes.len() || cap == 0 {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(13 + end - start);
    buf.extend_from_slice(props);
    buf.extend_from_slice(&u64::MAX.to_le_bytes());
    buf.extend_from_slice(&bytes[start..end]);
    let Ok(mut st) = xz2::stream::Stream::new_lzma_decoder(u64::MAX) else {
        return Vec::new();
    };
    let mut out = vec![0u8; cap];
    let _ = st.process(&buf, &mut out, xz2::stream::Action::Finish);
    let produced = (st.total_out() as usize).min(out.len());
    out.truncate(produced);
    out
}

pub fn block_walk(bytes: &[u8], p: &Parsed) -> (Option<BlockWalk>, Vec<(usize, String)>) {
    let mut rejected: Vec<(usize, String)> = Vec::new();
    let Some((val, mask)) = block_pattern(&p.sections) else {
        return (None, rejected);
    };
    let image_size = p.headers.size_of_image;
    let hits = scan_all(bytes, &val, &mask, 64);
    for pos in hits {
        if pos < 8 {
            rejected.push((pos, "the match sits too close to the start of the file to have a record in front of it".to_string()));
            continue;
        }
        let array_off = pos - 8;
        let (blocks, stopped) = match entry_walk(bytes, &p.sections, array_off, image_size) {
            Ok(v) => v,
            Err(e) => {
                rejected.push((array_off, e));
                continue;
            }
        };
        if blocks.is_empty() {
            rejected.push((array_off, "the walk found no block records".to_string()));
            continue;
        }
        let (props_src, _) = {
            let b = &bytes[array_off..array_off + 8];
            (
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            )
        };
        let Some(props_off) = off_of(&p.sections, props_src) else {
            rejected.push((array_off, "the properties record has no file bytes".to_string()));
            continue;
        };
        let Some(pb) = bytes.get(props_off..props_off + 5) else {
            rejected.push((array_off, "the properties blob runs past the end of the file".to_string()));
            continue;
        };
        let props = [pb[0], pb[1], pb[2], pb[3], pb[4]];
        let mut decoded = Vec::new();
        let mut bad = None;
        for (k, (src, dst)) in blocks.iter().enumerate() {
            let Some(start) = off_of(&p.sections, *src) else {
                bad = Some(format!("block {} has no file bytes", k + 1));
                break;
            };
            let end = blocks
                .get(k + 1)
                .and_then(|(next, _)| off_of(&p.sections, *next))
                .filter(|n| *n > start)
                .unwrap_or(bytes.len());
            let cap = (image_size as usize).saturating_sub(*dst as usize);
            let data = decode_block(bytes, start, end, &props, cap);
            if data.is_empty() {
                bad = Some(format!("block {} at RVA {src:#x} did not decode", k + 1));
                break;
            }
            decoded.push((*dst, data));
        }
        if let Some(b) = bad {
            rejected.push((array_off, b));
            continue;
        }
        let walk = BlockWalk {
            array_off,
            props,
            blocks,
            decoded,
            stopped,
        };
        return (Some(walk), rejected);
    }
    (None, rejected)
}

#[cfg(test)]
mod walk_tests {
    use super::*;
    use crate::pe_info::Section;

    fn sec(va: u32, vs: u32, raw: u32, chars: u32) -> Section {
        Section {
            name: ".x".to_string(),
            virtual_address: va,
            virtual_size: vs,
            raw_offset: 0x400,
            raw_size: raw,
            characteristics: chars,
            flags: String::new(),
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: false,
        }
    }

    #[test]
    fn the_pattern_wildcards_only_the_source_half() {
        let sections = vec![sec(0x1000, 0x2000, 0, 0), sec(0x3000, 0x4000, 0, 0)];
        let (val, mask) = block_pattern(&sections).expect("two empty sections");
        assert_eq!(mask, vec![0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(&val[4..8], &0x1000u32.to_le_bytes()[..]);
        assert_eq!(&val[12..16], &0x3000u32.to_le_bytes()[..]);
    }

    #[test]
    fn an_uninitialised_section_is_not_part_of_the_pattern() {
        let sections = vec![sec(0x1000, 0x2000, 0, UNINITIALIZED), sec(0x3000, 0x4000, 0, 0)];
        let (val, _) = block_pattern(&sections).expect("one usable section");
        assert_eq!(val.len(), 8, "only the section with real content contributes");
        assert_eq!(&val[4..8], &0x3000u32.to_le_bytes()[..]);
    }

    #[test]
    fn a_byte_of_ff_inside_a_virtual_address_stays_exact() {
        let sections = vec![sec(0x00FF2000, 0x1000, 0, 0)];
        let (val, mask) = block_pattern(&sections).expect("one section");
        assert_eq!(mask, vec![0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        let mut good = vec![0xaa, 0xbb, 0xcc, 0xdd];
        good.extend_from_slice(&0x00FF2000u32.to_le_bytes());
        assert_eq!(scan_all(&good, &val, &mask, 8), vec![0]);
        let mut bad = good.clone();
        bad[6] = 0x00;
        assert!(scan_all(&bad, &val, &mask, 8).is_empty(), "the 0xff byte in the address is not a wildcard");
    }

    fn record(src: u32, dst: u32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..4].copy_from_slice(&src.to_le_bytes());
        b[4..8].copy_from_slice(&dst.to_le_bytes());
        b
    }

    #[test]
    fn the_walk_stops_at_the_first_record_that_cannot_be_true() {
        let sections = vec![sec(0x1000, 0x1000, 0x1000, 0)];
        let mut bytes = vec![0u8; 0x400];
        bytes.extend_from_slice(&record(0x1000, 5));
        bytes.extend_from_slice(&record(0x1200, 0x2000));
        bytes.extend_from_slice(&record(0x1800, 0x3000));
        bytes.extend_from_slice(&record(0x1900, 0x9000));
        let (blocks, stopped) = entry_walk(&bytes, &sections, 0x400, 0x5000).expect("walk");
        assert_eq!(blocks, vec![(0x1200, 0x2000), (0x1800, 0x3000)]);
        let why = stopped.expect("the walk says where it stopped");
        assert!(why.contains("0x9000"), "the reason names the record it refused: {why}");
    }

    #[test]
    fn a_record_outside_every_section_is_refused_with_the_rva() {
        let sections = vec![sec(0x1000, 0x1000, 0x800, 0)];
        let mut bytes = vec![0u8; 0x400];
        bytes.extend_from_slice(&record(0x1000, 5));
        bytes.extend_from_slice(&record(0x9000, 0x2000));
        let (blocks, stopped) = entry_walk(&bytes, &sections, 0x400, 0x5000).expect("walk");
        assert!(blocks.is_empty());
        assert!(stopped.unwrap().contains("0x9000"));
    }

    #[test]
    fn a_properties_length_that_cannot_be_one_is_refused() {
        let sections = vec![sec(0x1000, 0x1000, 0x800, 0)];
        let mut bytes = vec![0u8; 0x400];
        bytes.extend_from_slice(&record(0x1000, 0x2000));
        bytes.extend_from_slice(&record(0x1200, 0x2000));
        let err = entry_walk(&bytes, &sections, 0x400, 0x5000).expect_err("refused");
        assert!(err.contains("0x2000"), "the reason names the length it found: {err}");
    }
}

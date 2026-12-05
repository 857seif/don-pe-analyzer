use crate::pe_info::Parsed;

#[derive(Debug)]
pub struct StaticUnpack {
    pub image: Vec<u8>,
    pub blocks: usize,
    pub props: [u8; 5],
    pub dict_size: u32,
    pub clipped: Vec<(u32, usize, usize)>,
}

const UNINITIALIZED_DATA: u32 = 0x0000_0080;
const SECTION_HEADER_SIZE: usize = 40;
const PROPS_SIZE: usize = 5;

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = data.get(off..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub struct Layout {
    pub nt: usize,
    pub section_table: usize,
    pub size_of_headers: usize,
    pub size_of_image: usize,
}

pub fn layout(p: &Parsed) -> Result<Layout, String> {
    let data = &p.bytes;
    let nt = u32_at(data, 0x3c).ok_or_else(|| "the DOS header is too short to hold e_lfanew".to_string())? as usize;
    let opt = nt.checked_add(24).ok_or_else(|| "e_lfanew overflows".to_string())?;
    let size_of_opt = u16_at(data, nt + 20).ok_or_else(|| "the file header is truncated".to_string())? as usize;
    let section_table = opt
        .checked_add(size_of_opt)
        .ok_or_else(|| "the optional header offset overflows".to_string())?;
    let size_of_headers = u32_at(data, opt + 60).ok_or_else(|| "the optional header is truncated".to_string())? as usize;
    let size_of_image = p.headers.size_of_image as usize;
    if size_of_image == 0 {
        return Err("SizeOfImage is zero".into());
    }
    Ok(Layout { nt, section_table, size_of_headers, size_of_image })
}

fn candidates(p: &Parsed) -> Vec<u32> {
    p.sections
        .iter()
        .filter(|s| s.raw_size == 0 && s.raw_offset == 0 && s.characteristics & UNINITIALIZED_DATA == 0)
        .map(|s| s.virtual_address)
        .collect()
}

fn find_sequence(data: &[u8], want: &[u32]) -> Option<usize> {
    if want.is_empty() {
        return None;
    }
    let need = want.len() * 8;
    if data.len() < need {
        return None;
    }
    'outer: for pos in 0..=data.len() - need {
        for (i, va) in want.iter().enumerate() {
            let at = pos + i * 8;
            let hi = u32_at(data, at + 4)?;
            if hi != *va {
                continue 'outer;
            }
        }
        return Some(pos);
    }
    None
}

fn find_all_sequences(data: &[u8], want: &[u32]) -> Vec<usize> {
    let mut hits = Vec::new();
    let need = want.len() * 8;
    if want.is_empty() || data.len() < need {
        return hits;
    }
    'outer: for pos in 0..=data.len() - need {
        for (i, va) in want.iter().enumerate() {
            let at = pos + i * 8;
            match u32_at(data, at + 4) {
                Some(hi) if hi == *va => {}
                _ => continue 'outer,
            }
        }
        hits.push(pos);
        if hits.len() >= 64 {
            return hits;
        }
    }
    hits
}
fn rva_to_offset(p: &Parsed, rva: u32) -> Option<usize> {
    let l = layout(p).ok()?;
    if (rva as usize) < l.size_of_headers {
        return Some(rva as usize);
    }
    for s in &p.sections {
        let span = s.raw_size.max(s.virtual_size);
        if rva >= s.virtual_address && (rva - s.virtual_address) < span {
            return Some(s.raw_offset as usize + (rva - s.virtual_address) as usize);
        }
    }
    None
}

fn block_limit(p: &Parsed, target: usize, cap: usize) -> usize {
    let mut limit = cap;
    for s in &p.sections {
        let va = s.virtual_address as usize;
        if va > target {
            let gap = va - target;
            if gap < limit {
                limit = gap;
            }
        } else if va == target && s.virtual_size > 0 && (s.virtual_size as usize) < limit {
            limit = s.virtual_size as usize;
        }
    }
    limit
}

fn lzma_raw(stream: &[u8], props: &[u8; PROPS_SIZE], cap: usize) -> Result<(Vec<u8>, bool), String> {
    let dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
    let mut buf = Vec::with_capacity(stream.len() + 13);
    buf.push(props[0]);
    buf.extend_from_slice(&dict_size.to_le_bytes());
    buf.extend_from_slice(&u64::MAX.to_le_bytes());
    buf.extend_from_slice(stream);
    let mut st = xz2::stream::Stream::new_lzma_decoder(u64::MAX)
        .map_err(|e| format!("the LZMA decoder refused the stream: {e}"))?;
    let mut out = vec![0u8; cap.max(1)];
    let status = st
        .process(&buf, &mut out, xz2::stream::Action::Finish)
        .map_err(|e| format!("the LZMA stream did not decode: {e}"))?;
    let produced = (st.total_out() as usize).min(out.len());
    out.truncate(produced);
    if produced == 0 && !stream.is_empty() && !matches!(status, xz2::stream::Status::StreamEnd) {
        return Err("the LZMA stream produced no output".into());
    }
    Ok((out, matches!(status, xz2::stream::Status::StreamEnd)))
}

pub fn applicable(p: &Parsed) -> bool {
    let want = candidates(p);
    !want.is_empty() && find_sequence(&p.bytes, &want).is_some()
}

pub fn unpack(p: &Parsed) -> Result<StaticUnpack, String> {
    let data = &p.bytes;
    let want = candidates(p);
    if want.is_empty() {
        return Err("no section has an empty raw pointer, an empty raw size and an initialized-data flag, so there is no PACKER_INFO signature to look for".into());
    }
    let positions = find_all_sequences(data, &want);
    if positions.is_empty() {
        return Err(format!(
            "the {} section(s) with no raw data do not appear as a run of virtual addresses in the file, so the PACKER_INFO array was not found",
            want.len()
        ));
    }
    let mut refused: Vec<(usize, String)> = Vec::new();
    for pos in positions {
        match unpack_at(data, p, want.len(), pos) {
            Ok(r) => return Ok(r),
            Err(e) => refused.push((pos, e)),
        }
    }
    let shown: Vec<String> = refused
        .iter()
        .take(4)
        .map(|(pos, why)| format!("match at {pos:#x}: {why}"))
        .collect();
    Err(format!(
        "{} run(s) of the virtual addresses were found and none of them is a PACKER_INFO array: {}",
        refused.len(),
        shown.join("; ")
    ))
}

fn unpack_at(data: &[u8], p: &Parsed, want_len: usize, pos: usize) -> Result<StaticUnpack, String> {
    let l = layout(p)?;
    let count = want_len + 1;
    if pos < 8 {
        return Err(format!("the signature matched at {pos:#x}, too early in the file to be preceded by PACKER_INFO[0]"));
    }
    let start = pos - 8;
    let end = start + count * 8;
    if end > data.len() {
        return Err(format!(
            "the PACKER_INFO array at {start:#x} would need {count} entries and runs past the end of the file ({} bytes)",
            data.len()
        ));
    }
    let mut entries: Vec<(u32, u32)> = Vec::with_capacity(count);
    for i in 0..count {
        let at = start + i * 8;
        let src = u32_at(data, at).ok_or_else(|| format!("entry {i} of PACKER_INFO is truncated"))?;
        let dst = u32_at(data, at + 4).ok_or_else(|| format!("entry {i} of PACKER_INFO is truncated"))?;
        entries.push((src, dst));
    }

    let mut image = vec![0u8; l.size_of_image];
    let head = l.size_of_headers.min(data.len()).min(image.len());
    image[..head].copy_from_slice(&data[..head]);
    for s in &p.sections {
        if s.raw_offset == 0 || s.raw_size == 0 {
            continue;
        }
        let from = s.raw_offset as usize;
        let to = from + s.raw_size as usize;
        let va = s.virtual_address as usize;
        if to > data.len() {
            return Err(format!(
                "section {} claims {:#x} raw bytes at {from:#x}, past the end of the file",
                s.name, s.raw_size
            ));
        }
        if va + s.raw_size as usize > image.len() {
            return Err(format!(
                "section {} sits at RVA {va:#x} with {:#x} raw bytes, past SizeOfImage {:#x}",
                s.name,
                s.raw_size,
                l.size_of_image
            ));
        }
        image[va..va + s.raw_size as usize].copy_from_slice(&data[from..to]);
    }
    for (i, s) in p.sections.iter().enumerate() {
        let at = l.section_table + i * SECTION_HEADER_SIZE;
        if at + SECTION_HEADER_SIZE > image.len() {
            return Err(format!("the section table runs past SizeOfImage at entry {i}"));
        }
        image[at + 20..at + 24].copy_from_slice(&s.virtual_address.to_le_bytes());
        if s.virtual_size > 0 {
            image[at + 16..at + 20].copy_from_slice(&s.virtual_size.to_le_bytes());
        }
    }

    if entries.len() < 2 {
        return Err(format!(
            "PACKER_INFO holds {} entry, so there is no compressed block to decode",
            entries.len()
        ));
    }
    let (props_rva, props_len) = entries[0];
    if props_len as usize != PROPS_SIZE {
        return Err(format!(
            "PACKER_INFO[0].Dst says the LZMA properties are {props_len} bytes; the standard size is {PROPS_SIZE}"
        ));
    }
    let props_off = rva_to_offset(p, props_rva)
        .ok_or_else(|| format!("the LZMA properties RVA {props_rva:#x} does not land in any section"))?;
    let props_end = props_off
        .checked_add(PROPS_SIZE)
        .ok_or_else(|| "the LZMA properties offset overflows".to_string())?;
    if props_end > data.len() {
        return Err(format!(
            "the LZMA properties at file offset {props_off:#x} run past the end of the file"
        ));
    }
    let mut props = [0u8; PROPS_SIZE];
    props.copy_from_slice(&data[props_off..props_end]);
    let dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);

    let mut blocks = 0usize;
    let mut clipped: Vec<(u32, usize, usize)> = Vec::new();
    for (idx, (src_rva, dst_rva)) in entries.iter().enumerate().skip(1) {
        let target = *dst_rva as usize;
        if target >= l.size_of_image {
            return Err(format!(
                "block {idx} would decompress to RVA {target:#x}, at or past SizeOfImage {:#x}",
                l.size_of_image
            ));
        }
        let off = rva_to_offset(p, *src_rva)
            .ok_or_else(|| format!("block {idx} source RVA {src_rva:#x} does not land in any section"))?;
        if off >= data.len() {
            return Err(format!("block {idx} source offset {off:#x} is past the end of the file"));
        }
        let cap = l.size_of_image - target;
        let bound = entries
            .get(idx + 1)
            .and_then(|(next_src, _)| rva_to_offset(p, *next_src))
            .filter(|n| *n > off)
            .unwrap_or(data.len());
        let (mut out, reached_end) = lzma_raw(&data[off..bound], &props, cap)
            .map_err(|e| format!("block {idx} at RVA {src_rva:#x}: {e}"))?;
        if out.is_empty() {
            return Err(format!("block {idx} at RVA {src_rva:#x} decoded to nothing"));
        }
        if out.len() > cap {
            return Err(format!(
                "block {idx} decoded to {} bytes at RVA {target:#x}, which overruns SizeOfImage {:#x}",
                out.len(),
                l.size_of_image
            ));
        }
        if !reached_end && out.len() == cap {
            return Err(format!(
                "block {idx} at RVA {src_rva:#x} filled the {cap}-byte cap without reaching the end of its LZMA stream, so the block is longer than the image can hold. It is refused rather than written truncated"
            ));
        }
        let limit = block_limit(p, target, cap);
        if limit == 0 {
            return Err(format!(
                "block {idx} would decode to RVA {target:#x}, where the next section starts and the destination section declares no size"
            ));
        }
        if out.len() > limit {
            clipped.push((*dst_rva, out.len(), limit));
            out.truncate(limit);
        }
        image[target..target + out.len()].copy_from_slice(&out);
        blocks += 1;
    }
    Ok(StaticUnpack { image, blocks, props, dict_size, clipped })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: &[u8] = b"STATIC VMP TEST PAYLOAD STATIC VMP TEST PAYLOAD STATIC VMP T";
    const BLOCK: &[u8] = &[
        0x00, 0x29, 0x95, 0x04, 0x25, 0xd5, 0x08, 0x37, 0xbb, 0x49, 0xa7, 0x4f, 0x66, 0xa2, 0x77,
        0x82, 0x7f, 0xb7, 0x0c, 0xde, 0xed, 0x13, 0xc8, 0x63, 0x04, 0x4f, 0xf0, 0x45, 0xed, 0x08,
        0xdb, 0xff, 0xff, 0xc1, 0xb3, 0x40, 0x00,
    ];

    fn pe(candidate_va: u32, size_of_image: u32, empty_has_raw: bool) -> Vec<u8> {
        let mut f = vec![0u8; 0x400];
        f[0] = b'M';
        f[1] = b'Z';
        f[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        f[0x40..0x44].copy_from_slice(b"PE\0\0");
        f[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        f[0x46..0x48].copy_from_slice(&2u16.to_le_bytes());
        f[0x54..0x56].copy_from_slice(&0xF0u16.to_le_bytes());
        f[0x56..0x58].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = 0x58;
        f[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        f[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        f[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        f[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
        f[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        f[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        let st = opt + 0xF0;
        f[st..st + 8].copy_from_slice(b".text\0\0\0");
        f[st + 8..st + 12].copy_from_slice(&0x200u32.to_le_bytes());
        f[st + 12..st + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        f[st + 16..st + 20].copy_from_slice(&0x200u32.to_le_bytes());
        f[st + 20..st + 24].copy_from_slice(&0x200u32.to_le_bytes());
        f[st + 36..st + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let e = st + 40;
        f[e..e + 8].copy_from_slice(b".empty\0\0");
        f[e + 8..e + 12].copy_from_slice(&0x100u32.to_le_bytes());
        f[e + 12..e + 16].copy_from_slice(&candidate_va.to_le_bytes());
        if empty_has_raw {
            f[e + 16..e + 20].copy_from_slice(&0x10u32.to_le_bytes());
            f[e + 20..e + 24].copy_from_slice(&0x300u32.to_le_bytes());
        }
        f[e + 36..e + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        f[0x100..0x104].copy_from_slice(&0x1000u32.to_le_bytes());
        f[0x104..0x108].copy_from_slice(&5u32.to_le_bytes());
        f[0x108..0x10c].copy_from_slice(&0x1010u32.to_le_bytes());
        f[0x10c..0x110].copy_from_slice(&candidate_va.to_le_bytes());
        f[0x200..0x205].copy_from_slice(&[0x5d, 0x00, 0x00, 0x00, 0x01]);
        f[0x210..0x210 + BLOCK.len()].copy_from_slice(BLOCK);
        f
    }

    #[test]
    fn a_packer_info_table_and_one_lzma_block_rebuild_the_image() {
        let p = crate::pe_info::parse(pe(0x2000, 0x4000, false)).expect("parses");
        assert!(applicable(&p));
        let st = unpack(&p).expect("static unpack");
        assert_eq!(st.image.len(), 0x4000);
        assert_eq!(st.blocks, 1);
        assert_eq!(&st.image[0x2000..0x2000 + PAYLOAD.len()], PAYLOAD);
        assert_eq!(st.image[0x1000], 0x5d, "the section data was copied into the image");
        assert_eq!(&st.image[0..2], b"MZ");
        assert_eq!(u32_at(&st.image, 0x148 + 20), Some(0x1000), "the section points raw data at its own virtual address");
    }

    #[test]
    fn a_file_without_the_signature_is_not_applicable() {
        let p = crate::pe_info::parse(pe(0x2000, 0x4000, true)).expect("parses");
        assert!(!applicable(&p));
        let err = unpack(&p).unwrap_err();
        assert!(err.contains("no section has an empty raw pointer"), "{err}");
    }

    #[test]
    fn every_run_of_the_addresses_is_collected_not_just_the_first() {
        let mut data = vec![0u8; 0x40];
        data[0x08..0x0c].copy_from_slice(&0u32.to_le_bytes());
        data[0x0c..0x10].copy_from_slice(&0x2000u32.to_le_bytes());
        data[0x20..0x24].copy_from_slice(&0u32.to_le_bytes());
        data[0x24..0x28].copy_from_slice(&0x2000u32.to_le_bytes());
        assert_eq!(find_all_sequences(&data, &[0x2000]), vec![0x08, 0x20]);
    }

    #[test]
    fn a_run_that_is_not_a_packer_info_array_is_refused_with_its_reason() {
        let f = pe(0x2000, 0x4000, false);
        let p = crate::pe_info::parse(f).expect("parses");
        let err = unpack_at(&p.bytes, &p, 1, 0x114).expect_err("the record in front of this run is not properties");
        assert!(err.contains("PACKER_INFO[0].Dst"), "{err}");
    }

    #[test]
    fn a_block_target_past_the_image_is_refused() {
        let p = crate::pe_info::parse(pe(0x5000, 0x4000, false)).expect("parses");
        let err = unpack(&p).expect_err("must refuse");
        assert!(err.contains("at or past SizeOfImage"), "{err}");
    }
}

use serde::Serialize;

#[derive(Clone)]
pub struct SecInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Serialize, Clone, Default)]
pub struct SectionRecovery {
    pub kept: Vec<String>,
    pub dropped: Vec<String>,
    pub referenced: Vec<String>,
}

const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_CNT_CODE: u32 = 0x0000_0020;

fn holds(va: u32, vsize: u32, rva: u32) -> bool {
    rva >= va && (rva as u64) < va as u64 + vsize.max(1) as u64
}

pub fn unreferenced(sections: &[SecInfo], directory_rvas: &[u32], entry_rva: u32, ref_targets: &[u64], image_base: u64) -> SectionRecovery {
    let mut rec = SectionRecovery::default();
    if sections.is_empty() {
        return rec;
    }
    let mut hit = vec![false; sections.len()];
    for t in ref_targets {
        for (i, s) in sections.iter().enumerate() {
            let lo = image_base + s.virtual_address as u64;
            let hi = lo + s.virtual_size.max(1) as u64;
            if *t >= lo && *t < hi {
                hit[i] = true;
            }
        }
    }
    let mut protected = vec![false; sections.len()];
    for (i, s) in sections.iter().enumerate() {
        if s.virtual_address == 0 || holds(s.virtual_address, s.virtual_size, entry_rva) {
            protected[i] = true;
        }
        for d in directory_rvas {
            if *d != 0 && holds(s.virtual_address, s.virtual_size, *d) {
                protected[i] = true;
            }
        }
    }
    let exec_sections = sections
        .iter()
        .filter(|s| s.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE) != 0)
        .count();
    let mut kept_exec = 0usize;
    for (i, s) in sections.iter().enumerate() {
        let is_exec = s.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE) != 0;
        if hit[i] {
            rec.referenced.push(s.name.clone());
        }
        if protected[i] || hit[i] {
            rec.kept.push(s.name.clone());
            if is_exec {
                kept_exec += 1;
            }
        } else {
            rec.dropped.push(s.name.clone());
        }
    }
    if kept_exec == 0 && exec_sections > 0 {
        rec.kept = sections.iter().map(|s| s.name.clone()).collect();
        rec.dropped.clear();
    }
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec(name: &str, va: u32, vsize: u32, ch: u32) -> SecInfo {
        SecInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: vsize,
            raw_offset: 0,
            raw_size: vsize,
            characteristics: ch,
        }
    }

    #[test]
    fn a_section_no_xref_points_at_is_dropped_and_a_referenced_one_is_kept() {
        let secs = vec![
            sec(".text", 0x1000, 0x100, 0x6000_0020),
            sec(".data", 0x1400, 0x100, 0xC000_0040),
            sec(".sa", 0x2000, 0x400, 0xC000_0040),
        ];
        let rec = unreferenced(&secs, &[], 0x1000, &[0x401400, 0x401010], 0x400000);
        assert_eq!(rec.dropped, vec![".sa".to_string()]);
        assert!(rec.kept.contains(&".text".to_string()));
        assert!(rec.kept.contains(&".data".to_string()));
        assert!(rec.referenced.contains(&".data".to_string()));
    }

    #[test]
    fn a_section_holding_a_directory_or_the_entry_point_is_never_dropped() {
        let secs = vec![
            sec(".text", 0x1000, 0x100, 0x6000_0020),
            sec(".idata", 0x2000, 0x100, 0xC000_0040),
            sec(".rsrc", 0x3000, 0x100, 0x4000_0040),
        ];
        let rec = unreferenced(&secs, &[0x2000, 0x3000], 0x1000, &[], 0x400000);
        assert!(rec.dropped.is_empty(), "{:?}", rec.dropped);
    }

    #[test]
    fn a_reference_to_the_last_byte_of_a_section_still_keeps_it() {
        let secs = vec![sec(".text", 0x1000, 0x100, 0x6000_0020), sec(".blob", 0x500, 0x200, 0xC000_0040)];
        let rec = unreferenced(&secs, &[], 0x1000, &[0x4006ff], 0x400000);
        assert!(rec.dropped.is_empty(), "{:?}", rec.dropped);
    }

    #[test]
    fn dropping_every_executable_section_is_refused() {
        let secs = vec![sec(".text", 0x1000, 0x100, 0x6000_0020), sec(".odd", 0x2000, 0x100, 0x4000_0040)];
        let rec = unreferenced(&secs, &[], 0x5000, &[], 0x400000);
        assert!(rec.dropped.is_empty(), "{:?}", rec.dropped);
    }
}

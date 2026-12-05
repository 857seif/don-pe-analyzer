struct Sec<'a> {
    name: &'a str,
    ty: u32,
    flags: u64,
    data: Vec<u8>,
}

fn p16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
fn p32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
fn p64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

fn build(entry: u64, secs: &[Sec], rwx: bool, exec_stack: bool, relro: bool, tail: &[u8]) -> Vec<u8> {
    let mut shstr: Vec<u8> = vec![0];
    let mut offs: Vec<usize> = Vec::new();
    for s in secs {
        offs.push(shstr.len());
        shstr.extend_from_slice(s.name.as_bytes());
        shstr.push(0);
    }
    let shstr_name = shstr.len();
    shstr.extend_from_slice(b".shstrtab\0");
    let nsec = secs.len() + 2;
    let nph = 3 + usize::from(relro);
    let phoff = 64usize;
    let mut off = 0x400usize;
    assert!(phoff + nph * 56 <= off);
    let mut data_at: Vec<usize> = Vec::new();
    for s in secs {
        data_at.push(off);
        off += s.data.len();
        off = (off + 7) & !7;
    }
    let shstr_at = off;
    off += shstr.len();
    off = (off + 7) & !7;
    let shoff = off;
    off += nsec * 64;
    let mut b = vec![0u8; off + tail.len()];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[7] = 3;
    p16(&mut b, 16, 3);
    p16(&mut b, 18, 62);
    p32(&mut b, 20, 1);
    p64(&mut b, 24, entry);
    p64(&mut b, 32, phoff as u64);
    p64(&mut b, 40, shoff as u64);
    p16(&mut b, 52, 64);
    p16(&mut b, 54, 56);
    p16(&mut b, 56, nph as u16);
    p16(&mut b, 58, 64);
    p16(&mut b, 60, nsec as u16);
    p16(&mut b, 62, (nsec - 1) as u16);
    let interp = data_at[0];
    let text = data_at[1];
    let mut ph = phoff;
    let mut phdr = |ty: u32, flags: u32, o: usize, sz: usize, align: u64| {
        p32(&mut b, ph, ty);
        p32(&mut b, ph + 4, flags);
        p64(&mut b, ph + 8, o as u64);
        let va = if o >= 0x400 { 0x1000 + (o as u64 - 0x400) } else { 0 };
        p64(&mut b, ph + 16, va);
        p64(&mut b, ph + 24, va);
        p64(&mut b, ph + 32, sz as u64);
        p64(&mut b, ph + 40, sz as u64);
        p64(&mut b, ph + 48, align);
        ph += 56;
    };
    phdr(3, 4, interp, secs[0].data.len(), 1);
    phdr(1, if rwx { 7 } else { 5 }, text, secs[1].data.len(), 0x1000);
    if exec_stack { phdr(0x6474e551, 7, 0, 0, 16); } else { phdr(0x6474e551, 6, 0, 0, 16); }
    if relro { phdr(0x6474e552, 4, text, secs[1].data.len(), 1); }
    for (i, s) in secs.iter().enumerate() {
        b[data_at[i]..data_at[i] + s.data.len()].copy_from_slice(&s.data);
    }
    b[shstr_at..shstr_at + shstr.len()].copy_from_slice(&shstr);
    let mut sh = shoff;
    sh += 64;
    for (i, s) in secs.iter().enumerate() {
        p32(&mut b, sh, offs[i] as u32);
        p32(&mut b, sh + 4, s.ty);
        p64(&mut b, sh + 8, s.flags);
        p64(&mut b, sh + 16, 0x1000 + (data_at[i] as u64 - 0x400));
        p64(&mut b, sh + 24, data_at[i] as u64);
        p64(&mut b, sh + 32, s.data.len() as u64);
        sh += 64;
    }
    p32(&mut b, sh, shstr_name as u32);
    p32(&mut b, sh + 4, 3);
    p64(&mut b, sh + 24, shstr_at as u64);
    p64(&mut b, sh + 32, shstr.len() as u64);
    let t = off;
    b[t..t + tail.len()].copy_from_slice(tail);
    b
}

fn note() -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&4u32.to_le_bytes());
    d.extend_from_slice(&16u32.to_le_bytes());
    d.extend_from_slice(&3u32.to_le_bytes());
    d.extend_from_slice(b"GNU\0");
    for i in 0..16u8 { d.push(i); }
    d
}

#[test]
fn hardening_picture_and_layout_flags() {
    let text = {
        let mut v = b"\x90\x90\xc3__stack_chk_fail .gopclntab runtime.main".to_vec();
        v.extend_from_slice(&[0x41; 64]);
        v
    };
    let secs = vec![
        Sec { name: ".interp", ty: 1, flags: 2, data: b"/lib64/ld-linux-x86-64.so.2\0".to_vec() },
        Sec { name: ".text", ty: 1, flags: 6, data: text },
        Sec { name: ".note.gnu.build-id", ty: 7, flags: 2, data: note() },
    ];
    let tail = b"OVERLAY-PAYLOAD";
    let b = build(0x9000, &secs, true, true, false, tail);
    let r = don::elf_scan::scan(&b).unwrap();
    assert_eq!(r.class, "ELF64");
    assert_eq!(r.machine, "x86-64");
    assert_eq!(r.osabi, "Linux");
    assert!(r.pie, "PT_INTERP present on a DYN file means PIE");
    assert_eq!(r.nx, Some(false), "PT_GNU_STACK carries PF_X");
    assert!(!r.relro);
    assert!(r.rwx_segments >= 1);
    assert!(r.canary);
    assert_eq!(r.overlay, tail.len() as u64);
    assert_eq!(r.build_id.as_deref(), Some("000102030405060708090a0b0c0d0e0f"));
    assert!(r.runtime.as_deref().unwrap_or("").starts_with("Go"), "{:?}", r.runtime);
    assert!(r.libc.as_deref().unwrap_or("").contains("glibc"), "{:?}", r.libc);
    let f = r.findings.iter().map(|(_, t)| t.clone()).collect::<Vec<_>>().join("\n");
    assert!(f.contains("W^X"), "{f}");
    assert!(f.contains("stack is executable"), "{f}");
    assert!(f.contains("outside every section"), "{f}");
    assert!(f.contains("no PT_GNU_RELRO"), "{f}");
    assert!(f.contains("runtime fingerprint"), "{f}");
    let rep = don::elf_scan::report(&b);
    assert!(rep.contains("hardening : PIE yes"), "{rep}");
    assert!(rep.contains("NX NO (executable stack)"), "{rep}");
    assert!(rep.contains("build-id"), "{rep}");
    assert!(rep.contains("overlay 15 byte(s)"), "{rep}");
}

#[test]
fn sectionless_elf_is_flagged() {
    let mut b = vec![0u8; 0x200];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    p16(&mut b, 16, 2);
    p16(&mut b, 18, 62);
    p32(&mut b, 20, 1);
    p64(&mut b, 24, 0);
    let r = don::elf_scan::scan(&b).unwrap();
    assert!(!r.has_sections);
    assert!(r.findings.iter().any(|(_, t)| t.contains("no section headers")), "{:?}", r.findings);
    assert!(r.findings.iter().any(|(_, t)| t.contains("entry point is zero")), "{:?}", r.findings);
}

#[test]
fn write_xor_exec_section_is_named() {
    let secs = vec![
        Sec { name: ".interp", ty: 1, flags: 2, data: b"/lib/ld-musl-x86_64.so.1\0".to_vec() },
        Sec { name: ".stage2", ty: 1, flags: 7, data: vec![0x90; 32] },
    ];
    let b = build(0x1000, &secs, false, false, true, b"");
    let r = don::elf_scan::scan(&b).unwrap();
    assert_eq!(r.wxe_sections, vec![".stage2".to_string()]);
    assert!(r.relro);
    assert!(r.libc.as_deref().unwrap_or("").contains("musl"), "{:?}", r.libc);
    assert!(r.findings.iter().any(|(_, t)| t.contains("writable+executable section")), "{:?}", r.findings);
    assert!(r.findings.iter().any(|(_, t)| t.contains("BIND_NOW")), "{:?}", r.findings);
}

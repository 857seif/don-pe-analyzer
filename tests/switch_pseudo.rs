use don::{disasm, pe_info, pseudo, switch};

/// Minimal x64 PE: .text (code) at 0x1000, .rdata (jump table) at 0x2000.
fn synth() -> Vec<u8> {
    let mut b = vec![0u8; 0x600];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x80;
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let w16 = |b: &mut Vec<u8>, o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    w16(&mut b, pe + 4, 0x8664);
    w16(&mut b, pe + 6, 2);
    w16(&mut b, pe + 20, 240);
    w16(&mut b, pe + 22, 0x0022);
    let o = pe + 24;
    w16(&mut b, o, 0x20b);
    w32(&mut b, o + 16, 0x1000); // entry
    b[o + 24..o + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
    w32(&mut b, o + 32, 0x1000);
    w32(&mut b, o + 36, 0x200);
    w16(&mut b, o + 48, 6);
    w32(&mut b, o + 56, 0x3000); // SizeOfImage
    w32(&mut b, o + 60, 0x200); // SizeOfHeaders
    w16(&mut b, o + 68, 3);
    w32(&mut b, o + 108, 16);
    let s = o + 240;
    for (i, (name, va, raw, ch)) in [(".text", 0x1000u32, 0x200u32, 0x60000020u32), (".rdata", 0x2000, 0x400, 0x40000040)].iter().enumerate() {
        let h = s + i * 40;
        b[h..h + name.len()].copy_from_slice(name.as_bytes());
        w32(&mut b, h + 8, 0x100);
        w32(&mut b, h + 12, *va);
        w32(&mut b, h + 16, 0x200);
        w32(&mut b, h + 20, *raw);
        w32(&mut b, h + 36, *ch);
    }
    // code at file 0x200 (rva 0x1000)
    let code: &[u8] = &[
        0x48, 0x8d, 0x15, 0xf9, 0x0f, 0x00, 0x00, // lea rdx,[rip+0xff9] -> 0x2000
        0xff, 0x24, 0xca, // jmp [rdx+rcx*8]
    ];
    b[0x200..0x200 + code.len()].copy_from_slice(code);
    for i in 0..4 {
        b[0x210 + i] = 0xc3; // ret at 0x1010..0x1013
    }
    for i in 0..4u64 {
        let v = 0x140000000u64 + 0x1010 + i;
        b[0x400 + 8 * i as usize..0x408 + 8 * i as usize].copy_from_slice(&v.to_le_bytes());
    }
    b
}

#[test]
fn jump_table_is_recognized_and_shown_in_pseudo_c() {
    let p = pe_info::parse(synth()).expect("synthetic PE parses");
    let t = switch::table_at(&p, 0x140002000).expect("table found");
    assert_eq!(t.entries, 4);
    assert_eq!(t.kind, "absolute pointers");
    let mut d = disasm::Disassembler::new(&p);
    let funcs = d.discover(50);
    let f = funcs.iter().find(|f| f.start == 0x140001000).expect("entry function");
    let c = pseudo::render(&d, f);
    assert!(c.contains("jump table @ 0x140002000: 4 cases"), "{c}");
    assert!(c.contains("case 3:"), "{c}");
    // an inlined case body is printed without its label, so the line has to carry the
    // address it came from: otherwise the reader cannot find it in the disassembly view
    assert!(c.contains("case 3:  // 0x140001013"), "{c}");
    assert!(c.contains("return rax;"), "{c}");
    assert!(!c.contains("goto loc_140001013"), "{c}");
}

#[test]
fn the_compiled_sample_shows_its_jump_table() {
    let bytes = std::fs::read("tests/fixtures/switch-sample.exe").expect("fixture present");
    let p = pe_info::parse(bytes).expect("parses");
    let mut d = disasm::Disassembler::new(&p);
    let funcs = d.discover(50);
    let f = funcs.iter().find(|f| f.start == 0x401000).expect("entry function");
    let c = pseudo::render(&d, f);
    assert!(c.contains("jump table @ 0x402000: 16 cases"), "{c}");
    assert!(c.contains("case 0:"), "{c}");
    // Every entry has to be rendered. The table reader used to keep only the first eight
    // targets for display, so the view showed eight cases and summarised the rest; the count
    // in the header said sixteen while the dispatch below it was half.
    for i in 0..16 {
        assert!(c.contains(&format!("case {i}:")), "case {i} missing: {c}");
    }
    assert!(!c.contains("more cases"), "the dispatch is complete, nothing to summarise: {c}");
}

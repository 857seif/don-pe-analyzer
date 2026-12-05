use don::{pe_info, stackstr, switch};

fn w16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn build(bits: u32, code: &[u8], data: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x200 && data.len() <= 0x200);
    let base: u64 = if bits == 64 { 0x140000000 } else { 0x400000 };
    let mut b = vec![0u8; 0x800];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x80;
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    w16(&mut b, pe + 4, if bits == 64 { 0x8664 } else { 0x14c });
    w16(&mut b, pe + 6, 2);
    w16(&mut b, pe + 20, 240);
    w16(&mut b, pe + 22, 0x0022);
    let o = pe + 24;
    w16(&mut b, o, if bits == 64 { 0x20b } else { 0x10b });
    w32(&mut b, o + 16, 0x1000);
    if bits == 64 {
        b[o + 24..o + 32].copy_from_slice(&base.to_le_bytes());
    } else {
        w32(&mut b, o + 28, base as u32);
    }
    w32(&mut b, o + 32, 0x1000);
    w32(&mut b, o + 36, 0x200);
    w16(&mut b, o + 48, 6);
    w32(&mut b, o + 56, 0x3000);
    w32(&mut b, o + 60, 0x400);
    w16(&mut b, o + 68, 3);
    w32(&mut b, o + 108, 16);
    let s = o + 240;
    for (i, (name, va, raw, ch)) in [
        (".text", 0x1000u32, 0x400u32, 0x60000020u32),
        (".rdata", 0x2000, 0x600, 0x40000040),
    ]
    .iter()
    .enumerate()
    {
        let h = s + i * 40;
        b[h..h + name.len()].copy_from_slice(name.as_bytes());
        w32(&mut b, h + 8, 0x200);
        w32(&mut b, h + 12, *va);
        w32(&mut b, h + 16, 0x200);
        w32(&mut b, h + 20, *raw);
        w32(&mut b, h + 36, *ch);
    }
    b[0x400..0x400 + code.len()].copy_from_slice(code);
    b[0x600..0x600 + data.len()].copy_from_slice(data);
    b
}

#[test]
fn x86_absolute_pointer_table_is_recognized() {
    let mut code = vec![0xff, 0x24, 0x85, 0x00, 0x20, 0x40, 0x00];
    code.resize(0x20, 0x90);
    for i in 0..4 {
        code[0x10 + i] = 0xc3;
    }
    let mut data = vec![0u8; 0x20];
    for i in 0..4u32 {
        let o = 4 * i as usize;
        data[o..o + 4].copy_from_slice(&(0x401010 + i).to_le_bytes());
    }
    let p = pe_info::parse(build(32, &code, &data)).expect("synthetic PE parses");
    let tables = switch::find(&p, 50);
    let t = tables.iter().find(|t| t.table_va == 0x402000).expect("x86 switch table found");
    assert_eq!(t.entries, 4);
    assert_eq!(t.kind, "absolute pointers");
    assert_eq!(t.targets[0], 0x401010);
}

#[test]
fn relative_offset_table_with_code_base_is_recognized() {
    let code = [
        0x48, 0x8d, 0x15, 0xf9, 0x0f, 0x00, 0x00, // lea rdx,[rip+0xff9] -> table at 0x140002000
        0x48, 0x8d, 0x0d, 0x12, 0x00, 0x00, 0x00, // lea rcx,[rip+0x12]  -> case base 0x140001020
        0x48, 0x63, 0x04, 0x82, // movsxd rax,[rdx+rax*4]
        0x48, 0x01, 0xc8, // add rax,rcx
        0xff, 0xe0, // jmp rax
    ];
    let mut data = vec![0u8; 0x20];
    for i in 0..4u32 {
        let o = 4 * i as usize;
        data[o..o + 4].copy_from_slice(&(4 * i).to_le_bytes());
    }
    let p = pe_info::parse(build(64, &code, &data)).expect("synthetic PE parses");
    let tables = switch::find(&p, 50);
    let t = tables.iter().find(|t| t.table_va == 0x140002000).expect("relative table found");
    assert_eq!(t.kind, "32-bit relative offsets");
    assert_eq!(t.relative_to, Some(0x140001020));
    assert_eq!(t.targets[0], 0x140001020);
    assert_eq!(t.entries, 4);
}

#[test]
fn stack_string_from_byte_stores() {
    let code = [
        0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
        0xc6, 0x44, 0x24, 0x10, 0x54, // mov byte [rsp+0x10],'T'
        0xc6, 0x44, 0x24, 0x11, 0x65, // 'e'
        0xc6, 0x44, 0x24, 0x12, 0x73, // 's'
        0xc6, 0x44, 0x24, 0x13, 0x74, // 't'
        0xc6, 0x44, 0x24, 0x14, 0x69, // 'i'
        0xc6, 0x44, 0x24, 0x15, 0x6e, // 'n'
        0xc6, 0x44, 0x24, 0x16, 0x67, // 'g'
        0xc6, 0x44, 0x24, 0x17, 0x00, // terminator
        0x48, 0x83, 0xc4, 0x28, // add rsp,0x28
        0xc3,
    ];
    let p = pe_info::parse(build(64, &code, &[])).expect("synthetic PE parses");
    let s = stackstr::scan(&p);
    assert!(s.iter().any(|s| s.text == "Testing"), "{s:?}");
}

#[test]
fn stack_string_from_utf16_stores() {
    let code = [
        0x48, 0x83, 0xec, 0x28,
        0x66, 0xc7, 0x44, 0x24, 0x10, 0x54, 0x00, // mov word [rsp+0x10],'T'
        0x66, 0xc7, 0x44, 0x24, 0x12, 0x65, 0x00, // 'e'
        0x66, 0xc7, 0x44, 0x24, 0x14, 0x73, 0x00, // 's'
        0x66, 0xc7, 0x44, 0x24, 0x16, 0x74, 0x00, // 't'
        0x66, 0xc7, 0x44, 0x24, 0x18, 0x69, 0x00, // 'i'
        0x66, 0xc7, 0x44, 0x24, 0x1a, 0x6e, 0x00, // 'n'
        0x66, 0xc7, 0x44, 0x24, 0x1c, 0x67, 0x00, // 'g'
        0x66, 0xc7, 0x44, 0x24, 0x1e, 0x00, 0x00, // terminator
        0x48, 0x83, 0xc4, 0x28,
        0xc3,
    ];
    let p = pe_info::parse(build(64, &code, &[])).expect("synthetic PE parses");
    let s = stackstr::scan(&p);
    let hit = s.iter().find(|s| s.text == "Testing").unwrap_or_else(|| panic!("{s:?}"));
    assert!(hit.note.contains("UTF-16"), "{}", hit.note);
}

#[test]
fn stack_string_from_wide_register_store() {
    let code = [
        0x48, 0x83, 0xec, 0x28,
        0x48, 0xb8, 0x57, 0x69, 0x64, 0x65, 0x54, 0x65, 0x73, 0x74, // mov rax,'WideTest'
        0x48, 0x89, 0x44, 0x24, 0x10, // mov [rsp+0x10],rax
        0x48, 0x83, 0xc4, 0x28,
        0xc3,
    ];
    let p = pe_info::parse(build(64, &code, &[])).expect("synthetic PE parses");
    let s = stackstr::scan(&p);
    assert!(s.iter().any(|s| s.text == "WideTest"), "{s:?}");
}

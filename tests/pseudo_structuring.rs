use don::{disasm, pe_info, pseudo};

fn w16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn build(code: &[u8], data: &[u8]) -> Vec<u8> {
    let base: u64 = 0x140000000;
    let mut b = vec![0u8; 0x800];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x80;
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    w16(&mut b, pe + 4, 0x8664);
    w16(&mut b, pe + 6, 2);
    w16(&mut b, pe + 20, 240);
    w16(&mut b, pe + 22, 0x0022);
    let o = pe + 24;
    w16(&mut b, o, 0x20b);
    w32(&mut b, o + 16, 0x1000);
    b[o + 24..o + 32].copy_from_slice(&base.to_le_bytes());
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

fn render(code: &[u8], data: &[u8]) -> String {
    let p = pe_info::parse(build(code, data)).expect("synthetic PE parses");
    let mut d = disasm::Disassembler::new(&p);
    let funcs = d.discover(50);
    let f = funcs.iter().find(|f| f.start == 0x140001000).expect("entry function");
    pseudo::render(&d, f)
}

#[test]
fn jump_table_dispatch_becomes_a_switch_on_the_index() {
    let code: &[u8] = &[
        0x48, 0x8d, 0x15, 0xf9, 0x0f, 0x00, 0x00, // lea rdx,[rip+0xff9] -> table 0x140002000
        0xff, 0x24, 0xca, // jmp [rdx+rcx*8]
    ];
    let mut data = vec![0u8; 0x20];
    for i in 0..4u64 {
        let v = 0x140000000u64 + 0x1010 + i;
        let o = 8 * i as usize;
        data[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    let c = render(code, &data);
    assert!(c.contains("jump table @ 0x140002000: 4 cases"), "{c}");
    assert!(c.contains("switch (rcx) {"), "{c}");
    assert!(c.contains("case 3: goto loc_140001013;"), "{c}");
    assert!(!c.contains("switch_jump("), "{c}");
}

#[test]
fn bottom_tested_loop_becomes_a_do_while() {
    let code: &[u8] = &[
        0xb9, 0x03, 0x00, 0x00, 0x00, // mov ecx,3
        0xff, 0xc0, // inc eax
        0xff, 0xc9, // dec ecx
        0x75, 0xfa, // jnz 0x140001005
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("do {"), "{c}");
    assert!(c.contains("} while (ecx != 0);"), "{c}");
}

#[test]
fn do_while_with_a_two_block_body() {
    let code: &[u8] = &[
        0xb9, 0x03, 0x00, 0x00, 0x00, // mov ecx,3
        0xff, 0xc0, // inc eax
        0xeb, 0x00, // jmp 0x140001009
        0xff, 0xc9, // dec ecx
        0x75, 0xf8, // jnz 0x140001005
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("do {"), "{c}");
    assert!(c.contains("} while (ecx != 0);"), "{c}");
}

#[test]
fn saved_registers_are_named_not_pushed() {
    let code: &[u8] = &[
        0x53, // push rbx
        0x48, 0x8b, 0xd8, // mov rbx,rax
        0x5b, // pop rbx
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("u64 saved_rbx;"), "{c}");
    assert!(c.contains("saved_rbx = rbx;"), "{c}");
    assert!(c.contains("rbx = saved_rbx;"), "{c}");
    assert!(!c.contains("push(rbx);"), "{c}");
}

#[test]
fn switch_cases_that_return_are_inlined_under_their_case() {
    let code: &[u8] = &[
        0x48, 0x8d, 0x15, 0xf9, 0x0f, 0x00, 0x00, // lea rdx,[rip+0xff9] -> table 0x140002000
        0x83, 0xf9, 0x03, // cmp ecx,3
        0x77, 0x23, // ja 0x14000102f (default)
        0xff, 0x24, 0xca, // jmp [rdx+rcx*8]
        0xb8, 0x11, 0x00, 0x00, 0x00, 0xc3, // case 0: mov eax,0x11; ret
        0xb8, 0x22, 0x00, 0x00, 0x00, 0xc3, // case 1
        0xb8, 0x33, 0x00, 0x00, 0x00, 0xc3, // case 2
        0xb8, 0x44, 0x00, 0x00, 0x00, 0xc3, // case 3
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3, // default
    ];
    let mut data = vec![0u8; 0x20];
    for (i, t) in [0x100fu64, 0x1015, 0x101b, 0x1021].iter().enumerate() {
        let o = 8 * i;
        data[o..o + 8].copy_from_slice(&(0x140000000u64 + t).to_le_bytes());
    }
    let c = render(code, &data);
    assert!(c.contains("switch (rcx) {"), "{c}");
    assert!(c.contains("case 0:"), "{c}");
    assert!(c.contains("eax = 0x11;"), "{c}");
    assert!(c.contains("return rax;"), "{c}");
    assert!(!c.contains("goto loc_14000100f"), "{c}");
    assert!(c.contains("default:"), "{c}");
    assert!(c.contains("eax = 0xff;"), "{c}");
}

#[test]
fn a_stack_slot_is_read_and_written_by_name() {
    let code: &[u8] = &[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp,rsp
        0x48, 0x83, 0xec, 0x20, // sub rsp,0x20
        0x89, 0x45, 0xf8, // mov [rbp-8],eax
        0x8b, 0x4d, 0xf8, // mov ecx,[rbp-8]
        0x48, 0x83, 0xc4, 0x20, // add rsp,0x20
        0x5d, // pop rbp
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("u32 var_8;"), "{c}");
    assert!(c.contains("var_8 = eax;"), "{c}");
    assert!(c.contains("ecx = var_8;"), "{c}");
    assert!(!c.contains("*(u32*)var_8"), "{c}");
}

#[test]
fn a_store_through_a_register_pointer_keeps_its_width() {
    let code: &[u8] = &[
        0x89, 0x38, // mov [rax],edi
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("*(u32*)(rax) = edi;"), "{c}");
    assert!(!c.contains("*(rax) = edi;"), "{c}");
}

#[test]
fn restoring_the_frame_register_is_not_a_statement() {
    let code: &[u8] = &[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp,rsp
        0x89, 0x45, 0xf8, // mov [rbp-8],eax
        0x5d, // pop rbp
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("var_8 = eax;"), "{c}");
    assert!(!c.contains("rbp = pop();"), "{c}");
}

#[test]
fn an_all_ones_or_is_an_assignment_not_an_update() {
    let code: &[u8] = &[
        0x48, 0x83, 0xc8, 0xff, // or rax,-1
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("rax = 0xffffffffffffffff;"), "{c}");
    assert!(!c.contains("rax |= "), "{c}");
}

#[test]
fn a_mask_that_is_not_all_ones_stays_an_update() {
    let code: &[u8] = &[
        0x48, 0x83, 0xe0, 0xff, // and rax,-1: value unchanged, only the flags are set
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("rax &= 0xffffffffffffffff;"), "{c}");
}

#[test]
fn a_setcc_becomes_an_assignment_of_the_condition() {
    let code: &[u8] = &[
        0x85, 0xc0, // test eax,eax
        0x0f, 0x94, 0xc0, // sete al
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("al = (eax == 0);"), "{c}");
}

#[test]
fn a_three_operand_multiply_names_its_source_and_scale() {
    let code: &[u8] = &[
        0x48, 0x6b, 0xc9, 0x58, // imul rcx,rcx,0x58
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("rcx = rcx * 0x58;"), "{c}");
}

#[test]
fn a_one_operand_multiply_is_not_a_simple_update() {
    let code: &[u8] = &[
        0x48, 0xf7, 0xe9, // imul rcx: rdx:rax = rax * rcx
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("/* imul rcx */"), "{c}");
}

#[test]
fn a_bit_test_feeds_the_condition_that_reads_it() {
    let code: &[u8] = &[
        0x0f, 0xba, 0xe0, 0x0c, // bt eax,0xc
        0x0f, 0x92, 0xc0, // setb al
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("al = (((eax >> 0xc) & 1) != 0);"), "{c}");
    assert!(!c.contains("/* bt "), "{c}");
}

#[test]
fn a_bit_set_keeps_the_bit_operation() {
    let code: &[u8] = &[
        0x0f, 0xab, 0xc8, // bts eax,ecx
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("eax |= (1 << ecx);"), "{c}");
}

#[test]
fn a_conditional_move_is_a_ternary() {
    let code: &[u8] = &[
        0x85, 0xc0, // test eax,eax
        0x48, 0x0f, 0x44, 0xc3, // cmove rax,rbx
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("rax = (eax == 0) ? rbx : rax;"), "{c}");
}

#[test]
fn a_self_subtract_that_only_materialises_the_carry() {
    let code: &[u8] = &[
        0xf7, 0xdf, // neg edi: CF is set when edi was not zero
        0x48, 0x19, 0xc0, // sbb rax,rax
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("rax = (edi != 0) ? 0xffffffffffffffff : 0;"), "{c}");
}

#[test]
fn a_borrow_chain_without_a_known_carry_stays_raw() {
    let code: &[u8] = &[
        0x48, 0x19, 0xc0, // sbb rax,rax with no flag-setting instruction before it
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("/* sbb rax, rax */"), "{c}");
}

#[test]
fn a_structured_loop_does_not_jump_back_to_its_own_header() {
    let code: &[u8] = &[
        0x85, 0xc9, // test ecx,ecx
        0x74, 0x05, // je done
        0x83, 0xc0, 0x03, // add eax,3
        0xeb, 0xf7, // goto header
        0xc3, // done: ret
    ];
    let c = render(code, &[]);
    assert!(c.contains("while (ecx != 0) {"), "{c}");
    assert!(!c.contains("goto loc_140001000;"), "{c}");
    assert!(!c.contains("loc_140001000:"), "{c}");
}

#[test]
fn a_frame_register_that_is_just_saved_is_named() {
    let code: &[u8] = &[
        0x55, // push rbp
        0x48, 0x8d, 0x6c, 0x24, 0x10, // lea rbp,[rsp+0x10]
        0x5d, // pop rbp
        0xc3,
    ];
    let c = render(code, &[]);
    assert!(c.contains("saved_rbp = rbp;"), "{c}");
    assert!(c.contains("rbp = saved_rbp;"), "{c}");
    assert!(!c.contains("push(rbp);"), "{c}");
}

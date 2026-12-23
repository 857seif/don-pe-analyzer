use don::emu::{Emu, StopClass, INITIAL_SP};

/// esp in the register file the emulator keeps.
const ESP: usize = 4;

fn pe32(code: &[u8]) -> Vec<u8> {
    let text_raw = 0x400usize;
    let mut b = vec![0u8; 0x400 + text_raw];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    b[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes());
    b[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
    b[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes());
    b[pe + 22..pe + 24].copy_from_slice(&0x0102u16.to_le_bytes());
    let o = pe + 24;
    b[o..o + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    b[o + 16..o + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    b[o + 28..o + 32].copy_from_slice(&0x400000u32.to_le_bytes());
    b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[o + 56..o + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
    b[o + 72..o + 76].copy_from_slice(&0x100000u32.to_le_bytes());
    b[o + 76..o + 80].copy_from_slice(&0x1000u32.to_le_bytes());
    b[o + 92..o + 96].copy_from_slice(&16u32.to_le_bytes());
    let sec = o + 0xe0;
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&(text_raw as u32).to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&(text_raw as u32).to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b[0x400..0x400 + code.len()].copy_from_slice(code);
    b
}

// The chain the model gaps document records from a Themida run: read the slot
// at esp, add four, read through the result.
const CHAIN: [u8; 8] = [
    0x8B, 0x34, 0x24, // mov esi, [esp]
    0x83, 0xC6, 0x04, // add esi, 4
    0xAD, // lodsd
    0xC3, // ret
];

#[test]
fn the_run_starts_on_the_frame_the_report_describes() {
    let p = don::pe_info::parse(pe32(&CHAIN)).expect("the fixture parses");
    let e = Emu::load(&p, 100_000).expect("the fixture loads");
    assert_eq!(e.cpu.regs[ESP], INITIAL_SP, "esp is the initial stack pointer the frame is built at");
    let r = e.run();
    assert_eq!(r.initial_sp, INITIAL_SP, "the report names the pointer the run started with");
    assert!(
        r.thread_frame.iter().any(|l| l.contains(&format!("[{INITIAL_SP:#x}]"))),
        "the report has a line for the slot at esp: {:?}",
        r.thread_frame
    );
    assert!(r.thread_frame.iter().any(|l| l.contains("not modelled, left zero")), "{:?}", r.thread_frame);
    let modelled: Vec<u64> = r.frame_slots.iter().filter(|s| s.source != don::emu::FrameSource::Zero).map(|s| s.va).collect();
    assert_eq!(modelled, vec![INITIAL_SP], "one slot is modelled and the report says which");
}

#[test]
fn the_chain_that_read_address_four_reads_the_frame_instead() {
    let p = don::pe_info::parse(pe32(&CHAIN)).expect("the fixture parses");
    let r = Emu::load(&p, 100_000).expect("the fixture loads").run();
    assert_eq!(r.stop_class, Some(StopClass::ReturnedToLoader), "{}", r.stop_reason);
    assert!(r.fault_rip.is_none(), "nothing faulted: {}", r.stop_reason);
    assert!(r.unsupported.is_empty(), "no coverage limit was hit: {:?}", r.unsupported);
    assert_eq!(r.seh_dispatches, 0, "no exception was dispatched: {:?}", r.seh);
}

#[test]
fn the_same_chain_on_an_empty_frame_still_faults_at_four() {
    let p = don::pe_info::parse(pe32(&CHAIN)).expect("the fixture parses");
    let mut e = Emu::load(&p, 100_000).expect("the fixture loads");
    let sp = e.cpu.regs[ESP];
    e.mem.write_at_load(sp, &[0, 0, 0, 0]).expect("the slot can be cleared");
    let r = e.run();
    assert_ne!(r.stop_class, Some(StopClass::ReturnedToLoader), "an empty frame walks off the stack: {}", r.stop_reason);
    assert!(r.fault_rip.is_some() || !r.unsupported.is_empty(), "the read through 4 has to fail: {}", r.stop_reason);
}
